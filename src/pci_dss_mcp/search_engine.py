# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Hybrid search: BM25 (rank_bm25) plus local semantic embeddings (fastembed), combined into one score from 0 to 1.

The server never downloads or writes anything here. scripts/build_embeddings.py downloads the model once and
precomputes the control embeddings next to the dataset. If they are missing or stale, search is BM25 only.
"""

import hashlib
import json
import os
import re
import sys
from pathlib import Path

import numpy as np
from rank_bm25 import BM25Okapi

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
TEXT_VERSION = 1  # bump when doc_text() changes so cached embeddings are rebuilt
PREFIX = "PCI-DSS-4.0.1:"  # canonical ID prefix: records carry it in memory, the dataset file and its embeddings do not
LEXICAL_WEIGHT, SEMANTIC_WEIGHT = 0.45, 0.55  # shares of the score: BM25 over its top score, cosine similarity
TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")
STOPWORDS = frozenset({"a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "how",
                       "i", "in", "is", "it", "my", "of", "on", "or", "should", "that", "the", "this", "to", "we",
                       "what", "when", "which", "with", "all", "any"})
# Acronyms people type, expanded to distinctive words the standard uses. Expansion terms count half in BM25 so
# generic words ("security", "policy") cannot outweigh the acronym itself.
ACRONYMS = {
    "pan": "primary account number card number", "cde": "cardholder data environment",
    "sad": "sensitive authentication data card verification code pin track",
    "sri": "subresource integrity browser script", "csp": "content-security-policy browser script",
    "hsm": "hardware security module cryptographic key", "tls": "strong cryptography transmission",
    "aes": "strong cryptography encryption", "mfa": "multi-factor authentication", "waf": "web application firewall",
    "fim": "file integrity monitoring change-detection", "asv": "approved scanning vendor",
    "tpsp": "third-party service provider", "poi": "point-of-interaction device", "nsc": "network security control",
    "ids": "intrusion-detection", "cvv": "card verification code",
}
EXPANSION_WEIGHT = 0.5
ID_QUERY = re.compile(r"^(?:req(?:uirement)?\.?\s*)?((?:A\d|\d{1,2})(?:\.\d{1,2})*)$", re.IGNORECASE)


def short_id(control_id: str) -> str:
    return control_id.removeprefix(PREFIX)


def tokens(text: str) -> list[str]:
    out = []
    for t in TOKEN.findall((text or "").lower()):
        if t not in STOPWORDS:
            out.append(t[:-1] if len(t) > 3 and t.endswith("s") and not t.endswith("ss") else t)  # crude plural stem
    return out


def doc_text(r: dict) -> str:
    """Text embedded for a control (shared by the build script and the server)."""
    purpose = (r.get("guidance") or "").split("\n")
    purpose = " ".join(purpose[1:3]) if purpose and purpose[0] == "Purpose" else " ".join(purpose[:2])
    return f"{r['section_title']} {r['defined_approach_requirement']} {' '.join(r.get('keywords', []))} {purpose}"


def lexical_text(r: dict) -> str:
    # Titles and keywords repeated to weigh them like the Phase 2 field weights.
    saq = " ".join(s.lower() for s in r.get("saq_applicability", []))
    keywords = " ".join(r.get("keywords", []))
    return " ".join([short_id(r["id"]), r["section_title"], r["section_title"], r["defined_approach_requirement"],
                     keywords, keywords, " ".join(r.get("applicable_components", [])), saq, r.get("guidance") or ""])


def fingerprint(records: list[dict]) -> str:
    h = hashlib.sha256(f"{MODEL_NAME}|{TEXT_VERSION}".encode())
    for r in records:
        # the short ID, as in the dataset file: embeddings built by 1.x stay valid
        h.update(short_id(r["id"]).encode() + b"\0" + doc_text(r).encode())
    return h.hexdigest()


def artifact_paths(dataset_path: Path) -> tuple[Path, Path, Path]:
    """embeddings, their metadata, and the model cache, stored next to the dataset (gitignored)."""
    base = dataset_path.parent
    return base / "embeddings.npy", base / "embeddings.meta.json", base / "models"


def expand_query(query: str) -> tuple[str, str]:
    """(query with SAQ names normalized to their index tokens, acronym expansion words)."""
    q = re.sub(r"(?i)\bsaq[\s_-]*(a-ep|aep|a|d)\b", lambda m: "saq-" + m.group(1).lower().replace("aep", "a-ep"),
               query or "")
    return q, " ".join(ACRONYMS[t] for t in TOKEN.findall(q.lower()) if t in ACRONYMS)


class SearchEngine:
    def __init__(self, records: list[dict], dataset_path: Path):
        self.records = records
        self.ids = [short_id(r["id"]) for r in records]
        self.bm25 = BM25Okapi([tokens(lexical_text(r)) or ["_"] for r in records])
        self._vectors, self._model, self._model_error = None, None, None
        emb_path, meta_path, self._model_dir = artifact_paths(dataset_path)
        self.status = "lexical (no embeddings; run scripts/build_embeddings.py for semantic search)"
        if emb_path.is_file() and meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text())
                vectors = np.load(emb_path, allow_pickle=False)
            except (OSError, ValueError) as e:
                self.status = f"lexical (embeddings unreadable: {e})"
            else:
                if meta.get("fingerprint") != fingerprint(records) or vectors.shape[0] != len(records):
                    self.status = "lexical (embeddings are stale; rerun scripts/build_embeddings.py)"
                else:
                    self._vectors = vectors.astype(np.float32)
                    self.status = f"hybrid (BM25 + {MODEL_NAME}, {vectors.shape[0]} cached embeddings)"

    @property
    def semantic_ready(self) -> bool:
        return self._vectors is not None and self._model_error is None

    def _embed_query(self, query: str) -> np.ndarray | None:
        if self._model is None:
            # Offline only: never download at runtime. The build script put the model in the local cache.
            os.environ.setdefault("HF_HUB_OFFLINE", "1")
            try:
                from fastembed import TextEmbedding

                self._model = TextEmbedding(MODEL_NAME, cache_dir=str(self._model_dir), local_files_only=True)
            except Exception as e:  # noqa: BLE001 - missing/corrupt model (fastembed, HF hub or onnxruntime error): degrade to lexical search
                self._model_error = f"{type(e).__name__}: {e}"
                self.status = "lexical (embedding model not available locally; run scripts/build_embeddings.py)"
                print(f"pci-dss-mcp: semantic search disabled: {self._model_error}", file=sys.stderr)
                return None
        vec = np.asarray(next(iter(self._model.embed([query]))), dtype=np.float32)
        return vec / (np.linalg.norm(vec) or 1.0)

    def warm(self) -> None:
        """Load the embedding model now, at startup, so no query has to read it from disk."""
        if self._vectors is not None:
            self._embed_query("warm up")

    def rank(self, query: str) -> tuple[list[tuple[dict, float]], str]:
        """Matching controls, best first, each with a score from 0 to 1, plus the mode used ('hybrid' or 'lexical').
        The score is BM25 divided by its top score; with embeddings, 0.45 of that plus 0.55 of the cosine similarity."""
        query = (query or "").strip()
        if not query:
            return [], "none"
        q, extra = expand_query(query)
        scores = self.bm25.get_scores(tokens(q))
        if extra:
            scores = scores + EXPANSION_WEIGHT * self.bm25.get_scores(tokens(extra))
        if scores.max() > 0:
            scores = scores / scores.max()
        mode = "lexical"
        if self.semantic_ready and (qv := self._embed_query(f"{query} {extra}".strip())) is not None:
            scores = LEXICAL_WEIGHT * scores + SEMANTIC_WEIGHT * (self._vectors @ qv)
            mode = "hybrid"
        if m := ID_QUERY.match(query):  # a section or requirement ID puts the controls under it first
            qid = m.group(1).upper()
            for i, rid in enumerate(self.ids):
                if rid == qid:
                    scores[i] += 1.0
                elif rid.startswith(qid + "."):
                    scores[i] += 0.5
        order = [i for i in np.argsort(-scores, kind="stable") if scores[i] > 0]
        return [(self.records[i], min(float(scores[i]), 1.0)) for i in order], mode
