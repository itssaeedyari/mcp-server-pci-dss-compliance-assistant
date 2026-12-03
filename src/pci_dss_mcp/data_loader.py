# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Load the locally built PCI DSS v4.0.1 dataset; lookups in memory, search via search_engine (hybrid).

The dataset file holds the IDs as the standard prints them ('6.4.3'). They get the canonical prefix once, at load
('PCI-DSS-4.0.1:6.4.3'), and every tool returns that form.
"""

import functools
import json
import os
import re
import sys
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from .search_engine import PREFIX, SearchEngine, short_id

ENV_VAR = "PCI_DSS_DATA_PATH"
DATASET_FILE = "pci_dss_v4_0_1.json"
DEFAULT_RELATIVE = Path("data/processed") / DATASET_FILE
REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_FIELDS = ("id", "requirement_number", "section_title", "defined_approach_requirement",
                   "testing_procedures", "frequency", "effective_date_status")
# Any depth (9.5.1.2.1 has five levels) and Appendix A IDs (A1.1.1); a shorter match would answer the wrong control.
ID_IN_TEXT = re.compile(r"(?<![\d.])(?:A\d|\d{1,2})(?:\.\d{1,2})*(?!\d)", re.IGNORECASE)
CANONICAL_PREFIX = re.compile(r"(?i)\bPCI-DSS-(\d+(?:\.\d+)*):")
# "v4.0.1", "version 3.2.1" or an ASVS ID ("ASVS-5.0.0:V6.2.1") is not a PCI DSS requirement, though 3.2.1 and 6.2.1
# are requirement numbers too.
NOT_A_REQUIREMENT = re.compile(r"(?i)\basvs[-\s]*\d+(?:\.\d+)*:?|\bv(?:ersion)?\.?\s*\d+(?:\.\d+)*")
# A search query asks for a control by ID when it holds nothing but IDs ('8.3.6', '8.3.6 and 8.3.9') or the ID is
# marked: canonical, after 'Req', 'Requirement' or 'Control', or an Appendix A ID. A bare number in a sentence may be
# a version: 'PCI DSS 3.2.1' and 'OpenSSL 1.1.1' are, though 3.2.1 and 1.1.1 are controls too.
_ID = r"(?:A\d|\d{1,2})(?:\.\d{1,2})*(?:\.[a-z]\b)?"
ONLY_IDS = re.compile(rf"(?i)(?:{_ID}|and|or|[\s,;&])+")
MARKED_IDS = re.compile(rf"(?i)(?:\bPCI-DSS-[\d.]+:|\b(?:req(?:uirement)?s?|controls?)\b\.?\s*){_ID}"
                        rf"(?:\s*(?:,|;|&|and|or)\s*{_ID})*|(?<![\w.])A\d(?:\.\d{{1,2}})+")
SEARCH_LIMIT = 50  # short matches are cheap, and a question about a whole topic needs every one of them
MIN_SCORE = 0.45
TITLE_CHARS = 80
# Rule-based estimates made by the build (enrich.py), not text from the standard: tools return them under "derived".
DERIVED_FIELDS = ("frequency", "evidence_types", "applicable_components", "data_elements_in_scope",
                  "automation_potential", "keywords", "saq_applicability")
DERIVED_NOTE = ("Estimated by this tool from keywords in the requirement text; not part of the PCI DSS standard. "
                "Do not present these values as PCI DSS requirements. frequency is a label for grouping: for how "
                "often something must be done, quote the period in the requirement text and do not convert it.")
FREQUENCIES = {
    "continuous": "Continuous", "uponchange": "Upon change", "onchange": "Upon change", "quarterly": "Quarterly",
    "semiannually": "Semi-annually", "semiannual": "Semi-annually", "biannually": "Semi-annually",
    "annually": "Annually", "annual": "Annually", "yearly": "Annually", "unspecified": "Unspecified",
}
EFFECTIVE_STATUSES = ("immediate", "post_march_2025")
BUILD_STEPS = (
    "Build it from your own copy of PCI-DSS-v4_0_1.pdf (PCI SSC Document Library):\n"
    '  uvx --from "mcp-server-pci-dss-compliance-assistant[build]" pci-dss-mcp-build /path/to/PCI-DSS-v4_0_1.pdf\n'
    "From a clone of the repository: put the PDF in data/raw/, then run python scripts/extract_pci.py,\n"
    "scripts/enrich_pci.py and scripts/validate_dataset.py.\n"
    f"Or set {ENV_VAR} to a dataset file (e.g. tests/fixtures/mock_pci_sample.json for testing)."
)


def user_data_dir() -> Path:
    """Per-user folder where pci-dss-mcp-build writes the dataset and the server looks for it."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "pci-dss-mcp"


class DatasetError(RuntimeError):
    """The dataset is missing or unreadable."""


def canonical(control_id: str) -> str:
    return PREFIX + short_id(control_id)


def id_key(control_id: str) -> tuple[str, ...]:
    return tuple(p.zfill(3) for p in short_id(control_id).split("."))  # numeric order, with A1.x after 12.x


def ids_in_text(text: str) -> list[str]:
    """Every requirement ID written in the text, short or canonical, in its canonical form. A canonical ID of another
    edition is refused: its number may name a different requirement here."""
    def own_edition(m: re.Match) -> str:
        if PREFIX.lower() != m.group(0).lower():
            raise ValueError(f"'{m.group(0)[:-1]}' names PCI DSS v{m.group(1)}. This server holds PCI DSS v4.0.1 only "
                             f"(IDs such as '{PREFIX}6.4.3'), and requirement numbers differ between versions.")
        return " "
    text = NOT_A_REQUIREMENT.sub(" ", CANONICAL_PREFIX.sub(own_edition, text or ""))
    return [PREFIX + m.group(0).upper() for m in ID_IN_TEXT.finditer(text)]


def ids_in_query(query: str) -> list[str]:
    """The control IDs a search query asks for by ID, canonical: every ID when the query is nothing else, and only the
    marked ones in a sentence (see MARKED_IDS)."""
    ids = ids_in_text(query)  # also refuses a canonical ID of another edition, wherever it stands
    if ONLY_IDS.fullmatch((query or "").strip()):
        return ids
    return ids_in_text(" ".join(m.group(0) for m in MARKED_IDS.finditer(query or "")))


def normalize_id(text: str) -> str:
    """'Req. 6.4.3', '6.4.3.a' (a testing procedure) or 'pci-dss-4.0.1:6.4.3' -> 'PCI-DSS-4.0.1:6.4.3'."""
    ids = ids_in_text(text)
    if not ids:
        raise ValueError(f"'{text}' is not a PCI DSS requirement ID (expected e.g. '6.4.3', '6.4', '6', 'A1.1.1' or "
                         f"'{PREFIX}6.4.3').")
    return ids[0]


def normalize_frequency(text: str) -> str:
    key = re.sub(r"[\s_\-]", "", (text or "").lower())
    if key not in FREQUENCIES:
        raise ValueError(f"Unknown frequency '{text}'. Use one of: {', '.join(sorted(set(FREQUENCIES.values())))}.")
    return FREQUENCIES[key]


def first_sentence(text: str, limit: int = 200) -> str:
    line = (text or "").split("\n", 1)[0].strip()
    return line if len(line) <= limit else line[: limit - 1].rstrip() + "…"


def _canonical_record(r: dict) -> dict:
    """The record with the canonical prefix on its own ID, its parent, its references and its testing procedures."""
    out = dict(r, id=canonical(r["id"]),
               testing_procedures=[dict(p, id=canonical(p["id"])) for p in r["testing_procedures"]])
    if r.get("parent_id"):
        out["parent_id"] = canonical(r["parent_id"])
    if "related_requirements" in r:
        out["related_requirements"] = [canonical(x) for x in r["related_requirements"]]
    return out


class Dataset:
    def __init__(self, records: list[dict], source: Path):
        self.source = source
        self.records = sorted(map(_canonical_record, records), key=lambda r: id_key(r["id"]))
        self.by_id = {r["id"]: r for r in self.records}
        self.referenced_by: dict[str, list[str]] = defaultdict(list)
        for r in self.records:
            for ref in r.get("related_requirements", []):
                self.referenced_by[ref].append(r["id"])
        self.engine = SearchEngine(self.records, source)

    def descendants(self, prefix: str) -> list[dict]:
        return [r for r in self.records if r["id"].startswith(prefix + ".")]

    def summary(self, r: dict) -> dict:
        return {"id": r["id"], "section_title": r["section_title"],
                "requirement": first_sentence(r["defined_approach_requirement"]),
                "effective_date_status": r["effective_date_status"], "derived": {"frequency": r["frequency"]}}

    @staticmethod
    def public(r: dict) -> dict:
        """A full record as tools return it: the standard's text, with this tool's estimates under "derived"."""
        out = {k: v for k, v in r.items() if k not in DERIVED_FIELDS}
        out["derived"] = {"note": DERIVED_NOTE, **{k: r[k] for k in DERIVED_FIELDS if k in r}}
        return out

    @functools.lru_cache(maxsize=512)  # noqa: B019 - one Dataset lives as long as the process
    def search(self, query: str, *, requirement_number: int | None = None, component: str | None = None,
               frequency: str | None = None, effective_status: str | None = None, limit: int = 3,
               min_score: float = MIN_SCORE) -> tuple[tuple[dict, ...], int]:
        """The best matches as {id, title, score}, at most 50, and how many matched in all, so a caller sees when
        limit cut the list. Control IDs the query asks for (ids_in_query) are
        answered from memory with score 1.0 and no ranking; a bare number in a sentence that is a control ID comes
        first with score 1.0 and the ranking follows; otherwise controls are ranked and matches scoring under min_score are
        dropped. The metadata filters apply either way."""
        freq = normalize_frequency(frequency) if frequency else None
        if effective_status and effective_status not in EFFECTIVE_STATUSES:
            raise ValueError(f"effective_status must be one of {EFFECTIVE_STATUSES}.")

        def keep(r: dict) -> bool:
            return ((requirement_number is None or r["requirement_number"] == requirement_number)
                    and (not component or any(component.lower() in c.lower()
                                              for c in r.get("applicable_components", [])))
                    and (not freq or r["frequency"] == freq)
                    and (not effective_status or r["effective_date_status"] == effective_status))

        def exact(ids: list[str]) -> list[tuple[dict, float]]:
            return [(self.by_id[i], 1.0) for i in dict.fromkeys(ids) if i in self.by_id]

        ranked = exact(ids_in_query(query))
        if not ranked:  # a bare number that is a control ID puts that control first; it may be a version, so rank too
            ranked = exact(ids_in_text(query))
            first = {r["id"] for r, _ in ranked}
            ranked += [x for x in self.engine.rank(CANONICAL_PREFIX.sub(" ", query))[0]
                       if x[1] >= min_score and x[0]["id"] not in first]
        ranked = [x for x in ranked if keep(x[0])]
        return tuple({"id": r["id"], "title": first_sentence(r["defined_approach_requirement"], TITLE_CHARS),
                      "score": round(score, 3)}
                     for r, score in ranked[:max(1, min(limit, SEARCH_LIMIT))]), len(ranked)


def resolve_path() -> Path:
    if env := os.environ.get(ENV_VAR):
        path = Path(env).expanduser()
        if not path.is_file():
            raise DatasetError(f"{ENV_VAR} is set to '{path}', but that file does not exist.\n{BUILD_STEPS}")
        return path
    candidates = (Path.cwd() / DEFAULT_RELATIVE, REPO_ROOT / DEFAULT_RELATIVE, user_data_dir() / DATASET_FILE)
    for path in candidates:
        if path.is_file():
            return path
    raise DatasetError(f"PCI DSS dataset not found (looked in {DEFAULT_RELATIVE} and {candidates[-1]}).\n"
                       f"{BUILD_STEPS}")


def load_dataset(path: Path | None = None) -> Dataset:
    path = path or resolve_path()
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise DatasetError(f"Could not read dataset {path}: {e}") from e
    if not isinstance(records, list) or not records:
        raise DatasetError(f"Dataset {path} must be a non-empty JSON array of controls.")
    for r in records:
        missing = [f for f in REQUIRED_FIELDS if not isinstance(r, dict) or f not in r]
        if missing:
            raise DatasetError(f"Dataset {path}: record {r.get('id') if isinstance(r, dict) else r!r} "
                               f"is missing {missing}. Rebuild it with scripts/enrich_pci.py.")
    return Dataset(records, path)


@lru_cache(maxsize=1)
def get_dataset() -> Dataset:
    return load_dataset()
