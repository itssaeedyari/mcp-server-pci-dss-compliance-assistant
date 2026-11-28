"""Load the locally built PCI DSS v4.0.1 dataset and answer lookups and keyword searches in memory."""

import json
import math
import os
import re
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

ENV_VAR = "PCI_DSS_DATA_PATH"
DEFAULT_RELATIVE = Path("data/processed/pci_dss_v4_0_1.json")
REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_FIELDS = ("id", "requirement_number", "section_title", "defined_approach_requirement",
                   "testing_procedures", "frequency", "effective_date_status")
ID_IN_TEXT = re.compile(r"(?<![\d.])\d{1,2}(?:\.\d{1,2}){0,3}(?![\d])")
TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")
STOPWORDS = frozenset({"a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "is", "it", "of", "on",
                       "or", "that", "the", "this", "to", "with", "all", "any"})
FIELD_WEIGHTS = {"keywords": 3.0, "section_title": 2.0, "defined_approach_requirement": 2.0, "guidance": 0.5}
FREQUENCIES = {
    "continuous": "Continuous", "uponchange": "Upon change", "onchange": "Upon change", "quarterly": "Quarterly",
    "semiannually": "Semi-annually", "semiannual": "Semi-annually", "biannually": "Semi-annually",
    "annually": "Annually", "annual": "Annually", "yearly": "Annually", "unspecified": "Unspecified",
}
EFFECTIVE_STATUSES = ("immediate", "post_march_2025")
BUILD_STEPS = (
    "Build it locally: put PCI-DSS-v4_0_1.pdf in data/raw/ (see data/raw/README.md), then run\n"
    "  python scripts/extract_pci.py\n  python scripts/enrich_pci.py\n  python scripts/validate_dataset.py\n"
    f"or set {ENV_VAR} to a dataset file (e.g. tests/fixtures/mock_pci_sample.json for testing)."
)


class DatasetError(RuntimeError):
    """The dataset is missing or unreadable."""


def id_key(control_id: str) -> tuple[int, ...]:
    return tuple(int(p) for p in control_id.split("."))


def normalize_id(text: str) -> str:
    """'Req. 6.4.3' -> '6.4.3'; '6.4.3.a' (a testing procedure) -> '6.4.3'."""
    m = ID_IN_TEXT.search(text or "")
    if not m:
        raise ValueError(f"'{text}' is not a PCI DSS requirement ID (expected e.g. '6.4.3', '6.4' or '6').")
    return m.group(0)


def normalize_frequency(text: str) -> str:
    key = re.sub(r"[\s_\-]", "", (text or "").lower())
    if key not in FREQUENCIES:
        raise ValueError(f"Unknown frequency '{text}'. Use one of: {', '.join(sorted(set(FREQUENCIES.values())))}.")
    return FREQUENCIES[key]


def tokens(text: str) -> list[str]:
    out = []
    for t in TOKEN.findall((text or "").lower()):
        if t in STOPWORDS:
            continue
        out.append(t[:-1] if len(t) > 3 and t.endswith("s") and not t.endswith("ss") else t)  # crude plural stem
    return out


def first_sentence(text: str, limit: int = 200) -> str:
    line = (text or "").split("\n", 1)[0].strip()
    return line if len(line) <= limit else line[: limit - 1].rstrip() + "…"


class Dataset:
    def __init__(self, records: list[dict], source: Path):
        self.source = source
        self.records = sorted(records, key=lambda r: id_key(r["id"]))
        self.by_id = {r["id"]: r for r in self.records}
        self.referenced_by: dict[str, list[str]] = defaultdict(list)
        for r in self.records:
            for ref in r.get("related_requirements", []):
                self.referenced_by[ref].append(r["id"])
        self._index = []
        doc_freq: Counter = Counter()
        for r in self.records:
            fields = {f: Counter(tokens(" ".join(r[f]) if isinstance(r.get(f), list) else r.get(f) or ""))
                      for f in FIELD_WEIGHTS}
            self._index.append((r, fields))
            doc_freq.update({t for c in fields.values() for t in c})
        n = len(self.records)
        self._idf = {t: math.log(1 + n / df) for t, df in doc_freq.items()}

    def descendants(self, prefix: str) -> list[dict]:
        return [r for r in self.records if r["id"].startswith(prefix + ".")]

    def summary(self, r: dict) -> dict:
        return {"id": r["id"], "section_title": r["section_title"],
                "requirement": first_sentence(r["defined_approach_requirement"]),
                "frequency": r["frequency"], "effective_date_status": r["effective_date_status"]}

    def search(self, query: str, *, requirement_number: int | None = None, component: str | None = None,
               frequency: str | None = None, effective_status: str | None = None, limit: int = 10) -> list[dict]:
        freq = normalize_frequency(frequency) if frequency else None
        if effective_status and effective_status not in EFFECTIVE_STATUSES:
            raise ValueError(f"effective_status must be one of {EFFECTIVE_STATUSES}.")
        q_tokens = tokens(query)
        q_id = ID_IN_TEXT.fullmatch((query or "").strip())
        results = []
        for r, fields in self._index:
            if requirement_number is not None and r["requirement_number"] != requirement_number:
                continue
            if component and not any(component.lower() in c.lower() for c in r.get("applicable_components", [])):
                continue
            if freq and r["frequency"] != freq:
                continue
            if effective_status and r["effective_date_status"] != effective_status:
                continue
            score = 0.0
            if q_id and (r["id"] == q_id.group(0) or r["id"].startswith(q_id.group(0) + ".")):
                score += 100.0 if r["id"] == q_id.group(0) else 20.0
            for t in q_tokens:
                for field, weight in FIELD_WEIGHTS.items():
                    if tf := fields[field].get(t):
                        score += weight * (1 + math.log(tf)) * self._idf.get(t, 1.0)
            if q_tokens and query.lower() in (r["defined_approach_requirement"] or "").lower():
                score += 5.0  # exact phrase bonus
            if score > 0 or not q_tokens and not q_id:  # empty query + filters lists matches
                results.append((score, r))
        results.sort(key=lambda sr: (-sr[0], id_key(sr[1]["id"])))
        return [dict(self.summary(r), score=round(s, 2)) for s, r in results[: max(1, min(limit, 50))]]


def resolve_path() -> Path:
    if env := os.environ.get(ENV_VAR):
        path = Path(env).expanduser()
        if not path.is_file():
            raise DatasetError(f"{ENV_VAR} is set to '{path}', but that file does not exist.\n{BUILD_STEPS}")
        return path
    for path in (Path.cwd() / DEFAULT_RELATIVE, REPO_ROOT / DEFAULT_RELATIVE):
        if path.is_file():
            return path
    raise DatasetError(f"PCI DSS dataset not found at {DEFAULT_RELATIVE}.\n{BUILD_STEPS}")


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
