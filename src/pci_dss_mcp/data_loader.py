# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Load the locally built PCI DSS v4.0.1 dataset; lookups in memory, search via search_engine (hybrid)."""

import json
import os
import re
import sys
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from .search_engine import SearchEngine

ENV_VAR = "PCI_DSS_DATA_PATH"
DATASET_FILE = "pci_dss_v4_0_1.json"
DEFAULT_RELATIVE = Path("data/processed") / DATASET_FILE
REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_FIELDS = ("id", "requirement_number", "section_title", "defined_approach_requirement",
                   "testing_procedures", "frequency", "effective_date_status")
# Any depth (9.5.1.2.1 has five levels) and Appendix A IDs (A1.1.1); a shorter match would answer the wrong control.
ID_IN_TEXT = re.compile(r"(?<![\d.])(?:A\d|\d{1,2})(?:\.\d{1,2})*(?!\d)", re.IGNORECASE)
# Rule-based estimates made by the build (enrich.py), not text from the standard: tools return them under "derived".
DERIVED_FIELDS = ("frequency", "evidence_types", "applicable_components", "data_elements_in_scope",
                  "automation_potential", "keywords", "saq_applicability")
DERIVED_NOTE = ("Estimated by this tool from keywords in the requirement text; not part of the PCI DSS standard. "
                "Do not present these values as PCI DSS requirements.")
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


def id_key(control_id: str) -> tuple[str, ...]:
    return tuple(p.zfill(3) for p in control_id.split("."))  # numeric order, with A1.x after 12.x


def normalize_id(text: str) -> str:
    """'Req. 6.4.3' -> '6.4.3'; '6.4.3.a' (a testing procedure) -> '6.4.3'; 'a1.1.1' -> 'A1.1.1'."""
    m = ID_IN_TEXT.search(text or "")
    if not m:
        raise ValueError(f"'{text}' is not a PCI DSS requirement ID (expected e.g. '6.4.3', '6.4', '6' or 'A1.1.1').")
    return m.group(0).upper()


def normalize_frequency(text: str) -> str:
    key = re.sub(r"[\s_\-]", "", (text or "").lower())
    if key not in FREQUENCIES:
        raise ValueError(f"Unknown frequency '{text}'. Use one of: {', '.join(sorted(set(FREQUENCIES.values())))}.")
    return FREQUENCIES[key]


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

    def search(self, query: str, *, requirement_number: int | None = None, component: str | None = None,
               frequency: str | None = None, effective_status: str | None = None,
               limit: int = 10) -> tuple[list[dict], str]:
        """Ranked summaries plus the search mode. Ranks are fused first, then metadata filters apply."""
        freq = normalize_frequency(frequency) if frequency else None
        if effective_status and effective_status not in EFFECTIVE_STATUSES:
            raise ValueError(f"effective_status must be one of {EFFECTIVE_STATUSES}.")
        ranked, mode = self.engine.rank(query)
        results = []
        for r, score in ranked:
            if requirement_number is not None and r["requirement_number"] != requirement_number:
                continue
            if component and not any(component.lower() in c.lower() for c in r.get("applicable_components", [])):
                continue
            if freq and r["frequency"] != freq:
                continue
            if effective_status and r["effective_date_status"] != effective_status:
                continue
            results.append(dict(self.summary(r), score=round(score, 4)))
            if len(results) >= max(1, min(limit, 50)):
                break
        return results, mode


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
