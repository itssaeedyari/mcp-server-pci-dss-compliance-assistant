# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 3/4: validate datasets against the bundled schema.json.

Checks: JSON Schema, unique IDs, field consistency, no page header/footer artifacts in text, and (full
dataset only) that Requirements 1-12 and Appendix A1-A3 are all present with non-empty leaf controls. Returns 1 on any failure.
"""

import json
import re
from collections import Counter
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator

from .extract import PRINCIPALS

SCHEMA = files("pci_dss_build") / "schema.json"

ARTIFACTS = re.compile(
    r"©\s*2006|All rights reserved|Payment Card Industry Data Security Standard: Requirements and Testing"
    r"|PCI DSS v4\.0\.1 June 2024|\bPage \d+\b|\(continued\)|Defined Approach (Requirements|Testing Procedures)"
)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)


def check(records, full):
    errors = [f"{records[e.path[0]]['id'] if e.path and isinstance(records[e.path[0]], dict) else '?'}: "
              f"{'/'.join(map(str, e.path))}: {e.message}"
              for e in Draft202012Validator(json.loads(SCHEMA.read_text())).iter_errors(records)]
    if errors:
        return errors  # later checks assume schema-valid records

    ids = [r["id"] for r in records]
    errors += [f"duplicate id {i}" for i, n in Counter(ids).items() if n > 1]
    parents = {r["parent_id"] for r in records}
    for r in records:
        rid = r["id"]
        if r["parent_id"] != (rid.rsplit(".", 1)[0] if "." in rid else None):
            errors.append(f"{rid}: parent_id {r['parent_id']} does not match id")
        principal = rid.split(".")[0]
        if (int(principal) if principal.isdigit() else None) != r["requirement_number"]:
            errors.append(f"{rid}: requirement_number {r['requirement_number']} does not match id")
        if r["is_customized_approach_allowed"] != (r["customized_approach_objective"] is not None):
            errors.append(f"{rid}: is_customized_approach_allowed disagrees with customized_approach_objective")
        if rid in r["related_requirements"]:
            errors.append(f"{rid}: related_requirements contains itself")
        errors += [f"{rid}: testing procedure {p['id']} does not belong to this control"
                   for p in r["testing_procedures"] if p["id"].rstrip("abcdefghijklmnopqrstuvwxyz.") != rid]
        if rid not in parents and (not r["defined_approach_requirement"].strip() or not r["testing_procedures"]):
            errors.append(f"{rid}: leaf control has empty requirement text or testing procedures")
        errors += [f"{rid}: page header/footer artifact {m.group(0)!r}"
                   for s in strings(r) if (m := ARTIFACTS.search(s))]
    if full:
        missing = [p for p in PRINCIPALS if p not in {r["id"].split(".")[0] for r in records}]
        if missing:
            errors.append(f"missing principal requirements: {missing}")
    return errors


def main(targets: list[tuple[Path, bool]]) -> int:
    """targets: (dataset path, is the full dataset). Returns 1 if any fails."""
    failed = False
    for path, full in targets:
        records = json.loads(path.read_text())
        errors = check(records, full)
        failed |= bool(errors)
        status = "FAIL" if errors else "PASS"
        print(f"[{status}] {path}: {len(records)} records, {len(errors)} error(s)")
        for e in errors[:50]:
            print(f"  - {e}")
        if full and not errors:
            per_req = Counter(r["id"].split(".")[0] for r in records)
            print("        controls per requirement: " + ", ".join(f"{n}:{per_req[n]}" for n in PRINCIPALS))
    return 1 if failed else 0

