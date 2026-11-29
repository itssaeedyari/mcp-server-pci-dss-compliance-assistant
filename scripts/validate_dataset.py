#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 3/3: validate the local dataset and the CI mock fixture against data/processed/schema.json.

Checks: JSON Schema, unique IDs, field consistency, no page header/footer artifacts in text, and (full
dataset only) that Requirements 1-12 are all present with non-empty leaf controls.
The full dataset is skipped when it has not been built (e.g. in CI); the fixture is always checked.
Exits 1 on any failure.
"""

import json
import re
import sys
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "data/processed/schema.json"
DATASET = ROOT / "data/processed/pci_dss_v4_0_1.json"
FIXTURE = ROOT / "tests/fixtures/mock_pci_sample.json"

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
        if int(rid.split(".")[0]) != r["requirement_number"]:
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
        missing = sorted(set(range(1, 13)) - {r["requirement_number"] for r in records})
        if missing:
            errors.append(f"missing principal requirements: {missing}")
    return errors


def main():
    failed = False
    targets = [(FIXTURE, False)] + ([(DATASET, True)] if DATASET.is_file() else [])
    if not DATASET.is_file():
        print(f"[SKIP] {DATASET.relative_to(ROOT)} not built (run extract_pci.py and enrich_pci.py)")
    for path, full in targets:
        records = json.loads(path.read_text())
        errors = check(records, full)
        failed |= bool(errors)
        status = "FAIL" if errors else "PASS"
        print(f"[{status}] {path.relative_to(ROOT)}: {len(records)} records, {len(errors)} error(s)")
        for e in errors[:50]:
            print(f"  - {e}")
        if full and not errors:
            per_req = Counter(r["requirement_number"] for r in records)
            print("        controls per requirement: " + ", ".join(f"{n}:{per_req[n]}" for n in range(1, 13)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
