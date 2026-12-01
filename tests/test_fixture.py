# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/mock_pci_sample.json"
SCHEMA = ROOT / "src/pci_dss_build/schema.json"


def test_mock_fixture_matches_schema():
    controls = json.loads(FIXTURE.read_text())
    Draft202012Validator(json.loads(SCHEMA.read_text())).validate(controls)
    assert [c["id"] for c in controls] == ["3.4.1", "4.2.1", "6.4.3"]


def test_mock_fixture_is_synthetic():
    # Guard against copyrighted PCI SSC text slipping into the committed fixture.
    for c in json.loads(FIXTURE.read_text()):
        assert c["defined_approach_requirement"].startswith("MOCK")
        assert all(p["procedure"].startswith("MOCK") for p in c["testing_procedures"])
        assert c["guidance"].startswith("MOCK")
