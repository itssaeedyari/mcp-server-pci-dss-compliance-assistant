import json
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "mock_pci_sample.json"


def test_mock_fixture_is_synthetic():
    controls = json.loads(FIXTURE.read_text())
    assert [c["id"] for c in controls] == ["3.4.1", "4.2.1", "6.4.3"]
    assert all(c["is_mock"] and c["requirement_text"].startswith("MOCK") for c in controls)
