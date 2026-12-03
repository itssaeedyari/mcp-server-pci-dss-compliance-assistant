# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""pci-dss-mcp-build: argument handling, validation step, the per-user data folder, and isolation from the server."""

import json
import os
import re
import shutil
import sys
from pathlib import Path

import pymupdf
import pytest

from pci_dss_build import cli, embeddings, enrich, extract, validate
from pci_dss_mcp import data_loader

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/mock_pci_sample.json"
PDF = ROOT / "data/raw/PCI-DSS-v4_0_1.pdf"


def test_server_package_never_imports_the_builder():
    src = Path(data_loader.__file__).parent
    assert not [p.name for p in src.rglob("*.py") if "pci_dss_build" in p.read_text()]


def test_help_and_missing_pdf(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0 and "--no-embeddings" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        cli.main(["no-such-file.pdf"])
    assert e.value.code == 2 and "PCI SSC Document Library" in capsys.readouterr().err


@pytest.mark.skipif(not PDF.is_file(), reason="needs your copy of the PCI DSS PDF in data/raw")
def test_extraction_is_verbatim_and_verify_catches_changes(tmp_path):
    out = tmp_path / "extracted.json"
    extract.main(PDF, out)
    src = json.loads(out.read_text())
    v, records = src["verification"], src["controls"]
    assert v["fields_verbatim"] == v["fields_checked"] and not v["skipped_text"] and not v["ids_missing"]
    by_id = {c["id"]: c for c in records}
    # wrapped lines are joined with the PDF's own spacing: none after a dash or inside a split URL, one where it has one
    # (these asserts count characters, so that no words from the standard are quoted here)
    assert "— " not in by_id["3.4.1"]["applicability_notes"] and "/ " in by_id["6.4.3"]["applicability_notes"]
    assert re.search(r"https://\S+\.pdf", by_id["3.5.1"]["guidance"])
    # "–" sub-bullets, and a paragraph that starts on the next page, begin a new line
    assert by_id["6.4.1"]["defined_approach_requirement"].count("\n– ") == 10
    assert by_id["8.4.2"]["applicability_notes"].count("\n") == 7
    by_id["3.3.1"]["guidance"] += " Store SAD only if encrypted."  # invented
    by_id["8.2.1"]["testing_procedures"][0]["procedure"] = by_id["8.2.2"]["testing_procedures"][0]["procedure"]  # moved
    records.remove(by_id["9.5.1.2.1"])  # dropped
    problems = " | ".join(extract.verify(PDF, records, *src["pages"])[1])
    assert "3.3.1 guidance" in problems and "8.2.1" in problems and "9.5.1.2.1: ID printed" in problems


def test_a_pdf_that_is_not_v4_0_1_is_refused(tmp_path):
    for name, header, toc in (
            ("v4_0.pdf", "Requirements and Testing Procedures, v4.0", [[1, "Build and Maintain a Secure Network", 1],
                                                                      [1, "Appendix B Compensating Controls", 2]]),
            ("other.pdf", "Summary of Changes from v4.0 to v4.0.1", [])):
        with pymupdf.open() as doc:
            for _ in range(2):
                doc.new_page().insert_text((72, 72), header)
            doc.set_toc(toc)
            doc.save(tmp_path / name)
        with pytest.raises(SystemExit, match="is not PCI DSS v4.0.1"):
            extract.main(tmp_path / name, tmp_path / "extracted.json")
        assert not (tmp_path / "extracted.json").exists()


def test_no_dataset_is_written_when_the_text_does_not_match_the_pdf(tmp_path):
    controls = [dict(r, section_id=r["id"].rsplit(".", 1)[0]) for r in json.loads(FIXTURE.read_text())]
    passed = {"fields_checked": 9, "fields_verbatim": 9, "words_matched": 90, "skipped_text": 0, "ids_printed": 9,
              "ids_missing": []}
    extracted, out, report = tmp_path / "extracted.json", tmp_path / "dataset.json", tmp_path / "report.md"

    def build(verification):
        extracted.write_text(json.dumps({"source": "x.pdf", "pages": [1, 2], "warnings": [], "controls": controls,
                                         **({"verification": verification} if verification else {})}))
        enrich.main(extracted, out, report)

    for failed in (dict(passed, fields_verbatim=8), dict(passed, skipped_text=1), dict(passed, ids_missing=["1.1.1"]),
                   None):  # None: an extracted file from before the check existed
        with pytest.raises(SystemExit, match="no dataset was written"):
            build(failed)
        assert not out.exists() and "Source fidelity" in report.read_text()
    build(passed)
    good = out.read_text()
    with pytest.raises(SystemExit, match="is unchanged"):  # a failed rebuild keeps the dataset that passed
        build(dict(passed, skipped_text=1))
    assert out.read_text() == good and len(json.loads(good)) == len(controls)


def test_validate_step_accepts_the_fixture():
    assert validate.main([(FIXTURE, False)]) == 0


def test_server_finds_the_dataset_in_the_user_data_folder(tmp_path, monkeypatch):
    data_dir = tmp_path / "pci-dss-mcp"
    data_dir.mkdir()
    shutil.copy(FIXTURE, data_dir / data_loader.DATASET_FILE)
    monkeypatch.delenv(data_loader.ENV_VAR, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(data_loader, "REPO_ROOT", tmp_path / "not-a-repo")
    monkeypatch.setattr(data_loader, "user_data_dir", lambda: data_dir)
    assert data_loader.resolve_path() == data_dir / data_loader.DATASET_FILE


@pytest.mark.skipif(sys.platform in ("win32", "darwin"), reason="XDG applies on Linux and other Unix systems")
def test_user_data_dir_follows_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert data_loader.user_data_dir() == tmp_path / "pci-dss-mcp"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_model_files_become_readable_by_other_users(tmp_path):
    """The Docker image runs as another user, which must be able to read the model the builder downloaded."""
    models = tmp_path / "models"
    (models / "trees").mkdir(parents=True)
    private = models / "trees" / "cache.json"
    private.write_text("{}")
    private.chmod(0o600)
    (models / "trees").chmod(0o700)
    (models / "link.json").symlink_to(private)
    embeddings.make_readable(models)
    assert private.stat().st_mode & 0o444 == 0o444
    assert (models / "trees").stat().st_mode & 0o555 == 0o555

