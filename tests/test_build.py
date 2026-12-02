# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""pci-dss-mcp-build: argument handling, validation step, the per-user data folder, and isolation from the server."""

import os
import shutil
import sys
from pathlib import Path

import pytest

from pci_dss_build import cli, embeddings, validate
from pci_dss_mcp import data_loader

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/mock_pci_sample.json"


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

