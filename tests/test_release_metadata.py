# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Release metadata stays in sync: package version and name, server.json (MCP Registry) and the README line that
proves ownership of the PyPI package to the registry."""

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
SERVER = json.loads((ROOT / "server.json").read_text())


def test_server_json_matches_the_package():
    package = SERVER["packages"][0]
    assert SERVER["version"] == package["version"] == PROJECT["version"]
    assert package["registryType"] == "pypi" and package["identifier"] == PROJECT["name"]
    assert package["runtimeHint"] == "uvx" and package["transport"] == {"type": "stdio"}
    assert SERVER["name"] == f"io.github.itssaeedyari/{PROJECT['name']}"
    assert len(SERVER["description"]) <= 100  # registry limit


def test_readme_proves_registry_ownership():
    assert f"<!-- mcp-name: {SERVER['name']} -->" in (ROOT / "README.md").read_text()


def test_build_pins_the_pdf_parsers():
    """uvx ignores uv.lock, so only exact pins give every user the parser versions the extraction was verified with."""
    build = PROJECT["optional-dependencies"]["build"]
    assert {r.split("==")[0] for r in build if "==" in r} == {"pdfplumber", "pymupdf"}


def test_uvx_runs_the_server_by_package_name():
    assert PROJECT["scripts"][PROJECT["name"]] == "pci_dss_mcp.server:main"


def test_docs_only_use_the_package_name_with_uvx():
    """uvx with a bare short command name would fetch whatever PyPI project owns that name."""
    short = [s for s in PROJECT["scripts"] if s != PROJECT["name"]]
    files = [ROOT / "README.md", *sorted((ROOT / "examples").glob("*.json"))]
    for path in files:
        text = path.read_text()
        for name in short:
            assert not re.search(rf'uvx"?[\s,\[]+"?{re.escape(name)}\b', text), f"{path.name}: bare 'uvx {name}'"
