#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Setup check: Python version, repo layout, copyright-safe .gitignore rules, source PDF."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PDF = "data/raw/PCI-DSS-v4_0_1.pdf"

REQUIRED_PATHS = [
    ".github/workflows",
    "data/raw/README.md",
    "data/processed/.gitkeep",
    "examples",
    "scripts",
    "src/pci_dss_mcp/__init__.py",
    "src/pci_dss_mcp/scanners/__init__.py",
    "tests/__init__.py",
    "tests/fixtures/mock_pci_sample.json",
    ".gitignore",
    "pyproject.toml",
    "README.md",
]
# Copyrighted or derived files: must never be committed.
MUST_IGNORE = [PDF, "data/raw/Prioritized-Approach-Tool-For-PCI-DSS-v4_0_1.xlsx", "data/processed/pci_dss_v4_0_1.json"]
# Repo files inside the ignored folders: must stay committable.
MUST_NOT_IGNORE = ["data/raw/README.md", "data/processed/.gitkeep", "data/processed/schema.json"]


def git_ignored(path):
    """True/False from `git check-ignore`; None if git is unavailable or this is not a repo."""
    try:
        code = subprocess.run(["git", "check-ignore", "-q", path], check=False, cwd=ROOT).returncode
    except FileNotFoundError:
        return None
    return {0: True, 1: False}.get(code)


def main():
    results = []  # (status, message)

    ok = sys.version_info >= (3, 11)
    results.append(("PASS" if ok else "FAIL", f"Python {sys.version.split()[0]} (need >= 3.11)"))

    missing = [p for p in REQUIRED_PATHS if not (ROOT / p).exists()]
    results.append(("FAIL", f"Missing paths: {', '.join(missing)}") if missing else ("PASS", "Directory structure"))

    # A tracked (force-added) file reports as not ignored, so this also catches committed PDFs.
    for path, want in [(p, True) for p in MUST_IGNORE] + [(p, False) for p in MUST_NOT_IGNORE]:
        got = git_ignored(path)
        label = "ignored" if want else "not ignored"
        if got is None:
            results.append(("FAIL", f"git check-ignore failed for {path} (is git installed and is this a repo?)"))
        else:
            results.append(("PASS" if got == want else "FAIL", f"{path} is {label} by git"))

    has_pdf = (ROOT / PDF).is_file()
    results.append(("PASS" if has_pdf else "WARN", f"{PDF} {'present' if has_pdf else 'not found'}"))

    for status, msg in results:
        print(f"[{status}] {msg}")
    failed = sum(s == "FAIL" for s, _ in results)
    warned = sum(s == "WARN" for s, _ in results)
    print(f"\n{len(results)} checks: {failed} failed, {warned} warning(s).")

    if failed:
        print("Fix the failures above before continuing.")
    elif not has_pdf:
        print(
            "\nNext step: download PCI DSS v4.0.1 from https://www.pcisecuritystandards.org/document_library/\n"
            f"and save it as {PDF} (see data/raw/README.md), then run this check again."
        )
    else:
        print("Ready to build the dataset: run `uv run python scripts/extract_pci.py` (README Quickstart step 4).")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
