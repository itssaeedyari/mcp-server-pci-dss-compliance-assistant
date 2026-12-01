#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 1/3 (from a clone): parse data/raw/PCI-DSS-v4_0_1.pdf into data/processed/pci_dss_v4_0_1.extracted.json.

The logic lives in src/pci_dss_build/extract.py, which pci-dss-mcp-build also runs. Next: scripts/enrich_pci.py
"""

from pathlib import Path

from pci_dss_build import extract

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    extract.main(ROOT / "data/raw/PCI-DSS-v4_0_1.pdf", ROOT / "data/processed/pci_dss_v4_0_1.extracted.json")
