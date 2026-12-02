#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 2/3 (from a clone): enrich the extracted controls into data/processed/pci_dss_v4_0_1.json and
data/processed/extraction_report.md, cross-checking data/raw/Prioritized-Approach-Tool-For-PCI-DSS-v4_0_1.xlsx if
present.

The logic lives in src/pci_dss_build/enrich.py, which pci-dss-mcp-build also runs. Next: scripts/validate_dataset.py
"""

from pathlib import Path

from pci_dss_build import enrich

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    enrich.main(ROOT / "data/processed/pci_dss_v4_0_1.extracted.json", ROOT / "data/processed/pci_dss_v4_0_1.json",
                ROOT / "data/processed/extraction_report.md",
                ROOT / "data/raw/Prioritized-Approach-Tool-For-PCI-DSS-v4_0_1.xlsx")
