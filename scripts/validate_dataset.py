#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 3/3 (from a clone): validate the local dataset (if built) and the CI mock fixture against the schema.

The logic lives in src/pci_dss_build/validate.py, which pci-dss-mcp-build also runs. Exits 1 on any failure.
"""

import sys
from pathlib import Path

from pci_dss_build import validate

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "data/processed/pci_dss_v4_0_1.json"

if __name__ == "__main__":
    if not DATASET.is_file():
        print(f"[SKIP] {DATASET} not built (run extract_pci.py and enrich_pci.py)")
    sys.exit(validate.main([(ROOT / "tests/fixtures/mock_pci_sample.json", False)]
                           + ([(DATASET, True)] if DATASET.is_file() else [])))
