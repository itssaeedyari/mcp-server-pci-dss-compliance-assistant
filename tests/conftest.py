# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
import os
from pathlib import Path

from pci_dss_mcp import data_loader

ROOT = Path(__file__).resolve().parent.parent

# CI has no copyrighted dataset: fall back to the synthetic fixture unless a path was given explicitly.
if not os.environ.get(data_loader.ENV_VAR) and not (ROOT / data_loader.DEFAULT_RELATIVE).is_file():
    os.environ[data_loader.ENV_VAR] = str(ROOT / "tests/fixtures/mock_pci_sample.json")
data_loader.get_dataset.cache_clear()
