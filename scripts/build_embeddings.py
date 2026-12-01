#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 4/4 (optional, from a clone): precompute embeddings for hybrid search next to the dataset.

Downloads the embedding model once (about 90 MB). Uses PCI_DSS_DATA_PATH if set, otherwise the dataset the server
would load. The logic lives in src/pci_dss_build/embeddings.py, which pci-dss-mcp-build also runs.
"""

import sys

from pci_dss_build import embeddings

if __name__ == "__main__":
    sys.exit(embeddings.main())
