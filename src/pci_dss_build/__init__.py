# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Build the local PCI DSS dataset from your own copy of the standard (the pci-dss-mcp-build command).

Kept apart from pci_dss_mcp on purpose: this package writes files and downloads the embedding model, while the MCP
server package stays read-only and never imports it.
"""
