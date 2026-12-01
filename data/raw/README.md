# Source documents (local only)

Everything in this folder except this README is gitignored. PCI SSC documents are copyrighted and must not be committed or redistributed. Each user downloads their own copy.

## Download

1. Open the PCI SSC Document Library: https://www.pcisecuritystandards.org/document_library/ (site: https://pcisecuritystandards.org)
2. Accept the license agreement and download the files below.
3. Save them here with these exact filenames (rename if the downloaded name differs).

## Checklist

**Required**

- [ ] `PCI-DSS-v4_0_1.pdf`: the PCI DSS v4.0.1 standard (filter "PCI DSS", type "Standard", English PDF)

**Optional**

- [ ] `Prioritized-Approach-Tool-For-PCI-DSS-v4_0_1.xlsx`: Prioritized Approach Tool v4.0.1 (type "Supporting Document", XLSX), used to cross-check the extracted requirement IDs and titles
- [ ] `PCI-DSS-v4-0-to-v4-0-1-Summary-of-Changes-r1.pdf`: PCI DSS Summary of Changes, v4.0 to v4.0.1 (reference only)

Check your setup with `uv run python scripts/preflight_check.py`, then continue with step 4 of [Install from source](../../README.md#install-from-source). Not working from a clone? `pci-dss-mcp-build` takes the PDF from any folder; see the [Quickstart](../../README.md#quickstart).
