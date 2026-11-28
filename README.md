# mcp-server-pci-dss-compliance-assistant

An **independent, community-maintained open-source [MCP](https://modelcontextprotocol.io) server** that helps developers check code and configuration for PCI DSS v4.0.1 readiness, and query a PCI DSS knowledge base that **you build locally** from your own copy of the standard.

> **⚠️ Disclaimer & Legal Notice**
>
> * **Experimental Release:** This tool is currently released as an **experimental, community-maintained open-source project**. It is provided *"as-is"* without warranties of any kind and is under active development.
> * **Basis of Implementation:** The parsing logic, rule mappings, and helper tools in this repository are structured around the **PCI DSS v4.0.1** standard documents. However, this repository does **not** redistribute any copyrighted PCI SSC documents; users must obtain official files directly from the PCI Security Standards Council.
> * **No Official Affiliation:** *PCI DSS* and *PCI Security Standards Council* are registered trademarks of PCI Security Standards Council, LLC. This project is an independent developer utility and is **not** affiliated with, endorsed, sponsored, or certified by PCI SSC.
> * **Not a Formal Assessment:** This tool is intended solely to assist developers and security teams with technical readiness and code/configuration hygiene. It does **not** constitute legal/compliance advice and does **not** replace a formal assessment by a Qualified Security Assessor (QSA) or official SAQ/ROC validation.

## Status

Phase 0: project bootstrap. The extraction script (`scripts/extract_pci.py`) and the MCP server are not implemented yet.

## Local setup

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or pip).

```bash
uv sync --all-extras                    # or: pip install -e ".[dev]"
uv run python scripts/preflight_check.py
```

Then build your local knowledge base in two steps:

1. **Download the standard.** Get the free PCI DSS v4.0.1 PDF from the PCI SSC Document Library and save it as `data/raw/PCI-DSS-v4_0_1.pdf`. See [data/raw/README.md](data/raw/README.md) for the link and optional files.
2. **Run the extractor.** `uv run python scripts/extract_pci.py` builds `data/processed/pci_dss_v4_0_1.json` on your machine.

The PDFs and the extracted JSON stay on your machine. `.gitignore` keeps them out of Git, and `scripts/preflight_check.py` verifies that.

## Development

Tests use a small synthetic fixture ([tests/fixtures/mock_pci_sample.json](tests/fixtures/mock_pci_sample.json)) with paraphrased mock controls, so CI never needs the copyrighted PDF.

```bash
uv run pytest
uv run ruff check .
```

## License

The code in this repository is released under the [MIT License](LICENSE). The license does not cover PCI SSC documents or any text extracted from them, which remain the property of PCI Security Standards Council, LLC.
