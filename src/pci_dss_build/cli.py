# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""pci-dss-mcp-build: extract, enrich, validate and (optionally) embed the dataset in one command.

    uvx --from "mcp-server-pci-dss-compliance-assistant[build]" pci-dss-mcp-build ~/Downloads/PCI-DSS-v4_0_1.pdf
"""

import argparse
import sys
from pathlib import Path

from pci_dss_mcp.data_loader import DATASET_FILE, user_data_dir

EXTRACTED_FILE = "pci_dss_v4_0_1.extracted.json"
REPORT_FILE = "extraction_report.md"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pci-dss-mcp-build",
        description="Build the PCI DSS v4.0.1 dataset for the pci-dss-mcp server from your own copy of the standard. "
                    "Nothing is uploaded; everything stays on this machine.")
    parser.add_argument("pdf", type=Path, help="your copy of PCI-DSS-v4_0_1.pdf from the PCI SSC Document Library")
    parser.add_argument("--workbook", type=Path, help="optional Prioritized Approach .xlsx, used to cross-check")
    parser.add_argument("--out", type=Path, default=user_data_dir(),
                        help=f"folder for the dataset (default: {user_data_dir()}, where the server looks)")
    parser.add_argument("--no-embeddings", action="store_true",
                        help="skip semantic search (otherwise downloads a ~90 MB model once)")
    args = parser.parse_args(argv)

    if not args.pdf.is_file():
        parser.error(f"{args.pdf} does not exist. Download PCI DSS v4.0.1 from the PCI SSC Document Library "
                     "(https://www.pcisecuritystandards.org/document_library/) first.")
    if args.workbook and not args.workbook.is_file():
        parser.error(f"{args.workbook} does not exist.")
    try:  # the [build] extra: PDF and workbook parsing are not needed to run the server
        from . import embeddings, enrich, extract, validate
    except ImportError as e:
        parser.error(f"missing build dependency ({e.name}). Install with the [build] extra: "
                     'uvx --from "mcp-server-pci-dss-compliance-assistant[build]" pci-dss-mcp-build ...')

    out = args.out.expanduser()
    out.mkdir(parents=True, exist_ok=True)
    dataset = out / DATASET_FILE
    print(f"1/4 Extracting controls from {args.pdf}")
    extract.main(args.pdf, out / EXTRACTED_FILE)
    print("2/4 Enriching")
    enrich.main(out / EXTRACTED_FILE, dataset, out / REPORT_FILE, args.workbook)
    print("3/4 Validating")
    if validate.main([(dataset, True)]):
        print(f"Validation failed: see the errors above and {out / REPORT_FILE}.", file=sys.stderr)
        return 1
    if args.no_embeddings:
        print("4/4 Skipped embeddings: search will be keyword-only (BM25).")
    else:
        print("4/4 Building embeddings for semantic search")
        if embeddings.main(dataset):
            return 1
    print(f"\nDataset ready: {dataset}")
    if out.resolve() != user_data_dir().resolve():
        print(f"The server looks in {user_data_dir()} by default; set PCI_DSS_DATA_PATH={dataset} in your client.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
