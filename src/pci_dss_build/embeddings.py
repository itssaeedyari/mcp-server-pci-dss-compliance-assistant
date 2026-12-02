# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 4/4 (optional): precompute embeddings for hybrid search.

Downloads the embedding model once (about 90 MB, from Hugging Face) into a models/ folder next to the dataset and
writes embeddings.npy plus embeddings.meta.json there. The MCP server only reads these files and never downloads
anything; without them, search runs BM25-only. Rerun after rebuilding the dataset.
"""

import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from pci_dss_mcp.data_loader import DatasetError, load_dataset
from pci_dss_mcp.search_engine import (
    MODEL_NAME,
    TEXT_VERSION,
    artifact_paths,
    doc_text,
    fingerprint,
)


def make_readable(folder: Path) -> None:
    """Give everyone read access to the model, e.g. the Docker image's non-root user: the Hugging Face download
    writes some cache files readable by their owner only."""
    for path in [folder, *folder.rglob("*")]:
        if path.is_symlink():  # chmod would follow it; its target is inside folder and handled there
            continue
        path.chmod(path.stat().st_mode | (0o555 if path.is_dir() else 0o444))


def main(dataset: Path | None = None) -> int:
    """dataset: the dataset file; by default the one the server would load (PCI_DSS_DATA_PATH, then the usual
    locations)."""
    try:
        ds = load_dataset(dataset)
    except DatasetError as e:
        print(e, file=sys.stderr)
        return 1
    emb_path, meta_path, model_dir = artifact_paths(ds.source)
    from fastembed import TextEmbedding

    start = time.perf_counter()
    model = TextEmbedding(MODEL_NAME, cache_dir=str(model_dir))
    vectors = np.array(list(model.embed([doc_text(r) for r in ds.records])), dtype=np.float32)
    vectors /= np.linalg.norm(vectors, axis=1, keepdims=True)
    np.save(emb_path, vectors, allow_pickle=False)
    meta_path.write_text(json.dumps({
        "model": MODEL_NAME, "text_version": TEXT_VERSION, "fingerprint": fingerprint(ds.records),
        "count": len(ds.records), "dim": int(vectors.shape[1]), "created": datetime.now(UTC).isoformat(),
    }, indent=2))
    make_readable(model_dir)
    print(f"Embedded {len(ds.records)} controls with {MODEL_NAME} in {time.perf_counter() - start:.1f}s "
          f"-> {emb_path} ({vectors.shape[1]} dims)")
    return 0

