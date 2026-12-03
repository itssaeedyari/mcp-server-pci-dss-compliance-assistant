# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Benchmark the lean tools: latency, result size and ID format of search_pci_controls and scan_code_snippet_for_pci.

Usage, from the repository root:  uv run python benchmark_mcp.py

Prints one JSON object keyed by tool name. Exits 1 when the search misses a target: a 95th percentile of 15 ms or
less, 120 estimated tokens or less for a result, and every 'id' in canonical form. Each query runs once before the
clock starts, so the times are those of a warm server. Without a locally built dataset it runs on the mock fixture,
like the tests.
"""

import json
import os
import re
import statistics
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
CANONICAL_ID_PATTERNS = [
    r"^PCI-DSS-4\.0\.1:(A\d+|\d+)(\.\d+)*$",
    r"^ASVS-5\.0\.0:V\d+(\.\d+)*$",
    r"^PRIVACY:[A-Z]{2}(-[A-Z0-9]+)?(:[A-Z0-9_]+)?$",
]
QUERIES = ("6.4.3", "Req 8.3.6", "A1.1.1", "payment page scripts",
           "How do I protect cardholder data in browser scripts?", "multi-factor authentication",
           "quarterly vulnerability scans", "PAN masking", "keep encryption keys safe", "audit logs")
CODE = ('import hashlib\npassword = "S3cr3t-Pa55word!"\nh = hashlib.md5(data).hexdigest()\n'
        'cur.execute("SELECT * FROM users WHERE id = " + user_id)\nrequests.get(url, verify=False)\n')


def estimate_tokens(text: str) -> int:
    return max(1, round(len(text) / 3.8))


def is_valid_canonical_id(id_str: str) -> bool:
    return any(re.match(pattern, id_str) for pattern in CANONICAL_ID_PATTERNS)


def run_benchmark(tool_fn: Callable[..., Any], queries: list[dict[str, Any]], iterations: int = 20,
                  max_token_budget: int = 120, max_p95_ms: float = 15.0) -> dict[str, Any]:
    latencies_ms: list[float] = []
    token_counts: list[int] = []
    char_counts: list[int] = []
    invalid_ids: list[str] = []

    for q in queries:  # warm up
        tool_fn(**q)

    for _ in range(iterations):
        for q in queries:
            start = time.perf_counter()
            raw_result = tool_fn(**q)
            latencies_ms.append((time.perf_counter() - start) * 1000)

            if isinstance(raw_result, (dict, list)):
                serialized = json.dumps(raw_result, separators=(",", ":"))
                parsed = raw_result
            else:
                serialized = str(raw_result)
                try:
                    parsed = json.loads(serialized)
                except json.JSONDecodeError:
                    parsed = {}

            char_counts.append(len(serialized))
            token_counts.append(estimate_tokens(serialized))

            items = []
            if isinstance(parsed, dict):
                items = parsed.get("matches") or parsed.get("findings") or parsed.get("results") or []
            elif isinstance(parsed, list):
                items = parsed

            for item in items:
                if isinstance(item, dict) and "id" in item and not is_valid_canonical_id(str(item["id"])):
                    invalid_ids.append(str(item["id"]))

    latencies_ms.sort()
    p50_ms = statistics.median(latencies_ms)
    p95_ms = latencies_ms[min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))]
    max_tokens = max(token_counts)

    return {
        "total_runs": len(latencies_ms),
        "latency_p50_ms": round(p50_ms, 3),
        "latency_p95_ms": round(p95_ms, 3),
        "avg_chars": round(statistics.mean(char_counts), 1),
        "avg_est_tokens": round(statistics.mean(token_counts), 1),
        "max_est_tokens": max_tokens,
        "id_integrity_passed": len(invalid_ids) == 0,
        "invalid_ids_sample": sorted(set(invalid_ids))[:5],
        "sla_passed": (p95_ms <= max_p95_ms) and (max_tokens <= max_token_budget) and (len(invalid_ids) == 0),
    }


def main() -> None:
    from pci_dss_mcp import data_loader, server

    if not os.environ.get(data_loader.ENV_VAR):
        try:
            data_loader.resolve_path()
        except data_loader.DatasetError:  # no dataset built here: the synthetic fixture, as in CI
            os.environ[data_loader.ENV_VAR] = str(ROOT / "tests/fixtures/mock_pci_sample.json")
    ds = data_loader.get_dataset()
    print(f"benchmark_mcp: {len(ds.records)} controls from {ds.source}; search: {ds.engine.status}", file=sys.stderr)

    out = {"search_pci_controls": run_benchmark(server.search_pci_controls, [{"query": q} for q in QUERIES]),
           "scan_code_snippet_for_pci": run_benchmark(server.scan_code_snippet_for_pci,
                                                      [{"code_snippet": CODE, "language": "python"}])}
    print(json.dumps(out, indent=2))
    sys.exit(0 if out["search_pci_controls"]["sla_passed"] else 1)


if __name__ == "__main__":
    main()
