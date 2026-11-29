#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Maintainer tool: find public GitHub repositories that copy this project without keeping its copyright notice.

Searches GitHub code for strings unique to this project (outside our own account), then checks each repository it
finds for the copyright holder's name. Standard library only. Needs GITHUB_TOKEN (code search requires a token).

Exit codes: 0 clean, 1 no token or a search failed, 2 at least one possible unattributed copy.
"""

import json
import os
import sys
import time
import urllib.parse
import urllib.request

OWNER = "itssaeedyari"
COPYRIGHT_HOLDER = "Saeed Yari"
API = "https://api.github.com/search/code"
PAUSE = 7  # seconds between calls: code search allows 10 requests per minute

# Strings unique to this repository
FINGERPRINT_QUERIES = [
    '"pci_code_review_prompt"',
    '"symlink_outside_root"',
    '"audit_payment_page_html" "<scanned_artifact>"',
    '"mcp-server-pci-dss-compliance-assistant"',
]


def search_code(query: str, token: str) -> list[dict] | None:
    """Code search result items, or None (with a warning on stderr) if the call failed."""
    time.sleep(PAUSE)
    req = urllib.request.Request(
        f"{API}?q={urllib.parse.quote(query)}&per_page=100",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "pci-dss-mcp-copyright-monitor",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.load(resp).get("items", [])
    except (OSError, ValueError) as exc:  # HTTPError, URLError and timeouts are OSErrors
        hint = " (rate limited, try again later)" if getattr(exc, "code", None) in (403, 429) else ""
        print(f"Warning: search {query!r} failed: {exc}{hint}", file=sys.stderr)
        return None


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("Error: set GITHUB_TOKEN; the GitHub code search API requires a token.", file=sys.stderr)
        return 1

    failed = False
    repos: set[str] = set()
    print("Searching GitHub for this project's code fingerprints...")
    for fp in FINGERPRINT_QUERIES:
        items = search_code(f"{fp} -user:{OWNER}", token)
        if items is None:
            failed = True
        else:
            repos.update(item["repository"]["full_name"] for item in items)

    violations = 0
    if repos:
        print(f"\nFound {len(repos)} external repository(ies) with matching code:")
    for repo in sorted(repos):
        items = search_code(f'repo:{repo} "{COPYRIGHT_HOLDER}"', token)
        if items is None:
            status, failed = "UNKNOWN (attribution check failed)", True
        elif items:
            status = "COMPLIANT (attribution present)"
        else:
            status, violations = "POTENTIAL VIOLATION (missing copyright/NOTICE)", violations + 1
        print(f" - https://github.com/{repo} -> {status}")

    if violations:
        return 2
    if failed:
        print("Error: some searches failed, so these results are incomplete.", file=sys.stderr)
        return 1
    print("OK: no unattributed copies found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
