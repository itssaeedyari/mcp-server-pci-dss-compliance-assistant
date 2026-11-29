#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Maintainer tool: find public GitHub repositories that copy this project without keeping its copyright notice.

Searches GitHub's Python code for identifiers that exist only in this project. A repository is a likely copy when its
Python files hold at least two different ones verbatim; it is flagged when it also never mentions the copyright
holder. Standard library only. Needs GITHUB_TOKEN (code search requires a token).

Exit codes: 0 clean, 1 no token or a search failed, 2 at least one likely unattributed copy.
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

# Identifiers with no other hits on GitHub (checked 2026-11-29). Re-check before adding one: common-looking names
# such as symlink_outside_root or wrap_untrusted match thousands of unrelated repositories.
FINGERPRINTS = [
    "pci_code_review_prompt",  # server.py
    "audit_payment_page_html",
    "search_pci_controls",
    "scan_code_snippet_for_pci",
    "get_testing_and_evidence_guide",
    "mcp-server-pci-dss-compliance-assistant",
    "PCI_DSS_DATA_PATH",  # data_loader.py
    "PAN_UI_WORDS",  # scanners/code_scanner.py
    "mock_pci_sample",  # tests
]
# One shared name can be coincidence or a client calling our tools; two different ones in Python code is a copy.
MIN_FINGERPRINTS = 2


def search_code(query: str, token: str) -> list[dict] | None:
    """Code search result items with match snippets, or None (with a warning on stderr) if the call failed."""
    time.sleep(PAUSE)
    req = urllib.request.Request(
        f"{API}?q={urllib.parse.quote(query)}&per_page=100",  # shortcut: first page only, fine while hits are rare
        headers={
            "Accept": "application/vnd.github.text-match+json",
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


def verbatim(item: dict, fingerprint: str) -> bool:
    """GitHub also matches the words split apart ("pan ui words"), so require the exact identifier in a snippet."""
    return any(fingerprint in m.get("fragment", "") for m in item.get("text_matches", []))


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("Error: set GITHUB_TOKEN; the GitHub code search API requires a token.", file=sys.stderr)
        return 1

    failed = own_seen = False
    hits: dict[str, set[str]] = {}
    print(f"Searching GitHub's Python code for {len(FINGERPRINTS)} identifiers unique to this project...")
    for fp in FINGERPRINTS:
        items = search_code(f'"{fp}" extension:py', token)
        if items is None:
            failed = True
            continue
        for item in items:
            repo = item["repository"]["full_name"]
            if repo.split("/")[0].lower() == OWNER:
                own_seen = True
            elif verbatim(item, fp):
                hits.setdefault(repo, set()).add(fp)

    if not own_seen and not failed:
        print(f"Warning: code search does not find {OWNER}'s own repository yet, so it can miss recent copies too.",
              file=sys.stderr)
    copies = sorted(repo for repo, fps in hits.items() if len(fps) >= MIN_FINGERPRINTS)
    coincidences = sorted(set(hits) - set(copies))
    if coincidences:
        print(f"Not flagged (one shared identifier only): {', '.join(coincidences)}")

    violations = 0
    if copies:
        print(f"\nFound {len(copies)} repository(ies) with this project's code:")
    for repo in copies:
        items = search_code(f'repo:{repo} "{COPYRIGHT_HOLDER}"', token)
        if items is None:
            status, failed = "UNKNOWN (attribution check failed)", True
        elif items:
            status = "COMPLIANT (attribution present)"
        else:
            status, violations = "POTENTIAL VIOLATION (missing copyright/NOTICE)", violations + 1
        print(f" - https://github.com/{repo} -> {status} [{len(hits[repo])}/{len(FINGERPRINTS)} identifiers]")

    if violations:
        return 2
    if failed:
        print("Error: some searches failed, so these results are incomplete.", file=sys.stderr)
        return 1
    print("OK: no unattributed copies found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
