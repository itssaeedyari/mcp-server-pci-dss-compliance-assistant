# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately, not in public issues, discussions or pull requests: use [Report a vulnerability](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/security/advisories/new) on the repository's Security tab (GitHub private vulnerability reporting). Only the maintainer sees the report, and the fix and the advisory are coordinated with you there.

Include the version, how to reproduce the issue and what an attacker could do with it. Do not include real card numbers, secrets or text from PCI SSC documents.

Examples of what counts: a way to make the server write files, make network calls or run commands; to read files outside the folder given to `audit_directory`; to get unmasked card numbers or secrets in a tool result; or to make scanned content escape its `<scanned_artifact>` tags.

## Supported versions

Fixes are made in the latest release. Please check that the issue still exists there.
