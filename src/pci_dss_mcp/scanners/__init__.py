# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Shared finding format for the static scanners. Masking and input checks live in pci_dss_mcp.security."""

from ..security import UNTRUSTED_NOTE, sanitize, wrap_untrusted

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
NOTE = ("Heuristic static checks to support PCI DSS readiness. Findings need human review and are not a PCI DSS "
        "assessment or a substitute for a QSA. " + UNTRUSTED_NOTE)


def finding(severity: str, requirement_id: str, description: str, remediation: str, *, line: int | None = None,
            evidence: str | None = None, location: str | None = None, related: list[str] | None = None,
            asvs: list[str] | None = None) -> dict:
    """description and remediation are fixed templates; anything taken from the input goes in evidence/location,
    which are wrapped as untrusted data. asvs: the OWASP ASVS 5.0.0 requirements for the same issue, which the
    companion ASVS security assistant can look up."""
    f = {"severity": severity, "pci_requirement_id": requirement_id, "issue_description": description,
         "remediation_step": remediation}
    if related:
        f["related_requirement_ids"] = related
    if asvs:
        f["asvs_requirement_ids"] = asvs
    if line is not None:
        f["line"] = line
    if location:
        f["location"] = wrap_untrusted(location)
    if evidence is not None:
        f["evidence"] = wrap_untrusted(evidence.strip()[:200])
    return f


def build_report(scanner: str, findings: list[dict], **extra) -> dict:
    unique = {(f["pci_requirement_id"], f["issue_description"], f.get("line"), f.get("location"), f.get("evidence")): f
              for f in findings}
    ordered = sorted(unique.values(), key=lambda f: (SEVERITY_ORDER[f["severity"]], f.get("line") or 0))
    by_severity = {s: sum(f["severity"] == s for f in ordered) for s in SEVERITY_ORDER}
    return sanitize({"scanner": scanner, **extra, "summary": {"total": len(ordered), "by_severity": by_severity},
                     "findings": ordered, "note": NOTE})
