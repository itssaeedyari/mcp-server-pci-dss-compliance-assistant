# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Shared finding format for the static scanners. Masking and input checks live in pci_dss_mcp.security."""

from ..search_engine import PREFIX
from ..security import UNTRUSTED_NOTE, sanitize, wrap_untrusted

ASVS_PREFIX = "ASVS-5.0.0:"  # the canonical ID form of the companion ASVS security assistant

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
NOTE = ("Heuristic static checks to support PCI DSS readiness. Findings need human review and are not a PCI DSS "
        "assessment or a substitute for a QSA. " + UNTRUSTED_NOTE)


def finding(severity: str, requirement_id: str, description: str, remediation: str, *, line: int | None = None,
            evidence: str | None = None, location: str | None = None, related: list[str] | None = None,
            asvs: list[str] | None = None) -> dict:
    """description and remediation are fixed templates; anything taken from the input goes in evidence/location,
    which are wrapped as untrusted data. asvs: the OWASP ASVS 5.0.0 requirements for the same issue, which the
    companion ASVS security assistant can look up. Callers pass IDs as the standards print them ('3.5.1',
    'V11.4.1'); findings carry the canonical forms."""
    f = {"severity": severity, "pci_requirement_id": PREFIX + requirement_id, "issue_description": description,
         "remediation_step": remediation}
    if related:
        f["related_requirement_ids"] = [PREFIX + r for r in related]
    if asvs:
        f["asvs_requirement_ids"] = [ASVS_PREFIX + a for a in asvs]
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


def lean(report: dict) -> dict:
    """What the scan tools return by default: line, requirement and ASVS IDs of each finding, in the report's order
    (severity, then line). Nothing is quoted from the input; the full report is the tools' detail=true."""
    unique = {}
    for f in report["findings"]:
        item = {"line": f.get("line"), "id": f["pci_requirement_id"], "asvs": f.get("asvs_requirement_ids")}
        unique.setdefault(str(item), {k: v for k, v in item.items() if v is not None})
    return {"findings": list(unique.values())}
