"""Shared helpers for the static scanners: finding format, PAN detection/masking, input limits."""

import re

MAX_INPUT_CHARS = 500_000
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
NOTE = ("Heuristic static checks to support PCI DSS readiness. Findings need human review and are not a PCI DSS "
        "assessment or a substitute for a QSA.")
# 13-19 digits, optionally grouped with spaces or dashes ("4111 1111 1111 1111").
PAN_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def iter_pans(text: str, brand_check: bool = True):
    """Yield (match, digits) for Luhn-valid PANs. brand_check limits to major card prefixes to cut false positives."""
    for m in PAN_CANDIDATE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if not (13 <= len(digits) <= 19 and luhn_valid(digits)):
            continue
        if brand_check and not (digits[0] in "3456" or 2221 <= int(digits[:4]) <= 2720):
            continue
        yield m, digits


def mask_pan(digits: str) -> str:
    """First six and last four, as PCI DSS 3.4.1 allows: 4111111111111111 -> 411111******1111."""
    return digits[:6] + "*" * (len(digits) - 10) + digits[-4:]


def mask_pans(text: str) -> str:
    # No brand check here: masking anything Luhn-valid is the safe direction.
    out, last = [], 0
    for m, digits in iter_pans(text, brand_check=False):
        out += [text[last:m.start()], mask_pan(digits)]
        last = m.end()
    return "".join(out) + text[last:]


def sanitize(value):
    """Mask PANs in every string of a nested result before it leaves the server."""
    if isinstance(value, str):
        return mask_pans(value)
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    if isinstance(value, dict):
        return {k: sanitize(v) for k, v in value.items()}
    return value


def check_input(text: str, what: str) -> str:
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"{what} is empty.")
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(f"{what} is {len(text):,} characters; the limit is {MAX_INPUT_CHARS:,}. Split it into parts.")
    return text


def finding(severity: str, requirement_id: str, description: str, remediation: str, *, line: int | None = None,
            evidence: str | None = None, location: str | None = None, related: list[str] | None = None) -> dict:
    f = {"severity": severity, "pci_requirement_id": requirement_id, "issue_description": description,
         "remediation_step": remediation}
    if related:
        f["related_requirement_ids"] = related
    if line is not None:
        f["line"] = line
    if location:
        f["location"] = location
    if evidence is not None:
        f["evidence"] = evidence.strip()[:200]
    return f


def build_report(scanner: str, findings: list[dict], **extra) -> dict:
    unique = {(f["pci_requirement_id"], f["issue_description"], f.get("line"), f.get("location")): f for f in findings}
    ordered = sorted(unique.values(), key=lambda f: (SEVERITY_ORDER[f["severity"]], f.get("line") or 0))
    by_severity = {s: sum(f["severity"] == s for f in ordered) for s in SEVERITY_ORDER}
    return sanitize({"scanner": scanner, **extra, "summary": {"total": len(ordered), "by_severity": by_severity},
                     "findings": ordered, "note": NOTE})
