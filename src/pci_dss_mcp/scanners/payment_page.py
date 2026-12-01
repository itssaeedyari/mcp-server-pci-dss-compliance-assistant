# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Payment page checks for PCI DSS 6.4.3 (script authorization/integrity/inventory) and 11.6.1 (tamper detection)."""

import re
from html.parser import HTMLParser

from ..security import check_input, wrap_untrusted
from . import build_report, finding

CSP_HEADER = re.compile(r"(?im)^\s*(content-security-policy(?:-report-only)?)\s*:\s*(.+)$")
SRI_ALGOS = ("sha256-", "sha384-", "sha512-")
BROAD_SOURCES = {"*", "http:", "https:", "data:", "blob:"}


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts: list[dict] = []
        self.inline_scripts = 0
        self.meta_csp: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script":
            if "src" in a:
                self.scripts.append({"src": a["src"], "integrity": a.get("integrity", ""),
                                     "crossorigin": "crossorigin" in a, "line": self.getpos()[0]})
            else:
                self.inline_scripts += 1
        elif tag == "meta" and a.get("http-equiv", "").lower() == "content-security-policy":
            self.meta_csp.append(a.get("content", ""))


def _directives(policy: str) -> dict[str, list[str]]:
    out = {}
    for part in policy.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), tokens[1:])
    return out


def _script_findings(parser: _PageParser) -> list[dict]:
    out = []
    for s in parser.scripts:
        src, line = s["src"].strip(), s["line"]
        external = re.match(r"(?i)^(https?:)?//", src) is not None
        if src.lower().startswith("http://"):
            out.append(finding("high", "6.4.3", "Script loaded over plain HTTP.",
                               "Serve every payment page script over HTTPS.", line=line, evidence=src,
                               related=["4.2.1"], asvs=["V12.2.1"]))
        if external and not s["integrity"]:
            out.append(finding("high", "6.4.3", "External script without Subresource Integrity (SRI).",
                               "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\", and record the script with "
                               "its business justification in your script inventory.", line=line, evidence=src,
                               asvs=["V3.6.1"]))
        elif s["integrity"] and not all(t.startswith(SRI_ALGOS) for t in s["integrity"].split()):
            out.append(finding("medium", "6.4.3", "Integrity attribute uses an unsupported hash.",
                               "Use sha256, sha384 or sha512 SRI hashes.", line=line, evidence=src, asvs=["V3.6.1"]))
        elif external and not s["crossorigin"]:
            out.append(finding("low", "6.4.3", "Script has SRI but no crossorigin attribute.",
                               "Add crossorigin=\"anonymous\" so the browser can enforce the integrity check.",
                               line=line, evidence=src, asvs=["V3.6.1"]))
    return out


def _csp_findings(policies: list[tuple[str, str]], require_csp: bool = True) -> tuple[list[dict], dict]:
    out = []
    enforced = [p for kind, p in policies if not kind.endswith("report-only")]
    if not policies and not require_csp:
        return out, {"enforced": False, "script_src": None}
    if not enforced:
        report_only = len(policies) > 0
        out.append(finding("medium" if report_only else "high", "6.4.3",
                           "Only a report-only CSP is set, so unauthorized scripts are not blocked." if report_only
                           else "No Content-Security-Policy restricts which scripts can run on the page.",
                           "Send an enforced Content-Security-Policy with a strict script-src (nonces or hashes, plus "
                           "the specific third-party origins you have authorized).", related=["11.6.1"],
                           asvs=["V3.4.3"]))
        return out, {"enforced": False, "script_src": None}
    directives = {}
    # shortcut: with several enforced policies only the first occurrence of each directive is checked; evaluate
    # their intersection if multi-policy pages become common.
    for p in enforced:
        for k, v in _directives(p).items():
            directives.setdefault(k, v)
    script_src = directives.get("script-src", directives.get("default-src"))
    summary = {"enforced": True, "script_src": wrap_untrusted(" ".join(script_src)) if script_src is not None else None}
    if script_src is None:
        out.append(finding("high", "6.4.3", "CSP has neither script-src nor default-src, so scripts are unrestricted.",
                           "Add a script-src directive listing only authorized sources.", related=["11.6.1"],
                           asvs=["V3.4.3"]))
        return out, summary
    has_nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script_src)
    if "'unsafe-inline'" in script_src:
        out.append(finding("low" if has_nonce_or_hash else "high", "6.4.3",
                           "script-src allows 'unsafe-inline'" + (" (ignored by modern browsers because a nonce/hash "
                                                                  "is present)." if has_nonce_or_hash else "."),
                           "Remove 'unsafe-inline'; authorize inline scripts with nonces or hashes.",
                           related=["11.6.1"], asvs=["V3.4.3"]))
    if "'unsafe-eval'" in script_src:
        out.append(finding("high", "6.4.3", "script-src allows 'unsafe-eval'.",
                           "Remove 'unsafe-eval' and refactor code that relies on eval/new Function.",
                           related=["11.6.1"], asvs=["V3.4.3"]))
    broad = sorted(BROAD_SOURCES & set(script_src))
    if broad:
        out.append(finding("high", "6.4.3", f"script-src allows overly broad sources: {' '.join(broad)}.",
                           "List specific, authorized origins instead of wildcards or whole schemes.",
                           related=["11.6.1"], asvs=["V3.4.3"]))
    if "report-uri" not in directives and "report-to" not in directives:
        out.append(finding("low", "11.6.1", "CSP has no report-uri/report-to, so violations are not reported.",
                           "Add CSP reporting (or another change- and tamper-detection mechanism) that alerts on "
                           "unauthorized script or header changes.", related=["6.4.3"], asvs=["V3.4.7"]))
    return out, summary


def audit(html_or_headers: str, require_csp: bool = True) -> dict:
    """require_csp=False (repository scans) only analyzes a CSP the input declares, instead of flagging its absence."""
    text = check_input(html_or_headers, "html_or_headers")
    parser = _PageParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception as e:  # HTMLParser is lenient, but never let a parse error hide the header checks
        raise ValueError("Could not parse the HTML.") from e
    policies = [(m.group(1).lower(), m.group(2).strip()) for m in CSP_HEADER.finditer(text)]
    policies += [("content-security-policy", p) for p in parser.meta_csp]
    csp_findings, csp_summary = _csp_findings(policies, require_csp)
    inventory = [{"src": wrap_untrusted(s["src"]), "external": bool(re.match(r"(?i)^(https?:)?//", s["src"].strip())),
                  "integrity": bool(s["integrity"]), "line": s["line"]} for s in parser.scripts]
    return build_report("payment_page", _script_findings(parser) + csp_findings, script_inventory=inventory,
                        inline_script_count=parser.inline_scripts, csp=csp_summary)
