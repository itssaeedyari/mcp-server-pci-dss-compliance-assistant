# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 2/4: add rule-based metadata, cross-check against the Prioritized Approach workbook, write the dataset.

Reads the extracted controls (from extract) and, optionally, the Prioritized Approach workbook (.xlsx) for a
cross-check. Writes the dataset (pci_dss_v4_0_1.json) and extraction_report.md. Next: validate.

All classification is deterministic keyword matching, so it is an approximation to help search and
triage, not an assessment.
"""

import difflib
import json
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from .extract import PRINCIPALS


def rx(pattern):
    # Case-insensitive by default; wrap acronyms in (?-i:...) so "IDS" does not match "IDs".
    return re.compile(pattern, re.IGNORECASE)


SP_ONLY = rx(r"^Additional (requirement|testing procedure) for (multi-tenant )?service providers?( assessments)?( only)?\s*:\s*")

FREQUENCY = [  # first match wins, shortest interval first
    ("Continuous", rx(r"\bcontinuous(ly)?\b|real[- ]time|\bdaily\b")),
    ("Quarterly", rx(r"once every three months|\bquarterly\b")),
    ("Semi-annually", rx(r"once every six months|\bsemi-?annual")),
    ("Annually", rx(r"once every (12|twelve) months|\bannual(ly)?\b")),
    ("Upon change", rx(r"significant change|upon (any )?change|whenever .{0,40}chang|after (any )?changes?\b")),
]

EVIDENCE = [
    ("Policy/Procedure", rx(r"\bpolic(y|ies)\b|\bprocedures?\b|\bdocumentation\b|\bstandards?\b")),
    ("System Configuration", rx(r"\bconfigurations?\b|\bsettings\b")),
    ("Interview", rx(r"\binterview")),
    ("Log Sample", rx(r"\blogs?\b|audit trails?")),
    ("Observation", rx(r"\bobserv")),
    ("Records/Reports", rx(r"\brecords?\b|\breports?\b|\bresults\b|\binventor(y|ies)\b|\bdiagrams?\b|\bevidence\b")),
    ("Test Result", rx(r"\btest (the|that|a|to)\b|penetration test|\bscans?\b|\bscanning\b")),
]

COMPONENTS = [
    ("Firewall/Network", rx(r"network security controls?|(?-i:\bNSCs?\b)|firewall|router|network connections?|segmentation"
                            r"|wireless|(?-i:\bDMZ\b)|(un)?trusted networks?|network traffic|network diagram")),
    ("Database", rx(r"\bdatabases?\b")),
    ("Web Application", rx(r"web applications?|public-facing|web servers?|\bsoftware\b|bespoke|\bapplications?\b")),
    ("Payment Page", rx(r"payment pages?")),
    ("CDE", rx(r"(?-i:\bCDE\b)|cardholder data environment")),
    ("Authentication/IAM", rx(r"authenticat|passwords?|passphrases?|(?-i:\bMFA\b)|multi-factor|user IDs?|access privileges"
                              r"|privileged|least privilege|need to know|access control|(user|system|application|service"
                              r"|administrator|default|shared|generic|group) accounts?")),
    ("Third-Party", rx(r"third[- ]part(y|ies)|(?-i:\bTPSPs?\b)|service providers?|vendors?")),
    ("Logging/Monitoring", rx(r"audit logs?|\blogs\b|logging|monitor|time[- ]synchroni|intrusion|change[- ]detection")),
    ("Cryptography/Keys", rx(r"cryptograph|encrypt|\bkeys?\b|certificates?|\bhash|(?-i:\bTLS\b)")),
    ("Endpoint/Anti-Malware", rx(r"anti-malware|malware|malicious software")),
    ("Physical/Media", rx(r"physical|\bmedia\b|facilit(y|ies)|visitors?|badges?|hard-copy|paper")),
    ("POI Device", rx(r"(?-i:\bPOI\b)|point[- ]of[- ]interaction|card-reading")),
    ("Personnel", rx(r"security awareness|\btraining\b|\bpersonnel\b")),
]

DATA_ELEMENTS = [
    ("PAN", rx(r"(?-i:\bPAN\b)|primary account numbers?|account data|cardholder data(?! environment)")),
    ("SAD", rx(r"(?-i:\bSAD\b)|sensitive authentication data|card verification code|(?-i:\bPINs?\b)|track data")),
    ("Encryption Keys", rx(r"cryptographic keys?|key[- ]management|key-encrypting|data-encrypting|(secret|private) keys?"
                           r"|key custodians?|\bkeys? (used|that)\b")),
    ("Audit Logs", rx(r"audit logs?|audit trails?|\blogs\b|log files?|logging")),
    ("System Config", rx(r"\bconfigurations?\b|\bsettings\b|hardening|vendor default")),
    ("Authentication Credentials", rx(r"passwords?|passphrases?|authentication factors?|credentials?")),
]

AUTOMATION_MANUAL = rx(r"policies and operational procedures|roles and responsibilities|security awareness|\btraining\b"
                       r"|targeted risk analysis|incident response plan|written agreements?|acknowledg|\bcharter\b"
                       r"|executive management|risk assessment|scope")
AUTOMATION_CODE = rx(r"\bsoftware\b|source code|code reviews?|\bscripts?\b|coding|injection|developers?|libraries|\bAPIs?\b"
                     r"|payment pages?|web applications?|bespoke|\bmask")
AUTOMATION_INFRA = rx(r"configur|network security controls?|(?-i:\bNSCs?\b)|firewall|encrypt|cryptograph|(?-i:\bTLS\b)"
                      r"|audit logs?|\blogs\b|logging|authenticat|(?-i:\bMFA\b)|multi-factor|passwords?|passphrases?|patch"
                      r"|anti-malware|malware|time[- ]synchroni|wireless|segmentation|session|idle|lock(ed)? out"
                      r"|vendor default|default accounts?|services, protocols|vulnerability scans?|intrusion|change[- ]detection")

KEYWORDS = {  # tag -> pattern; tags are ranked by weighted hit count
    "network security controls": r"network security controls?|(?-i:\bNSCs?\b)",
    "firewall": r"firewalls?",
    "network segmentation": r"segmentation|segmented",
    "wireless": r"wireless",
    "network diagram": r"network diagrams?|data-flow diagrams?",
    "secure configuration": r"configuration standards?|secure configurations?|hardening",
    "vendor defaults": r"vendor default|default accounts?|default passwords?",
    "insecure services": r"insecure (services|protocols?)|services, protocols",
    "data retention": r"retention|disposal",
    "sensitive authentication data": r"(?-i:\bSAD\b)|sensitive authentication data",
    "pan masking": r"\bmask",
    "pan": r"(?-i:\bPAN\b)|primary account number",
    "truncation": r"truncat",
    "hashing": r"\bhash",
    "tokenization": r"tokeni[sz]",
    "encryption": r"encrypt",
    "strong cryptography": r"strong cryptography",
    "key management": r"cryptographic keys?|key management|key-encrypting|data-encrypting|key custodian",
    "tls": r"(?-i:\bTLS\b)|transport layer security",
    "certificates": r"certificates?",
    "anti-malware": r"anti-malware|malware|malicious software",
    "phishing": r"phishing",
    "removable media": r"removable (electronic )?media",
    "patching": r"\bpatch(es|ing)?\b|security updates?",
    "vulnerability management": r"vulnerabilit",
    "secure software development": r"bespoke and custom software|software development|secure coding",
    "code review": r"code reviews?",
    "web application security": r"public-facing web applications?|web application firewall|(?-i:\bWAF\b)",
    "payment page scripts": r"payment page scripts?|scripts .{0,30}browser",
    "change management": r"change management|change control|changes? .{0,25}(approved|documented|authorized)",
    "access control": r"access control|need to know|least privilege|access privileges",
    "user accounts": r"user (IDs?|accounts?)",
    "privileged access": r"privileged|administrative access",
    "system accounts": r"(system|application) (and|or) (system|application) accounts|service accounts?",
    "authentication": r"authenticat",
    "multi-factor authentication": r"(?-i:\bMFA\b)|multi-factor",
    "passwords": r"passwords?|passphrases?",
    "session management": r"\bidle\b|\bsessions?\b",
    "physical security": r"physical access|physical security|facilit(y|ies)|badges?",
    "visitor management": r"visitors?",
    "media protection": r"\bmedia\b",
    "poi devices": r"(?-i:\bPOI\b)|point-of-interaction",
    "device tampering": r"tamper",
    "audit logging": r"audit logs?|audit trails?|logging",
    "log review": r"review(ed|s)? .{0,20}\blogs\b|log reviews?",
    "time synchronization": r"time[- ]synchroni|(?-i:\bNTP\b)",
    "security monitoring": r"monitor",
    "vulnerability scanning": r"vulnerability scans?|(?-i:\bASVs?\b)",
    "penetration testing": r"penetration test",
    "intrusion detection": r"intrusion[- ](detection|prevention)|(?-i:\bIDS\b|\bIPS\b)",
    "change detection": r"change[- ]detection|file integrity monitoring|(?-i:\bFIM\b)",
    "risk analysis": r"risk analysis|risk assessment",
    "incident response": r"incident response|security incidents?",
    "security awareness": r"security awareness",
    "training": r"\btraining\b",
    "security policy": r"information security polic|security policies",
    "roles and responsibilities": r"roles and responsibilities",
    "third-party service providers": r"third-party service providers?|(?-i:\bTPSPs?\b)",
    "inventory": r"inventor(y|ies)",
    "pci dss scope": r"\bscope\b",
    "cardholder data environment": r"(?-i:\bCDE\b)|cardholder data environment",
}
KEYWORDS = {k: rx(v) for k, v in KEYWORDS.items()}
DEFAULT_KEYWORDS = {  # padding so every control has at least 5 tags
    1: ["network security controls", "firewall", "network segmentation", "cardholder data environment", "network diagram"],
    2: ["secure configuration", "vendor defaults", "insecure services", "system hardening", "cardholder data environment"],
    3: ["stored account data", "pan", "data retention", "encryption", "key management"],
    4: ["strong cryptography", "tls", "data in transit", "certificates", "pan"],
    5: ["anti-malware", "malicious software", "phishing", "endpoint protection", "removable media"],
    6: ["secure software development", "vulnerability management", "patching", "change management", "web application security"],
    7: ["access control", "least privilege", "need to know", "privileged access", "user accounts"],
    8: ["authentication", "user accounts", "passwords", "multi-factor authentication", "identity management"],
    9: ["physical security", "media protection", "visitor management", "poi devices", "facility access"],
    10: ["audit logging", "log review", "security monitoring", "time synchronization", "log retention"],
    11: ["vulnerability scanning", "penetration testing", "intrusion detection", "change detection", "wireless"],
    12: ["security policy", "risk analysis", "security awareness", "incident response", "third-party service providers"],
    "A1": ["multi-tenant service providers", "third-party service providers", "logical separation", "audit logging",
           "incident response"],
    "A2": ["ssl", "early tls", "poi devices", "tls", "risk mitigation"],
    "A3": ["designated entities", "compliance program", "pci dss scope", "data discovery", "security monitoring"],
}

# shortcut: SAQ mapping is approximate (no SAQ document is parsed); replace if an authoritative source is added.
# Best-effort SAQ A v4.0.1 requirement list; verify against your SAQ.
SAQ_A_IDS = {
    "2.2.2", "3.1.1", "3.2.1", "6.3.1", "6.3.3", "8.2.1", "8.2.2", "8.2.5", "8.3.1", "8.3.5", "8.3.6", "8.3.7",
    "8.3.9", "9.4.1", "9.4.1.1", "9.4.1.2", "9.4.2", "9.4.3", "9.4.6", "11.3.2", "11.3.2.1", "12.8.1", "12.8.2",
    "12.8.3", "12.8.4", "12.8.5", "12.10.1",
}
SAQ_A_EP_REQS = {1, 2, 4, 5, 6, 7, 8, 10, 11, 12}  # e-commerce web environment; most of Req 3 and 9 do not apply

# An ID after a hyphen counts only as the end of a range ("Requirements 3.7.1-3.7.8").
REF_ID = re.compile(r"(?<![\w./])(?<![^\d]-)((?:A\d|\d{1,2})(?:\.\d{1,2})+)(?!\.?\d)")
REF_NOT_A_REQUIREMENT = re.compile(
    r"(TLS|SSL|SSH|v|version|SP|800-|FIPS|ISO|IEEE|PA-DSS|PTS|P2PE|Appendix|Revision \d+,? Section)\s*$", re.IGNORECASE)


def labels(rules, text):
    return [name for name, pattern in rules if pattern.search(text)]


def related(texts, known, self_id):
    found = []
    for text in texts:
        for m in REF_ID.finditer(text or ""):
            ref = m.group(1)
            if REF_NOT_A_REQUIREMENT.search(text[max(0, m.start() - 30):m.start()]):
                continue
            if ref != self_id and ref in known and ref not in found:
                found.append(ref)
    return found


def keywords(c, req_text, procs_text):
    weighted = [(req_text, 3), (" ".join(filter(None, [c["customized_approach_objective"], c["applicability_notes"]])), 2),
                (procs_text + " " + (c["guidance"] or ""), 1)]
    scores = Counter()
    for tag, pattern in KEYWORDS.items():
        for text, weight in weighted:
            scores[tag] += weight * len(pattern.findall(text))
    tags = [t for t, s in sorted(scores.items(), key=lambda kv: -kv[1]) if s > 0][:10]
    for t in DEFAULT_KEYWORDS[c["requirement_number"] or c["id"].split(".")[0]]:
        if len(tags) >= 5:
            break
        if t not in tags:
            tags.append(t)
    return tags


def enrich(c, known_ids):
    sp_only = bool(SP_ONLY.match(c["defined_approach_requirement"] or ""))
    req_text = SP_ONLY.sub("", c["defined_approach_requirement"] or "")
    scope_text = " ".join(filter(None, [req_text, c["customized_approach_objective"], c["applicability_notes"]]))
    procs_text = " ".join(SP_ONLY.sub("", p["procedure"]) for p in c["testing_procedures"])
    verbs = {p["action_verb"] for p in c["testing_procedures"]}

    evidence = labels(EVIDENCE, procs_text)
    for verb, label in (("Interview", "Interview"), ("Observe", "Observation"), ("Test", "Test Result")):
        if verb in verbs and label not in evidence:
            evidence.append(label)
    if AUTOMATION_MANUAL.search(req_text):
        automation = "Manual/Process"
    elif AUTOMATION_CODE.search(req_text):
        automation = "Code/Static Analysis"
    elif AUTOMATION_INFRA.search(req_text):
        automation = "Cloud/Infra Config"
    else:
        automation = "Manual/Process"
    saq = []
    if not sp_only and c["id"] in SAQ_A_IDS:
        saq.append("SAQ-A")
    if not sp_only and (c["requirement_number"] in SAQ_A_EP_REQS or c["id"] in SAQ_A_IDS):
        saq.append("SAQ-A-EP")
    if not c["id"].startswith("A3"):  # DESV is reported in its own supplemental report, not in an SAQ
        saq.append("SAQ-D")

    return {
        "id": c["id"],
        "parent_id": c["id"].rsplit(".", 1)[0] if "." in c["id"] else None,
        "requirement_number": c["requirement_number"],
        "requirement_title": c["requirement_title"],
        "section_title": c["section_title"],
        "defined_approach_requirement": c["defined_approach_requirement"],
        "customized_approach_objective": c["customized_approach_objective"],
        "is_customized_approach_allowed": c["is_customized_approach_allowed"],
        "effective_date_status": c["effective_date_status"],
        "applicability_notes": c["applicability_notes"],
        "testing_procedures": c["testing_procedures"],
        "evidence_types": evidence,
        # No stated interval: technical controls are always-on, process controls are left Unspecified.
        "frequency": next((name for name, p in FREQUENCY if p.search(req_text)),
                          "Unspecified" if automation == "Manual/Process" else "Continuous"),
        "applicable_components": labels(COMPONENTS, scope_text) or ["CDE"],
        "data_elements_in_scope": labels(DATA_ELEMENTS, scope_text) or ["General CDE"],
        "automation_potential": automation,
        "related_requirements": related([c["defined_approach_requirement"], c["applicability_notes"], c["guidance"]],
                                        known_ids, c["id"]),
        "guidance": c["guidance"],
        "keywords": keywords(c, req_text, procs_text),
        "saq_applicability": saq,
    }, sp_only


def read_workbook(xlsx: Path):
    """IDs, section titles and requirement titles from the 'Prioritized Approach Milestones' sheet."""
    import warnings

    import openpyxl

    # The workbook uses an Excel data-validation extension openpyxl cannot read; it is irrelevant here.
    warnings.filterwarnings("ignore", message="Data Validation extension", module="openpyxl")
    wb = openpyxl.load_workbook(xlsx, read_only=True, data_only=True)
    ids, sections, titles, typos = {}, {}, {}, []
    for (cell,) in wb["Prioritized Approach Milestones"].iter_rows(values_only=True, max_col=1):
        s = " ".join(str(cell or "").split())
        if m := re.match(r"^Requirement (\d{1,2}): (.+)$", s):
            titles[int(m.group(1))] = m.group(2)
        elif m := re.match(r"^((?:A\d|\d{1,2})(?:[. ]\d{1,2}){2}(?:\.\d{1,2})*)\s", s):  # "11.2 2": a typo
            rid = m.group(1).replace(" ", ".")
            if rid != m.group(1):
                typos.append(f"'{m.group(1)}' read as {rid}")
            # The workbook appends the notes to the text; "refer to Applicability Notes" is part of the text.
            ids[rid] = re.split(r"(?<!refer to )Applicability Notes", s[m.end():])[0]
        elif m := re.match(r"^((?:A\d|\d{1,2})\.\d{1,2}) (.+)$", s):
            sections[m.group(1)] = m.group(2)
    return ids, sections, titles, typos


def norm(s):
    return " ".join((s or "").replace("’", "'").split()).rstrip(".").lower()


def similarity(a, b):
    a, b = (re.sub(r"[^a-z0-9]+", " ", norm(s)).split() for s in (a, b))
    return difflib.SequenceMatcher(None, a, b).ratio()


def main(extracted: Path, out: Path, report: Path, xlsx: Path | None = None) -> None:
    if not extracted.is_file():
        sys.exit(f"Missing {extracted}. Run the extract step first.")
    src = json.loads(extracted.read_text())
    controls = src["controls"]
    known = {c["id"] for c in controls} | {c["section_id"] for c in controls if c["section_id"]}
    records, sp_only = [], set()
    for c in controls:
        rec, is_sp = enrich(c, known)
        records.append(rec)
        if is_sp:
            sp_only.add(c["id"])
    v = src.get("verification")
    verified = bool(v) and v["fields_verbatim"] == v["fields_checked"] and not v["skipped_text"] and not v["ids_missing"]
    if verified:
        out.write_text(json.dumps(records, indent=2, ensure_ascii=False))

    # Cross-check against the workbook
    xcheck = []
    if xlsx and xlsx.is_file():
        x_texts, x_sections, x_titles, typos = read_workbook(xlsx)
        # the workbook has no Appendix A3 (DESV); those controls are checked against the PDF only (verify)
        x_ids, pdf_ids = set(x_texts), {c["id"] for c in controls if not c["id"].startswith("A3")}
        desv = sum(c["id"].startswith("A3") for c in controls)
        low = sorted((similarity(c["defined_approach_requirement"], x_texts[c["id"]]), c["id"])
                      for c in controls if c["id"] in x_texts)
        low = [f"{i} ({r:.0%})" for r, i in low if r < 0.9]
        pdf_sections = {c["section_id"]: c["section_title"] for c in controls}
        pdf_titles = {c["requirement_number"]: c["requirement_title"] for c in controls}
        sec_diff = [f"{k}: PDF '{pdf_sections.get(k)}' vs workbook '{v}'" for k, v in sorted(x_sections.items())
                    if norm(pdf_sections.get(k)) != norm(v)]
        title_diff = [f"Requirement {k}: PDF '{pdf_titles.get(k)}' vs workbook '{v}'" for k, v in sorted(x_titles.items())
                      if norm(pdf_titles.get(k)) != norm(v)]
        xcheck = [
            f"- Control IDs: PDF {len(pdf_ids)}, workbook {len(x_ids)}, matched {len(pdf_ids & x_ids)}",
            f"- Not compared: the {desv} Appendix A3 (DESV) controls, which the workbook does not cover",
            f"- In PDF only: {', '.join(sorted(pdf_ids - x_ids, key=idkey)) or 'none'}",
            f"- In workbook only: {', '.join(sorted(x_ids - pdf_ids, key=idkey)) or 'none'}",
            f"- Workbook ID typos normalized: {'; '.join(typos) or 'none'}",
            (f"- Requirement text agrees with the workbook (word similarity >= 90%): "
             f"{len(pdf_ids & x_ids) - len(low)} of {len(pdf_ids & x_ids)}. Below 90%: {', '.join(low) or 'none'}"),
            f"- Section titles compared: {len(x_sections)}, mismatches: {len(sec_diff)}",
            *[f"  - {d}" for d in sec_diff],
            f"- Requirement titles compared: {len(x_titles)}, mismatches: {len(title_diff)}",
            *[f"  - {d}" for d in title_diff],
        ]
    else:
        xcheck = [f"- Skipped: {xlsx.name + ' not found' if xlsx else 'no Prioritized Approach workbook given'}."]

    write_report(src, records, sp_only, xcheck, report)
    print(f"Wrote report -> {report}")
    if not verified:  # fail closed: text that does not match the PDF must not reach the server
        sys.exit("The extracted text does not match the PDF, so no dataset was written"
                 + (f" and the existing {out} is unchanged" if out.is_file() else "")
                 + f". The differences are under Source fidelity and Parsing warnings in {report}.\n"
                 "Check that the PDF is PCI DSS v4.0.1 from the PCI SSC Document Library. If it is, please open an "
                 "issue with the control IDs listed there (no text from the standard): "
                 "https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/issues")
    print(f"Wrote {len(records)} controls -> {out}")


def idkey(i):
    return [p.zfill(3) for p in i.split(".")]  # numeric order, with A1.x after 12.x


def fidelity(v):
    if not v:
        return ["- Not checked: the extracted file predates the PDF verification. Run the extract step again."]
    return [
        (f"- Text fields found word for word in their PDF column: {v['fields_verbatim']} of {v['fields_checked']} "
         "(requirement, customized approach objective, applicability notes, testing procedures, guidance)."),
        (f"- Requirement and testing-procedure IDs printed in the PDF: {v['ids_printed']}, not extracted: "
         f"{', '.join(v['ids_missing']) or 'none'}."),
        (f"- Places where PDF table text is in no field (dropped): {v['skipped_text']}. "
         f"Words matched: {v['words_matched']}."),
        "- Any field, ID or dropped text that fails is listed under Parsing warnings.",
    ]


def write_report(src, records, sp_only, xcheck, report: Path):
    by_req = {n: [r for r in records if r["id"].split(".")[0] == n] for n in PRINCIPALS}
    rows = [f"| {n} | {rs[0]['requirement_title'] if rs else '-'} | {len(rs)} | "
            f"{sum(r['effective_date_status'] == 'post_march_2025' for r in rs)} | "
            f"{sum(not r['is_customized_approach_allowed'] for r in rs)} | {sum(r['id'] in sp_only for r in rs)} |"
            for n, rs in by_req.items()]
    post = [r["id"] for r in records if r["effective_date_status"] == "post_march_2025"]
    superseded = [f"{r['id']} (by {m.group(1)})" for r in records
                  if (m := re.search(r"superseded by Requirement (\d+(?:\.\d+)+)", r["applicability_notes"] or ""))]

    def dist(field):
        cnt = Counter(v for r in records for v in (r[field] if isinstance(r[field], list) else [r[field]]))
        return ", ".join(f"{k} {v}" for k, v in cnt.most_common())

    report.write_text("\n".join([
        "# PCI DSS v4.0.1 extraction report",
        "",
        f"Generated {date.today().isoformat()} from `{src['source']}` (PDF pages {src['pages'][0]}-{src['pages'][1]}).",
        "Local file: it quotes requirement and section titles from the standard, so it stays gitignored.",
        "",
        "## Controls per requirement",
        "",
        "| Req | Title | Controls | post_march_2025 | Customized approach not allowed | Service-provider only |",
        "|---:|---|---:|---:|---:|---:|",
        *rows,
        (f"| **Total** | | **{len(records)}** | **{len(post)}** | "
         f"**{sum(not r['is_customized_approach_allowed'] for r in records)}** | **{len(sp_only)}** |"),
        "",
        ("Appendix A1-A3 controls have `requirement_number` null. A3 (Designated Entities Supplemental Validation) "
         "applies only to entities that a payment brand or acquirer designates, and maps to no SAQ."),
        "",
        "## Cross-check against the Prioritized Approach workbook",
        "",
        *xcheck,
        "",
        "## Effective dates",
        "",
        f"{len(post)} controls were future-dated until 31 March 2025 (`post_march_2025`) and are mandatory now:",
        "",
        ", ".join(post),
        "",
        f"Superseded after 31 March 2025 (still `immediate` in the schema): {', '.join(superseded) or 'none'}",
        "",
        "## Enrichment distribution (rule-based, approximate)",
        "",
        f"- frequency: {dist('frequency')}",
        f"- automation_potential: {dist('automation_potential')}",
        f"- evidence_types: {dist('evidence_types')}",
        f"- applicable_components: {dist('applicable_components')}",
        f"- data_elements_in_scope: {dist('data_elements_in_scope')}",
        f"- saq_applicability: {dist('saq_applicability')}",
        "",
        ("SAQ applicability is approximate: SAQ-D is set for every control, SAQ-A from the SAQ A requirement list, "
         "and SAQ-A-EP by requirement family. Verify against the SAQ documents."),
        "",
        "## Source fidelity",
        "",
        *fidelity(src.get("verification")),
        "",
        "## Parsing warnings",
        "",
        *([f"- {w}" for w in src["warnings"]] or ["- none"]),
        "",
    ]))


if __name__ == "__main__":
    main()
