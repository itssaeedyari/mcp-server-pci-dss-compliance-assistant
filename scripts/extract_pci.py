#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 1/3: parse the Requirements 1-12 tables from your local copy of PCI DSS v4.0.1.

Reads  data/raw/PCI-DSS-v4_0_1.pdf
Writes data/processed/pci_dss_v4_0_1.extracted.json (local only, gitignored)
Next:  scripts/enrich_pci.py

The tables have three columns (requirement | testing procedures | guidance). Words are assigned
to a column by x-position, and a new control starts at each bold requirement ID in the left column.
"""

import itertools
import json
import re
import sys
from pathlib import Path

import pdfplumber
import pymupdf

ROOT = Path(__file__).resolve().parent.parent
PDF = ROOT / "data/raw/PCI-DSS-v4_0_1.pdf"
OUT = ROOT / "data/processed/pci_dss_v4_0_1.extracted.json"

# Landscape 792x612pt pages: column edges at x~293 and x~509; footer text starts at y~545.
COL_M_X, COL_R_X, BODY_BOTTOM = 290, 506, 540
REQ_ID = re.compile(r"^\d{1,2}(?:\.\d{1,2}){2,3}$")
PROC_ID = re.compile(r"^\d{1,2}(?:\.\d{1,2}){2,3}(?:\.[a-z])?\.?$")  # 9.4.1 is printed "9.4.1."
SECTION_ID = re.compile(r"^\d{1,2}\.\d{1,2}$")
REQ_TITLE = re.compile(r"^Requirement (\d{1,2}): (.+?)\s*\n\s*Sections", re.MULTILINE | re.DOTALL)  # titles may wrap
LABEL_ROW = {"Defined Approach Requirements", "Defined Approach Testing Procedures"}
CAO_LABEL, NOTES_LABEL = "Customized Approach Objective", "Applicability Notes"
VERB_ALIASES = {"Review": "Examine", "Inspect": "Examine"}  # the PDF uses these for document/config checks
VERB_RE = re.compile(r"\b(examine|interview|observe|test|review|inspect)\b", re.IGNORECASE)
NOT_ELIGIBLE = re.compile(r"not eligible for the customized approach", re.IGNORECASE)
# "best practice until 31 March 2025", or 10.7.3's "applies only ... service provider until 31 March 2025, after which"
BEST_PRACTICE = re.compile(r"until\s+31\s+March\s+2025,?\s+after\s+which", re.IGNORECASE)
CONTINUED = re.compile(r"\s*\(continued(?: on next page)?\)", re.IGNORECASE)  # page-break markers
PARAGRAPH_GAP = 13.5  # body line pitch is ~11.5pt; a larger gap starts a new paragraph


def cluster(items, tol=3):
    """Group items (dicts with 'top', 'x0') into rows whose tops are within tol; each row sorted by x."""
    rows = []
    for it in sorted(items, key=lambda i: (i["top"], i["x0"])):
        if rows and it["top"] - rows[-1][0]["top"] <= tol:
            rows[-1].append(it)
        else:
            rows.append([it])
    return [sorted(r, key=lambda i: i["x0"]) for r in rows]


def join_words(words):
    out = words[0]["text"]
    for prev, w in itertools.pairwise(words):
        out += ("" if w["x0"] - prev["x1"] < 1 else " ") + w["text"]
    return out


def page_lines(page, pno):
    """Body lines of one requirements-table page, or None if the page has no requirements table."""
    words = page.extract_words(extra_attrs=["fontname", "size"])
    header = [w for w in words if w["text"] == "Guidance" and w["size"] >= 9.9 and "Bold" in w["fontname"]]
    if not header:
        return None
    top_min = header[0]["bottom"]
    lines = []
    for col, lo, hi in (("L", 0, COL_M_X), ("M", COL_M_X, COL_R_X), ("R", COL_R_X, 9999)):
        body = [w for w in words if top_min < w["top"] < BODY_BOTTOM and lo <= w["x0"] < hi]
        for ws in cluster(body):
            raw = join_words(ws)
            text = CONTINUED.sub("", raw).strip()
            head, _, rest = text.partition(" ")  # IDs are sometimes only partly bold ("1." + "1.1")
            lines.append({
                "page": pno, "col": col, "top": ws[0]["top"], "x0": ws[0]["x0"],
                "bold": "Bold" in ws[0]["fontname"], "size": round(ws[0]["size"], 1),
                "first": head, "text": text, "rest": rest, "continued": raw != text and not rest,
            })
    return sorted(lines, key=lambda ln: (ln["top"], "LMR".index(ln["col"])))


def to_text(lines):
    """Join lines into text: paragraphs and bullets on new lines, wrapped lines joined with spaces."""
    out, prev = "", None
    for ln in lines:
        t = ln["text"].strip()
        if not t:
            continue
        new_para = prev is None or t.startswith("•") or ln.get("heading") or prev.get("heading") or (
            ln["page"] == prev["page"] and ln["top"] - prev["top"] > PARAGRAPH_GAP)
        if prev is None:
            out = t
        elif new_para:
            out += "\n" + t
        elif (out.endswith("-") and t[:1].islower()) or out.endswith("/"):  # "third-" / "TPSP's/" wraps
            out += t
        else:
            out += " " + t
        prev = ln
    return re.sub(r"[ \t]+", " ", out).strip() or None


def toc_page_range(doc):
    """First page of Requirement 1 and last page before Appendix A, from the PDF outline (1-based)."""
    toc = doc.get_toc()
    start = next(p for _, t, p in toc if t.strip().startswith("Build and Maintain a Secure Network"))
    end = next(p for lvl, t, p in toc if lvl == 1 and t.strip().startswith("Appendix A")) - 1
    return start, end


def main():
    if not PDF.is_file():
        sys.exit(f"Missing {PDF.relative_to(ROOT)}. See data/raw/README.md for download instructions.")
    start, end = toc_page_range(pymupdf.open(PDF))
    warnings, req_titles, stream = [], {}, []

    with pdfplumber.open(PDF) as pdf:
        for pno in range(start, end + 1):
            page = pdf.pages[pno - 1]
            lines = page_lines(page, pno)
            if lines is None:  # requirement title / overview pages
                for num, title in REQ_TITLE.findall(page.extract_text() or ""):
                    req_titles.setdefault(int(num), " ".join(title.split()))
                continue
            stream.extend(lines)

    controls, current, pending, section, sec_lines = [], None, None, None, []

    def close_section():
        nonlocal section
        if sec_lines:
            text = " ".join(join_words(r) for r in cluster(sec_lines))
            sid, _, title = text.partition(" ")
            section = {"id": sid, "title": title.strip()}
            sec_lines.clear()

    for ln in stream:
        t = ln["text"].strip()
        # Section header rows span all three columns in bold 9.5pt; may wrap onto a second line.
        is_sec_start = ln["col"] == "L" and ln["bold"] and ln["size"] >= 9.3 and SECTION_ID.match(ln["first"])
        is_sec_cont = (sec_lines and ln["bold"] and ln["size"] >= 9.3 and t not in LABEL_ROW | {CAO_LABEL}
                       and ln["page"] == sec_lines[-1]["page"] and ln["top"] - sec_lines[-1]["top"] <= 14)
        if is_sec_start or is_sec_cont:
            if is_sec_start:
                close_section()
            sec_lines.append({"top": ln["top"], "x0": ln["x0"], "x1": ln["x0"] + 1, "text": t, "page": ln["page"]})
            current, pending = None, []
            continue
        close_section()

        if t in LABEL_ROW:  # a new control's row begins here; guidance may start on this row
            current, pending = None, []
            continue
        is_anchor = ln["col"] == "L" and ln["bold"] and REQ_ID.match(ln["first"]) and ln["x0"] < 85
        if is_anchor and ln["continued"]:  # page-top marker for a control spilling over
            if controls and controls[-1]["id"] != ln["first"]:
                warnings.append(f"page {ln['page']}: '{ln['first']} (continued)' marker follows "
                                f"{controls[-1]['id']}; treated as continuation of {controls[-1]['id']}")
            current = controls[-1]
            current["lines"].extend(pending or [])
            pending = None
            continue
        if is_anchor:
            moved = []
            if current is None and pending is None:
                warnings.append(f"{ln['first']}: no label row before control (page {ln['page']})")
            if current is not None:  # no label row: pull same-row lines back from the previous control
                while current["lines"] and current["lines"][-1]["page"] == ln["page"] \
                        and current["lines"][-1]["top"] >= ln["top"] - 3:
                    moved.insert(0, current["lines"].pop())
            if section is None or not ln["first"].startswith(section["id"] + "."):
                warnings.append(f"{ln['first']}: section mismatch ({section and section['id']}), page {ln['page']}")
            current = {"id": ln["first"], "page": ln["page"], "section": section,
                       "lines": (pending or []) + moved + [dict(ln, text=ln["rest"], anchor=True)]}
            controls.append(current)
            pending = None
            continue
        if ln["col"] == "R" and ln["bold"]:
            ln = dict(ln, heading=True)  # Purpose / Good Practice / Examples / Definitions ...
        if current is not None:
            current["lines"].append(ln)
        elif pending is not None:
            pending.append(ln)
        elif t:
            warnings.append(f"page {ln['page']}: text outside any control ignored: {t[:60]!r}")

    records = []
    for c in controls:
        fields = {"req": [], "cao": [], "notes": []}
        field, procs, guidance = "req", [], []
        for ln in c["lines"]:
            t = ln["text"].strip()
            if ln["col"] == "L":
                if t == CAO_LABEL:
                    field = "cao"
                elif t == NOTES_LABEL:
                    field = "notes"
                else:
                    fields[field].append(ln)
            elif ln["col"] == "M":
                if ln["bold"] and PROC_ID.match(ln["first"]):
                    procs.append({"id": ln["first"].rstrip("."), "lines": [dict(ln, text=ln["rest"])]})
                elif procs:
                    procs[-1]["lines"].append(ln)
                elif t:
                    warnings.append(f"{c['id']}: testing-procedure text before first procedure ID: {t[:50]!r}")
            else:
                guidance.append(ln)

        cao, notes = to_text(fields["cao"]), to_text(fields["notes"])
        not_eligible = bool(cao and NOT_ELIGIBLE.search(cao)) or bool(notes and NOT_ELIGIBLE.search(notes))
        if cao and NOT_ELIGIBLE.search(cao):
            cao = None
        testing = []
        for p in procs:
            text = to_text(p["lines"]) or ""
            # Earliest verb in the text: procedures may open with a condition ("If SAD is received, examine ...").
            m = VERB_RE.search(text)
            verb = VERB_ALIASES.get(m.group(1).capitalize(), m.group(1).capitalize()) if m else None
            if verb is None:
                warnings.append(f"{p['id']}: no Examine/Interview/Observe/Test verb found; defaulted to Examine")
                verb = "Examine"
            testing.append({"id": p["id"], "action_verb": verb, "procedure": text})
            if not p["id"].startswith(c["id"]):
                warnings.append(f"{c['id']}: procedure {p['id']} does not belong to this control")

        num = int(c["id"].split(".")[0])
        records.append({
            "id": c["id"],
            "requirement_number": num,
            "requirement_title": req_titles.get(num),
            "section_id": c["section"]["id"] if c["section"] else None,
            "section_title": c["section"]["title"] if c["section"] else None,
            "defined_approach_requirement": to_text(fields["req"]),
            "customized_approach_objective": cao,
            "is_customized_approach_allowed": cao is not None and not not_eligible,
            "effective_date_status": "post_march_2025" if notes and BEST_PRACTICE.search(notes) else "immediate",
            "applicability_notes": notes,
            "testing_procedures": testing,
            "guidance": to_text(guidance),
            "page": c["page"],
        })

    missing_titles = sorted(set(range(1, 13)) - set(req_titles))
    if missing_titles:
        warnings.append(f"Requirement titles not found for: {missing_titles}")
    OUT.write_text(json.dumps({"source": PDF.name, "pages": [start, end], "warnings": warnings,
                               "controls": records}, indent=2, ensure_ascii=False))
    print(f"Extracted {len(records)} controls from pages {start}-{end} -> {OUT.relative_to(ROOT)}")
    print(f"{len(warnings)} parsing warning(s)")
    for w in warnings[:20]:
        print("  -", w)


if __name__ == "__main__":
    main()
