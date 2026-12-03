# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Step 1/4: parse the Requirements 1-12 and Appendix A1-A3 tables from your local copy of PCI DSS v4.0.1.

Reads the PDF and writes the extracted controls as JSON (pci_dss_v4_0_1.extracted.json). Next: enrich.

The tables have three columns (requirement | testing procedures | guidance). Words are assigned
to a column by x-position (the column rules drawn on each page), and a new control starts at each bold requirement ID in the left column.
The result is then checked against the PDF with a second library (verify) and the outcome goes in the report.
"""

import itertools
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pdfplumber
import pymupdf

# Landscape 792x612pt pages; footer text starts at y~545. Column edges are read from each page's rules
# (x~292 and ~508 in Requirements 1-12, 279/495 in A1, 285/507 in A2); these are the fallback.
COL_M_X, COL_R_X, BODY_BOTTOM = 290, 506, 540
# Any depth: 9.5.1.2.1 has five levels, and a four-level cap once dropped it without a warning.
REQ_ID = re.compile(r"^(?:A\d|\d{1,2})(?:\.\d{1,2}){2,}$")
PROC_ID = re.compile(r"^(?:A\d|\d{1,2})(?:\.\d{1,2}){2,}(?:\.[a-z])?\.?$")  # 9.4.1 is printed "9.4.1."
SECTION_ID = re.compile(r"^(?:A\d|\d{1,2})\.\d{1,2}$")
PRINCIPALS = [*map(str, range(1, 13)), "A1", "A2", "A3"]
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
TOKEN = re.compile(r"[a-z0-9]+")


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


def column_edges(page):
    """x of the two inner column borders of a PyMuPDF page's table, from its vertical rules."""
    xs = Counter()
    for drawing in page.get_drawings():
        for kind, a, *rest in drawing["items"]:
            if kind == "l" and abs(a.x - rest[0].x) < 1 and abs(a.y - rest[0].y) > 20:
                xs[round(a.x)] += 1
            elif kind == "re" and a.height > 20 and a.width < 2:
                xs[round(a.x0)] += 1
    return (max((x for x in xs if 150 < x < 400), key=xs.get, default=COL_M_X),
            max((x for x in xs if 400 <= x < 650), key=xs.get, default=COL_R_X))


def page_lines(page, pno, edges):
    """Body lines of one requirements-table page, or None if the page has no requirements table."""
    words = page.extract_words(extra_attrs=["fontname", "size"])
    header = [w for w in words if w["text"] == "Guidance" and w["size"] >= 9.9 and "Bold" in w["fontname"]]
    if not header:
        return None
    top_min = header[0]["bottom"]
    spaces = [(c["top"], c["x0"]) for c in page.chars if c["text"].isspace() and top_min < c["top"] < BODY_BOTTOM]
    lines = []
    m, r = edges
    for col, lo, hi in (("L", 0, m), ("M", m, r), ("R", r, 9999)):
        body = [w for w in words if top_min < w["top"] < BODY_BOTTOM and lo <= w["x0"] < hi]
        for ws in cluster(body):
            raw = join_words(ws)
            text = CONTINUED.sub("", raw).strip()
            head, _, rest = text.partition(" ")  # IDs are sometimes only partly bold ("1." + "1.1")
            end = ws[-1]
            lines.append({
                "page": pno, "col": col, "top": ws[0]["top"], "x0": ws[0]["x0"],
                "bold": "Bold" in ws[0]["fontname"], "size": round(ws[0]["size"], 1),
                "first": head, "text": text, "rest": rest, "continued": raw != text and not rest,
                # The PDF has no space after the line's last word, so the next line continues it:
                # "third-" + "party", "data—" + "for example", a URL split mid-word.
                "glue": raw == text and not any(abs(t - end["top"]) < 3 and abs(x - end["x1"]) < 1.5
                                                for t, x in spaces),
            })
    return sorted(lines, key=lambda ln: (ln["top"], "LMR".index(ln["col"])))


def to_text(lines):
    """Join lines into text. Paragraphs, bullets, "–" sub-bullets and the OR/AND between bullets start a new line;
    wrapped lines are joined as in the PDF."""
    out, prev = "", None
    for ln in lines:
        t = ln["text"].strip()
        if not t:
            continue
        new_para = prev is None or t.startswith(("•", "– ")) or t in ("OR", "AND") \
            or ln.get("heading") or prev.get("heading") or (
            ln["top"] - prev["top"] > PARAGRAPH_GAP if ln["page"] == prev["page"]
            # shortcut: over a page break the gap is unknown, so a sentence end followed by a capital starts a
            # paragraph. Right for all 24 page-break joins in v4.0.1; recheck them for a new version of the standard.
            else out.endswith((".", ".”")) and t[:1].isupper())
        if prev is None:
            out = t
        elif new_para:
            out += "\n" + t
        elif prev["glue"]:
            out += t
        else:
            out += " " + t
        prev = ln
    return re.sub(r"[ \t]+", " ", out).strip() or None


def toc_page_range(doc):
    """First page of Requirement 1, last page before Appendix B (1-based), and the A1-A3 titles, from the outline."""
    toc = [(" ".join(t.split()), p) for _, t, p in doc.get_toc()]
    start = next(p for t, p in toc if t.startswith("Build and Maintain a Secure Network"))
    end = next(p for t, p in toc if t.startswith("Appendix B")) - 1
    titles = {m.group(1): m.group(2) for t, _ in toc if (m := re.match(r"Appendix (A[1-3]): (.+)", t))}
    return start, end, titles


def tokens(text):
    return TOKEN.findall((text or "").lower())


def verify(pdf: Path, records, start, end):
    """Check the records against the PDF with PyMuPDF, independently of the pdfplumber parse above.

    IDs: every requirement and testing-procedure ID printed in bold in the tables must be in the records.
    Text: every field must be one unbroken run of words in its PDF column, in document order. A field that is not
    was invented, reordered, or mixed with another column or control. Body text in no field was dropped.
    Returns (summary, warnings)."""
    printed, cols, split = set(), {"L": [], "M": [], "R": []}, {}
    with pymupdf.open(pdf) as doc:
        for page in doc.pages(start - 1, end):
            m, r = column_edges(page)
            lines = [ln for b in page.get_text("dict")["blocks"] for ln in b.get("lines", [])]
            # right ends of the lines that have no space after their last word
            tight = [(ln["bbox"][2], ln["bbox"][1]) for ln in lines if not ln["spans"][-1]["text"].endswith(" ")]
            head = [ln["bbox"][3] for ln in lines if ln["spans"][0]["text"].strip() == "Guidance"
                    and "Bold" in ln["spans"][0]["font"] and ln["spans"][0]["size"] >= 9.9]
            if not head:
                continue
            for ln in lines:
                x0, y0 = ln["bbox"][:2]
                # an ID can be split over several bold spans ("1." + "1.1"); join the leading bold ones
                lead = "".join(s["text"] for s in itertools.takewhile(lambda s: "Bold" in s["font"], ln["spans"]))
                first = (lead.split() or [""])[0].rstrip(".")
                if head[0] < y0 < BODY_BOTTOM and (x0 < 85 or m <= x0 < r) \
                        and re.match(r"^(A\d|\d{1,2})(\.\d{1,2}){2,}(\.[a-z])?$", first):
                    printed.add(first)
            items = defaultdict(list)
            for x0, y0, x1, _, text, *_ in page.get_text("words"):
                if head[0] < y0 < BODY_BOTTOM:
                    items["L" if x0 < m else "M" if x0 < r else "R"].append(
                        {"top": y0, "x0": x0, "x1": x1, "text": text})
            for col, ws in items.items():
                for row in cluster(ws):
                    ts = [(t, page.number + 1) for t in tokens(CONTINUED.sub("", join_words(row)))]
                    if split.get(col) and ts and TOKEN.match(row[0]["text"][:1].lower()):
                        ts[0] = (cols[col].pop()[0] + ts[0][0], ts[0][1])  # a word split over two lines (a long URL)
                    cols[col] += ts
                    last = row[-1]
                    split[col] = bool(TOKEN.match(last["text"][-1:].lower())) and any(
                        abs(x - last["x1"]) < 1.5 and abs(y - last["top"]) < 3 for x, y in tight)

    where = {col: defaultdict(list) for col in cols}
    for col, ts in cols.items():
        for i, (t, _) in enumerate(ts):
            where[col][t].append(i)

    # Fields are matched in document order, each after the previous one in its column, so text copied from
    # another control fails. PDF words skipped between matches must be table structure, or text was dropped.
    structure = set(tokens(" ".join([*LABEL_ROW, CAO_LABEL, NOTES_LABEL,
                                     "This requirement is not eligible for the customized approach"])))
    cursor, bad, fields, words = dict.fromkeys(cols, 0), [], 0, 0

    def dropped(ts, allowed):  # skipped words that are not table structure or parts of an ID ("a1", "1", "a")
        return [t for t, _ in ts if t not in allowed and not re.fullmatch(r"\d+|[a-z]|a\d", t)]
    for c in records:
        allowed = structure | set(tokens(c["section_title"]))
        for rid, f, text, col in [(c["id"], f, c[f], col) for f, col in (
                ("defined_approach_requirement", "L"), ("customized_approach_objective", "L"),
                ("applicability_notes", "L"), ("guidance", "R"))] + \
                [(p["id"], "procedure", p["procedure"], "M") for p in c["testing_procedures"]]:
            want, ts = tokens(text), cols[col]
            if not want:
                continue
            fields += 1
            at = next((i for i in where[col][want[0]]
                       if i >= cursor[col] and [t for t, _ in ts[i:i + len(want)]] == want), None)
            if at is None:
                bad.append(f"{rid} {f}: not found word for word in the PDF {col} column after the previous field")
                continue
            skipped = dropped(ts[cursor[col]:at], allowed)
            if skipped:
                bad.append(f"{rid} {f}: PDF text before it is in no field (page {ts[at][1]}): "
                           f"{' '.join(skipped)[:80]!r}")
            words += len(want)
            cursor[col] = at + len(want)
    for col, ts in cols.items():  # after the last field
        if skipped := dropped(ts[cursor[col]:], structure):
            bad.append(f"end of the {col} column: PDF text in no field: {' '.join(skipped)[:80]!r}")
    extracted = {c["id"] for c in records} | {p["id"] for c in records for p in c["testing_procedures"]}
    missing = sorted(printed - extracted, key=lambda i: [x.zfill(3) for x in i.split(".")])
    not_found = sum("not found word for word" in b for b in bad)
    summary = {"fields_checked": fields, "fields_verbatim": fields - not_found, "words_matched": words,
               "skipped_text": len(bad) - not_found, "ids_printed": len(printed), "ids_missing": missing}
    return summary, bad + [f"{i}: ID printed in the PDF but not extracted" for i in missing]


def main(pdf: Path, out: Path) -> None:
    if not pdf.is_file():
        sys.exit(f"Missing {pdf}. Download PCI DSS v4.0.1 from the PCI SSC Document Library first.")
    with pymupdf.open(pdf) as doc:
        try:
            start, end, req_titles = toc_page_range(doc)
            right_edition = "v4.0.1" in doc[start - 1].get_text()  # every page of the tables names the version
        except StopIteration:  # the outline has no Requirement 1 or Appendix B: another document
            right_edition = False
        if not right_edition:
            sys.exit(f"{pdf} is not PCI DSS v4.0.1 (Requirements and Testing Procedures). This builder reads only "
                     "that edition: download it from the PCI SSC Document Library.")
        edges = {pno: column_edges(doc[pno - 1]) for pno in range(start, end + 1)}
    warnings, stream = [], []

    with pdfplumber.open(pdf) as doc:
        for pno in range(start, end + 1):
            page = doc.pages[pno - 1]
            lines = page_lines(page, pno, edges[pno])
            if lines is None:  # requirement title / overview pages
                for num, title in REQ_TITLE.findall(page.extract_text() or ""):
                    req_titles.setdefault(num, " ".join(title.split()))
                continue
            stream.extend(lines)

    controls, current, pending, section, sec_lines = [], None, None, None, []

    def drop_pending(keep=()):
        lost = [p for p in pending or [] if p not in keep and p["text"].strip()]
        if lost:
            warnings.append(f"page {lost[0]['page']}: {len(lost)} line(s) with no control ID dropped, "
                            f"from {lost[0]['text'][:60]!r}")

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
            drop_pending()
            current, pending = None, []
            continue
        close_section()

        if t in LABEL_ROW:  # a new control's row begins here; guidance may start on this row
            # its first guidance heading can sit a point above the label ("Purpose" on 6.4.1)
            keep = [p for p in pending or [] if p["page"] == ln["page"] and ln["top"] - p["top"] <= 3]
            drop_pending(keep)
            current, pending = None, keep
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
    drop_pending()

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

        principal = c["id"].split(".")[0]
        records.append({
            "id": c["id"],
            "requirement_number": int(principal) if principal.isdigit() else None,  # None: Appendix A
            "requirement_title": req_titles.get(principal),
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

    missing_titles = [p for p in PRINCIPALS if p not in req_titles]
    if missing_titles:
        warnings.append(f"Requirement titles not found for: {missing_titles}")
    verification, problems = verify(pdf, records, start, end)
    warnings += problems
    out.write_text(json.dumps({"source": pdf.name, "pages": [start, end], "warnings": warnings,
                               "verification": verification, "controls": records}, indent=2, ensure_ascii=False))
    print(f"Extracted {len(records)} controls from pages {start}-{end} -> {out}")
    v = verification
    print(f"Verified against the PDF: {v['fields_verbatim']}/{v['fields_checked']} text fields word for word, "
          f"{v['skipped_text']} place(s) with PDF text in no field, "
          f"{v['ids_printed'] - len(v['ids_missing'])}/{v['ids_printed']} printed IDs extracted")
    print(f"{len(warnings)} parsing warning(s)")
    for w in warnings[:20]:
        print("  -", w)

