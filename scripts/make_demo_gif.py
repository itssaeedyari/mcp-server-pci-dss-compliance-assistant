#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Render docs/demo.gif, the quick tour at the top of the README (build, connect, ask, audit).

Usage, from the repository root:  uv run python scripts/make_demo_gif.py [out.gif] [frames_dir]
Needs the locally built dataset and embeddings, Pillow (dev extra) and the DejaVu Sans Mono font.
Rerun it whenever scanner output, tool counts or setup commands shown in the tour change.

Tool results in scenes 3-4 come from real calls to the server at render time. Only IDs, severities, counts and
our own finding text are shown: no text from the PCI DSS standard. Pass frames_dir to also save the last frame
of each scene as PNG for a visual check.
"""

import json
import re
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFont

from pci_dss_mcp import server
from pci_dss_mcp.data_loader import PREFIX, get_dataset

sys.path.insert(0, "tests")
from test_repo_scanner import FILES  # synthetic sample project used by the tests

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/demo.gif")
FRAMES_DIR = Path(sys.argv[2]) if len(sys.argv) > 2 else None

W, H, PAD, TOP, LH, SIZE, BORDER = 960, 560, 22, 96, 22, 15, 2
FONT_DIR = "/usr/share/fonts/truetype/dejavu/"
if not Path(FONT_DIR + "DejaVuSansMono.ttf").is_file():
    sys.exit(f"DejaVu Sans Mono not found in {FONT_DIR}. Install it (e.g. fonts-dejavu) or edit FONT_DIR.")
FONT = ImageFont.truetype(FONT_DIR + "DejaVuSansMono.ttf", SIZE)
BOLD = ImageFont.truetype(FONT_DIR + "DejaVuSansMono-Bold.ttf", SIZE)
BIG = ImageFont.truetype(FONT_DIR + "DejaVuSansMono-Bold.ttf", 22)
CW = FONT.getlength("M")
COLS = int((W - 2 * PAD) / CW)
ROWS = (H - TOP - 12) // LH

C = {"bg": "#0d1117", "bar": "#161b22", "line": "#30363d", "border": "#484f58", "fg": "#c9d1d9", "dim": "#8b949e", "white": "#f0f6fc",
     "green": "#3fb950", "yellow": "#d29922", "orange": "#f0883e", "red": "#f85149", "blue": "#58a6ff",
     "purple": "#bc8cff", "cyan": "#39c5cf"}
SEV = {"critical": "red", "high": "orange", "medium": "yellow", "low": "dim"}

frames: list[Image.Image] = []
durations: list[int] = []
keyframes: list[int] = []
state = {"step": "", "title": "", "lines": [], "cursor": False}


def render() -> Image.Image:
    im = Image.new("RGB", (W, H), C["bg"])
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 36], fill=C["bar"])
    for i, col in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        d.ellipse([16 + i * 20, 12, 28 + i * 20, 24], fill=col)
    title = "pci-dss-mcp · quick tour"
    d.text(((W - FONT.getlength(title)) / 2, 9), title, font=FONT, fill=C["dim"])
    if state["step"]:
        pill_w = BOLD.getlength(state["step"]) + 20
        d.rounded_rectangle([PAD, 50, PAD + pill_w, 78], radius=8, fill=C["blue"])
        d.text((PAD + 10, 54), state["step"], font=BOLD, fill=C["bg"])
        d.text((PAD + pill_w + 14, 54), state["title"], font=BOLD, fill=C["white"])
        d.line([PAD, 86, W - PAD, 86], fill=C["line"])
    for row, segments in enumerate(state["lines"][-ROWS:]):
        x, y = PAD, TOP + row * LH
        for text, color, bold in segments:
            d.text((x, y), text, font=BOLD if bold else FONT, fill=C[color])
            x += len(text) * CW
        if state["cursor"] and row == len(state["lines"][-ROWS:]) - 1:
            d.rectangle([x + 1, y + 2, x + CW - 1, y + LH - 4], fill=C["fg"])
    # Frame around the content area so the dark image has an edge on dark pages: top edge under the title bar.
    for box in ([0, 36, W - 1, 36 + BORDER - 1], [0, 36, BORDER - 1, H - 1], [W - BORDER, 36, W - 1, H - 1],
                [0, H - BORDER, W - 1, H - 1]):
        d.rectangle(box, fill=C["border"])
    return im


def frame(ms: int, key: bool = False) -> None:
    frames.append(render())
    durations.append(ms)
    if key:
        keyframes.append(len(frames) - 1)


def seg(text: str, color: str = "fg", bold: bool = False) -> tuple:
    return (text, color, bold)


def out(*segments, ms: int = 110) -> None:
    line = [s if isinstance(s, tuple) else seg(s) for s in segments]
    assert sum(len(s[0]) for s in line) <= COLS, f"line too long: {''.join(s[0] for s in line)}"
    state["lines"].append(line)
    frame(ms)


def typed(prefix: list[tuple], text: str, color: str = "white", step: int = 3, after: int = 350) -> None:
    assert sum(len(s[0]) for s in prefix) + len(text) <= COLS, f"line too long: {text}"
    state["lines"].append(list(prefix))
    state["cursor"] = True
    for i in range(step, len(text) + step, step):
        state["lines"][-1] = [*prefix, seg(text[:i], color)]
        frame(40)
    state["cursor"] = False
    frame(after)


def cmd(text: str) -> None:
    typed([seg("$ ", "green", True)], text)


def you(text: str) -> None:
    typed([seg("You  ", "purple", True)], text, step=4, after=450)


def tool(name: str, args: str = "", note: str = "") -> None:
    out(seg("  ● ", "blue"), seg(name, "blue", True), seg(args, "dim"), seg(note, "dim"), ms=260)


def scene(step: str, title: str) -> None:
    state.update(step=step, title=title, lines=[], cursor=False)
    frame(500)


def hold(ms: int = 2000) -> None:
    frame(ms, key=True)


def clean(text: str) -> str:
    return re.sub(r"</?scanned_artifact>", "", text).strip()


def asvs_cell(f: dict) -> str:
    ids = f.get("asvs_requirement_ids") or ["-"]
    return ids[0] + (f"+{len(ids) - 1}" if len(ids) > 1 else "")


PCI_W, ASVS_W = 21, 22  # column widths for 'PCI-DSS-4.0.1:8.6.2' and 'ASVS-5.0.0:V13.3.1+1'


def finding_row(f: dict) -> None:
    width = COLS - 6 - 9 - PCI_W - ASVS_W
    desc = f["issue_description"]
    desc = desc if len(desc) <= width else desc[: width - 1] + "…"
    out(seg("      " + f["severity"].ljust(9), SEV[f["severity"]], True),
        seg(f["pci_requirement_id"].ljust(PCI_W), "cyan", True), seg(asvs_cell(f).ljust(ASVS_W), "purple", True),
        seg(desc), ms=130)


# ------------------------------------------------------------------ live data (real tool calls)
QUESTION = "How do I protect cardholder data from tampered JavaScript on our checkout page?"
matches = json.loads(server.search_pci_controls(QUESTION))["matches"]
assert {m["id"] for m in matches[:2]} == {PREFIX + "6.4.3", PREFIX + "11.6.1"}, matches
MODE = get_dataset().engine.status.split()[0]  # 'hybrid' or 'lexical'
detail = server.get_requirement_details("6.4.3")
guide = server.get_testing_and_evidence_guide("6.4.3")
quarterly = server.list_periodic_tasks("Quarterly")
saq = [ln.split("**")[1] for ln in server.generate_saq_checklist("SAQ-A", 6).splitlines() if ln.startswith("- [ ]")]
DOCKERFILE = 'FROM python:3.12\nUSER root\nEXPOSE 22 5432\nCMD ["python", "app.py"]'
CODE = '''import hashlib, logging
DB_PASSWORD = "Sup3rS3cret!"
def charge(card_number, cvv, user_id):
    logging.info("charging card %s cvv=%s", card_number, cvv)
    test_card = "4539148803436467"
    token = hashlib.md5(card_number.encode()).hexdigest()
    cur.execute(f"SELECT * FROM orders WHERE user_id = {user_id}")'''
# detail=True: the tour shows severity, finding text and masked evidence; by default a scan returns line and IDs only
docker = json.loads(server.audit_infrastructure_config(DOCKERFILE, "dockerfile", detail=True))
code = json.loads(server.scan_code_snippet_for_pci(CODE, "python", detail=True))
assert "4539148803436467" not in str(code) and "Sup3rS3cret!" not in str(code)
with tempfile.TemporaryDirectory() as tmp:
    shop = Path(tmp) / "my-shop"
    for rel, text in FILES.items():
        (shop / rel).parent.mkdir(parents=True, exist_ok=True)
        (shop / rel).write_text(text)
    repo = json.loads(server.audit_directory(str(shop), detail=True))

# ------------------------------------------------------------------ scenes
N = len(get_dataset().records)
DATA = "~/.local/share/pci-dss-mcp"
scene("1/4", "Build your local dataset")
out(seg("# You need uv and your own PCI-DSS-v4_0_1.pdf (free from the PCI SSC Document Library).", "dim"), ms=300)
out(seg("# It is parsed on your machine, never uploaded, and never part of the package.", "dim"), ms=900)
cmd('uvx --from "mcp-server-pci-dss-compliance-assistant[build]" \\')
typed([seg("    ")], "pci-dss-mcp-build ~/Downloads/PCI-DSS-v4_0_1.pdf")
out(seg("1/4 ", "blue", True), "Extracting controls from ~/Downloads/PCI-DSS-v4_0_1.pdf", ms=300)
out("Extracted ", seg(f"{N} controls", "white", True), " from pages 42-372", ms=450)
out(seg("2/4 ", "blue", True), "Enriching", ms=200)
out(f"Wrote {N} controls -> {DATA}/pci_dss_v4_0_1.json", ms=350)
out(seg("3/4 ", "blue", True), "Validating", ms=200)
out(seg("[PASS] ", "green", True), f"pci_dss_v4_0_1.json: {N} records, 0 error(s)", ms=350)
out(seg("4/4 ", "blue", True), "Building embeddings for semantic search", ms=300)
out(f"Embedded {N} controls with sentence-transformers/all-MiniLM-L6-v2 (384 dims)", ms=350)
out("")
out(seg("Dataset ready: ", "green", True), f"{DATA}/pci_dss_v4_0_1.json")
hold(2400)

scene("2/4", "Connect your MCP client")
out(seg("# Claude Code:", "dim"), ms=300)
cmd("claude mcp add pci-dss -- uvx mcp-server-pci-dss-compliance-assistant")
out("")
out(seg("# Claude Desktop, Cursor, VS Code: add it to the MCP config (ready-made files in examples/)", "dim"), ms=500)
for line in ('{', '  "mcpServers": {', '    "pci-dss": {', '      "command": "uvx",',
             '      "args": ["mcp-server-pci-dss-compliance-assistant"]', '    }', '  }', '}'):
    out(seg(line, "cyan"), ms=70)
out("")
out(seg(f"pci-dss-mcp: loaded {N} controls; search: {MODE} (BM25 + all-MiniLM-L6-v2)", "dim"), ms=300)
out(seg("✓ ", "green", True), seg("11 tools · 2 resources · 2 prompts", "white", True), "  over stdio, read-only, offline",
    ms=1100)
hold(2600)

scene("3/4", "Ask your assistant in plain language")
you(QUESTION)
tool("search_pci_controls", "", f"   {MODE} search: id, title, score")
for m in matches[:2]:
    out(seg("      " + m["id"].ljust(23), "cyan", True), seg(f"score {m['score']:.3f}", "dim"), ms=140)
tool("get_requirement_details", f'("{PREFIX}6.4.3")')
out(seg(f"      {len(detail['testing_procedures'])} testing procedures · {len(guide['derived']['evidence_types'])} evidence types · "
        f"estimated frequency {detail['derived']['frequency']} · guidance", "fg"), ms=200)
out(seg("      (requirement text comes from your local copy of the standard)", "dim"), ms=1500)
out("")
you("Which PCI DSS tasks must we run every quarter?")
tool("list_periodic_tasks", '("Quarterly")')
tasks = [t["id"] for t in quarterly["tasks"]]
for i in range(0, len(tasks), 4):  # four canonical IDs fill a line
    out(seg("      " + " · ".join(tasks[i:i + 4]), "cyan", True), ms=200)
frame(1100)
out("")
you("Generate an SAQ-A checklist for Requirement 6")
tool("generate_saq_checklist", '("SAQ-A", 6)')
out(seg("      " + "    ".join(f"[ ] {i}" for i in saq), "cyan", True))
hold(2600)

scene("4/4", "Ask it to audit code, config and whole projects")
you("Audit this Dockerfile and app.py for PCI DSS issues")
out(seg("      " + "severity".ljust(9) + "PCI DSS".ljust(PCI_W) + "ASVS".ljust(ASVS_W) + "finding", "dim"), ms=200)
tool("audit_infrastructure_config", "  dockerfile, detail=true")
for f in docker["findings"]:
    finding_row(f)
tool("scan_code_snippet_for_pci", "  python, detail=true")
for f in code["findings"]:
    finding_row(f)
masked = [clean(f["evidence"]) for f in code["findings"]
          if f["issue_description"].startswith("Unmasked PAN") or f["pci_requirement_id"] == PREFIX + "8.6.2"]
out(seg("      masked in every result: ", "dim"), seg(" · ".join(masked), "fg"), ms=200)
frame(1900)
out("")
you("Check ./my-shop for PCI DSS gaps")
tool("audit_directory", '("./my-shop", detail=true)')
sev = repo["summary"]["by_severity"]
out(seg(f"      {repo['files']['scanned']} files scanned · {repo['summary']['total']} findings:  ", "fg"),
    seg(f"{sev['critical']} critical", "red", True), "  ", seg(f"{sev['high']} high", "orange", True), "  ",
    seg(f"{sev['medium']} medium", "yellow", True), "  ", seg(f"{sev['low']} low", "dim", True), ms=200)
out(seg(f"      grouped by {len(repo['summary']['by_requirement'])} PCI DSS and "
        f"{len(repo['summary']['by_asvs_requirement'])} OWASP ASVS requirements, with files and lines", "dim"))
hold(3200)

# end card
state.update(step="", title="", lines=[], cursor=False)
card = render()
d = ImageDraw.Draw(card)
rows = [("mcp-server-pci-dss-compliance-assistant", BIG, "white"),
        ("", FONT, "fg"),
        ("Read-only · offline · card numbers and secrets masked in every result", FONT, "fg"),
        ("Your copy of the standard stays on your machine", FONT, "fg"),
        ("Pairs with the OWASP ASVS security assistant: one review, both IDs", FONT, "fg"),
        ("", FONT, "fg"),
        ("Independent community tool. Not affiliated with PCI SSC.", FONT, "dim"),
        ("A readiness aid, not a PCI DSS assessment.", FONT, "dim"),
        ("", FONT, "fg"),
        ("github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant", BOLD, "blue")]
y = 150
for text, font, color in rows:
    d.text(((W - font.getlength(text)) / 2, y), text, font=font, fill=C[color])
    y += 40 if font is BIG else 30
frames.append(card)
durations.append(4500)
keyframes.append(len(frames) - 1)

# ------------------------------------------------------------------ encode with one shared palette
sample = Image.new("RGB", (W, H * len(keyframes)))
for i, k in enumerate(keyframes):
    sample.paste(frames[k], (0, i * H))
# MAXCOVERAGE keeps accent colors that cover few pixels (the purple "You", yellow warnings); median cut drops them.
palette = sample.quantize(colors=255, method=Image.Quantize.MAXCOVERAGE, dither=Image.Dither.NONE)
encoded = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
worst = max(max(ch.getextrema()[1] for ch in ImageChops.difference(encoded[k].convert("RGB"), frames[k]).split())
            for k in keyframes)
print(f"worst palette error on key frames: {worst}/255 per channel")
OUT.parent.mkdir(parents=True, exist_ok=True)
encoded[0].save(OUT, save_all=True, append_images=encoded[1:], duration=durations, loop=0, disposal=1)
if FRAMES_DIR:
    FRAMES_DIR.mkdir(parents=True, exist_ok=True)
    for i, k in enumerate(keyframes, 1):
        frames[k].save(FRAMES_DIR / f"scene{i}.png")
print(f"{OUT}: {len(frames)} frames, {sum(durations) / 1000:.1f}s, {OUT.stat().st_size / 1024:.0f} KB, "
      f"{COLS} cols x {ROWS} rows")
