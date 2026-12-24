#!/usr/bin/env python3
"""Render a static preview of the OmaKeel board to preview.png (1600x900).

The view logic is the real one: Node loads Model.js (the file the board and the
tests use) and runs the fixture through it, so titles, rows, OWASP chips, proof
lines, fix text and the copy prompt are what the board would show. Python then
lays that out as an SVG and rasterizes it with rsvg-convert, falling back to
ImageMagick. PIL is not used; the standard library is enough here.

The fixture is example data only: no real paths, no hostnames, no secrets.

Usage:
    python3 tools/render-preview.py [--out preview.png] [--select ID] [--harness ID]

Needs node, and rsvg-convert or ImageMagick (convert).
"""

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
W, H = 1600, 900

DEFAULT_FIXTURE = os.path.join(HERE, "fixtures", "preview-document.json")
DEFAULT_OUT = os.path.join(ROOT, "preview.png")
DEFAULT_SELECT = "agent-plaintext-secret-1"
DEFAULT_HARNESS = "claude"

# Catppuccin Mocha: the stock theme the preview is drawn in.
PAL = {
    "scrim": "#11111b", "bg": "#1e1e2e", "surface": "#313244", "crust": "#11111b",
    "fg": "#cdd6f4", "accent": "#89b4fa", "urgent": "#f38ba8", "warning": "#f9e2af",
    "muted": "#6c7086", "quiet": "#9399b2",
}
# The board's tones: all clear is the theme's accent, never a green.
TONE = {"ok": "accent", "urgent": "urgent", "warning": "warning", "muted": "muted"}
STATUS = {"urgent": "urgent", "warning": "warning", "quiet": "quiet", "snoozed": "muted", "dismissed": "muted"}

FONT = "'Noto Sans', sans-serif"
# The status shapes, from a font that has all of them, as the board's does.
SHAPES = "'JetBrainsMono Nerd Font', 'DejaVu Sans', sans-serif"
MONO = "'Noto Sans Mono', 'DejaVu Sans Mono', monospace"

# Every key the board draws. Node translates them with the same t() the plugin
# uses: a missing key comes back as the key itself, which the preview shows.
UI_KEYS = [
    "title", "scanned", "rescan", "board.close", "board.search", "board.select",
    "board.view.findings", "board.view.mcp", "board.view.checks",
    "section.urgent", "section.warning", "section.quiet", "section.snoozed", "section.dismissed",
    "posture.title", "card.overview", "card.cves", "card.paths", "card.proof", "card.fix",
    "board.owasp.title", "path.open-file", "path.open-folder", "path.copy", "proof.none",
    "fix.copy", "copy.fix", "copy.prompt", "copy.prompt.target", "send.button",
    "detail.arch", "detail.nvd", "detail.kev", "detail.fixed-in", "detail.severity",
    "board.detail.cvss", "board.detail.published", "detail.none", "unsnooze", "never",
]

# Runs inside node. Model.js is evaluated in a vm sandbox, so its top-level
# functions and vars become properties of M, exactly as the test loader sees them.
NODE_SRC = r"""
const fs = require("fs")
const vm = require("vm")
const [modelPath, enPath, docPath, selectId, harness, keysJson, palJson] = process.argv.slice(1)
const M = {}
vm.createContext(M)
vm.runInContext(fs.readFileSync(modelPath, "utf8").replace(/^\.pragma library\s*/, ""), M)
const cat = JSON.parse(fs.readFileSync(enPath, "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(cat, key) ? cat[key] : key)
const doc = M.parseDocument(fs.readFileSync(docPath, "utf8"))
if (!doc) { process.stderr.write("fixture rejected by parseDocument\n"); process.exit(1) }
const sel = doc.findings.find((f) => f.id === selectId)
if (!sel) { process.stderr.write("no finding " + selectId + "\n"); process.exit(1) }
const ui = {}
for (const key of JSON.parse(keysJson)) ui[key] = t(key)
const counts = M.filterCounts(doc.findings)
const tabText = { all: "filter.all", urgent: "section.urgent", warning: "section.warning", quiet: "section.quiet", snoozed: "section.snoozed", dismissed: "section.dismissed" }
const p = sel.params || {}
// Each state's shape and its color, as the board picks it in Theme default:
// the theme's token where it clears 3:1 for a shape, else the text color.
const pal = JSON.parse(palJson)
const rgb = (h) => ({ r: parseInt(h.slice(1, 3), 16) / 255, g: parseInt(h.slice(3, 5), 16) / 255, b: parseInt(h.slice(5, 7), 16) / 255 })
const token = { urgent: "urgent", warning: "warning", ok: "accent" }
const shapes = {}
for (const s of Object.keys(M.STATUS)) {
  const hex = pal[token[s] || "muted"]
  shapes[s] = { glyph: M.statusGlyph(s), color: M.shapeReadable(rgb(hex), rgb(pal.bg), rgb(pal.fg)) ? hex : pal.fg }
}
const target = M.openTarget(sel.evidence)
const out = {
  ui,
  shapes,
  scanned: M.fill(t("scanned"), [new Date(doc.scannedAt * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC"]),
  headline: M.barHeadline(doc.summary, doc.findings, t),
  summary: { urgent: counts.urgent, warning: counts.warning, quiet: counts.quiet, snoozed: counts.snoozed, dismissed: counts.dismissed },
  tabs: M.BOARD_FILTERS.map((f) => ({ filter: f, text: M.fill(t("filter.tab"), [t(tabText[f]), counts[f]]), active: f === "all" })),
  rows: M.boardFindings(doc.findings, "all", "").map((f) => ({
    id: f.id, title: M.describe(f, t).title, subtitle: M.rowSubtitle(f, t),
    status: M.rowStatus(f), selected: f.id === sel.id
  })),
  posture: M.postureRows(doc, t).map((r) => Object.assign({}, r, { status: M.toneStatus(r.tone) })),
  detail: {
    title: M.describe(sel, t).title,
    why: M.describe(sel, t).why,
    status: M.findingStatus(sel),
    shape: M.rowStatus(sel),
    badge: t("section." + M.findingStatus(sel)),
    reach: M.reachDetail(sel, t),
    versions: M.versionLine(sel, t),
    mirror: M.mirrorLine(sel, t),
    rule: typeof p.rule === "string" ? M.fill(t("board.detail.rule"), [p.rule]) : "",
    line: typeof p.line === "number" ? M.fill(t("board.detail.line"), [p.line]) : "",
    chips: M.owaspChips(sel),
    docs: M.docLinks(sel),
    cves: M.cveLinks(sel, t),
    paths: M.evidencePaths(sel.evidence),
    copyPath: M.copyablePath(sel.evidence),
    openKind: target ? target.kind : "",
    proof: M.proofLines(sel.evidence),
    fix: M.fixPlan(sel, t),
    prompt: M.fixPrompt(sel, M.targetLabel(harness), t),
    targets: M.TARGETS.map((x) => ({ id: x.id, label: x.label, selected: x.id === harness }))
  }
}
process.stdout.write(JSON.stringify(out))
"""


def fail(message):
    sys.stderr.write("render-preview: " + message + "\n")
    sys.exit(1)


def load_view(fixture, select, harness):
    node = shutil.which("node")
    if not node:
        fail("node is needed to run Model.js")
    model = os.path.join(ROOT, "Model.js")
    en = os.path.join(ROOT, "i18n", "en.json")
    proc = subprocess.run(
        [node, "-e", NODE_SRC, model, en, fixture, select, harness, json.dumps(UI_KEYS), json.dumps(PAL)],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        fail("Model.js run failed: " + proc.stderr.strip())
    return json.loads(proc.stdout)


# ---- text measurement: Noto Sans metrics, approximated per character

def chars_for(width, size, bold=False, mono=False):
    factor = 0.6 if (bold or mono) else 0.56
    return max(4, int(width / (size * factor)))


def fit(text, width, size, bold=False, mono=False):
    per = chars_for(width, size, bold, mono)
    text = str(text)
    if len(text) <= per:
        return text
    return text[: max(1, per - 1)].rstrip() + "\u2026"


def wrap(text, width, size, bold=False, lines=3):
    per = chars_for(width, size, bold)
    out, cur = [], ""
    for word in str(text).split():
        cand = word if not cur else cur + " " + word
        if len(cand) <= per:
            cur = cand
            continue
        if cur:
            out.append(cur)
        cur = word
        while len(cur) > per:
            out.append(cur[:per])
            cur = cur[per:]
    if cur:
        out.append(cur)
    if len(out) > lines:
        out = out[:lines]
        out[-1] = out[-1][: max(1, per - 1)].rstrip() + "\u2026"
    return out


def button_width(label, size=12):
    return int(len(label) * size * 0.56 + 28)


# ---- SVG canvas

def paint(name, alpha=1.0, attr="fill"):
    out = '%s="%s"' % (attr, PAL[name])
    if alpha < 1:
        out += ' %s-opacity="%s"' % (attr, alpha)
    return out


class Canvas:
    def __init__(self):
        self.parts = []
        self.clips = 0

    def rect_markup(self, x, y, w, h, fill=None, alpha=1.0, rx=0, stroke=None, stroke_alpha=1.0, stroke_w=1.0):
        attrs = ['x="%s"' % x, 'y="%s"' % y, 'width="%s"' % w, 'height="%s"' % h]
        if rx:
            attrs.append('rx="%s"' % rx)
        attrs.append(paint(fill, alpha) if fill else 'fill="none"')
        if stroke:
            attrs.append(paint(stroke, stroke_alpha, "stroke") + ' stroke-width="%s"' % stroke_w)
        return "<rect %s/>" % " ".join(attrs)

    def rect(self, x, y, w, h, fill=None, alpha=1.0, rx=0, stroke=None, stroke_alpha=1.0, stroke_w=1.0):
        self.parts.append(self.rect_markup(x, y, w, h, fill, alpha, rx, stroke, stroke_alpha, stroke_w))

    def text(self, x, y, s, size, color="fg", alpha=1.0, bold=False, anchor="start", mono=False, family=None):
        family = family or (MONO if mono else FONT)
        self.parts.append(
            '<text x="%s" y="%s" font-family="%s" font-size="%s" font-weight="%d" text-anchor="%s" %s>%s</text>'
            % (x, y, family, size, 700 if bold else 400, anchor, paint(color, alpha), escape(str(s)))
        )

    def line(self, x1, y1, x2, y2, color, alpha=1.0, w=1.0):
        self.parts.append(
            '<line x1="%s" y1="%s" x2="%s" y2="%s" %s stroke-width="%s"/>'
            % (x1, y1, x2, y2, paint(color, alpha, "stroke"), w)
        )

    def clip_begin(self, x, y, w, h):
        self.clips += 1
        cid = "clip%d" % self.clips
        self.parts.append(
            '<defs><clipPath id="%s">%s</clipPath></defs><g clip-path="url(#%s)">'
            % (cid, self.rect_markup(x, y, w, h), cid)
        )

    def clip_end(self):
        self.parts.append("</g>")

    def svg(self):
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">%s</svg>\n'
            % (W, H, W, H, "".join(self.parts))
        )


def button(c, x, y, label, primary=False):
    w = button_width(label)
    if primary:
        c.rect(x, y, w, 30, fill="accent", rx=6)
        c.text(x + w / 2.0, y + 20, label, 12, color="bg", bold=True, anchor="middle")
    else:
        c.rect(x, y, w, 30, fill="surface", rx=6, stroke="fg", stroke_alpha=0.25)
        c.text(x + w / 2.0, y + 20, label, 12, anchor="middle")
    return w


def card(c, x, y, w, heading, draw_body):
    """Draws a bordered card. The body is drawn first and its box inserted behind it."""
    start = len(c.parts)
    c.text(x + 14, y + 20, heading, 11, alpha=0.9, bold=True)
    bottom = draw_body(c, x + 14, y + 40, w - 28)
    box = c.rect_markup(x, y, w, bottom + 10 - y, fill="fg", alpha=0.04, rx=8, stroke="fg", stroke_alpha=0.14)
    c.parts.insert(start, box)
    return bottom + 10


# ---- layout

def shape(c, x, y, status, size, v):
    """A state's shape, in the color the board gives it, as the board draws it."""
    s = v["shapes"][status]
    PAL["shape-" + status] = s["color"]
    c.text(x, y, s["glyph"], size, color="shape-" + status, bold=True, family=SHAPES)


def draw(v):
    ui = v["ui"]
    c = Canvas()
    c.rect(0, 0, W, H, fill="scrim")

    cx, cy, cw, ch = 300, 96, 1000, 708
    c.rect(cx, cy, cw, ch, fill="bg", rx=12, stroke="accent", stroke_alpha=0.55, stroke_w=1.5)
    x0, x1 = cx + 24, cx + cw - 24          # 324 .. 1276
    cwidth = x1 - x0                        # 952

    # Header: title, last scan, and the two header buttons.
    c.text(x0, 140, ui["title"], 22, bold=True)
    c.text(x0, 162, v["scanned"], 12, alpha=0.9)
    close_w = button_width(ui["board.close"])
    button(c, x1 - close_w, 118, ui["board.close"])
    rescan_w = button_width(ui["rescan"])
    button(c, x1 - close_w - 8 - rescan_w, 118, ui["rescan"])
    c.text(x0, 192, v["headline"], 14, bold=True)

    # Summary tiles.
    counts = v["summary"]
    tiles = [
        ("section.urgent", counts["urgent"], "urgent", "urgent"),
        ("section.warning", counts["warning"], "warning", "warning"),
        ("section.quiet", counts["quiet"], None, "quiet"),
        ("section.snoozed", counts["snoozed"], None, "snoozed"),
        ("section.dismissed", counts["dismissed"], None, "dismissed"),
    ]
    tw = (cwidth - (len(tiles) - 1) * 10) / float(len(tiles))
    for i, (key, n, tone, status) in enumerate(tiles):
        tx = x0 + i * (tw + 10)
        if tone:
            c.rect(tx, 206, tw, 58, fill=tone, alpha=0.18, rx=8)
        else:
            c.rect(tx, 206, tw, 58, fill="fg", alpha=0.06, rx=8)
        shape(c, tx + 14, 236, status, 18, v)
        c.text(tx + 36, 236, n, 22, bold=True)
        c.text(tx + 14, 255, ui[key], 12, alpha=0.9)

    # Posture strip.
    c.text(x0, 288, ui["posture.title"], 11, alpha=0.9, bold=True)
    count = len(v["posture"])
    pw = (cwidth - (count - 1) * 10) / float(count)
    for i, row in enumerate(v["posture"]):
        px = x0 + i * (pw + 10)
        py = 298
        c.rect(px, py, pw, 52, fill=TONE[row["tone"]], alpha=0.10, rx=8)
        shape(c, px + 14, py + 19, row["status"], 12, v)
        c.text(px + 30, py + 19, row["label"], 11, alpha=0.9)
        c.text(px + 14, py + 40, fit(row["value"], pw - 28, 13), 13)

    # View tabs.
    tx = x0
    for i, key in enumerate(["board.view.findings", "board.view.mcp", "board.view.checks"]):
        label = ui[key]
        w = button_width(label, 13) - 8
        if i == 0:
            c.rect(tx, 362, w, 30, fill="accent", alpha=0.16, rx=6)
        c.text(tx + w / 2.0, 382, label, 13, bold=(i == 0), anchor="middle")
        tx += w + 8
    c.line(x0, 404, x1, 404, "fg", alpha=0.15)

    # Left: filter chips, search box, rows.
    left_x, left_w = x0, 380
    right_x = left_x + left_w + 16         # 720
    right_w = x1 - right_x                 # 556
    top = 416
    chip_x, chip_y = left_x, top
    for tab in v["tabs"]:
        label = tab["text"]
        w = int(len(label) * 12 * 0.56 + 20)
        if chip_x + w > left_x + left_w:
            chip_x = left_x
            chip_y += 32
        if tab["active"]:
            c.rect(chip_x, chip_y, w, 26, fill="accent", alpha=0.2, rx=13)
        else:
            c.rect(chip_x, chip_y, w, 26, fill="fg", alpha=0.06, rx=13)
        c.text(chip_x + w / 2.0, chip_y + 17, label, 12, anchor="middle", bold=tab["active"])
        chip_x += w + 6
    search_y = chip_y + 40
    c.rect(left_x, search_y, left_w, 30, fill="fg", alpha=0.06, rx=6, stroke="fg", stroke_alpha=0.2)
    c.text(left_x + 12, search_y + 20, ui["board.search"], 12, alpha=0.9)

    list_top = search_y + 42
    list_bottom = 780
    c.clip_begin(left_x, list_top, left_w, list_bottom - list_top)
    row_y = list_top
    for row in v["rows"]:
        if row_y + 48 > list_bottom:
            break
        if row["selected"]:
            c.rect(left_x, row_y, left_w, 48, fill="accent", alpha=0.14, rx=8)
        # Each row leads with its state's shape, as on the board.
        shape(c, left_x + 8, row_y + 22, row["status"], 15, v)
        c.text(left_x + 28, row_y + 22, fit(row["title"], left_w - 44, 13, bold=True), 13, bold=True)
        c.text(left_x + 28, row_y + 38, fit(row["subtitle"], left_w - 44, 11), 11, alpha=0.9)
        row_y += 52
    c.clip_end()

    # Right: the selected finding's detail.
    d = v["detail"]
    c.clip_begin(right_x, top, right_w, list_bottom - top)
    y = top + 22
    for line in wrap(d["title"], right_w, 17, bold=True, lines=2):
        c.text(right_x, y, line, 17, bold=True)
        y += 22
    badge_w = int(len(d["badge"]) * 11 * 0.6 + 20)
    badge_w += 16
    c.rect(right_x, y + 2, badge_w, 22, fill=STATUS[d["status"]], alpha=0.2, rx=11)
    shape(c, right_x + 10, y + 17, d["shape"], 12, v)
    c.text(right_x + 26 + (badge_w - 26) / 2.0, y + 17, d["badge"], 11, bold=True, anchor="middle")
    y += 40

    # Overview card.
    def overview(c, x, y, w):
        for line in wrap(d["why"], w, 13, lines=4):
            c.text(x, y, line, 13)
            y += 18
        for line in d["reach"]:
            c.text(x, y + 4, "\u2022 " + fit(line, w - 14, 12), 12, alpha=0.9)
            y += 18
        for key in ("versions", "mirror", "rule", "line"):
            if d[key]:
                c.text(x, y + 4, fit(d[key], w, 12), 12, alpha=0.9)
                y += 18
        return y + 4
    y = card(c, right_x, y, right_w, ui["card.overview"], overview)

    # OWASP chips and reference links.
    if d["chips"]:
        def owasp(c, x, y, w):
            cx_ = x
            for chip in d["chips"]:
                cw_ = int(len(chip["tag"]) * 11 * 0.62 + 18)
                c.rect(cx_, y, cw_, 22, fill="accent", alpha=0.16, rx=11)
                c.text(cx_ + cw_ / 2.0, y + 15, chip["tag"], 11, bold=True, anchor="middle")
                cx_ += cw_ + 8
            y += 34
            for url in d["docs"][:3]:
                shown = fit(url, w, 11)
                c.text(x, y + 4, shown, 11, alpha=0.9)
                c.line(x, y + 7, x + len(shown) * 11 * 0.56, y + 7, "accent", w=1)
                y += 18
            return y + 4
        y = card(c, right_x, y, right_w, ui["board.owasp.title"], owasp)

    # Proof: the redacted snippet the scanner wrote.
    def proof(c, x, y, w):
        if not d["proof"]:
            c.text(x, y + 14, ui["proof.none"], 12, alpha=0.9)
            return y + 26
        block_h = 18 * len(d["proof"]) + 12
        c.rect(x - 4, y - 4, w + 8, block_h, fill="crust", alpha=0.55, rx=6)
        for i, line in enumerate(d["proof"]):
            c.text(x + 4, y + 12 + i * 18, fit(line, w - 16, 11, mono=True), 11, mono=True)
        return y + block_h + 6
    y = card(c, right_x, y, right_w, ui["card.proof"], proof)

    # Paths and the open and copy buttons.
    if d["paths"]:
        def paths(c, x, y, w):
            for path in d["paths"][:3]:
                c.text(x, y + 12, fit(path, w, 11, mono=True), 11, mono=True)
                y += 18
            y += 6
            bx = x
            if d["openKind"]:
                label = ui["path.open-file"] if d["openKind"] == "file" else ui["path.open-folder"]
                bx += button(c, bx, y, label) + 8
            if d["copyPath"]:
                button(c, bx, y, ui["path.copy"])
            return y + 40
        y = card(c, right_x, y, right_w, ui["card.paths"], paths)

    # CVEs, for package findings.
    if d["cves"]:
        def cves(c, x, y, w):
            for item in d["cves"][:3]:
                head = item["id"]
                if item["kev"]:
                    head += "  \u00b7  " + ui["detail.kev"]
                c.text(x, y + 12, fit(head, w, 12, bold=True), 12, bold=True)
                y += 18
                for line in wrap(item["description"], w, 12, lines=2):
                    c.text(x, y + 12, line, 12, alpha=0.9)
                    y += 17
                if item["fixed"]:
                    c.text(x, y + 12, ui["detail.fixed-in"].replace("%1", item["fixed"]), 12, alpha=0.9)
                    y += 17
                y += 6
            return y + 2
        y = card(c, right_x, y, right_w, ui["card.cves"], cves)

    # Fix: guidance, the command when there is one, and the three actions.
    fix = d["fix"]

    def fixcard(c, x, y, w):
        for line in wrap(fix["guidance"], w, 13, lines=4):
            c.text(x, y + 12, line, 13)
            y += 18
        if fix["command"]:
            y += 6
            c.rect(x - 4, y - 4, w + 8, 34, fill="crust", alpha=0.55, rx=6)
            c.text(x + 4, y + 16, fit(fix["command"], w - 16, 11, mono=True), 11, mono=True)
            y += 38
        y += 6
        bx = x
        if fix["command"]:
            bx += button(c, bx, y, ui["fix.copy"]) + 8
        bx += button(c, bx, y, ui["copy.prompt"]) + 8
        button(c, bx, y, ui["send.button"], primary=True)
        y += 40
        c.text(x, y + 12, ui["copy.prompt.target"], 11, alpha=0.9)
        y += 22
        tx_ = x
        for target in d["targets"]:
            tw_ = int(len(target["label"]) * 11 * 0.56 + 18)
            c.rect(tx_, y, tw_, 22, fill="accent" if target["selected"] else "fg",
                   alpha=0.2 if target["selected"] else 0.06, rx=11)
            c.text(tx_ + tw_ / 2.0, y + 15, target["label"], 11, anchor="middle", bold=target["selected"])
            tx_ += tw_ + 6
        return y + 28
    card(c, right_x, y, right_w, ui["card.fix"], fixcard)
    # The pane scrolls; a fade at its bottom edge says more is below.
    c.parts.append(
        '<defs><linearGradient id="fade" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="%s" stop-opacity="0"/>'
        '<stop offset="1" stop-color="%s" stop-opacity="1"/></linearGradient></defs>'
        '<rect x="%d" y="%d" width="%d" height="%d" fill="url(#fade)"/>'
        % (PAL["bg"], PAL["bg"], right_x, list_bottom - 48, right_w, 48)
    )
    c.clip_end()

    return c.svg()


def rasterize(svg_text, out):
    tmp = tempfile.mkdtemp(prefix="omk-preview-")
    try:
        svg_path = os.path.join(tmp, "preview.svg")
        with open(svg_path, "w", encoding="utf-8") as fh:
            fh.write(svg_text)
        if shutil.which("rsvg-convert"):
            cmd = ["rsvg-convert", "-w", str(W), "-h", str(H), "-o", out, svg_path]
        elif shutil.which("convert"):
            cmd = ["convert", "-background", "none", svg_path, "-resize", "%dx%d!" % (W, H), "PNG32:" + out]
        else:
            fail("need rsvg-convert or ImageMagick convert to rasterize the SVG")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            fail("rasterize failed: " + proc.stderr.strip())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def png_size(path):
    with open(path, "rb") as fh:
        head = fh.read(24)
    if len(head) < 24 or head[:8] != b"\x89PNG\r\n\x1a\n":
        fail("output is not a PNG")
    return struct.unpack(">II", head[16:24])


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--fixture", default=DEFAULT_FIXTURE)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--select", default=DEFAULT_SELECT, help="finding id shown in the detail pane")
    parser.add_argument("--harness", default=DEFAULT_HARNESS, help="prompt target id (claude, codex, ...)")
    args = parser.parse_args()

    view = load_view(os.path.abspath(args.fixture), args.select, args.harness)
    svg = draw(view)
    out = os.path.abspath(args.out)
    rasterize(svg, out)
    size = png_size(out)
    if size != (W, H):
        fail("expected %dx%d, got %dx%d" % (W, H, size[0], size[1]))
    print("wrote %s (%dx%d)" % (out, size[0], size[1]))


if __name__ == "__main__":
    main()
