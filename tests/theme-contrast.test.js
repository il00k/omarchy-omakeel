// Text contrast for the board and bar card, on the stock Omarchy palettes.
//
// The palettes below are copied from /usr/share/omarchy/themes/<name>/colors.toml.
// The shell derives its roles from them (shell/Commons/Color.qml, loadColors):
// background, foreground, accent, urgent = "red", warning = "yellow", and
// muted. The popups use the background and foreground directly, since no
// stock theme ships a shell.toml that overrides them.
//
// Each text pair the board draws is measured against the surface behind it,
// with the tints and fills composited as Qt draws them. Each surface lists the
// text roles drawn on it: the foreground ("primary"), and the caption text
// (the foreground at 0.9, SECONDARY_ALPHA in Model.js, "secondary"). Badges,
// notices and button labels draw primary text only, so they are measured for
// that alone. WCAG 2.x relative luminance, contrast ratio >= 4.5:1 for body
// text. A pair that fails is listed in the assertion message, not hidden.
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")

const { loadModel } = require("./load-model")

const THEMES_DIR = "/usr/share/omarchy/themes"
const MIN_RATIO = 4.5
// WCAG 1.4.11: a control a user has to see, such as a scroll bar handle.
const MIN_UI_RATIO = 3

// Fixture values, one object per stock palette. Hex is lowercase, as the
// drift check compares lowercase values.
const PALETTES = {
  "catppuccin-mocha": {
    file: "catppuccin/colors.toml", mode: "dark",
    background: "#1e1e2e", foreground: "#cdd6f4", accent: "#89b4fa",
    urgent: "#f38ba8", warning: "#f9e2af", muted: "#585b70",
  },
  "matte-black": {
    file: "matte-black/colors.toml", mode: "dark",
    background: "#121212", foreground: "#bebebe", accent: "#e68e0d",
    urgent: "#d35f5f", warning: "#b91c1c", muted: "#333333",
  },
  "rose-pine-dawn": {
    file: "rose-pine/colors.toml", mode: "light",
    background: "#faf4ed", foreground: "#575279", accent: "#56949f",
    urgent: "#b4637a", warning: "#ea9d34", muted: "#cecacd",
  },
  "catppuccin-latte": {
    file: "catppuccin-latte/colors.toml", mode: "light",
    background: "#eff1f5", foreground: "#4c4f69", accent: "#1e66f5",
    urgent: "#d20f39", warning: "#df8e1d", muted: "#acb0be",
  },
}

// The same keys the shell reads, from the theme's own colors.toml.
const KEYS = { background: "background", foreground: "foreground", accent: "accent", urgent: "red", warning: "yellow", muted: "muted" }

function parseToml(text) {
  const named = {}
  for (const line of text.split("\n")) {
    const match = line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*"(#[0-9A-Fa-f]{6})"/)
    if (match) named[match[1]] = match[2].toLowerCase()
  }
  return named
}

function fromTheme(file) {
  const full = path.join(THEMES_DIR, file)
  if (!fs.existsSync(full)) return null
  const named = parseToml(fs.readFileSync(full, "utf8"))
  const out = {}
  for (const [role, key] of Object.entries(KEYS)) out[role] = named[key] || null
  return out
}

// WCAG 2.x relative luminance of a #rrggbb color.
function luminance(hex) {
  const channels = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
  const [r, g, b] = channels.map((c) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)))
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

// A foreground at an alpha, composited over a background, as Qt blends it.
function over(fg, bg, alpha) {
  const out = [1, 3, 5].map((i) => {
    const f = parseInt(fg.slice(i, i + 2), 16)
    const b = parseInt(bg.slice(i, i + 2), 16)
    return Math.round(f * alpha + b * (1 - alpha)).toString(16).padStart(2, "0")
  })
  return "#" + out.join("")
}

// Every surface the board or the bar card draws text on, with the tints and
// fills composited the way Panel.qml and BarWidget.qml draw them, and the
// text roles drawn on each.
const BOTH = ["primary", "secondary"]
const PRIMARY = ["primary"]
function surfaces(p) {
  const bg = p.background
  const fg = p.foreground
  const card = over(fg, bg, 0.04) // Card: a titled block on the popup
  const inCard = (color, alpha) => over(color, card, alpha)
  return {
    "popup background": { color: bg, roles: BOTH },
    "card (fg 0.04)": { color: card, roles: BOTH },
    "selected row (fg 0.12)": { color: over(fg, bg, 0.12), roles: BOTH },
    // The fix command box: the command in primary, "Click to copy" in a Caption.
    "fix command box in card (fg 0.07)": { color: over(fg, card, 0.07), roles: BOTH },
    "count tile urgent (0.12)": { color: over(p.urgent, bg, 0.12), roles: BOTH },
    "count tile warning (0.12)": { color: over(p.warning, bg, 0.12), roles: BOTH },
    "count tile quiet (0.12)": { color: over(p.muted, bg, 0.12), roles: BOTH },
    "posture ok (accent 0.10)": { color: over(p.accent, bg, 0.10), roles: BOTH },
    "posture warning (0.10)": { color: over(p.warning, bg, 0.10), roles: BOTH },
    "posture urgent (0.10)": { color: over(p.urgent, bg, 0.10), roles: BOTH },
    "posture quiet (0.10)": { color: over(p.muted, bg, 0.10), roles: BOTH },
    "level badge urgent (0.18)": { color: over(p.urgent, bg, 0.18), roles: PRIMARY },
    "level badge warning (0.18)": { color: over(p.warning, bg, 0.18), roles: PRIMARY },
    "level badge quiet (0.18)": { color: over(p.muted, bg, 0.18), roles: PRIMARY },
    "scan failed notice (urgent 0.20)": { color: over(p.urgent, bg, 0.2), roles: PRIMARY },
    "KEV badge in CVE card (urgent 0.20)": { color: inCard(p.urgent, 0.2), roles: PRIMARY },
    "shared badge in card (accent 0.18)": { color: inCard(p.accent, 0.18), roles: PRIMARY },
    "drift badge in card (warning 0.18)": { color: inCard(p.warning, 0.18), roles: PRIMARY },
    "OWASP chip in card (fg 0.07)": { color: over(fg, card, 0.07), roles: PRIMARY },
    "button normal (fg 0.04)": { color: over(fg, bg, 0.04), roles: PRIMARY },
    "button hover (fg 0.08)": { color: over(fg, bg, 0.08), roles: PRIMARY },
    "button selected (fg 0.18)": { color: over(fg, bg, 0.18), roles: PRIMARY },
    "button pressed (fg 0.22)": { color: over(fg, bg, 0.22), roles: PRIMARY },
    "button selected in card (fg 0.18)": { color: over(fg, card, 0.18), roles: PRIMARY },
  }
}

// The text pairs the board draws: each role on each surface it appears on.
function textPairs(p) {
  const out = []
  for (const [name, { color, roles }] of Object.entries(surfaces(p))) {
    if (roles.indexOf("primary") >= 0) out.push({ name: `text on ${name}`, text: p.foreground, surface: color })
    if (roles.indexOf("secondary") >= 0) out.push({ name: `secondary text on ${name}`, text: over(p.foreground, color, 0.9), surface: color })
  }
  return out
}

for (const [name, fixture] of Object.entries(PALETTES)) {
  test(`${name}: every text pair the board draws clears ${MIN_RATIO}:1`, () => {
    const failing = []
    for (const pair of textPairs(fixture)) {
      const ratio = contrast(pair.text, pair.surface)
      if (ratio < MIN_RATIO) failing.push(`${pair.name} (${pair.surface}) is ${ratio.toFixed(2)}:1`)
    }
    assert.deepEqual(failing, [], `${name} failing pairs:\n  ${failing.join("\n  ")}`)
  })
}

test("the Quick Start scroll bar handle clears 3:1 at rest and highlighted, on its track and the popup, on every stock palette", () => {
  const M = loadModel()
  for (const alpha of [M.SCROLL_TRACK_ALPHA, M.SCROLL_HANDLE_ALPHA]) assert.ok(alpha > 0 && alpha <= 1, String(alpha))
  const failing = []
  for (const [name, p] of Object.entries(PALETTES)) {
    const track = over(p.foreground, p.background, M.SCROLL_TRACK_ALPHA)
    // At rest, and highlighted in the full foreground under the pointer or in a drag.
    const handles = { rest: over(p.foreground, track, M.SCROLL_HANDLE_ALPHA), highlighted: p.foreground }
    for (const [state, handle] of Object.entries(handles)) {
      for (const [where, behind] of [["track", track], ["popup", p.background]]) {
        const ratio = contrast(handle, behind)
        if (ratio < MIN_UI_RATIO) failing.push(`${name}: ${state} handle on ${where} is ${ratio.toFixed(2)}:1`)
      }
    }
  }
  assert.deepEqual(failing, [])
})

test("the fixture palettes match the stock colors.toml files they name", (t) => {
  if (!fs.existsSync(THEMES_DIR)) {
    t.skip("Omarchy themes are not installed here; the fixture is the reference")
    return
  }
  for (const [name, fixture] of Object.entries(PALETTES)) {
    const theme = fromTheme(fixture.file)
    assert.ok(theme, `${name}: ${fixture.file} is missing`)
    for (const role of Object.keys(KEYS)) {
      assert.equal(theme[role], fixture[role], `${name}: ${role} differs from ${fixture.file}`)
    }
  }
})

test("the palettes cover both modes: two dark and two light stock themes", () => {
  const modes = Object.values(PALETTES).map((p) => p.mode)
  assert.equal(modes.filter((m) => m === "dark").length, 2)
  assert.equal(modes.filter((m) => m === "light").length, 2)
})

test("the contrast helpers agree with WCAG on black and white", () => {
  assert.ok(Math.abs(contrast("#000000", "#ffffff") - 21) < 0.01)
  assert.equal(contrast("#777777", "#777777"), 1)
})

test("the red used as text on a light theme fails, which is why the board never draws it as text", () => {
  // Measured, not asserted for the board: this is the pair the scan-failure
  // notice used to draw, and the reason it now keeps red in its tint only.
  const rose = PALETTES["rose-pine-dawn"]
  assert.ok(contrast(rose.urgent, rose.background) < MIN_RATIO)
})
