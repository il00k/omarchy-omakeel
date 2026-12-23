// The opt-in display settings for colorblind and low-vision use: the
// Colorblind-safe and High contrast palettes, the status shapes, large text,
// strong borders, and a board that never flashes.
//
// Every palette color is measured on the stock fixtures in tests/contrast.js
// and on every theme installed in /usr/share/omarchy/themes: each status color
// clears 3:1 as a non-text mark (WCAG 1.4.11), every text pair on every
// surface the palette tints clears 4.5:1, and under simulated protan, deutan
// and tritan vision (Machado et al. 2009, severity 1.0, in linear RGB) ok,
// warning and urgent stay at least 20 apart in CIELAB (ΔE76), so no two are
// told apart only by red against green.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")

const { loadModel, root } = require("./load-model")
const { MIN_RATIO, MIN_UI_RATIO, PALETTES, installedThemes, contrast, over, textPairs } = require("./contrast")

const M = loadModel()
const ACCESSIBLE = ["colorblind", "contrast"]
const STATES = ["ok", "warning", "urgent", "quiet"]
const MIN_DELTA_E = 20
// Hues a red-green colorblind eye confuses with each other: no status color sits here.
const GREEN_BAND = [75, 165]

const channels = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)

// The fixtures and, where Omarchy is installed, every installed theme.
function themes() {
  return { ...PALETTES, ...installedThemes() }
}

// The colors the board draws with a palette on a theme: the palette's status
// colors and, for High contrast, its text. The theme keeps its background.
function drawn(theme, palette) {
  const row = M.statusPalette(palette, M.isLight(...channels(theme.background)))
  return {
    background: theme.background,
    foreground: row.text !== "" ? row.text : theme.foreground,
    accent: row.ok, urgent: row.urgent, warning: row.warning, muted: row.quiet,
    secondaryAlpha: M.secondaryAlpha(palette),
    row,
  }
}

// ---- Light or dark

test("isLight agrees with the fixtures' own light and dark modes", () => {
  for (const [name, p] of Object.entries(PALETTES)) {
    assert.equal(M.isLight(...channels(p.background)), p.mode === "light", name)
  }
  assert.equal(M.isLight(1, 1, 1), true)
  assert.equal(M.isLight(0, 0, 0), false)
})

// ---- Contrast

test("every accessible status color clears 3:1 on the popup and on its own tints, on every theme", () => {
  const failing = []
  for (const palette of ACCESSIBLE) {
    for (const [name, theme] of Object.entries(themes())) {
      const { row } = drawn(theme, palette)
      for (const state of STATES) {
        // The popup, and the posture, count tile and level badge tints a shape sits on.
        const behind = { popup: theme.background }
        for (const alpha of [0.10, 0.12, 0.18]) behind[`own tint ${alpha}`] = over(row[state], theme.background, alpha)
        for (const [where, surface] of Object.entries(behind)) {
          const ratio = contrast(row[state], surface)
          if (ratio < MIN_UI_RATIO) failing.push(`${palette} ${name}: ${state} ${row[state]} on ${where} is ${ratio.toFixed(2)}:1`)
        }
      }
    }
  }
  assert.deepEqual(failing, [])
})

test("every text pair on a surface an accessible palette changes clears 4.5:1, High contrast text included", () => {
  const failing = []
  for (const palette of ACCESSIBLE) {
    for (const [name, theme] of Object.entries(themes())) {
      const before = textPairs(theme)
      const after = textPairs(drawn(theme, palette))
      after.forEach((pair, i) => {
        // A pair the palette leaves exactly as the theme draws it is the theme's own.
        const owned = pair.surface !== before[i].surface || pair.text !== before[i].text
        const ratio = contrast(pair.text, pair.surface)
        if (owned && ratio < MIN_RATIO) failing.push(`${palette} ${name}: ${pair.name} (${pair.surface}) is ${ratio.toFixed(2)}:1`)
      })
    }
  }
  assert.deepEqual(failing, [])
})

test("on the stock fixtures every text pair the board draws clears 4.5:1 in both accessible palettes", () => {
  const failing = []
  for (const palette of ACCESSIBLE) {
    for (const [name, theme] of Object.entries(PALETTES)) {
      for (const pair of textPairs(drawn(theme, palette))) {
        const ratio = contrast(pair.text, pair.surface)
        if (ratio < MIN_RATIO) failing.push(`${palette} ${name}: ${pair.name} is ${ratio.toFixed(2)}:1`)
      }
    }
  }
  assert.deepEqual(failing, [])
})

test("High contrast draws text in pure white on dark themes and pure black on light ones, secondary at full strength", () => {
  for (const [name, theme] of Object.entries(PALETTES)) {
    assert.equal(drawn(theme, "contrast").foreground, theme.mode === "light" ? "#000000" : "#ffffff", name)
  }
  assert.equal(M.secondaryAlpha("contrast"), 1)
  assert.equal(M.secondaryAlpha("colorblind"), M.SECONDARY_ALPHA)
  assert.equal(M.secondaryAlpha("theme"), M.SECONDARY_ALPHA)
})

// ---- Color vision deficiency

const MACHADO = {
  protan: [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
  deutan: [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]],
  tritan: [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.303900]],
}
const IDENTITY = [[1, 0, 0], [0, 1, 0], [0, 0, 1]]

function linear(hex) {
  return channels(hex).map((c) => (c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)))
}

// CIELAB (D65) of a color as an eye with this simulation matrix sees it.
function seen(hex, matrix) {
  const lin = linear(hex)
  const [r, g, b] = matrix.map((m) => Math.min(1, Math.max(0, m[0] * lin[0] + m[1] * lin[1] + m[2] * lin[2])))
  const x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047
  const y = 0.2126729 * r + 0.7151522 * g + 0.0721750 * b
  const z = (0.0193339 * r + 0.1191920 * g + 0.9503041 * b) / 1.08883
  const f = (t) => (t > Math.pow(6 / 29, 3) ? Math.cbrt(t) : t / (3 * Math.pow(6 / 29, 2)) + 4 / 29)
  return [116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z))]
}

const deltaE = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2])

test("the simulation is the identity for normal vision and folds red onto green for protan and deutan", () => {
  assert.ok(deltaE(seen("#ff0000", IDENTITY), [53.24, 80.09, 67.2]) < 0.5)
  // Pure red and pure green, far apart for normal vision, come close for protan and deutan.
  const apart = deltaE(seen("#ff0000", IDENTITY), seen("#00ff00", IDENTITY))
  for (const kind of ["protan", "deutan"]) {
    assert.ok(deltaE(seen("#ff0000", MACHADO[kind]), seen("#00ff00", MACHADO[kind])) < apart / 2, kind)
  }
})

test("ok, warning and urgent stay at least 20 apart under protan, deutan and tritan simulation", () => {
  const failing = []
  for (const palette of ACCESSIBLE) {
    for (const light of [false, true]) {
      const row = M.statusPalette(palette, light)
      for (const [kind, matrix] of Object.entries({ normal: IDENTITY, ...MACHADO })) {
        for (const [a, b] of [["ok", "warning"], ["ok", "urgent"], ["warning", "urgent"]]) {
          const d = deltaE(seen(row[a], matrix), seen(row[b], matrix))
          if (d < MIN_DELTA_E) failing.push(`${palette} ${light ? "light" : "dark"} ${kind}: ${a}-${b} ΔE ${d.toFixed(1)}`)
        }
      }
    }
  }
  assert.deepEqual(failing, [])
})

// HSL hue in degrees, or null for a gray, which has none.
function hue(hex) {
  const [r, g, b] = channels(hex)
  const max = Math.max(r, g, b)
  const min = Math.min(r, g, b)
  if (max - min < 1e-6) return null
  const d = max - min
  const h = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4
  return (h * 60 + 360) % 360
}

test("no accessible status color is green", () => {
  assert.ok(hue("#00ff00") >= GREEN_BAND[0] && hue("#00ff00") <= GREEN_BAND[1], "the band holds green")
  const green = []
  for (const palette of ACCESSIBLE) {
    for (const light of [false, true]) {
      const row = M.statusPalette(palette, light)
      for (const state of STATES) {
        const h = hue(row[state])
        if (h !== null && h >= GREEN_BAND[0] && h <= GREEN_BAND[1]) green.push(`${palette} ${state} ${row[state]} at ${h.toFixed(0)}°`)
      }
    }
  }
  assert.deepEqual(green, [])
})

// ---- Shapes

test("every state the board and bar show has its own glyph and a label", () => {
  const states = ["urgent", "warning", "quiet", "ok", "dismissed", "snoozed", "unknown", "scanning"]
  assert.deepEqual(Object.keys(M.STATUS).sort(), states.slice().sort())
  const glyphs = states.map((s) => M.statusGlyph(s))
  for (const g of glyphs) assert.ok(typeof g === "string" && g.length > 0)
  assert.equal(new Set(glyphs).size, glyphs.length, `glyphs repeat: ${glyphs.join(" ")}`)
  assert.deepEqual(glyphs, ["\u25B2", "\u25C6", "\u25CF", "\u2713", "\u25CB", "\u25D4", "?", "\u2026"])
  const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
  for (const s of states) assert.ok(en[M.STATUS[s].label], `${s}: ${M.STATUS[s].label} is in en.json`)
  assert.equal(M.statusGlyph("nope"), "")
  assert.equal(M.statusGlyph("__proto__"), "")
})

test("a row shows dismissed and snoozed as states of their own, and a posture's muted tone as quiet", () => {
  assert.equal(M.rowStatus({ level: "urgent", dismissed: true }), "dismissed")
  assert.equal(M.rowStatus({ level: "warning", snoozed: true }), "snoozed")
  assert.notEqual(M.statusGlyph("snoozed"), M.statusGlyph("quiet"), "snoozed and quiet differ in shape")
  assert.equal(M.rowStatus({ level: "urgent" }), "urgent")
  assert.equal(M.rowStatus(null), "quiet")
  assert.deepEqual(["ok", "warning", "urgent", "muted", "odd"].map(M.toneStatus), ["ok", "warning", "urgent", "quiet", "quiet"])
})

// ---- Settings

test("displaySettings reads each choice and falls back to the default on anything else", () => {
  assert.deepEqual(M.displaySettings({ palette: "colorblind", text_size: "large", borders: "strong" }),
    { palette: "colorblind", textScale: 1.25, strongBorders: true })
  assert.deepEqual(M.displaySettings({ palette: "contrast" }), { palette: "contrast", textScale: 1, strongBorders: false })
  const fallback = { palette: "theme", textScale: 1, strongBorders: false }
  const huge = "colorblind".repeat(10000)
  const hostile = [null, undefined, "", "COLORBLIND", 42, [], {}, huge, [["palette", "contrast"]],
    { palette: "COLORBLIND", text_size: "LARGE", borders: "Strong" },
    { palette: 42, text_size: 1.25, borders: true },
    { palette: ["colorblind"], text_size: { large: true }, borders: null },
    { palette: huge, text_size: huge, borders: huge },
    { palette: "colorblind ", text_size: " large", borders: "strong\n" },
    JSON.parse('{"__proto__": {"palette": "contrast", "text_size": "large", "borders": "strong"}}'),
    { __proto__: { palette: "contrast", text_size: "large", borders: "strong" } },
    Object.create({ palette: "colorblind" })]
  for (const config of hostile) {
    assert.deepEqual(M.displaySettings(config), fallback, JSON.stringify(config === undefined ? "undefined" : config).slice(0, 60))
  }
  assert.deepEqual(M.DISPLAY_DEFAULT, fallback)
})

test("in Theme default every status shape clears 3:1: the theme's color where it can, else the text color", () => {
  const rgb = (hex) => { const [r, g, b] = channels(hex); return { r, g, b } }
  const hex = (c) => "#" + [c.r, c.g, c.b].map((v) => Math.round(v * 255).toString(16).padStart(2, "0")).join("")
  const fallbacks = []
  for (const [name, theme] of Object.entries(themes())) {
    const bg = rgb(theme.background)
    const fg = rgb(theme.foreground)
    for (const token of ["urgent", "warning", "accent", "muted"]) {
      const color = rgb(theme[token])
      const readable = M.shapeReadable(color, bg, fg)
      const shape = readable ? color : fg
      if (!readable) fallbacks.push(`${name} ${token}`)
      // The shape on the background, on its own tint, and on a selected row.
      for (const [where, surface] of [["background", bg], ["tint", M.blend(color, bg, M.SHAPE_TINT)], ["selected row", M.blend(fg, bg, M.SHAPE_ROW)]]) {
        const ratio = contrast(hex(shape), hex(surface))
        assert.ok(ratio >= MIN_UI_RATIO, `${name} ${token} shape on the ${where}: ${ratio.toFixed(2)}:1`)
      }
    }
  }
  // The faint tokens the reviews measured take the text color: muted on every
  // stock theme, and rose-pine-dawn's and catppuccin-latte's warning.
  for (const name of ["catppuccin-mocha muted", "matte-black muted", "rose-pine-dawn muted", "rose-pine-dawn warning", "catppuccin-latte warning"]) {
    assert.ok(fallbacks.includes(name), `${name} falls back: ${JSON.stringify(fallbacks)}`)
  }
  // The helpers agree with the test's own WCAG math.
  assert.ok(Math.abs(M.contrastRatio(rgb("#000000"), rgb("#ffffff")) - 21) < 0.01)
  const pair = ["#56b4e9", "#1e1e2e"]
  assert.ok(Math.abs(M.contrastRatio(rgb(pair[0]), rgb(pair[1])) - contrast(...pair)) < 0.01)
})

test("with default settings the board keeps the theme's own colors, normal text and borders", () => {
  const display = M.displaySettings(null)
  assert.equal(M.statusPalette(display.palette, false), null)
  assert.equal(M.statusPalette(display.palette, true), null)
  assert.equal(M.secondaryAlpha(display.palette), M.SECONDARY_ALPHA)
  assert.deepEqual(M.borderStyle(display.strongBorders, display.palette), { width: 1, alpha: 0, tint: true })
  // The board and the bar widget fall back to the theme's own tokens when the palette has none.
  for (const file of ["Panel.qml", "BarWidget.qml"]) {
    const source = fs.readFileSync(path.join(root, file), "utf8")
    assert.match(source,
      /themeStatus: \(\{ urgent: Commons\.Color\.urgent, warning: Commons\.Color\.warning, ok: Commons\.Color\.accent, quiet: Commons\.Color\.muted \}\)/, file)
    assert.match(source, /Model\.statusPalette\(root\.look\.palette, /, file)
    // No status color is drawn from a theme token past that one table.
    assert.equal((source.match(/Commons\.Color\.(urgent|warning|accent|muted)\b/g) || []).length, 4, file)
  }
})

// ---- Bar label

test("the bar label leads with the state's shape in every palette, so urgent and warnings-only differ in more than color", () => {
  const icon = "S"
  const urgent = { urgent: 2, warning: 1 }
  const warning = { urgent: 0, warning: 2 }
  assert.equal(M.barText("alert", urgent, icon), "S \u25B2 3")
  assert.equal(M.barText("alert", warning, icon), "S \u25C6 2")
  assert.equal(M.barText("clear", null, icon), "S \u2713")
  assert.equal(M.barText("none", null, icon), "S")
  assert.equal(M.barText("scanning", null, icon), "S \u2026")
  for (const state of ["unknown", "load-error", "reader-error", "scan-error"]) assert.equal(M.barText(state, null, icon), "S ?")
  assert.equal(M.barText("alert", urgent, icon, (n) => "#" + n), "S \u25B2 #3")
  // Every bar state has its own label, so none is told apart by color alone.
  const labels = [M.barText("alert", urgent, icon), M.barText("alert", warning, icon), M.barText("clear", null, icon),
    M.barText("scanning", null, icon), M.barText("unknown", null, icon)]
  assert.equal(new Set(labels).size, labels.length)
})

test("on an opaque bar the shield and the count clear 4.5:1 in the bar's text color, and the shape alone takes the status color, at 3:1", () => {
  const short = []
  for (const [name, theme] of Object.entries(themes())) {
    // An opaque bar: the theme's background behind the theme's text.
    const bar = theme.background
    const text = theme.foreground
    assert.ok(contrast(text, bar) >= MIN_RATIO, `${name}: bar text ${contrast(text, bar).toFixed(2)}:1`)
    for (const palette of ACCESSIBLE) {
      // The bar picks its palette by its text: light text means a dark bar.
      const row = M.statusPalette(palette, !M.isLight(...channels(text)))
      for (const level of ["urgent", "warning"]) {
        const ratio = contrast(row[level], bar)
        assert.ok(ratio >= MIN_UI_RATIO, `${name} ${palette} ${level} shape: ${ratio.toFixed(2)}:1`)
        if (ratio < MIN_RATIO) short.push(`${name} ${palette} ${level}`)
      }
    }
  }
  // Measured, and the reason the count is never drawn in the status color:
  // as text, some of these colors fall under 4.5:1, as on Catppuccin Latte.
  assert.ok(short.some((name) => name.startsWith("catppuccin-latte colorblind")), JSON.stringify(short))
  // The shape is its own part; the count never shares its color.
  const parts = M.barTextParts("alert", { urgent: 2, warning: 1 }, "S")
  assert.deepEqual(parts, { lead: "S ", glyph: "\u25B2", tail: " 3", state: "urgent" })
  assert.deepEqual(M.barTextParts("clear", null, "S"), { lead: "S ", glyph: "\u2713", tail: "", state: "ok" })
  assert.deepEqual(M.barTextParts("none", null, "S"), { lead: "S", glyph: "", tail: "", state: "" })
})

test("the bar label is colored for urgent, and in an accessible palette for warning too", () => {
  assert.equal(M.barAlert({ urgent: 1, warning: 0 }, "theme"), "urgent")
  assert.equal(M.barAlert({ urgent: 0, warning: 2 }, "theme"), "")
  assert.equal(M.barAlert({ urgent: 0, warning: 2 }, "colorblind"), "warning")
  assert.equal(M.barAlert({ urgent: 0, warning: 2 }, "contrast"), "warning")
  assert.equal(M.barAlert({ urgent: 0, warning: 0 }, "contrast"), "")
  assert.equal(M.barAlert(null, "contrast"), "")
})

// ---- The bar icon setting

test("Display saves run one at a time, the latest choice per key wins, and what is unsaved can be handed off", () => {
  let s = M.displaySaveReduce(M.DISPLAY_SAVE_IDLE, { type: "choose", key: "palette", value: "colorblind" })
  s = M.displaySaveReduce(s, { type: "start" })
  assert.deepEqual(s.saving, { palette: "colorblind" })
  s = M.displaySaveReduce(s, { type: "choose", key: "palette", value: "contrast" })
  s = M.displaySaveReduce(s, { type: "choose", key: "text_size", value: "large" })
  assert.equal(M.displaySaveReduce(s, { type: "start" }), s, "no second run while one saves")
  assert.deepEqual(M.displayUnsaved(s), { palette: "contrast", text_size: "large" }, "the newest choice wins")
  s = M.displaySaveReduce(s, { type: "saved" })
  s = M.displaySaveReduce(s, { type: "start" })
  assert.deepEqual(s.saving, { palette: "contrast", text_size: "large" }, "the choices made meanwhile go in the next run")
  assert.equal(M.displayUnsaved(M.displaySaveReduce(s, { type: "handoff" })), null)
  assert.equal(M.displayUnsaved(M.DISPLAY_SAVE_IDLE), null)
})

test("a Bar icon choice shows at once, and one made while another is written is written next, not dropped", () => {
  let s = M.barIconReduce(M.BAR_ICON_IDLE, { type: "choose", on: true })
  assert.deepEqual([s.shown, s.writing, s.queued], [true, true, null], "the first choice is written at once")
  s = M.barIconReduce(s, { type: "choose", on: false })
  assert.deepEqual([s.shown, s.writing, s.queued], [false, true, false], "the second waits behind it and shows at once")
  s = M.barIconReduce(s, { type: "written", ok: true })
  assert.deepEqual([s.shown, s.writing, s.queued, s.failed], [false, false, null, false], "the queued choice is written next")
  s = M.barIconReduce(s, { type: "written", ok: true })
  assert.deepEqual([s.shown, s.writing, s.queued], [false, null, null])
})

test("a read of the Bar icon that started before a later choice or write changes nothing", () => {
  const readAt = M.BAR_ICON_IDLE.gen
  let s = M.barIconReduce(M.BAR_ICON_IDLE, { type: "choose", on: true })
  s = M.barIconReduce(s, { type: "written", ok: true })
  // The old read answers off, from before the write.
  assert.equal(M.barIconReduce(s, { type: "read", gen: readAt, on: false }).shown, true)
  // A read that started after the write is applied.
  assert.equal(M.barIconReduce(s, { type: "read", gen: s.gen, on: false }).shown, false)
  // While a write runs, no read is applied.
  const writing = M.barIconReduce(M.BAR_ICON_IDLE, { type: "choose", on: true })
  assert.equal(M.barIconReduce(writing, { type: "read", gen: writing.gen, on: false }).shown, true)
})

test("a failed Bar icon write is reported, and the read after it says what was saved", () => {
  let s = M.barIconReduce(M.BAR_ICON_IDLE, { type: "choose", on: true })
  s = M.barIconReduce(s, { type: "written", ok: false })
  assert.deepEqual([s.failed, s.writing], [true, null])
  s = M.barIconReduce(s, { type: "read", gen: s.gen, on: false })
  assert.deepEqual([s.shown, s.failed], [false, true])
  assert.equal(M.barIconReduce(s, { type: "choose", on: true }).failed, false, "a new choice clears the note")
})

test("alwaysShow is on only for a JSON true or the string true", () => {
  assert.equal(M.alwaysShowOn(true), true)
  assert.equal(M.alwaysShowOn("true"), true)
  for (const off of [false, "false", "yes", "on", "1", 1, "TRUE", " true", null, undefined, {}, [true]]) {
    assert.equal(M.alwaysShowOn(off), false, JSON.stringify(off))
    assert.equal(M.barShown(false, false, off), false, JSON.stringify(off))
  }
})

test("the board reads alwaysShow from omarchy-bar get: exit 0 and the output true only", () => {
  assert.equal(M.barSettingOn(0, "true\n"), true)
  assert.equal(M.barSettingOn(0, "true"), true)
  for (const [code, text] of [[1, ""], [1, "true\n"], [0, "false\n"], [0, "yes\n"], [0, ""], [0, "truer"], [0, "true" + " ".repeat(100) + "x"], [-1, "true"]]) {
    assert.equal(M.barSettingOn(code, text), false, `${code} ${JSON.stringify(text).slice(0, 30)}`)
  }
  assert.equal(M.barSettingOn(0, "x".repeat(1e6)), false)
})

test("the bar icon is set and read through omarchy-bar as an argv, never a shell line, each write under the shared lock", () => {
  const lock = M.barIconLock("/run/user/1000", "/home/u/.local/state/omakeel")
  assert.equal(lock, "/run/user/1000/omakeel-bar-icon.lock")
  assert.equal(M.barIconLock("", "/home/u/.local/state/omakeel"), "/home/u/.local/state/omakeel/omakeel-bar-icon.lock")
  const set = (value) => ["flock", lock, "omarchy-bar", "set", "io.github.il00k.omakeel", "alwaysShow", value, "--json"]
  assert.deepEqual(M.barIconArgs("io.github.il00k.omakeel", true, lock), set("true"))
  assert.deepEqual(M.barIconArgs("io.github.il00k.omakeel", false, lock), set("false"))
  assert.deepEqual(M.barIconArgs("io.github.il00k.omakeel", "yes", lock), set("false"))
  assert.deepEqual(M.barIconReadArgs("io.github.il00k.omakeel"), ["omarchy-bar", "get", "io.github.il00k.omakeel", "alwaysShow"])
})

// ---- The Display section

test("the Display rows mark the current choice of each, and every label is in en.json", () => {
  const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
  const t = (key) => (en[key] === undefined ? key : en[key])
  const rows = M.displayRows(M.displaySettings({ palette: "contrast", text_size: "large" }), true, t)
  assert.deepEqual(rows.map((r) => r.key), ["palette", "text_size", "borders", "bar_icon"])
  const chosen = rows.map((r) => r.choices.filter((c) => c.selected).map((c) => c.label))
  assert.deepEqual(chosen, [["High contrast"], ["Large"], ["Normal"], ["Always show"]])
  assert.deepEqual(rows[0].choices.map((c) => c.label), ["Theme default", "Colorblind-safe", "High contrast"])
  assert.deepEqual(rows[3].choices.map((c) => c.label), ["Always show", "Hide when clear"])
  const plain = M.displayRows(M.displaySettings(null), false, t)
  assert.deepEqual(plain.map((r) => r.choices.find((c) => c.selected).value), ["theme", "normal", "normal", "clear"])
  for (const row of M.DISPLAY_ROWS) {
    for (const key of [row.label, row.hint].concat(row.choices.map((c) => c.label))) assert.ok(en[key], `${key} is in en.json`)
  }
  assert.deepEqual(M.displaySaveArgs({ palette: "colorblind" }), ["config", "--set", "palette=colorblind"])
  assert.deepEqual(M.displaySaveArgs({ text_size: "large", borders: "strong", palette: "contrast" }),
    ["config", "--set", "borders=strong", "--set", "palette=contrast", "--set", "text_size=large"])
})

// ---- Strong borders

test("strong borders are 2px and clear 3:1 against the surface inside and the popup outside, in every palette", () => {
  const failing = []
  for (const palette of ["theme"].concat(ACCESSIBLE)) {
    const style = M.borderStyle(true, palette)
    assert.equal(style.width, 2)
    assert.equal(style.alpha, 1)
    for (const [name, theme] of Object.entries(PALETTES)) {
      const p = palette === "theme" ? { ...theme, row: null } : drawn(theme, palette)
      const fg = p.foreground
      const card = over(fg, theme.background, 0.04)
      // Each bordered item: its tint (the text color for neutral ones) and its fill.
      const items = {
        card: [fg, card],
        "OWASP chip": [fg, over(fg, card, 0.07)],
        "count tile urgent": [p.urgent, over(p.urgent, theme.background, 0.12)],
        "count tile warning": [p.warning, over(p.warning, theme.background, 0.12)],
        "count tile quiet": [p.muted, over(p.muted, theme.background, 0.12)],
        "posture ok": [p.accent, over(p.accent, theme.background, 0.10)],
        "badge warning": [p.warning, over(p.warning, card, 0.18)],
        "badge ok": [p.accent, over(p.accent, card, 0.18)],
        "notice urgent": [p.urgent, over(p.urgent, theme.background, M.BADGE_TINT)],
      }
      for (const [item, [tint, fill]] of Object.entries(items)) {
        const edge = style.tint ? tint : fg
        for (const [where, surface] of [["inside", fill], ["outside", theme.background]]) {
          const ratio = contrast(edge, surface)
          if (ratio < MIN_UI_RATIO) failing.push(`${palette} ${name}: ${item} edge ${edge} ${where} is ${ratio.toFixed(2)}:1`)
        }
      }
    }
  }
  assert.deepEqual(failing, [])
  assert.deepEqual(M.borderStyle(false, "contrast"), { width: 1, alpha: 0, tint: true })
})

// ---- Keyboard focus

test("every board button, link, OWASP chip, the fix command box and the grip can take the keyboard focus and draw its ring", () => {
  const panel = fs.readFileSync(path.join(root, "Panel.qml"), "utf8")
  // One wrapper makes every Omarchy button focusable; no bare Button is left.
  assert.deepEqual(panel.match(/^\s*(?:delegate: )?Button \{/gm) || [], [])
  assert.match(panel, /component KeyButton: Button \{[^}]*focusable: root\.keyboardFocus/)
  assert.ok((panel.match(/\bKeyButton \{/g) || []).length >= 28)
  const rings = (panel.match(/FocusRing \{ target: (\w+) \}/g) || []).map((line) => line.match(/target: (\w+)/)[1])
  assert.deepEqual(rings.sort(), ["chip", "fixBox", "keyButton", "link", "resizeGrip"])
  // Each of them takes Tab only in keyboard mode, so a click never focuses it before then.
  for (const id of ["link", "chip", "fixBox"]) assert.ok(panel.includes(`activeFocusOnTab: root.keyboardFocus`), id)
  assert.equal((panel.match(/activeFocusOnTab: root\.keyboardFocus/g) || []).length, 4)
  // Links and chips are all LinkLabel or OwaspChip: no underlined Label opens a page by itself.
  assert.doesNotMatch(panel, /font\.underline: true\s+MouseArea/)
})

// ---- Calm

// Anything that loops by itself: a flashing, pulsing or spinning mark.
const LOOPING = [
  [/\bloops\s*:/, "loops:"],
  [/Animation\.Infinite/, "Animation.Infinite"],
  [/SequentialAnimation[^{]*\{[^}]*\brunning\s*:\s*true/, "SequentialAnimation with running: true"],
  [/iconSpinning\s*:\s*true/, "iconSpinning: true"],
]

function qmlFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) qmlFiles(full, out)
    else if (entry.name.endsWith(".qml")) out.push(full)
  }
  return out
}

test("nothing in the plugin flashes, pulses or spins by itself", () => {
  // The scan catches each pattern it looks for.
  for (const [pattern, name] of LOOPING) {
    const sample = { "loops:": "loops: 3", "Animation.Infinite": "loops: Animation.Infinite",
      "SequentialAnimation with running: true": "SequentialAnimation { running: true; NumberAnimation {} }",
      "iconSpinning: true": "iconSpinning: true" }[name]
    assert.match(sample, pattern, name)
  }
  const files = qmlFiles(root)
  assert.ok(files.some((f) => f.endsWith(path.sep + "Panel.qml")) && files.some((f) => f.endsWith(path.sep + "BarWidget.qml")))
  const found = []
  for (const file of files) {
    const source = fs.readFileSync(file, "utf8")
    for (const [pattern, name] of LOOPING) if (pattern.test(source)) found.push(`${path.relative(root, file)}: ${name}`)
  }
  assert.deepEqual(found, [])
})
