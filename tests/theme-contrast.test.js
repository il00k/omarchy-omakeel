// Text contrast for the board and bar card, on the stock Omarchy palettes.
//
// The fixture palettes and the helpers are in tests/contrast.js.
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

const { loadModel } = require("./load-model")
const { THEMES_DIR, MIN_RATIO, MIN_UI_RATIO, PALETTES, KEYS, fromTheme, contrast, over, textPairs } = require("./contrast")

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

test("the board's scroll bar handle clears 3:1 at rest and highlighted, on its track and the popup, on every stock palette", () => {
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
