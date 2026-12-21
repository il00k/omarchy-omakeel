// Clicks that must not be lost or read stale state: copying and switches.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { root } = require("./load-model")

const read = (file) => fs.readFileSync(path.join(root, file), "utf8")

// ---- copy and busy guards

test("each copy runs its own detached wl-copy, so a quick second click is never dropped", () => {
  const panel = read("Panel.qml")
  assert.doesNotMatch(panel, /id: copyProcess/)
  assert.match(panel, /Quickshell\.execDetached\(\["wl-copy", "--", text\]\)/)
})

test("a scan that fails scrolls the notices back to its message", () => {
  assert.match(read("Panel.qml"), /function onScanFailedChanged\(\) \{ if \(root\.scanFailed\) notices\.contentY = 0 \}/)
})

test("switches that rescan are disabled while a scan runs, so a click never reads a stale state", () => {
  const panel = read("Panel.qml")
  const toggles = panel.match(/onClicked: root\.setSwitch\(/g) || []
  const guarded = panel.match(/enabled: !root\.busy\s+onClicked: root\.setSwitch\(/g) || []
  assert.ok(toggles.length >= 4)
  assert.equal(guarded.length, toggles.length)
})
