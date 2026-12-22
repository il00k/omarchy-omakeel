// Board tabs, list keys and scrolling: Model.boardView, Model.listStep and
// Model.scrollPane, and the scroll bar every pane in Panel.qml shares.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")

const M = loadModel()
const read = (file) => fs.readFileSync(path.join(root, file), "utf8")

// ---- tabs and keys

test("the MCP tab falls back to findings when the servers are gone", () => {
  const mcp = { servers: [{ name: "x" }] }
  assert.equal(M.boardView("mcp", mcp), "mcp")
  assert.equal(M.boardView("mcp", null), "findings")
  assert.equal(M.boardView("checks", null), "checks")
  assert.equal(M.boardView("bogus", mcp), "findings")
  assert.match(read("Panel.qml"), /onMcpChanged: root\.view = Model\.boardView\(root\.view, root\.mcp\)/)
})

test("j, k and the arrows move the list only on the findings tab, and j and k type in the search box", () => {
  assert.equal(M.listStep("findings", "j", false), 1)
  assert.equal(M.listStep("findings", "down", true), 1)
  assert.equal(M.listStep("findings", "k", false), -1)
  assert.equal(M.listStep("findings", "up", true), -1)
  assert.equal(M.listStep("findings", "j", true), 0)
  assert.equal(M.listStep("findings", "k", true), 0)
  for (const view of ["mcp", "checks"]) {
    for (const key of ["j", "k", "up", "down"]) assert.equal(M.listStep(view, key, false), 0, view + " " + key)
  }
})

test("the board moves the list only by the step listStep returns", () => {
  const panel = read("Panel.qml")
  assert.doesNotMatch(panel, /selectDelta\(-?1\)/, "a fixed step bypasses listStep")
  assert.match(panel, /var key = root\.keyName\(event\.key, event\.modifiers\)\s+var step = Model\.listStep\(root\.view, key, searchField\.activeFocus, root\.quickStart\)/)
  assert.match(panel, /else if \(step !== 0\) \{\s+root\.selectDelta\(step\)/)
})

// ---- scrolling

test("Page Up, Page Down and Shift with an arrow scroll the finding's detail, and j, k and the arrows still move the list", () => {
  for (const key of ["pagedown", "pageup", "shiftdown", "shiftup"]) {
    assert.equal(M.scrollPane("findings", key, false), "detail", key)
    assert.equal(M.listStep("findings", key, false, false), 0, key + " leaves the list")
  }
  for (const key of ["j", "k", "up", "down"]) assert.equal(M.scrollPane("findings", key, false), "", key)
})

test("on the MCP and Checks tabs every scroll key scrolls the tab", () => {
  for (const view of ["mcp", "checks"]) {
    for (const key of ["j", "k", "up", "down", "shiftdown", "shiftup", "pagedown", "pageup"])
      assert.equal(M.scrollPane(view, key, false), "other", view + " " + key)
  }
})

test("the Quick Start takes every scroll key while it is open, and other keys scroll nothing", () => {
  for (const view of ["findings", "mcp", "checks"]) {
    for (const key of ["j", "k", "up", "down", "shiftdown", "shiftup", "pagedown", "pageup"]) assert.equal(M.scrollPane(view, key, true), "quickstart")
    assert.equal(M.scrollPane(view, "", true), "")
    assert.equal(M.scrollPane(view, "", false), "")
  }
})

test("the board scrolls only the pane scrollPane names, by the step scrollTo returns", () => {
  const panel = read("Panel.qml")
  assert.match(panel, /readonly property var scrollPanes: \(\{ quickstart: quickStartFlick, detail: detailFlick, other: otherFlick \}\)/)
  assert.match(panel, /var pane = root\.scrollPanes\[Model\.scrollPane\(root\.view, key, root\.quickStart\)\]/)
  assert.match(panel, /else if \(pane\) \{\s+pane\.contentY = Model\.scrollTo\(pane\.contentY, key, pane\.height, pane\.contentHeight, root\.findingRowHeight\)/)
  assert.match(panel, /if \(key === Qt\.Key_Down\) return shift \? "shiftdown" : "down"/)
})

// Every Flickable and ListView in Panel.qml, by id, with its own block.
function panes() {
  const lines = read("Panel.qml").split("\n")
  const out = []
  lines.forEach((line, at) => {
    if (!/^\s*(Flickable|ListView) \{$/.test(line)) return
    const indent = line.match(/^ */)[0]
    const end = lines.findIndex((l, i) => i > at && l === indent + "}")
    const block = lines.slice(at, end + 1).join("\n")
    out.push({ id: block.match(/^\s*id: (\w+)/m)[1], block, indent })
  })
  return out
}

test("every pane that scrolls has the board's scroll bar, Omarchy's wheel handler, and room beside its content", () => {
  const found = panes()
  assert.deepEqual(found.map((p) => p.id).sort(), ["detailFlick", "findingList", "notices", "otherFlick", "quickStartFlick"])
  for (const { id, block, indent } of found) {
    const own = new RegExp("^" + indent + "  Controls\\.ScrollBar\\.vertical: PaneBar \\{ id: (\\w+); pane: " + id + " \\}$", "m")
    const bar = block.match(own)
    assert.ok(bar, id + " has the board's scroll bar")
    assert.match(block, new RegExp("^" + indent + "  WheelScroll \\{ flickable: " + id + " \\}$", "m"), id + " has WheelScroll")
    // The content stands clear of the bar on the trailing side, mirrored: by
    // its x and width, or for the list's rows by an anchor margin, which mirrors itself.
    const room = bar[1] + "\\.room"
    const placed = new RegExp("x: \\w+\\.LayoutMirroring\\.enabled \\? " + room + " : 0\\s+width: [\\w.]+\\.width - " + room).test(block)
      || new RegExp("anchors\\.fill: parent\\s+anchors\\.rightMargin: " + room).test(block)
    assert.ok(placed, id + " keeps a mirrored gutter")
  }
})

test("the scroll bar is always on while its pane overflows, keeps one width, and draws only the colors theme-contrast.test.js measures", () => {
  const bar = read("Panel.qml").match(/component PaneBar: Controls\.ScrollBar \{[\s\S]*?\n  \}\n/)
  assert.ok(bar, "PaneBar is an inline component of Panel.qml")
  const source = bar[0]
  assert.match(source, /overflows: paneBar\.pane\.contentHeight > paneBar\.pane\.height \+ 1/)
  assert.match(source, /policy: paneBar\.overflows \? Controls\.ScrollBar\.AlwaysOn : Controls\.ScrollBar\.AlwaysOff/)
  assert.match(source, /room: paneBar\.width \+ Style\.space\(12\)/)
  assert.deepEqual(source.match(/\bcolor: [^\n]*/g), [
    "color: paneBar.hot ? root.foreground : root.tinted(root.foreground, Model.SCROLL_HANDLE_ALPHA)",
    "color: root.tinted(root.foreground, Model.SCROLL_TRACK_ALPHA)",
  ])
})
