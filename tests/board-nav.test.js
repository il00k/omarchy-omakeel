// Board tabs and list keys: Model.boardView and Model.listStep.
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
  assert.match(panel, /var key = root\.keyName\(event\.key\)\s+var step = Model\.listStep\(root\.view, key, searchField\.activeFocus, root\.quickStart\)/)
  assert.match(panel, /else if \(step !== 0\) \{\s+root\.selectDelta\(step\)/)
})
