// The scan failed notice: the first line of the scanner's error output.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")

const M = loadModel()
const read = (file) => fs.readFileSync(path.join(root, file), "utf8")

// ---- scanner error line

test("the scan failed notice shows the first non-empty line of stderr, clipped", () => {
  assert.equal(M.errorLine("\n  Traceback (most recent call last):\n  File x\n"), "Traceback (most recent call last):")
  assert.equal(M.errorLine(""), "")
  assert.equal(M.errorLine(null), "")
  assert.equal(M.errorLine("x".repeat(500)).length, 200)
  for (const file of ["BarWidget.qml", "Panel.qml"]) {
    assert.match(read(file), /root\.lastError = Model\.errorLine\(text\)/, file)
  }
})
