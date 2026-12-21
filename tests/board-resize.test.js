// The board's resize grip: pointer positions map to an Item, never a window.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { root } = require("./load-model")

const read = (file) => fs.readFileSync(path.join(root, file), "utf8")

test("no mapToItem call passes the overlay window, which Qt rejects with a TypeError", () => {
  const files = fs.readdirSync(root).filter((file) => file.endsWith(".qml"))
  assert.ok(files.includes("Panel.qml"))
  for (const file of files)
    assert.doesNotMatch(read(file), /\bmapToItem\(\s*overlay\s*[,)]/, file)
})

test("the grip maps both the press and the drag to the overlay's content item", () => {
  const calls = read("Panel.qml").match(/\bmapToItem\(\s*overlay\.contentItem\s*,/g) || []
  assert.equal(calls.length, 2)
})

test("a double-click reset ends the drag, so a small move before release does not undo it", () => {
  const panel = read("Panel.qml")
  assert.match(panel, /if \(!pressed \|\| !dragging\) return/)
  assert.match(panel, /onDoubleClicked: \{[^}]*\bdragging = false/)
})
