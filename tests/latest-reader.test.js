// The bar widget and the board must never load latest.json into shell memory
// before its size is checked. Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { root } = require("./load-model")

for (const file of ["BarWidget.qml", "Panel.qml"]) {
  test(file + " watches latest.json without reading it and reads it through the bounded reader", () => {
    const src = fs.readFileSync(path.join(root, file), "utf8")
    const view = src.slice(src.indexOf("id: latestFile"), src.indexOf("id: latestReader"))
    assert.ok(view.indexOf("preload: false") >= 0, "preload off")
    assert.ok(view.indexOf("blockAllReads: true") >= 0, "reads blocked")
    assert.equal(/\btext\(\)/.test(src), false, "never calls FileView text()")
    assert.equal(/\bdata\(\)/.test(src), false, "never calls FileView data()")
    assert.equal(src.indexOf("latestFile.reload()"), -1, "never reloads the FileView")
    assert.ok(src.indexOf('command: ["python3", root.scannerPath, "read-latest"]') >= 0)
  })
}
