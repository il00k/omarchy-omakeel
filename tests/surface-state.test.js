// The bar and board states around reading latest.json and the first scan:
// Model.readLatestResult and Model.surfaceState, which BarWidget.qml and
// Panel.qml both use. Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")

const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)
const read = (file) => fs.readFileSync(path.join(root, file), "utf8")

const CLEAN = { urgent: 0, warning: 0, quiet: 0, snoozed: 0, barVisible: false, woke: [], drift: null }
const docText = (summary, findings) => JSON.stringify({ schema: 1, summary: summary || CLEAN, findings: findings || [] })

// ---- read-latest results

test("read-latest exit 3 is no scan yet, and only exit 3", () => {
  assert.deepEqual(M.readLatestResult(3, ""), { load: "none", doc: null })
})

test("a refused, oversized, symlinked or corrupt latest.json is a load error, never no scan yet", () => {
  assert.equal(M.readLatestResult(4, "").load, "error", "read-latest refused the file")
  assert.equal(M.readLatestResult(0, "{not json").load, "error", "corrupt JSON")
  assert.equal(M.readLatestResult(0, JSON.stringify({ schema: 99 })).load, "error", "another schema")
  assert.equal(M.readLatestResult(0, "").load, "error", "empty output")
})

test("a reader that could not run is its own error, not a bad latest.json or no scan yet", () => {
  // 1: python3 ran but read-latest crashed. 2: python3 could not open the
  // script. 127: no python3. -1: the process never started.
  for (const code of [1, 2, 127, -1]) {
    assert.deepEqual(M.readLatestResult(code, ""), { load: "unavailable", doc: null }, String(code))
    assert.equal(M.readLatestResult(code, docText()).load, "unavailable", "output is not trusted on exit " + code)
  }
  const state = M.surfaceState("unavailable", false, false, null, [])
  assert.equal(state, "reader-error")
  assert.equal(M.surfaceMarked(state), true)
  assert.equal(M.surfaceTooltip(state, null, t), en["reader.failed.tooltip"])
  assert.equal(t(M.loadNotice("unavailable")), en["reader.failed"])
  assert.equal(t(M.loadNotice("error")), en["load.failed"])
  assert.equal(M.loadNotice("ok"), "")
  assert.equal(M.loadNotice("none"), "")
  assert.doesNotMatch(en["reader.failed"], /too large|a link|not a scan file/)
})

test("a valid document reads as ok", () => {
  const out = M.readLatestResult(0, docText())
  assert.equal(out.load, "ok")
  assert.equal(out.doc.schema, 1)
})

// ---- bar and board surface

test("a load error marks the bar with ? and its own tooltip, and the card says so", () => {
  const state = M.surfaceState("error", false, false, null, [])
  assert.equal(state, "load-error")
  assert.equal(M.surfaceMarked(state), true)
  assert.equal(M.surfaceTooltip(state, null, t), en["load.failed.tooltip"])
  const bar = read("BarWidget.qml")
  const panel = read("Panel.qml")
  for (const source of [bar, panel]) {
    assert.match(source, /visible: Model\.loadNotice\(root\.load\) !== ""/)
    assert.match(source, /strings\.t\(Model\.loadNotice\(root\.load\)\)/)
    assert.match(source, /Model\.readLatestResult\(/)
  }
})

test("the first scan shows as scanning, and a failed first scan marks the bar instead of hiding it", () => {
  assert.equal(M.surfaceState("none", true, false, null, []), "scanning")
  assert.equal(M.surfaceMarked("scanning"), true)
  assert.equal(M.surfaceTooltip("scanning", null, t), en.scanning)
  const failed = M.surfaceState("none", false, true, null, [])
  assert.equal(failed, "scan-error")
  assert.equal(M.surfaceMarked(failed), true)
  assert.equal(M.surfaceTooltip(failed, null, t), en["scan.failed.tooltip"])
  assert.equal(M.surfaceState("none", false, false, null, []), "none")
  assert.equal(M.surfaceMarked("none"), false)
})

test("a read document decides the bar the same way as before", () => {
  assert.equal(M.surfaceState("ok", true, true, CLEAN, []), "clear")
  assert.equal(M.surfaceMarked("clear"), false)
  assert.equal(M.surfaceState("ok", false, false, Object.assign({}, CLEAN, { barVisible: true, urgent: 1 }), []), "alert")
  assert.equal(M.surfaceTooltip("alert", { urgent: 1, warning: 2 }, t), "1 urgent, 2 warning. Click for a quick look.")
})

test("the never caption shows only before anything happened, never while scanning or after an error", () => {
  for (const file of ["BarWidget.qml", "Panel.qml"]) {
    const source = read(file)
    assert.match(source, /visible: root\.surface === "none"\s+text: strings\.t\("never"\)/, file)
  }
})
