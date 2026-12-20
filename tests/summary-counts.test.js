// Summary counts from latest.json, checked before the bar and board show them.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")

const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)

const CLEAN = { urgent: 0, warning: 0, quiet: 0, snoozed: 0, barVisible: false, woke: [], drift: null }
const docText = (summary, findings) => JSON.stringify({ schema: 1, summary: summary || CLEAN, findings: findings || [] })

// ---- summary counts

test("parseDocument turns a missing, negative, fractional or string count into a whole number", () => {
  const doc = M.parseDocument(docText({ urgent: "3", warning: -2, quiet: 1.7, snoozed: null, barVisible: "yes", woke: "x", drift: { newCount: "a" } }))
  assert.deepEqual(
    [doc.summary.urgent, doc.summary.warning, doc.summary.quiet, doc.summary.snoozed, doc.summary.barVisible],
    [0, 0, 1, 0, false])
  assert.deepEqual(doc.summary.woke, [])
  assert.equal(doc.summary.drift, null)
  assert.doesNotMatch(M.surfaceTooltip("alert", doc.summary, t), /NaN|undefined|-/)
  assert.equal(M.parseDocument(JSON.stringify({ schema: 1, summary: "x", findings: [] })), null)
})

test("parseDocument keeps valid counts, wake entries and drift as they are", () => {
  const summary = { urgent: 2, warning: 1, quiet: 0, snoozed: 3, barVisible: true, woke: [{ id: "pkg:a", reason: "expired" }], drift: { newCount: 1, resolvedCount: 0 } }
  const doc = M.parseDocument(docText(summary))
  assert.deepEqual(doc.summary, summary)
})
