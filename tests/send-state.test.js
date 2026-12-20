// Send to agent as a state machine: Model.sendReduce, which Panel.qml drives.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")

const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)
const read = (file) => fs.readFileSync(path.join(root, file), "utf8")

// ---- Send to agent

const A = { id: "agent:a", kind: "agent-plaintext-secret", level: "warning", params: { path: "/home/u/.claude/settings.json" }, evidence: {} }
const B = Object.assign({}, A, { id: "agent:b" })
const run = (events, start) => events.reduce((s, e) => M.sendReduce(s, e), start || M.SEND_IDLE)

test("a failed default-agent read is a failure even when stdout ended empty", () => {
  const s = run([{ type: "start", finding: A }, { type: "agent", exitCode: 1, output: "", t }])
  assert.equal(s.state, "failed")
})

test("a clean read with no default agent is none, and a known agent waits for confirmation", () => {
  assert.equal(run([{ type: "start", finding: A }, { type: "agent", exitCode: 0, output: "", t }]).state, "none")
  const s = run([{ type: "start", finding: A }, { type: "agent", exitCode: 0, output: "claude\n", t }])
  assert.equal(s.state, "confirm")
  assert.ok(s.argv.length > 0)
  assert.equal(s.finding.id, "agent:a")
})

test("confirm launches once and cancel launches nothing", () => {
  const waiting = run([{ type: "start", finding: A }, { type: "agent", exitCode: 0, output: "claude", t }])
  const sent = M.sendReduce(waiting, { type: "confirm" })
  assert.equal(sent.state, "sent")
  assert.deepEqual(sent.argv, [])
  assert.equal(M.sendReduce(sent, { type: "confirm" }), sent, "a second confirm does nothing")
  const cancelled = M.sendReduce(waiting, { type: "cancel" })
  assert.equal(cancelled.state, "cancelled")
  assert.deepEqual(cancelled.argv, [])
})

test("an earlier launch's exit cannot mark a later send failed", () => {
  const first = run([{ type: "start", finding: A }, { type: "agent", exitCode: 0, output: "claude", t }, { type: "confirm" }])
  const firstSerial = first.serial
  const second = run([{ type: "reset" }, { type: "start", finding: B }, { type: "agent", exitCode: 0, output: "claude", t }, { type: "confirm" }], first)
  const after = M.sendReduce(second, { type: "launched", serial: firstSerial, exitCode: 1 })
  assert.equal(after.state, "sent")
  assert.equal(after.finding.id, "agent:b")
  assert.equal(M.sendReduce(second, { type: "launched", serial: second.serial, exitCode: 1 }).state, "failed")
  assert.equal(M.sendReduce(second, { type: "launched", serial: second.serial, exitCode: 0 }).state, "sent")
})

test("a rebuilt list drops a waiting confirmation, so Launch cannot send the wrong finding", () => {
  const waiting = run([{ type: "start", finding: A }, { type: "agent", exitCode: 0, output: "claude", t }])
  for (const selectedId of ["agent:a", "agent:b", ""]) {
    const s = M.sendReduce(waiting, { type: "rows", selectedId })
    assert.equal(s.state, "", selectedId)
    assert.deepEqual(s.argv, [])
    assert.equal(s.finding, null)
    assert.equal(M.sendReduce(s, { type: "confirm" }).state, "", "nothing left to launch")
  }
  const reading = run([{ type: "start", finding: A }])
  assert.equal(M.sendReduce(reading, { type: "rows", selectedId: "agent:a" }).state, "")
})

test("a finished send keeps its note on its own card through a rebuild, and clears on another card", () => {
  const sent = run([{ type: "start", finding: A }, { type: "agent", exitCode: 0, output: "claude", t }, { type: "confirm" }])
  assert.equal(M.sendReduce(sent, { type: "rows", selectedId: "agent:a" }).state, "sent")
  assert.equal(M.sendReduce(sent, { type: "rows", selectedId: "agent:b" }).state, "")
})

test("a reply that arrives after a reset is ignored", () => {
  const reset = run([{ type: "start", finding: A }, { type: "reset" }])
  assert.equal(M.sendReduce(reset, { type: "agent", exitCode: 0, output: "claude", t }).state, "")
})

test("the board resolves the default agent on exit only, and destroys each launch Process when it ends", () => {
  const panel = read("Panel.qml")
  assert.doesNotMatch(panel, /onStreamFinished: root\.onDefaultAgent/, "stdout alone must not resolve the read")
  assert.match(panel, /id: defaultAgentProcess[\s\S]*?onExited: function\(exitCode\) \{\s*root\.sendEvent\(\{ type: "agent", exitCode: exitCode, output: agentText\.text, t: strings\.t \}\)/)
  assert.match(panel, /id: launchComponent[\s\S]*?destroy\(\)/)
  assert.match(panel, /root\.sendEvent\(\{ type: "rows", selectedId: root\.selectedId \}\)/)
})
