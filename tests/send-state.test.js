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
// An agent event answers the send that is current when it is fed in, unless
// the test names an older serial.
const run = (events, start) => events.reduce(
  (s, e) => M.sendReduce(s, e.type === "agent" && !("serial" in e) ? Object.assign({ serial: s.serial }, e) : e),
  start || M.SEND_IDLE)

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

test("a rebuilt list drops a waiting send when the selected finding changed, went away, or its prompt changed", () => {
  const reading = run([{ type: "start", finding: A }])
  const waiting = run([{ type: "agent", exitCode: 0, output: "claude", t }], reading)
  const changedA = Object.assign({}, A, { evidence: { paths: ["/home/u/.codex/config.toml"] } })
  for (const pending of [reading, waiting]) {
    for (const finding of [B, null, changedA]) {
      const s = M.sendReduce(pending, { type: "rows", finding })
      assert.equal(s.state, "", pending.state + " " + JSON.stringify(finding))
      assert.deepEqual(s.argv, [])
      assert.equal(s.finding, null)
      assert.equal(M.sendReduce(s, { type: "confirm" }).state, "", "nothing left to launch")
    }
  }
})

test("a rebuilt list keeps a waiting send when the same finding with the same prompt is still selected", () => {
  // Opening the board reads latest.json again and rebuilds the list; a Send
  // started before that read finishes must survive it.
  const sameA = JSON.parse(JSON.stringify(A))
  const reading = run([{ type: "start", finding: A }])
  const kept = M.sendReduce(reading, { type: "rows", finding: sameA, t })
  assert.equal(kept, reading)
  const waiting = run([{ type: "agent", exitCode: 0, output: "claude", t }], kept)
  assert.equal(waiting.state, "confirm")
  const stillWaiting = M.sendReduce(waiting, { type: "rows", finding: sameA, t })
  assert.equal(stillWaiting, waiting)
  assert.equal(M.sendReduce(stillWaiting, { type: "confirm" }).state, "sent")
})

test("a rescan that changes a CVE id or mirror version drops a waiting send even with the same finding id", () => {
  // CVE ids and mirror versions enter the prompt through translated templates
  // (cve.title, fix.cve.available), so comparing raw catalog keys missed them.
  const before = {
    id: "pkg:openssl", kind: "cve-package", level: "warning", fixable: true,
    cves: ["CVE-2024-1111"], kev: [], params: { package: "openssl" },
    fixCheck: { state: "available", mirrorVersion: "3.4.1-1", fixedVersion: "3.4.1-1" },
    evidence: { paths: ["/usr/bin/openssl"] },
  }
  const newCve = Object.assign({}, before, { cves: ["CVE-2024-9999"] })
  const newMirror = Object.assign({}, before, {
    fixCheck: { state: "available", mirrorVersion: "3.4.9-1", fixedVersion: "3.4.9-1" },
  })
  const reading = run([{ type: "start", finding: before }])
  const waiting = run([{ type: "agent", exitCode: 0, output: "grok", t }], reading)
  assert.equal(waiting.state, "confirm")
  assert.equal(M.sendReduce(waiting, { type: "rows", finding: JSON.parse(JSON.stringify(before)), t }), waiting)

  for (const pending of [reading, waiting]) {
    for (const next of [newCve, newMirror]) {
      // Dropped both with the real en.json translator and if a caller omits t.
      for (const ev of [{ type: "rows", finding: next, t }, { type: "rows", finding: next }]) {
        const after = M.sendReduce(pending, ev)
        assert.equal(after.state, "", pending.state + " " + JSON.stringify(next.cves))
        assert.deepEqual(after.argv, [])
        assert.equal(after.finding, null)
      }
    }
  }

  // A live language switch while confirm is open also drops the stale-language prompt.
  const otherLang = (key) => (key === "send.ask" ? "Erklaere das Risiko." : t(key))
  assert.equal(M.sendReduce(waiting, { type: "rows", finding: before, t: otherLang }).state, "")
})

test("a finished send keeps its note on its own card through a rebuild, and clears on another card", () => {
  const sent = run([{ type: "start", finding: A }, { type: "agent", exitCode: 0, output: "claude", t }, { type: "confirm" }])
  assert.equal(M.sendReduce(sent, { type: "rows", finding: A }).state, "sent")
  assert.equal(M.sendReduce(sent, { type: "rows", finding: B }).state, "")
})

test("a reply that arrives after a reset is ignored", () => {
  const started = run([{ type: "start", finding: A }])
  const reset = M.sendReduce(started, { type: "reset" })
  assert.equal(M.sendReduce(reset, { type: "agent", serial: started.serial, exitCode: 0, output: "claude", t }).state, "")
})

test("a send after a reset is not blocked or answered by the earlier lookup", () => {
  const first = run([{ type: "start", finding: A }])
  const second = run([{ type: "reset" }, { type: "start", finding: A }], first)
  assert.equal(second.state, "reading", "the click after a reset starts a new read")
  const late = M.sendReduce(second, { type: "agent", serial: first.serial, exitCode: 1, output: "", t })
  assert.equal(late, second, "the earlier lookup's exit changes nothing")
  const answered = M.sendReduce(late, { type: "agent", serial: second.serial, exitCode: 0, output: "claude", t })
  assert.equal(answered.state, "confirm")
})

test("the board resolves the default agent on exit only, and destroys each lookup and launch Process when it ends", () => {
  const panel = read("Panel.qml")
  assert.doesNotMatch(panel, /onStreamFinished: root\.onDefaultAgent/, "stdout alone must not resolve the read")
  assert.match(panel, /id: agentLookupComponent[\s\S]*?onExited: function\(exitCode\) \{\s*root\.sendEvent\(\{ type: "agent", serial: serial, exitCode: exitCode, output: agentText\.text, t: strings\.t \}\)\s*destroy\(\)/)
  assert.doesNotMatch(panel, /defaultAgentProcess/, "no shared lookup Process can block the next send")
  assert.match(panel, /id: launchComponent[\s\S]*?destroy\(\)/)
  assert.match(panel, /root\.sendEvent\(\{ type: "rows", finding: root\.selected, t: strings\.t \}\)/)
})
