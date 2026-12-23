// The board's words, shapes and actions for the machine scan: developer tools and kernel flaws.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")
const { MACHINE_SAMPLES, MACHINE_SUMMARY, runtime, kernelFlaw } = require("./machine-samples")

const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)
const byId = (id) => MACHINE_SAMPLES.find((f) => f.id === id)

function doc(extra) {
  return Object.assign({ schema: M.SCHEMA, scannedAt: 1766400000, config: {}, summary: {}, findings: [], machine: MACHINE_SUMMARY }, extra || {})
}

test("parseDocument keeps every machine scan kind the scanner writes", () => {
  const parsed = M.parseDocument(JSON.stringify({
    schema: M.SCHEMA, scannedAt: 1, summary: { urgent: 3, warning: 3, quiet: 5, snoozed: 0, dismissed: 0 },
    findings: MACHINE_SAMPLES.concat([{ id: "y", level: "quiet", kind: "runtime-made-up" }]),
  }))
  assert.equal(parsed.findings.length, MACHINE_SAMPLES.length)
  assert.deepEqual(new Set(MACHINE_SAMPLES.map((f) => f.kind)), new Set(M.MACHINE_KINDS))
})

test("every machine finding has its own plain title, reason and fix, with every blank filled", () => {
  for (const f of MACHINE_SAMPLES) {
    const words = M.describe(f, t)
    const plan = M.fixPlan(f, t)
    assert.notEqual(words.title, f.kind, f.id + " has a title")
    assert.notEqual(words.why, en["board.why.fallback"], f.id + " has a reason")
    assert.notEqual(plan.guidance, en["fix.none"], f.id + " has a fix")
    for (const text of [words.title, words.why, plan.guidance, M.rowContext(f, t)]) {
      assert.doesNotMatch(text, /%\d|undefined|null/, f.id + ": " + text)
    }
  }
})

test("the real Node.js case names the version, where it came from, the fix and the command to copy", () => {
  const f = byId("runtime:node:26.13.1")
  const words = M.describe(f, t)
  assert.equal(words.title, "Node.js 26.13.1 has a known security flaw")
  assert.match(words.why, /uses by default/)
  assert.match(words.why, /Version 26\.15\.1 fixes it/)
  assert.equal(words.reach, en["reach.runtime-active"])
  const plan = M.fixPlan(f, t)
  assert.equal(plan.command, "mise use -g node@26.15.1")
  assert.match(plan.guidance, /never runs/)
  assert.deepEqual(M.reachDetail(f, t), [en["reach.runtime-active"], "Installed by mise at ~/.local/share/mise/installs/node/26.13.1"])
  assert.equal(M.versionLine(f, t), "Installed 26.13.1, fixed in 26.15.1")
  assert.equal(M.rowContext(f, t), "26.13.1 · mise · in use")
  assert.deepEqual(M.proofLines(f.evidence), f.evidence.proof.split("\n"))
})

test("a version only installed says it matters less and offers to remove it", () => {
  const f = byId("runtime:node:26.15.0")
  assert.match(M.describe(f, t).why, /not your default version, so it matters less/)
  const plan = M.fixPlan(f, t)
  assert.equal(plan.command, "mise uninstall node@26.15.0")
  assert.match(plan.guidance, /If no project needs Node\.js 26\.15\.0 any more/)
  assert.equal(M.rowContext(f, t), "26.15.0 · mise · installed, not default")
})

test("a version whose default OmaKeel could not tell says so and offers no command", () => {
  const f = byId("runtime:node:26.12.0")
  assert.match(M.describe(f, t).why, /could not tell whether it is your default version/)
  const plan = M.fixPlan(f, t)
  assert.equal(plan.command, "")
  assert.match(plan.guidance, /shows no command/)
  assert.equal(M.rowContext(f, t), "26.12.0 · nvm · default unknown")
})

test("tools that were found but could not be checked are never called none found", () => {
  const machine = { runtimes: { tools: [{ label: "Ruby", version: "3.4.1", manager: "path", active: true, status: "no-feed" }] },
    kernel: null, feeds: { state: "fresh" } }
  assert.equal(M.machineCard(doc({ machine }), t, "today").summary, "Found 1 developer tools on today, but none could be checked against a security list.")
  assert.equal(M.postureRows(doc({ machine }), t).find((r) => r.key === "machine").value, "1 dev tools found, not checked")
  const withKernel = Object.assign({}, machine, { kernel: MACHINE_SUMMARY.kernel })
  assert.match(M.machineCard(doc({ machine: withKernel }), t, "today").summary, /^Found 1 developer tools, none of which could be checked/)
})

test("default unknown with no fix yet never points at a fixed release", () => {
  const plan = M.fixPlan(runtime("u", { fixed: null }, { reach: "runtime-unsure" }), t)
  assert.equal(plan.command, "")
  assert.doesNotMatch(plan.guidance, /fixed release named/)
  assert.match(plan.guidance, /No fixed release is out yet/)
})

test("a kernel issue OmaKeel could not read is named on the card", () => {
  const kernel = Object.assign({}, MACHINE_SUMMARY.kernel, { flagged: 0, listed: 3, checked: 3, unreadable: 1 })
  const card = M.machineCard(doc({ machine: Object.assign({}, MACHINE_SUMMARY, { kernel }) }), t, "x")
  assert.ok(card.lines.includes("Linux kernel 7.3.10 (7.3.10-4-omarchy) · 3 known issues for this version, none rated High or Critical · could not tell for 1"), JSON.stringify(card.lines))
})

test("a line that gets no more fixes says the fix is on a newer line", () => {
  const f = runtime("runtime:node:18.20.0", { version: "18.20.0", fixed: "20.18.2", newLine: true }, { reach: "runtime-active", level: "urgent", loaded: true, fix: "mise use -g node@20.18.2" })
  assert.match(M.describe(f, t).why, /No fix is coming for its version line: the fix is in 20\.18\.2, on a newer line/)
  const plan = M.fixPlan(f, t)
  assert.equal(plan.command, "mise use -g node@20.18.2")
  assert.match(plan.guidance, /newer line that still gets security fixes/)
})

test("with no fixed release, or no command, the words never point at a command", () => {
  const nofix = M.fixPlan(byId("runtime:node:18.20.0"), t)
  assert.equal(nofix.command, "")
  assert.match(nofix.guidance, /no fixed release yet/)
  assert.match(M.describe(byId("runtime:node:18.20.0"), t).why, /No fixed release is out/)
  const manual = M.fixPlan(byId("runtime:node:26.14.0"), t)
  assert.equal(manual.command, "")
  assert.match(manual.guidance, /shows no command/)
  assert.doesNotMatch(manual.guidance, /command shown/)
  assert.match(manual.guidance, /\/opt\/node\/bin\/node/)
})

test("each kernel exposure state has its own words and shape, never colour alone", () => {
  const shapes = {}
  for (const [reach, word, why] of [
    ["exposure-active", "Active exposure", /is loaded right now, so this computer is exposed/],
    ["exposure-not-loaded", "Not exposed right now (module not loaded)", /not exposed at the moment.*update the kernel when a fix is available/],
    ["exposure-reboot", "Fix installed, reboot needed", /Restarting finishes the update/],
    ["exposure-unknown", "Exposure unknown", /cannot tell whether this computer is exposed/],
  ]) {
    const f = MACHINE_SAMPLES.find((x) => x.kind === "kernel-cve" && x.reach === reach)
    const reachLine = M.reachText(f, t)
    assert.ok(reachLine.indexOf(word) >= 0, reach + ": " + reachLine)
    const glyph = reachLine.split(" ")[0]
    assert.equal(glyph, M.EXPOSURE[reach].glyph)
    assert.ok(!Object.values(M.STATUS).some((s) => s.glyph === glyph) || glyph === "?", reach + " never reuses a level's shape")
    shapes[glyph] = true
    assert.match(M.describe(f, t).why, why)
    assert.ok(M.rowContext(f, t).indexOf(glyph) >= 0, reach + ": the row shows the shape")
  }
  assert.equal(Object.keys(shapes).length, 4, "four states, four shapes")
})

test("the real Dirty Wrap case reads plainly and names the module", () => {
  const f = byId("kernel-cve:CVE-2026-145930:exposure-not-loaded")
  const words = M.describe(f, t)
  assert.equal(words.title, "Your Linux kernel (7.3.10) has a known security flaw: CVE-2026-145930")
  assert.match(words.why, /The part of Linux this flaw is in \(tls\) is not loaded right now/)
  assert.ok(M.reachDetail(f, t).includes("The part of Linux it is in (a kernel module): tls"))
  assert.equal(M.rowContext(f, t), "CVE-2026-145930 · \u25A1 Not exposed right now")
  const plan = M.fixPlan(f, t)
  assert.equal(plan.command, "omarchy update")
  assert.match(plan.guidance, /Linux 7\.3\.11 and newer/)
  const reboot = M.fixPlan(byId("kernel-cve:CVE-2026-145930:exposure-reboot"), t)
  assert.equal(reboot.command, "systemctl reboot")
  assert.match(M.describe(byId("kernel-cve:CVE-2026-145930:exposure-reboot"), t).why, /\(7\.3\.11\) is already installed/)
})

test("an unknown reach is read as Exposure unknown, not as a guess", () => {
  const f = kernelFlaw("exposure-made-up")
  assert.match(M.reachText(f, t), /^\? Exposure unknown/)
})

test("upstream CVEs open NVD and hide the Arch tracker link; Arch CVEs keep both", () => {
  const [row] = M.cveLinks(byId("runtime:node:26.13.1"), t)
  assert.equal(row.primary, "https://nvd.nist.gov/vuln/detail/CVE-2026-143945")
  assert.equal(row.showArch, false)
  assert.equal(row.description, en["cve.type.upstream"])
  const arch = M.cveLinks({ cves: ["CVE-2024-1"], cveDetails: [{ id: "CVE-2024-1", type: "denial of service" }] }, t)
  assert.equal(arch.length, 0, "an invalid id never becomes a link")
  const [kept] = M.cveLinks({ cves: ["CVE-2024-1234"], cveDetails: [{ id: "CVE-2024-1234", type: "denial of service" }] }, t)
  assert.equal(kept.primary, "https://security.archlinux.org/CVE-2024-1234")
  assert.equal(kept.showArch, true)
})

test("dismiss and snooze follow the scanner's marks: an urgent active exposure can be acknowledged, not dismissed", () => {
  const active = M.findingActions(byId("kernel-cve:CVE-2026-145930:exposure-active"), false)
  const quiet = M.findingActions(byId("kernel-cve:CVE-2026-145930:exposure-not-loaded"), false)
  assert.ok(active.acknowledge, JSON.stringify(active))
  assert.equal(active.dismiss, false)
  assert.equal(quiet.dismiss, true)
  const note = M.findingActions(byId("tool:mise"), false)
  assert.equal(note.dismiss, false)
})

test("the search box finds a tool by name, version or CVE", () => {
  const f = byId("runtime:node:26.13.1")
  for (const query of ["node.js", "26.13.1", "CVE-2026-143945", "mise"]) assert.ok(M.matchesQuery(f, query), query)
  assert.ok(M.matchesQuery(byId("kernel-cve:CVE-2026-145930:exposure-active"), "145930"))
})

test("the stale note names the day the saved results are from", () => {
  const f = byId("tool:machine-feeds-stale")
  assert.match(M.describe(f, t).why, /results it saved on 2025-12-21/)
})

test("the Checks tab lists both machine scan switches, on by default, in plain words", () => {
  const rows = M.switchRows({}, t)
  const runtimes = rows.find((r) => r.key === "runtimes")
  const kernel = rows.find((r) => r.key === "kernel_cves")
  assert.equal(runtimes.label, "Developer tools (Node.js, Python, Go and more)")
  assert.equal(kernel.label, "Kernel security fixes")
  for (const row of [runtimes, kernel]) {
    assert.equal(row.on, true)
    assert.equal(row.defaultOn, true)
    assert.match(row.hint, /On by default/)
    assert.match(row.hint, /version number/)
  }
  assert.equal(M.switchRows({ runtimes: false }, t).find((r) => r.key === "runtimes").on, false)
})

test("the Machine scan tile says what was checked, and is muted when off or unreachable", () => {
  const tile = M.postureRows(doc(), t).find((r) => r.key === "machine")
  assert.deepEqual([tile.label, tile.value, tile.tone], ["Machine scan", "4 dev tools, kernel 7.3.10", "ok"], "Ruby, with no list to check, is not counted; a partly read tool is")
  const offline = M.postureRows(doc({ machine: Object.assign({}, MACHINE_SUMMARY, { feeds: { state: "unavailable" } }) }), t).find((r) => r.key === "machine")
  assert.deepEqual([offline.value, offline.tone], ["Lists not reached", "muted"])
  const partly = M.postureRows(doc({ machine: Object.assign({}, MACHINE_SUMMARY, { feeds: { state: "unavailable", answered: true } }) }), t).find((r) => r.key === "machine")
  assert.equal(partly.tone, "ok", "one list down while others answered is not a total outage")
  const off = M.postureRows(doc({ machine: { runtimes: null, kernel: null, feeds: { state: "off" } } }), t).find((r) => r.key === "machine")
  assert.deepEqual([off.value, off.tone], [en["posture.off"], "muted"])
  const older = M.postureRows(doc({ machine: undefined }), t).find((r) => r.key === "machine")
  assert.equal(older.tone, "muted")
})

test("the Machine scan card shows that a clean machine was scanned, tool by tool", () => {
  const card = M.machineCard(doc(), t, "12/22/26 9:00 AM")
  assert.equal(card.summary, "Checked 4 developer tools and your running kernel (7.3.10) on 12/22/26 9:00 AM.")
  assert.deepEqual(card.lines, [
    "Node.js 26.13.1 · mise · in use · serious flaw found, see Findings",
    "Node.js 26.15.1 · mise · installed, not default · no serious known flaw",
    "Python 3.14.10 · pacman · in use · checked by the Arch advisory check",
    "Ruby 3.4.1 · on PATH · in use · no security list to check against yet",
    "pnpm 10.30.3 · asdf · default unknown · checked, but some issues could not be read",
    "Linux kernel 7.3.10 (7.3.10-4-omarchy) · serious known flaws: 1, see Findings",
    "Reboot needed to finish a kernel update (7.3.11 is installed).",
  ])
})

test("the card says when results are saved, unreachable, cut short, or not checked", () => {
  const stale = M.machineCard(doc({ machine: Object.assign({}, MACHINE_SUMMARY, { feeds: { state: "stale", savedAt: 1766300000 } }) }), t, "x")
  assert.ok(stale.lines.includes("Using saved results from 2025-12-21."))
  const offline = M.machineCard(doc({ machine: Object.assign({}, MACHINE_SUMMARY, { feeds: { state: "unavailable" } }) }), t, "x")
  assert.ok(offline.lines.includes(en["machine.card.offline"]))
  const partial = M.machineCard(doc({ machine: Object.assign({}, MACHINE_SUMMARY, { feeds: { state: "partial" } }) }), t, "x")
  assert.ok(partial.lines.includes(en["machine.card.partial"]))
  assert.equal(M.machineCard(doc({ config: { runtimes: false, kernel_cves: false } }), t, "x").summary, en["machine.card.off"])
  assert.equal(M.machineCard(doc({ machine: undefined }), t, "x").summary, en["machine.card.waiting"])
  const clean = M.machineCard(doc({ machine: { runtimes: { tools: [] }, kernel: { state: "ok", upstream: "7.3.10", release: "r", listed: 0, checked: 0, complete: true }, feeds: { state: "fresh" } } }), t, "today")
  assert.equal(clean.summary, "Found no developer tools outside pacman, and checked your running kernel (7.3.10) on today.")
  assert.deepEqual(clean.lines, ["Linux kernel 7.3.10 (r) · no known issue listed for this version"])
  // OSV never answered: the kernel is not called checked, and never "no known issue".
  const unanswered = M.machineCard(doc({ machine: { runtimes: { tools: [] }, kernel: { state: "ok", upstream: "7.3.10", release: "r", listed: 0, checked: 0, complete: false }, feeds: { state: "unavailable" } } }), t, "today")
  assert.equal(unanswered.summary, "Found no developer tools outside pacman on today.")
  assert.ok(unanswered.lines.includes("Linux kernel 7.3.10 (r) · not checked this time: the security list could not be reached"), JSON.stringify(unanswered.lines))
  // Only the most relevant 25 of 2400 were read: the card says so.
  const some = M.machineCard(doc({ machine: { runtimes: null, kernel: { state: "ok", upstream: "7.3.10", release: "r", listed: 2400, checked: 25, complete: false }, feeds: { state: "partial" } } }), t, "today")
  assert.ok(some.lines.includes("Linux kernel 7.3.10 (r) · checked the 25 most relevant of 2400 known issues for this version, none rated High or Critical"), JSON.stringify(some.lines))
  const unknown = M.machineCard(doc({ machine: { runtimes: null, kernel: { state: "unknown-version" }, feeds: {} } }), t, "x")
  assert.ok(unknown.lines.includes(en["machine.card.kernel.unknown"]))
})

test("hostile machine summaries are dropped or clipped, never shown raw", () => {
  const hostile = {
    runtimes: { tools: [
      { label: "Node\u0000.js\n<b>", version: "1.0.0", manager: "mise", status: "checked" },
      { label: "Evil", version: "1.0.0", manager: "rm -rf", status: "checked" },
      { label: "Evil", version: "1.0.0", manager: "mise", status: "pwned" },
      { label: 7, version: "1.0.0", manager: "mise", status: "checked" },
      null,
    ].concat(Array.from({ length: 30 }, (_, n) => ({ label: "T", version: "1." + n, manager: "path", status: "no-feed" }))) },
    kernel: { state: "ok", upstream: "7.3.10\n", release: "x".repeat(500), listed: -5, flagged: "lots" },
    feeds: { state: "stale", savedAt: "yesterday" },
  }
  const card = M.machineCard(doc({ machine: hostile }), t, "x")
  assert.equal(card.lines[0], "Node .js <b> 1.0.0 · mise · installed, not default · no serious known flaw")
  assert.equal(card.lines.filter((line) => /Evil/.test(line)).length, 0)
  assert.ok(card.lines.includes("and 11 more"))
  for (const line of card.lines) assert.doesNotMatch(line, /[\u0000-\u001f]/)
  assert.ok(!card.lines.some((line) => /saved results/.test(line)), "a date that is not a timestamp is not shown")
})

test("the Quick Start names the machine scan and says only version numbers are sent", () => {
  const lines = M.QUICK_START.flatMap((card) => card.lines)
  assert.ok(lines.includes("quickstart.checks.kernel"))
  assert.match(en["quickstart.checks.kernel"], /developer tools/)
  assert.match(en["quickstart.checks.kernel"], /Only version numbers are sent/)
})

test("every new string is plain: no unexplained jargon words in titles", () => {
  for (const key of Object.keys(en).filter((k) => /^machine\.(runtime|kernel)\..*title$/.test(k))) {
    assert.doesNotMatch(en[key], /\b(CVSS|OSV|semver|kTLS|ABI)\b/, key)
  }
})

test("every catalog key the machine kinds can ask for exists", () => {
  const samples = MACHINE_SAMPLES.concat([
    runtime("a", { fixed: null }, { reach: "runtime-installed", fix: "mise uninstall node@1.0.0" }),
    kernelFlaw("exposure-active", { fixed: null }),
    runtime("b", { fixed: "20.18.2", newLine: true }, { reach: "runtime-active", fix: "mise use -g node@20.18.2" }),
    runtime("c", { fixed: null }, { reach: "runtime-unsure" }),
    runtime("d", { fixed: "26.15.1" }, { reach: "runtime-unsure" }),
  ])
  for (const f of samples) {
    const base = M.keyBase(f)
    for (const key of [base + ".title", base + "." + M.whySuffix(f), base + "." + M.fixSuffix(f)]) {
      assert.ok(Object.prototype.hasOwnProperty.call(en, key), f.id + ": " + key)
    }
  }
})
