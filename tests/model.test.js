// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const os = require("os")
const path = require("path")

const root = path.join(__dirname, "..")
// Model.js is a Qt QML `.pragma library` script with no exports, so Node cannot
// require it as is. Copy it to a temp .cjs file with the pragma dropped and a
// module.exports tail added, require that copy, then delete it. Model.js stays
// untouched, so QML loads exactly what ships.
const EXPORTS = ["parseDocument", "fill", "groups", "describe", "reachText", "wakeText", "copyable", "tooltip", "summaryLine", "driftLine", "barShown", "SCHEMA", "QUIET_ROWS"]

function loadModel() {
  const source = fs.readFileSync(path.join(root, "Model.js"), "utf8").replace(/^\.pragma library\s*/, "")
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "omakeel-model-"))
  try {
    const file = path.resolve(dir, "Model.cjs")
    fs.writeFileSync(file, source + `\nmodule.exports = { ${EXPORTS.join(", ")} }\n`)
    return require(file)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

const M = loadModel()

const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)

function finding(overrides) {
  return Object.assign({
    id: "x", category: "host-cves", kind: "cve-package", level: "quiet", reach: "none",
    params: {}, fix: null, severity: null, installed: null, fixed: null, cves: [], kev: [],
    loaded: false, fixable: false, blocked: false, new: false, snoozed: false, snoozeUntil: null,
  }, overrides)
}

function document(findings, extra) {
  return Object.assign({
    schema: M.SCHEMA, scannedAt: 1797688463, config: {}, drift: null,
    summary: { urgent: 0, warning: 0, quiet: 0, snoozed: 0, barVisible: false, woke: [], drift: null },
    findings,
  }, extra || {})
}

// ---- parseDocument

test("parseDocument returns the document for valid latest.json text", () => {
  const doc = M.parseDocument(JSON.stringify(document([finding({ id: "a", level: "urgent" })])))
  assert.equal(doc.findings.length, 1)
  assert.equal(doc.findings[0].id, "a")
})

test("parseDocument rejects text that is not JSON, empty, or too large", () => {
  assert.equal(M.parseDocument("{not json"), null)
  assert.equal(M.parseDocument(""), null)
  assert.equal(M.parseDocument(null), null)
  assert.equal(M.parseDocument("x".repeat(16 * 1024 * 1024 + 1)), null)
})

test("parseDocument rejects another schema version or a missing summary", () => {
  assert.equal(M.parseDocument(JSON.stringify(document([], { schema: 2 }))), null)
  assert.equal(M.parseDocument(JSON.stringify(Object.assign(document([]), { summary: null }))), null)
  assert.equal(M.parseDocument(JSON.stringify({ schema: 1, summary: {} })), null)
})

test("parseDocument drops findings with an unknown level or kind instead of showing a guess", () => {
  const doc = M.parseDocument(JSON.stringify(document([
    finding({ id: "ok", level: "warning", kind: "firewall-off" }),
    finding({ id: "bad-level", level: "critical", kind: "firewall-off" }),
    finding({ id: "bad-kind", level: "urgent", kind: "made-up" }),
    null,
  ])))
  assert.deepEqual(doc.findings.map((f) => f.id), ["ok"])
})

function many(count, level, extra) {
  const out = []
  for (let i = 0; i < count; i++) out.push(finding(Object.assign({ id: level + i, kind: "exposure-listener", level }, extra || {})))
  return out
}

test("a large scan still loads, with every urgent and warning finding", () => {
  const all = many(400, "urgent").concat(many(30, "warning"), many(600, "quiet"))
  const doc = M.parseDocument(JSON.stringify(document(all)))
  assert.notEqual(doc, null)
  const shown = M.groups(doc.findings)
  assert.equal(shown.urgent.length, 400)
  assert.equal(shown.warning.length, 30)
})

test("a large scan shows a bounded number of quiet and snoozed rows and counts the rest", () => {
  const all = many(600, "quiet").concat(many(70, "urgent", { snoozed: true }))
  const shown = M.groups(all)
  assert.equal(shown.quiet.length, M.QUIET_ROWS)
  assert.equal(shown.snoozed.length, M.QUIET_ROWS)
  assert.equal(shown.hidden, 600 + 70 - 2 * M.QUIET_ROWS)
})

test("a small scan hides nothing", () => {
  assert.equal(M.groups(many(3, "quiet")).hidden, 0)
})

// ---- fill

test("fill replaces %1 and %2 in order and leaves unknown placeholders alone", () => {
  assert.equal(M.fill("%1 urgent, %2 warning", [2, 5]), "2 urgent, 5 warning")
  assert.equal(M.fill("%2 then %1", ["a", "b"]), "b then a")
  assert.equal(M.fill("only %1 here", []), "only %1 here")
})

test("fill handles a repeated placeholder and zero", () => {
  assert.equal(M.fill("%1 and %1", [0]), "0 and 0")
})

// ---- groups

test("groups sorts active findings by level and moves snoozed ones aside", () => {
  const out = M.groups([
    finding({ id: "u", level: "urgent" }),
    finding({ id: "w", level: "warning" }),
    finding({ id: "q", level: "quiet" }),
    finding({ id: "s", level: "urgent", snoozed: true }),
  ])
  assert.deepEqual(out.urgent.map((f) => f.id), ["u"])
  assert.deepEqual(out.warning.map((f) => f.id), ["w"])
  assert.deepEqual(out.quiet.map((f) => f.id), ["q"])
  assert.deepEqual(out.snoozed.map((f) => f.id), ["s"])
})

// ---- describe

test("a KEV CVE says it is exploited in the wild, and names the package and CVEs", () => {
  const f = finding({
    level: "urgent", kev: ["CVE-2026-0001"], cves: ["CVE-2026-0001"], fixable: true,
    params: { package: "openssl" }, reach: "loaded",
  })
  const d = M.describe(f, t)
  assert.equal(d.title, "openssl: CVE-2026-0001")
  assert.match(d.why, /CISA/)
  assert.equal(d.reach, "Used by a running program")
})

test("a loaded fixable CVE explains the restart after the update", () => {
  const d = M.describe(finding({ level: "urgent", fixable: true, cves: ["CVE-1"], params: { package: "curl" } }), t)
  assert.match(d.why, /curl/)
  assert.match(d.why, /restart/)
})

test("a high-severity fix that is not loaded says update when convenient", () => {
  const d = M.describe(finding({ level: "warning", fixable: true, cves: ["CVE-1"], params: { package: "zlib" } }), t)
  assert.match(d.why, /zlib/)
  assert.match(d.why, /convenient/)
})

test("an unfixed CVE says there is no Arch fix yet, so nothing to install", () => {
  const d = M.describe(finding({ level: "quiet", fixable: false, cves: ["CVE-1"], params: { package: "foo" } }), t)
  assert.match(d.why, /no Arch fix/)
})

test("a quiet fixable CVE is described as low or medium severity", () => {
  const d = M.describe(finding({ level: "quiet", fixable: true, cves: ["CVE-1"], params: { package: "bar" } }), t)
  assert.match(d.why, /low or medium/)
})

test("a CVE with no CVE list shows only the package name, with no trailing colon", () => {
  const d = M.describe(finding({ level: "quiet", params: { package: "baz" } }), t)
  assert.equal(d.title, "baz")
})

test("more than two CVEs are shortened with a count", () => {
  const d = M.describe(finding({ level: "quiet", cves: ["CVE-1", "CVE-2", "CVE-3", "CVE-4"], params: { package: "p" } }), t)
  assert.equal(d.title, "p: CVE-1, CVE-2 and 2 more")
})

test("a kernel finding names the newest installed kernel and the running one", () => {
  const d = M.describe(finding({ kind: "kernel-reboot", category: "kernel", level: "urgent", params: { newest: "6.20.1-arch1", running: "6.19.3-arch1" } }), t)
  assert.equal(d.title, "Reboot to run kernel 6.20.1-arch1")
  assert.match(d.why, /6\.19\.3-arch1/)
})

test("a firewall that is off and one that is missing get different titles", () => {
  const off = M.describe(finding({ kind: "firewall-off", category: "exposure", level: "warning", params: { state: "inactive" } }), t)
  const missing = M.describe(finding({ kind: "firewall-off", category: "exposure", level: "warning", params: { state: "missing" } }), t)
  assert.equal(off.title, "The firewall (ufw) is off")
  assert.equal(missing.title, "The firewall (ufw) is not installed")
})

test("a Docker port names the container when there is one", () => {
  const withContainer = M.describe(finding({ kind: "exposure-docker", category: "exposure", level: "urgent", params: { proto: "tcp", port: 8080, containers: ["web"] } }), t)
  const bare = M.describe(finding({ kind: "exposure-docker", category: "exposure", level: "urgent", params: { proto: "tcp", port: 8080, containers: [] } }), t)
  assert.equal(withContainer.title, "Docker publishes TCP port 8080 on every interface")
  assert.match(withContainer.why, /Container: web/)
  assert.doesNotMatch(bare.why, /Container/)
})

test("a published port range names its first and last port", () => {
  const d = M.describe(finding({ kind: "exposure-docker", category: "exposure", level: "urgent", params: { proto: "udp", port: 30000, last: 40000, containers: ["game"] } }), t)
  assert.equal(d.title, "Docker publishes UDP ports 30000-40000 on every interface")
})

test("a listener that is new says so, and the blocked and open wording differs", () => {
  const blocked = M.describe(finding({ kind: "exposure-listener", category: "exposure", level: "quiet", reach: "listening", params: { proto: "udp", port: 5353, blocked: true } }), t)
  const open = M.describe(finding({ kind: "exposure-listener", category: "exposure", level: "urgent", reach: "listening", new: true, params: { proto: "tcp", port: 9000, blocked: false } }), t)
  assert.equal(blocked.title, "UDP port 5353 listens on every interface")
  assert.match(blocked.why, /drops incoming/)
  assert.equal(open.title, "New: TCP port 9000 listens on every interface")
  assert.match(open.why, /does not block/)
})

test("each tool notice has a title and a reason", () => {
  const kinds = [
    "tool-arch-audit-missing", "tool-arch-audit-failed", "tool-kev-unavailable",
    "tool-kev-stale", "tool-firewall-unknown", "tool-ss-unavailable",
  ]
  for (const kind of kinds) {
    const d = M.describe(finding({ kind, category: "tool", level: "quiet", params: { error: "boom" } }), t)
    assert.ok(d.title && !d.title.includes("tool."), kind + " title: " + d.title)
    assert.ok(d.why && !d.why.includes("tool."), kind + " why: " + d.why)
  }
})

test("arch-audit failure shows the error it reported", () => {
  const d = M.describe(finding({ kind: "tool-arch-audit-failed", category: "tool", params: { error: "timed out" } }), t)
  assert.match(d.why, /timed out/)
})

test("reachText is empty for no reach and uses the words for a real one", () => {
  assert.equal(M.reachText(finding({ reach: "none" }), t), "")
  assert.equal(M.reachText(finding({ reach: "docker" }), t), "Published by Docker")
})

// ---- wakeText

test("wakeText says why a snooze ended early", () => {
  assert.equal(M.wakeText({ id: "a", reason: "fix-available" }, t), "a woke early: a fix is now available.")
  assert.equal(M.wakeText({ id: "a", reason: "severity-changed" }, t), "a woke early: its severity changed.")
})

test("wakeText falls back to a generic reason for an unknown one", () => {
  assert.equal(M.wakeText({ id: "a", reason: "something-else" }, t), "a woke early: it changed.")
})

// ---- copyable

test("copyable returns the fix command only when it is a sensible length", () => {
  assert.equal(M.copyable(finding({ fix: "sudo pacman -Syu" })), "sudo pacman -Syu")
  assert.equal(M.copyable(finding({ fix: null })), "")
  assert.equal(M.copyable(finding({ fix: "" })), "")
  assert.equal(M.copyable(finding({ fix: "x".repeat(401) })), "")
})

// ---- summary text

test("tooltip, summaryLine and driftLine use the counts", () => {
  assert.equal(M.tooltip({ urgent: 1, warning: 2 }, t), "1 urgent, 2 warning. Click for details.")
  assert.equal(M.summaryLine({ urgent: 0, warning: 1, quiet: 4 }, t), "0 urgent, 1 warning, 4 quiet")
  assert.equal(M.driftLine({ newCount: 2, resolvedCount: 1 }, t), "Since the last scan: 2 new, 1 resolved.")
  assert.equal(M.driftLine(null, t), "")
})

// ---- the catalog covers what the model asks for

test("every reach value the scanner writes has a translated label", () => {
  for (const reach of ["loaded", "installed", "listening", "docker", "kernel", "firewall"]) {
    assert.notEqual(M.reachText(finding({ reach }), t), "", reach)
  }
})

// ---- barShown

test("the bar icon stays hidden while clean and alwaysShow is off or unset", () => {
  assert.equal(M.barShown(false, false, false), false)
  assert.equal(M.barShown(false, false, undefined), false)
  assert.equal(M.barShown(false, false, "false"), false)
})

test("the bar icon still shows on an alert or while its card is open", () => {
  assert.equal(M.barShown(true, false, false), true)
  assert.equal(M.barShown(false, true, false), true)
  assert.equal(M.barShown(false, true, undefined), true)
})

test("alwaysShow keeps the bar icon visible while clean, from a JSON true or the string true", () => {
  assert.equal(M.barShown(false, false, true), true)
  assert.equal(M.barShown(false, false, "true"), true)
})
