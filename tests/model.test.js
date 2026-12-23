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
const EXPORTS = ["parseDocument", "fill", "describe", "reachText", "wakeText", "copyable", "tooltip", "driftLine", "barShown", "SCHEMA", "BAR_PREVIEW", "isCveId", "safeUrl", "cveLinks", "findingStatus", "matchesQuery", "matchesFilter", "boardFindings", "barPreview", "indexOfFinding", "quietSummary", "reachDetail", "filterCounts", "postureRows", "typeText", "isLocalPath", "isTextPath", "fileUrl", "openTarget", "evidencePaths", "proofLines", "copyablePath", "fixPlan", "rowContext", "rowSubtitle", "versionLine", "mirrorLine", "SECONDARY_ALPHA", "BADGE_TINT", "barState", "coverageLine", "barHeadline", "BOARD_FILTERS", "shownLevel", "findingActions", "actionArgs", "actionReduce", "actionText", "ACTION_IDLE", "ACTION_EXIT_CHANGED"]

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
  assert.equal(M.boardFindings(doc.findings, "urgent", "").length, 400)
  assert.equal(M.boardFindings(doc.findings, "warning", "").length, 30)
  assert.equal(M.boardFindings(doc.findings, "quiet", "").length, 600)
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

test("fill does not expand placeholders inside substituted values", () => {
  assert.equal(M.fill("%1 woke early: %2.", ["id%23with%25pct", "it changed"]), "id%23with%25pct woke early: it changed.")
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

test("wakeText preserves percent-escaped finding ids without expanding %2", () => {
  const id = "agent:mcp-drift:/h/.grok/a%23b.json:1##project:/a%7Cb|c"
  assert.equal(M.wakeText({ id, reason: "changed" }, t), `${id} woke early: it changed.`)
})

// ---- copyable

test("copyable returns the fix command only when it is a sensible length", () => {
  assert.equal(M.copyable(finding({ fix: "sudo pacman -Syu" })), "sudo pacman -Syu")
  assert.equal(M.copyable(finding({ fix: null })), "")
  assert.equal(M.copyable(finding({ fix: "" })), "")
  assert.equal(M.copyable(finding({ fix: "x".repeat(401) })), "")
})

// ---- summary text

test("tooltip and driftLine use the counts", () => {
  assert.equal(M.tooltip({ urgent: 1, warning: 2 }, t), "1 urgent, 2 warning. Click for a quick look.")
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

// ---- CVE ids and allowlisted tracker URLs

test("isCveId accepts CVE-YYYY-N with at least four digits and rejects everything else", () => {
  assert.equal(M.isCveId("CVE-2026-1234"), true)
  assert.equal(M.isCveId("CVE-1999-0001"), true)
  assert.equal(M.isCveId("CVE-2026-12345"), true)
  assert.equal(M.isCveId("CVE-2026-123"), false)
  assert.equal(M.isCveId("cve-2026-1234"), false)
  assert.equal(M.isCveId("CVE-2026-1234/../x"), false)
  assert.equal(M.isCveId("https://security.archlinux.org/CVE-2026-1234"), false)
  assert.equal(M.isCveId(""), false)
  assert.equal(M.isCveId(null), false)
})

test("safeUrl keeps only the two allowlisted tracker URLs with a valid CVE id", () => {
  assert.equal(M.safeUrl("https://security.archlinux.org/CVE-2026-1234"), "https://security.archlinux.org/CVE-2026-1234")
  assert.equal(M.safeUrl("https://nvd.nist.gov/vuln/detail/CVE-2026-1234"), "https://nvd.nist.gov/vuln/detail/CVE-2026-1234")
  assert.equal(M.safeUrl("https://security.archlinux.org/CVE-2026-123"), "")
  assert.equal(M.safeUrl("https://evil.example/CVE-2026-1234"), "")
  assert.equal(M.safeUrl("http://security.archlinux.org/CVE-2026-1234"), "")
  assert.equal(M.safeUrl("https://nvd.nist.gov/vuln/detail/CVE-2026-1234?x=1"), "")
  assert.equal(M.safeUrl("javascript:alert(1)"), "")
  assert.equal(M.safeUrl(""), "")
})

test("cveLinks reads the full finding.cves list, not the capped params.cves", () => {
  const full = []
  for (let i = 1; i <= 25; i++) full.push("CVE-2026-" + String(1000 + i))
  const links = M.cveLinks(finding({
    cves: full.concat(["not-a-cve", "CVE-2026-1"]),
    kev: ["CVE-2026-1001"],
    params: { package: "openssl", cves: full.slice(0, 20) },
  }))
  assert.equal(links.length, 25)
  assert.equal(links[0].id, "CVE-2026-1001")
  assert.equal(links[0].arch, "https://security.archlinux.org/CVE-2026-1001")
  assert.equal(links[0].nvd, "https://nvd.nist.gov/vuln/detail/CVE-2026-1001")
  assert.equal(links[0].kev, true)
  assert.equal(links[1].kev, false)
  assert.equal(links[24].id, "CVE-2026-1025")
})

test("cveLinks drops duplicate and invalid ids and never builds a URL from them", () => {
  const links = M.cveLinks(finding({
    cves: ["CVE-2026-1234", "CVE-2026-1234", "AVG-1", "../CVE-2026-1234"],
    kev: ["CVE-2026-1234"],
  }))
  assert.deepEqual(links.map((row) => row.id), ["CVE-2026-1234"])
  assert.equal(M.cveLinks(null).length, 0)
  assert.equal(M.cveLinks(finding({ cves: null })).length, 0)
})

// ---- bar preview and board filters

test("barPreview keeps only urgent and warning titles and caps the list", () => {
  const findings = [
    finding({ id: "u1", level: "urgent" }),
    finding({ id: "w1", level: "warning" }),
    finding({ id: "q1", level: "quiet" }),
    finding({ id: "s1", level: "urgent", snoozed: true }),
    finding({ id: "u2", level: "urgent" }),
    finding({ id: "u3", level: "urgent" }),
    finding({ id: "w2", level: "warning" }),
  ]
  const preview = M.barPreview(findings)
  assert.equal(preview.quietOnly, false)
  assert.equal(preview.total, 5)
  assert.equal(preview.highlights.length, M.BAR_PREVIEW)
  assert.equal(M.BAR_PREVIEW, 3)
  assert.deepEqual(preview.highlights.map((f) => f.id), ["u1", "u2", "u3"])
  assert.equal(preview.extra, 2)
})

test("barPreview shows urgent titles before earlier warnings in scan order", () => {
  const preview = M.barPreview([
    finding({ id: "w1", level: "warning" }),
    finding({ id: "w2", level: "warning" }),
    finding({ id: "w3", level: "warning" }),
    finding({ id: "w4", level: "warning" }),
    finding({ id: "u1", level: "urgent" }),
  ])
  assert.deepEqual(preview.highlights.map((f) => f.id), ["u1", "w1", "w2"])
  assert.equal(preview.extra, 2)
})

test("indexOfFinding finds a board row by id and returns -1 when it is gone", () => {
  const rows = [finding({ id: "a" }), finding({ id: "b" })]
  assert.equal(M.indexOfFinding(rows, "b"), 1)
  assert.equal(M.indexOfFinding(rows, "missing"), -1)
  assert.equal(M.indexOfFinding(rows, ""), -1)
})

test("barPreview reports quietOnly when nothing is urgent or a warning", () => {
  const preview = M.barPreview([
    finding({ id: "q1", level: "quiet" }),
    finding({ id: "s1", level: "warning", snoozed: true }),
  ])
  assert.equal(preview.quietOnly, true)
  assert.equal(preview.highlights.length, 0)
  assert.equal(preview.extra, 0)
})

test("boardFindings lists every matching row, including quiet ones the bar hides", () => {
  const findings = [
    finding({ id: "pkg:openssl", level: "urgent", cves: ["CVE-2026-1234"], params: { package: "openssl" } }),
    finding({ id: "pkg:zlib", level: "quiet", cves: ["CVE-2026-9999"], params: { package: "zlib" } }),
    finding({ id: "exposure:tcp:22", kind: "exposure-listener", level: "warning", params: { proto: "tcp", port: 22, processes: ["sshd"] } }),
    finding({ id: "pkg:curl", level: "urgent", snoozed: true, params: { package: "curl" } }),
  ]
  assert.deepEqual(M.boardFindings(findings, "all", "").map((f) => f.id), ["pkg:openssl", "pkg:zlib", "exposure:tcp:22", "pkg:curl"])
  assert.deepEqual(M.boardFindings(findings, "quiet", "").map((f) => f.id), ["pkg:zlib"])
  assert.deepEqual(M.boardFindings(findings, "snoozed", "").map((f) => f.id), ["pkg:curl"])
  assert.deepEqual(M.boardFindings(findings, "all", "openssl").map((f) => f.id), ["pkg:openssl"])
  assert.deepEqual(M.boardFindings(findings, "all", "CVE-2026-9999").map((f) => f.id), ["pkg:zlib"])
  assert.deepEqual(M.boardFindings(findings, "all", "sshd").map((f) => f.id), ["exposure:tcp:22"])
  assert.deepEqual(M.boardFindings(findings, "all", "22").map((f) => f.id), ["exposure:tcp:22"])
  assert.equal(M.boardFindings(findings, "urgent", "zlib").length, 0)
})

test("barState shows a neutral unknown state when a coverage check could not run", () => {
  const clean = { urgent: 0, warning: 0, quiet: 0, snoozed: 0, barVisible: false }
  assert.equal(M.barState(clean, []), "clear")
  assert.equal(M.barState(null, []), "clear")
  for (const kind of ["tool-arch-audit-missing", "tool-arch-audit-failed", "tool-kev-unavailable"]) {
    assert.equal(M.barState(clean, [finding({ id: kind, kind, level: "quiet" })]), "unknown", kind)
  }
  // A snooze does not hide a gap: switching the check off is the opt-out.
  assert.equal(M.barState(clean, [finding({ id: "g", kind: "tool-arch-audit-missing", level: "quiet", snoozed: true })]), "unknown")
  // A stale KEV copy still covers the check.
  assert.equal(M.barState(clean, [finding({ id: "k", kind: "tool-kev-stale", level: "quiet" })]), "clear")
  // Real alerts win over the unknown state.
  const alert = { urgent: 1, warning: 0, quiet: 0, snoozed: 0, barVisible: true }
  assert.equal(M.barState(alert, [finding({ id: "g", kind: "tool-arch-audit-missing", level: "quiet" })]), "alert")
})

test("coverageLine names what could not be checked, and is empty when everything ran", () => {
  assert.equal(M.coverageLine([], t), "")
  const line = M.coverageLine([finding({ id: "g", kind: "tool-arch-audit-missing", level: "quiet" }), finding({ id: "q", kind: "kernel-reboot", level: "quiet" })], t)
  assert.ok(line.startsWith("Not checked:"), line)
  assert.ok(line.includes("arch-audit"), line)
  assert.ok(!/All clear/.test(line), line)
})

test("quietSummary names the quiet and snoozed counts the bar card shows", () => {
  assert.equal(M.quietSummary({ quiet: 0, snoozed: 0 }, t), "All clear. Nothing on this machine needs attention.")
  assert.equal(M.quietSummary({ quiet: 5, snoozed: 0 }, t), "All clear. 5 quiet items on the board.")
  assert.equal(M.quietSummary({ quiet: 0, snoozed: 2 }, t), "All clear. 2 snoozed items on the board.")
  assert.equal(M.quietSummary({ quiet: 5, snoozed: 2 }, t), "All clear. 5 quiet and 2 snoozed items on the board.")
})

test("reachDetail names loaded versus installed, and listener addresses and processes", () => {
  const loaded = M.reachDetail(finding({ kind: "cve-package", reach: "loaded", loaded: true }), t)
  assert.ok(loaded.includes("Used by a running program"))
  assert.ok(loaded.includes("A running program loads this package."))
  const listener = M.reachDetail(finding({
    kind: "exposure-listener", reach: "listening", blocked: false,
    params: { addresses: ["0.0.0.0"], processes: ["nginx"], firewall: "inactive" },
  }), t)
  assert.ok(listener.some((line) => line.includes("0.0.0.0")))
  assert.ok(listener.some((line) => line.includes("nginx")))
  assert.ok(listener.some((line) => /does not block/.test(line)))
})

test("parseDocument keeps the full finding.cves list the board links from", () => {
  const cves = []
  for (let i = 0; i < 24; i++) cves.push("CVE-2026-" + String(2000 + i))
  const doc = M.parseDocument(JSON.stringify(document([
    finding({ id: "pkg:big", cves, params: { package: "big", cves: cves.slice(0, 20) } }),
  ])))
  assert.equal(doc.findings[0].cves.length, 24)
  assert.equal(M.cveLinks(doc.findings[0]).length, 24)
})

// ---- counts, posture, and CVE details

// WCAG 2.x relative luminance and contrast, for the readability guard below.
function luminance(hex) {
  const channels = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
  const [r, g, b] = channels.map((c) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)))
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}
// Foreground composited over background at an alpha, as Qt draws it.
function over(fg, bg, alpha) {
  const out = [1, 3, 5].map((i) => {
    const f = parseInt(fg.slice(i, i + 2), 16)
    const b = parseInt(bg.slice(i, i + 2), 16)
    return Math.round(f * alpha + b * (1 - alpha)).toString(16).padStart(2, "0")
  })
  return "#" + out.join("")
}

// Stock Omarchy palettes from /usr/share/omarchy/themes/<name>/colors.toml.
// Omarchy's rose-pine is Rosé Pine Dawn and catppuccin is Mocha.
const PALETTES = {
  "tokyo-night": { fg: "#a9b1d6", bg: "#1a1b26", red: "#f7768e", yellow: "#e0af68", muted: "#414868", accent: "#7aa2f7" },
  "catppuccin-mocha": { fg: "#cdd6f4", bg: "#1e1e2e", red: "#f38ba8", yellow: "#f9e2af", muted: "#585b70", accent: "#89b4fa" },
  "flexoki-light": { fg: "#100f0f", bg: "#fffcf0", red: "#d14d41", yellow: "#d0a215", muted: "#b7b5ac", accent: "#205ea6" },
  "rose-pine-dawn": { fg: "#575279", bg: "#faf4ed", red: "#b4637a", yellow: "#ea9d34", muted: "#cecacd", accent: "#56949f" },
  "catppuccin-latte": { fg: "#4c4f69", bg: "#eff1f5", red: "#d20f39", yellow: "#df8e1d", muted: "#acb0be", accent: "#1e66f5" }
}

test("secondary text clears WCAG 4.5:1 on every surface of dark and light Omarchy palettes, unlike the muted token", () => {
  const palettes = PALETTES
  for (const [name, p] of Object.entries(palettes)) {
    // The card itself, a selected row, and the tinted count tiles.
    const surfaces = [p.bg, over(p.fg, p.bg, 0.12), over(p.red, p.bg, 0.12), over(p.yellow, p.bg, 0.12), over(p.muted, p.bg, 0.12)]
    for (const surface of surfaces) {
      const ratio = contrast(over(p.fg, surface, M.SECONDARY_ALPHA), surface)
      assert.ok(ratio >= 4.5, `${name}: secondary text on ${surface} is ${ratio.toFixed(2)}`)
    }
  }
  assert.ok(contrast(palettes["tokyo-night"].muted, palettes["tokyo-night"].bg) < 4.5, "the muted token is the unreadable one this change removes")
})

test("CVE links and the KEV badge clear 4.5:1 on light themes because their text is the foreground", () => {
  for (const [name, p] of Object.entries(PALETTES)) {
    const badge = over(p.red, p.bg, M.BADGE_TINT)
    assert.ok(contrast(p.fg, p.bg) >= 4.5, `${name}: link text is ${contrast(p.fg, p.bg).toFixed(2)}`)
    assert.ok(contrast(p.fg, badge) >= 4.5, `${name}: KEV badge text is ${contrast(p.fg, badge).toFixed(2)}`)
  }
  const dawn = PALETTES["rose-pine-dawn"]
  assert.ok(contrast(dawn.accent, dawn.bg) < 4.5, "accent link text is what failed on Rosé Pine Dawn")
  assert.ok(contrast(dawn.red, over(dawn.red, dawn.bg, M.BADGE_TINT)) < 4.5, "red badge text is what failed on Rosé Pine Dawn")
})

test("filterCounts gives a live count for every board tab, and All includes snoozed rows", () => {
  const findings = [
    finding({ id: "a", level: "urgent" }),
    finding({ id: "b", level: "urgent" }),
    finding({ id: "c", level: "warning" }),
    finding({ id: "d", level: "quiet" }),
    finding({ id: "e", level: "urgent", snoozed: true }),
    finding({ id: "f", level: "warning", dismissed: true }),
    null,
  ]
  assert.deepEqual(M.filterCounts(findings), { all: 6, urgent: 2, warning: 1, quiet: 1, snoozed: 1, dismissed: 1 })
  assert.deepEqual(M.filterCounts([]), { all: 0, urgent: 0, warning: 0, quiet: 0, snoozed: 0, dismissed: 0 })
  for (const key of ["urgent", "warning", "quiet", "snoozed", "dismissed"]) {
    assert.equal(M.filterCounts(findings)[key], M.boardFindings(findings, key, "").length, key)
  }
})

test("postureRows shows kernel, reboot, firewall and the machine scan even when everything is healthy", () => {
  const doc = document([], { posture: { kernel: { running: "6.9.3-arch1-1", newest: null }, firewall: { state: "active", policy: "DROP" } } })
  const rows = M.postureRows(doc, t)
  assert.deepEqual(rows.map((r) => r.key), ["kernel", "reboot", "firewall", "machine"])
  assert.equal(rows[0].value, "6.9.3-arch1-1")
  assert.equal(rows[1].value, en["posture.reboot.none"])
  assert.equal(rows[2].tone, "ok")
  assert.match(rows[2].value, /DROP/)
})

test("postureRows flags a pending reboot and an off firewall, and says not checked when a check is off", () => {
  const pending = M.postureRows(document([], { posture: { kernel: { running: "6.9.2-arch1-1", newest: "6.9.3-arch1-1" }, firewall: { state: "inactive", policy: null } } }), t)
  assert.equal(pending[1].tone, "urgent")
  assert.match(pending[1].value, /6\.9\.3-arch1-1/)
  assert.equal(pending[2].tone, "warning")
  const off = M.postureRows(document([], { posture: { kernel: null, firewall: null } }), t)
  assert.deepEqual(off.map((r) => r.tone), ["muted", "muted", "muted", "muted"])
  const older = M.postureRows(document([]), t)
  assert.equal(older[0].value, en["posture.off"])
})

test("typeText turns each known Arch advisory type into a plain sentence and falls back cleanly", () => {
  assert.equal(M.typeText("denial of service", t), en["cve.type.denial-of-service"])
  assert.equal(M.typeText("Arbitrary Code Execution", t), en["cve.type.arbitrary-code-execution"])
  assert.equal(M.typeText("unknown", t), en["cve.type.unknown"])
  assert.equal(M.typeText("", t), en["cve.type.unknown"])
  assert.equal(M.typeText(null, t), en["cve.type.unknown"])
  assert.equal(M.typeText("new kind of flaw", t), "Advisory type: new kind of flaw.")
})

test("cveLinks adds type, advisory, fix and description per CVE and keeps link validation", () => {
  const links = M.cveLinks(finding({
    cves: ["CVE-2026-1234", "CVE-2026-5678"],
    cveDetails: [
      { id: "CVE-2026-1234", type: "denial of service", advisory: "ASA-202601-1", fixed: "3.4.1-1", status: "Vulnerable" },
    ],
  }), t)
  assert.equal(links.length, 2)
  assert.equal(links[0].advisory, "ASA-202601-1")
  assert.equal(links[0].fixed, "3.4.1-1")
  assert.equal(links[0].description, en["cve.type.denial-of-service"])
  assert.equal(links[1].type, "unknown")
  assert.equal(links[1].advisory, "")
  assert.equal(links[1].fixed, null)
  assert.equal(links[1].description, en["cve.type.unknown"])
})

// ---- evidence: local paths and safe opening

test("isLocalPath accepts absolute paths and refuses relative, traversal and control-character paths", () => {
  assert.equal(M.isLocalPath("/usr/lib/libssl.so.3"), true)
  for (const bad of ["usr/lib", "/usr/../etc/shadow", "/etc/x\n/etc/y", "/etc/a\u0000b", "", null, 7, undefined]) {
    assert.equal(M.isLocalPath(bad), false, JSON.stringify(bad))
  }
})

test("openTarget opens a folder or a text file, and never a program", () => {
  assert.deepEqual(M.openTarget({ openPath: "/usr/lib", openKind: "folder" }),
    { kind: "folder", path: "/usr/lib", url: "file:///usr/lib" })
  assert.deepEqual(M.openTarget({ openPath: "/etc/ufw/ufw.conf", openKind: "file" }),
    { kind: "file", path: "/etc/ufw/ufw.conf", url: "file:///etc/ufw/ufw.conf" })
  assert.equal(M.openTarget({ openPath: "/usr/bin/sshd", openKind: "file" }), null)
  assert.equal(M.openTarget({ openPath: "/usr/bin/sshd", openKind: "program" }), null)
  assert.equal(M.openTarget({ openPath: "/usr/../etc", openKind: "folder" }), null)
  assert.equal(M.openTarget({ openPath: null, openKind: null }), null)
  assert.equal(M.openTarget(null), null)
})

test("openTarget refuses a program the document mislabels as a folder, and any path inside a program folder", () => {
  for (const openPath of ["/usr/bin/bash", "/bin/sh", "/usr/local/bin/tool", "/usr/libexec/helper", "//usr//bin/bash"]) {
    assert.equal(M.openTarget({ openPath, openKind: "folder" }), null, openPath)
    assert.equal(M.openTarget({ openPath, openKind: "file" }), null, openPath)
  }
  assert.deepEqual(M.openTarget({ openPath: "/usr/bin", openKind: "folder" }),
    { kind: "folder", path: "/usr/bin", url: "file:///usr/bin" })
})

test("openTarget collapses repeated slashes, so //proc, //sys and //dev cannot slip through", () => {
  for (const openPath of ["//proc/version", "///proc/1/maps", "/./proc/version", "//sys/kernel", "//dev/sda", "//proc"]) {
    assert.equal(M.openTarget({ openPath, openKind: "file" }), null, openPath)
    assert.equal(M.openTarget({ openPath, openKind: "folder" }), null, openPath)
  }
  assert.deepEqual(M.openTarget({ openPath: "//etc//ufw/./ufw.conf", openKind: "file" }),
    { kind: "file", path: "/etc/ufw/ufw.conf", url: "file:///etc/ufw/ufw.conf" })
})

test("openTarget never hands xdg-open a /proc file, a launcher, a library or a device", () => {
  for (const openPath of ["/proc/version", "/usr/share/applications/x.desktop", "/etc/xdg/autostart/x.desktop",
    "/usr/lib/libssl.so.3", "/usr/lib/libz.so", "/sys/kernel/notes.txt", "/dev/sda"]) {
    assert.equal(M.openTarget({ openPath, openKind: "file" }), null, openPath)
  }
  for (const openPath of ["/proc", "/proc/1", "/sys/kernel", "/dev"]) {
    assert.equal(M.openTarget({ openPath, openKind: "folder" }), null, openPath)
  }
  assert.ok(M.openTarget({ openPath: "/etc/systemd/system/x.socket", openKind: "file" }))
})

test("safeUrl never lets a file or other scheme through, so only the two trackers open in a browser", () => {
  assert.equal(M.safeUrl("file:///etc/passwd"), "")
  assert.equal(M.safeUrl("https://security.archlinux.org.evil/CVE-2026-1234"), "")
})

test("reachDetail says root processes were not visible instead of implying nothing loads the package", () => {
  const hidden = M.reachDetail(finding({ kind: "cve-package", loaded: false, hiddenProcesses: 40 }), t)
  assert.ok(hidden.some((line) => /not visible without root/.test(line)), hidden.join(" | "))
  assert.ok(!hidden.includes(en["detail.installed"]))
  const seen = M.reachDetail(finding({ kind: "cve-package", loaded: false, hiddenProcesses: 0 }), t)
  assert.ok(seen.includes(en["detail.installed"]))
  const socket = M.reachDetail(finding({ kind: "exposure-listener", params: { processes: [] } }), t)
  assert.ok(socket.some((line) => /not visible without root/.test(line)), socket.join(" | "))
  assert.match(en["row.noprocess"], /not visible without root/)
})

test("barHeadline is one line: the alert count, the coverage gap, or the all-clear", () => {
  const alert = { urgent: 2, warning: 1, quiet: 4, snoozed: 0, barVisible: true }
  assert.equal(M.barHeadline(alert, [], t), "2 urgent, 1 warning")
  const clean = { urgent: 0, warning: 0, quiet: 0, snoozed: 0, barVisible: false }
  const gap = [finding({ id: "g", kind: "tool-arch-audit-missing" })]
  assert.equal(M.barHeadline(clean, gap, t), M.coverageLine(gap, t))
  assert.equal(M.barHeadline(clean, [], t), M.quietSummary(clean, t))
  assert.equal(M.barHeadline(null, [], t), "")
})

test("fileUrl encodes each path segment so a name cannot change the target", () => {
  assert.equal(M.fileUrl("/home/a b/c#d?e.conf"), "file:///home/a%20b/c%23d%3Fe.conf")
  assert.equal(M.fileUrl("relative/path"), "")
})

test("evidencePaths keeps only valid local paths, without duplicates, at most five", () => {
  const paths = ["/usr/bin/a", "/usr/bin/a", "../bad", "/usr/bin/b", "/usr/bin/c", "/usr/bin/d", "/usr/bin/e", "/usr/bin/f"]
  assert.deepEqual(M.evidencePaths({ paths }), ["/usr/bin/a", "/usr/bin/b", "/usr/bin/c", "/usr/bin/d", "/usr/bin/e"])
  assert.deepEqual(M.evidencePaths({}), [])
})

test("evidencePaths and copyablePath never list or copy a /proc, /sys or /dev path", () => {
  const evidence = { openPath: "/proc/version", openKind: "file", paths: ["/proc/version", "//proc/version", "/sys/kernel", "//dev/sda", "/usr/lib/libssl.so.3"] }
  assert.deepEqual(M.evidencePaths(evidence), ["/usr/lib/libssl.so.3"])
  assert.equal(M.copyablePath(evidence), "/usr/lib/libssl.so.3")
  assert.equal(M.copyablePath({ openPath: null, paths: ["/proc/version"] }), "")
})

test("proofLines splits the snippet into lines and caps it", () => {
  assert.deepEqual(M.proofLines({ proof: "ENABLED=no\nDEFAULT_INPUT_POLICY=\"DROP\"" }), ["ENABLED=no", 'DEFAULT_INPUT_POLICY="DROP"'])
  assert.deepEqual(M.proofLines({ proof: "" }), [])
  assert.equal(M.proofLines({ proof: "1\n2\n3\n4\n5\n6\n7\n8" }).length, 6)
})

test("copyablePath prefers the open target, then the first valid path, and is empty when neither exists", () => {
  assert.equal(M.copyablePath({ openPath: "/usr/lib", openKind: "folder", paths: ["/usr/lib/libssl.so"] }), "/usr/lib")
  assert.equal(M.copyablePath({ openPath: null, paths: ["/usr/bin/x"] }), "/usr/bin/x")
  assert.equal(M.copyablePath({ openPath: null, paths: [] }), "")
})

// ---- recommended fix

test("fixPlan gives every finding kind non-empty guidance, even with no command", () => {
  const kinds = [
    finding({ kind: "cve-package", params: { package: "openssl" }, fixCheck: { state: "no-arch-fix" } }),
    finding({ kind: "cve-package", params: { package: "openssl" }, fixCheck: { state: "unverified" } }),
    finding({ kind: "kernel-reboot", params: { newest: "6.9.3-arch1-1" }, fix: "systemctl reboot" }),
    finding({ kind: "firewall-off", params: { state: "inactive" }, fix: "sudo ufw enable" }),
    finding({ kind: "firewall-off", params: { state: "missing" }, fix: "sudo pacman -Syu --needed ufw && sudo ufw enable" }),
    finding({ kind: "exposure-listener", blocked: false, params: { port: 22, last: 22 }, fix: "sudo ufw enable" }),
    finding({ kind: "exposure-listener", blocked: true, params: { port: 22, last: 22 }, fix: null }),
    finding({ kind: "exposure-docker", params: { port: 3001, last: 3001, containers: ["api"] }, fix: "docker port api" }),
    finding({ kind: "tool-arch-audit-missing", fix: "sudo pacman -Syu --needed arch-audit" }),
    finding({ kind: "tool-kev-stale" }),
  ]
  for (const f of kinds) {
    const plan = M.fixPlan(f, t)
    assert.ok(plan.guidance.length > 0, f.kind)
    assert.ok(!plan.guidance.includes("%"), `${f.kind} left a placeholder: ${plan.guidance}`)
  }
})

test("fixPlan says a fix is available now on the mirror and recommends omarchy update", () => {
  const available = M.fixPlan(finding({
    kind: "cve-package", params: { package: "openssl" }, fix: "omarchy update",
    fixCheck: { state: "available", mirrorVersion: "3.4.2-1", reason: null },
  }), t)
  assert.equal(available.command, "omarchy update")
  assert.match(available.guidance, /3\.4\.2-1/)
  assert.match(available.guidance, /sudo pacman -Syu/)
  assert.doesNotMatch(available.guidance, /pacman -S /)

  const notInRepos = M.fixPlan(finding({ kind: "cve-package", params: { package: "tool" }, fix: null, fixCheck: { state: "not-in-repos" } }), t)
  assert.equal(notInRepos.command, "")
  assert.match(notInRepos.guidance, /AUR/)
})

test("fixPlan tells a fix not yet on the mirror apart from a mirror it could not check", () => {
  const behind = M.fixPlan(finding({
    kind: "cve-package", params: { package: "openssl" }, fixed: "3.4.1-1", fix: "omarchy update",
    fixCheck: { state: "pending", mirrorVersion: "3.4.0-2", reason: null },
  }), t)
  assert.match(behind.guidance, /3\.4\.1-1/)
  assert.match(behind.guidance, /3\.4\.0-2/)
  assert.match(behind.guidance, /not on your mirror yet/)
  const none = M.fixPlan(finding({
    kind: "cve-package", params: { package: "openssl" }, fixed: "3.4.1-1", fixCheck: { state: "pending", mirrorVersion: null, reason: null },
  }), t)
  assert.match(none.guidance, /not on your mirror yet/)
  const offline = M.fixPlan(finding({ kind: "cve-package", params: { package: "openssl" }, fixCheck: { state: "unverified", reason: "failed" } }), t)
  assert.match(offline.guidance, /could not reach your mirror/)
  const missing = M.fixPlan(finding({ kind: "cve-package", params: { package: "openssl" }, fixCheck: { state: "unverified", reason: "missing" } }), t)
  assert.match(missing.guidance, /pacman-contrib/)
})

test("fixPlan says Arch fixed the rest only when every remaining advisory has a released fix", () => {
  const unreleased = M.fixPlan(finding({
    kind: "cve-package", params: { package: "openssl" }, fixed: "3.4.3-1", fix: "omarchy update",
    fixCheck: { state: "partial-pending", mirrorVersion: "3.4.1-1", fixedVersion: "3.4.3-1", reason: "unreleased-rest" },
  }), t)
  assert.equal(unreleased.command, "omarchy update")
  assert.match(unreleased.guidance, /Your mirror has 3\.4\.1-1/)
  assert.match(unreleased.guidance, /The rest have no released fix/)
  assert.match(unreleased.guidance, /does not have it yet/)
  assert.doesNotMatch(unreleased.guidance, /Arch fixed/)
  assert.match(en["fix.cve.partial-pending"], /Arch fixed the rest/)
})

test("every upgrade guidance names omarchy update with the sudo pacman -Syu fallback, never a partial upgrade", () => {
  for (const key of ["fix.cve.available", "fix.cve.partial", "fix.cve.partial-pending", "fix.cve.partial-pending.unreleased", "fix.cve.pending", "fix.cve.pending.behind", "fix.cve.unverified", "fix.cve.unverified.missing"]) {
    assert.match(en[key], /omarchy update/, key)
    assert.match(en[key], /sudo pacman -Syu/, key)
    assert.doesNotMatch(en[key], /pacman -S |pacman -Sy\b/, key)
  }
})

test("fixPlan says a finding from an older scan is not checked yet, not that the mirror was unreachable", () => {
  for (const fixCheck of [undefined, null]) {
    const legacy = M.fixPlan(finding({ kind: "cve-package", params: { package: "openssl" }, fixed: "3.4.1-1", fix: "sudo pacman -Syu", fixCheck }), t)
    assert.equal(legacy.guidance, en["fix.cve.unchecked"])
    assert.match(legacy.guidance, /run a scan/i)
    assert.doesNotMatch(legacy.guidance, /could not reach/)
  }
})

test("fixPlan never says Arch has no fix for the rest when a newer fix is only missing from the mirror", () => {
  const behind = M.fixPlan(finding({
    kind: "cve-package", params: { package: "openssl" }, fixed: "3.4.3-1", fix: "omarchy update",
    fixCheck: { state: "partial-pending", mirrorVersion: "3.4.1-1", fixedVersion: "3.4.3-1", reason: null },
  }), t)
  assert.equal(behind.command, "omarchy update")
  assert.match(behind.guidance, /Your mirror has 3\.4\.1-1/)
  assert.match(behind.guidance, /Arch fixed the rest in 3\.4\.3-1/)
  assert.match(behind.guidance, /not on your mirror yet/)
  assert.doesNotMatch(behind.guidance, /no (released )?fix/)
})

test("fixPlan keeps the upgrade when one advisory has a fix and another does not", () => {
  const partial = M.fixPlan(finding({
    kind: "cve-package", params: { package: "openssl" }, fixed: null, fix: "omarchy update",
    fixCheck: { state: "partial", mirrorVersion: "3.4.1-1", fixedVersion: "3.4.1-1", reason: null },
  }), t)
  assert.equal(partial.command, "omarchy update")
  assert.match(partial.guidance, /3\.4\.1-1/)
  assert.match(partial.guidance, /some of these CVEs/)
  assert.match(partial.guidance, /sudo pacman -Syu/)
  assert.doesNotMatch(partial.guidance, /no fixed version of/)
  assert.match(partial.guidance, /no released fix yet for the rest/)
  const pending = M.fixPlan(finding({
    kind: "cve-package", params: { package: "openssl" }, fixed: null, fix: "omarchy update",
    fixCheck: { state: "pending", mirrorVersion: null, fixedVersion: "3.4.1-1", reason: null },
  }), t)
  assert.match(pending.guidance, /Arch fixed this in 3\.4\.1-1/)
})

test("rowContext names the version, CVE count, port and state instead of the severity word", () => {
  assert.equal(M.rowContext(finding({ kind: "cve-package", installed: "3.4.0-1", cves: ["CVE-2026-0001", "AVG-1", "CVE-2026-0002"] }), t),
    "Installed 3.4.0-1 · CVEs: 2")
  assert.equal(M.rowContext(finding({ kind: "kernel-reboot", params: { running: "6.9.2", newest: "6.9.3" } }), t),
    "Running 6.9.2 · newer 6.9.3")
  assert.equal(M.rowContext(finding({ kind: "firewall-off", params: { state: "inactive" } }), t), en["row.firewall.off"])
  assert.equal(M.rowContext(finding({ kind: "exposure-listener", params: { proto: "tcp", addresses: ["0.0.0.0"], processes: ["sshd"] } }), t),
    "TCP 0.0.0.0 · sshd")
  assert.equal(M.rowContext(finding({ kind: "exposure-listener", params: { proto: "tcp", addresses: ["0.0.0.0"], processes: [] } }), t),
    "TCP 0.0.0.0 · process not visible without root")
  assert.equal(M.rowContext(finding({ kind: "tool-kev-stale" }), t), "")
})

test("rowSubtitle joins Snoozed and the context with a separator only when both are there", () => {
  const snoozed = en["section.snoozed"]
  assert.equal(M.rowSubtitle(finding({ kind: "tool-kev-stale", snoozed: true }), t), snoozed)
  assert.equal(M.rowSubtitle(finding({ kind: "kernel-reboot", snoozed: true, params: { running: "6.9.2", newest: "6.9.3" } }), t),
    snoozed + " · Running 6.9.2 · newer 6.9.3")
  assert.equal(M.rowSubtitle(finding({ kind: "kernel-reboot", params: { running: "6.9.2", newest: "6.9.3" } }), t), "Running 6.9.2 · newer 6.9.3")
  assert.equal(M.rowSubtitle(finding({ kind: "tool-kev-stale" }), t), "")
  const dismissed = en["section.dismissed"]
  assert.equal(dismissed, "Dismissed")
  assert.equal(M.rowSubtitle(finding({ kind: "tool-kev-stale", dismissed: true }), t), dismissed)
  assert.equal(M.rowSubtitle(finding({ kind: "kernel-reboot", dismissed: true, params: { running: "6.9.2", newest: "6.9.3" } }), t),
    dismissed + " · Running 6.9.2 · newer 6.9.3")
})

// ---- dismiss and pin

test("a dismissed finding has its own tab, never counts as its level, and stays off the bar card", () => {
  const dismissed = finding({ id: "d", level: "warning", dismissed: true, dismissedAt: 5 })
  assert.equal(M.findingStatus(dismissed), "dismissed")
  assert.equal(M.findingStatus(finding({ level: "warning", dismissed: false })), "warning")
  assert.equal(M.findingStatus(finding({ level: "warning" })), "warning", "an older document has no dismissed field")
  assert.ok(M.BOARD_FILTERS.includes("dismissed"))
  assert.deepEqual(M.boardFindings([dismissed, finding({ id: "w", level: "warning" })], "dismissed", "").map((f) => f.id), ["d"])
  assert.deepEqual(M.boardFindings([dismissed], "warning", ""), [])
  assert.equal(M.shownLevel(dismissed), "quiet")
  const preview = M.barPreview([dismissed, finding({ id: "u", level: "urgent", dismissed: true })])
  assert.deepEqual([preview.total, preview.quietOnly], [0, true])
})

test("the all-clear line also names what was dismissed as expected, and older summaries still read", () => {
  assert.equal(M.quietSummary({ quiet: 0, snoozed: 0, dismissed: 2 }, t), "All clear. Nothing on this machine needs attention. 2 dismissed as expected.")
  assert.equal(M.quietSummary({ quiet: 3, snoozed: 1, dismissed: 1 }, t), "All clear. 3 quiet and 1 snoozed items on the board. 1 dismissed as expected.")
  assert.equal(M.quietSummary({ quiet: 3, snoozed: 0 }, t), "All clear. 3 quiet items on the board.")
  const doc = M.parseDocument(JSON.stringify({ schema: 1, summary: { urgent: 0, warning: 0, quiet: 0, snoozed: 0 }, findings: [] }))
  assert.equal(doc.summary.dismissed, 0)
})

test("the new wake reasons say why a dismissal ended", () => {
  assert.equal(M.wakeText({ id: "pkg:a", reason: "urgent" }, t), "pkg:a woke early: it became urgent.")
  assert.equal(M.wakeText({ id: "agent:x", reason: "cannot-dismiss" }, t), "agent:x woke early: it cannot be dismissed for good.")
})

test("the detail pane offers Pin, Dismiss, Restore and the reason Dismiss is missing from the scanner's fields alone", () => {
  const actions = (fields) => M.findingActions(finding(fields))
  const drift = actions({ kind: "agent-mcp-drift", canPin: true, pinToken: "ab12", canDismiss: false, dismissBlock: "drift" })
  assert.deepEqual([drift.pin, drift.dismiss, drift.blocked, drift.acknowledge], [true, false, "", true])
  // A drift without the token of the change it shows cannot be pinned from the board.
  assert.equal(actions({ kind: "agent-mcp-drift", canPin: true, canDismiss: false, dismissBlock: "drift" }).pin, false)
  const port = actions({ kind: "exposure-listener", level: "quiet", canDismiss: true, dismissBlock: null, fingerprint: "f1" })
  assert.equal(actions({ kind: "exposure-listener", level: "quiet", canDismiss: true, dismissBlock: null, fingerprint: "" }).dismiss, false,
    "a card without its fingerprint cannot be dismissed from the board")
  assert.equal(actions({ kind: "tool-ss-unavailable", canDismiss: false, dismissBlock: "coverage" }).blocked, "dismiss.block.coverage")
  assert.deepEqual([port.pin, port.dismiss, port.blocked], [false, true, ""])
  assert.equal(actions({ kind: "agent-plaintext-secret", canDismiss: false, dismissBlock: "secret" }).blocked, "dismiss.block.secret")
  assert.equal(actions({ level: "urgent", canDismiss: false, dismissBlock: "urgent" }).blocked, "dismiss.block.urgent")
  for (const key of ["dismiss.block.secret", "dismiss.block.urgent", "pin.button", "pin.hint", "dismiss.button", "dismiss.hint", "dismissed.on", "restore"])
    assert.equal(typeof en[key], "string", key)
  assert.match(en["dismiss.block.secret"], /can't be dismissed for good/)
  // Hidden findings offer only their way back.
  const gone = actions({ canDismiss: true, canPin: true, dismissed: true, dismissedAt: 1 })
  assert.deepEqual([gone.pin, gone.dismiss, gone.acknowledge, gone.restore, gone.unsnooze], [false, false, false, true, false])
  const snoozed = actions({ canDismiss: true, snoozed: true })
  assert.deepEqual([snoozed.dismiss, snoozed.unsnooze, snoozed.restore], [false, true, false])
  // An older document has none of the new fields: no Pin, no Dismiss, no note.
  const older = M.findingActions({ id: "x", kind: "agent-mcp-drift", level: "warning" })
  assert.deepEqual([older.pin, older.dismiss, older.blocked, older.acknowledge], [false, false, "", true])
  assert.equal(M.findingActions(null).acknowledge, false)
})

test("each action runs the scanner with an argv array, never a shell line", () => {
  assert.deepEqual(M.actionArgs("pin", "agent:mcp-drift:/a b;c", "ab12"), ["agents-pin", "--finding", "agent:mcp-drift:/a b;c", "--expect", "ab12"])
  assert.equal(M.actionArgs("pin", "agent:d"), null, "a pin always names the change the card showed")
  assert.equal(M.actionArgs("pin", "agent:d", ""), null)
  assert.deepEqual(M.actionArgs("dismiss", "exposure:tcp:9000", "f1"), ["dismiss", "exposure:tcp:9000", "--expect", "f1"])
  assert.equal(M.actionArgs("dismiss", "exposure:tcp:9000"), null, "a dismiss always names the card it came from")
  assert.deepEqual(M.actionArgs("restore", "exposure:tcp:9000"), ["unsnooze", "exposure:tcp:9000"])
  assert.equal(M.actionArgs("rm", "x"), null)
  assert.equal(M.actionArgs("pin", ""), null)
})

test("a pin says Pinning, then Pinned and Rescanning, and clears once the board reads the new scan", () => {
  assert.equal(M.actionReduce(M.ACTION_IDLE, { type: "start", kind: "pin", finding: "agent:d" }), M.ACTION_IDLE, "no pin without the card's token")
  let a = M.actionReduce(M.ACTION_IDLE, { type: "start", kind: "pin", finding: "agent:d", expect: "ab12" })
  assert.equal(M.actionText(a, "agent:d", t), "Pinning…")
  assert.equal(M.actionText(a, "other", t), "Pinning…", "progress shows on any card")
  assert.equal(M.actionReduce(a, { type: "start", kind: "dismiss", finding: "x", expect: "f1" }), a, "one action at a time")
  assert.equal(M.actionReduce(a, { type: "exited", serial: 0, exitCode: 1 }), a, "a scan the action did not start leaves it")
  a = M.actionReduce(a, { type: "exited", serial: a.serial, exitCode: 0, error: "" })
  assert.equal(M.actionText(a, "next", t), "Pinned. Rescanning…")
  assert.equal(M.actionReduce(a, { type: "select", finding: "next" }), a)
  a = M.actionReduce(a, { type: "read" })
  assert.equal(M.actionText(a, "agent:d", t), "")
})

test("a pin refused because the drift moved, or that fails, says so in words on its card", () => {
  const start = M.actionReduce(M.ACTION_IDLE, { type: "start", kind: "pin", finding: "agent:d", expect: "ab12" })
  const moved = M.actionReduce(start, { type: "exited", serial: start.serial, exitCode: M.ACTION_EXIT_CHANGED, error: "x" })
  assert.equal(M.actionText(moved, "agent:d", t), "It changed again since the board showed it. Look at the new change, then pin again.")
  assert.equal(M.actionReduce(moved, { type: "read" }), moved, "the message stays after the rescan")
  const failed = M.actionReduce(start, { type: "exited", serial: start.serial, exitCode: 2, error: "No AI agent drift named agent:d to pin." })
  assert.equal(M.actionText(failed, "agent:d", t), "Could not pin: No AI agent drift named agent:d to pin.")
  assert.equal(M.actionText(M.actionReduce(start, { type: "exited", serial: start.serial, exitCode: 1, error: "" }), "agent:d", t),
    "Could not pin: the scanner stopped with an error.")
  assert.equal(M.actionText(failed, "other", t), "", "a result shows only on the card it came from")
  assert.equal(M.actionText(M.actionReduce(failed, { type: "select", finding: "other" }), "agent:d", t), "", "picking another card clears it")
})

test("dismiss and restore say Dismissed as expected and Restored, or why they could not", () => {
  let a = M.actionReduce(M.ACTION_IDLE, { type: "start", kind: "dismiss", finding: "p", expect: "f1" })
  assert.equal(M.actionText(a, "p", t), "Dismissing…")
  const done = M.actionReduce(a, { type: "exited", serial: a.serial, exitCode: 0 })
  assert.equal(M.actionText(done, "p", t), "Dismissed as expected.")
  assert.equal(M.actionReduce(done, { type: "read" }), done)
  const refused = M.actionReduce(a, { type: "exited", serial: a.serial, exitCode: 4, error: "Urgent findings can't be dismissed for good." })
  assert.equal(M.actionText(refused, "p", t), "Could not dismiss: Urgent findings can't be dismissed for good.")
  a = M.actionReduce(done, { type: "start", kind: "restore", finding: "p" })
  assert.equal(a.serial, done.serial + 1)
  assert.equal(M.actionText(M.actionReduce(a, { type: "exited", serial: a.serial, exitCode: 0 }), "p", t), "Restored.")
  assert.equal(M.actionText(M.actionReduce(a, { type: "exited", serial: a.serial, exitCode: 3, error: "No scan yet." }), "p", t), "Could not restore: No scan yet.")
})

test("versionLine and mirrorLine say what is installed, fixed, and on your mirror now", () => {
  const f = finding({ installed: "3.4.0-1", fixed: "3.4.1-1", fixCheck: { state: "available", mirrorVersion: "3.4.2-1" } })
  assert.equal(M.versionLine(f, t), "Installed 3.4.0-1, fixed in 3.4.1-1")
  assert.equal(M.mirrorLine(f, t), "On your mirror now: 3.4.2-1")
  assert.equal(M.mirrorLine(finding({ fixCheck: { state: "unverified", mirrorVersion: null } }), t), "")
})
