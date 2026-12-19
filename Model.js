.pragma library

// Pure view logic for OmaKeel: it reads latest.json and turns findings into
// the words, groups, bar preview, board filters, and CVE links the UI shows.
// No QML and no I/O, so tests/ can run it under node.

var SCHEMA = 1
var MAX_INPUT = 16 * 1024 * 1024
// Quiet and snoozed rows past this many are counted, not drawn. Urgent and
// warning rows are always all drawn. The review board lists every finding
// through boardFindings(); this cap is only for the older grouped view.
var QUIET_ROWS = 50
// The bar popover shows this many urgent/warning titles, then a count of the rest.
var BAR_PREVIEW = 4
var LEVELS = ["urgent", "warning", "quiet"]
var BOARD_FILTERS = ["all", "urgent", "warning", "quiet", "snoozed"]
var CVE_ID = /^CVE-\d{4}-\d{4,}$/
var ARCH_CVE = "https://security.archlinux.org/"
var NVD_CVE = "https://nvd.nist.gov/vuln/detail/"
var KINDS = [
  "cve-package", "kernel-reboot", "firewall-off", "exposure-docker",
  "exposure-listener", "tool-arch-audit-missing", "tool-arch-audit-failed",
  "tool-kev-unavailable", "tool-kev-stale", "tool-firewall-unknown", "tool-ss-unavailable"
]
var WAKE_REASONS = ["fix-available", "severity-changed", "changed", "expired"]

// The latest.json document, or null when the text is missing, too large, or
// not the schema this plugin reads. Findings with unknown levels or kinds are
// dropped rather than shown with a guess.
function parseDocument(text) {
  if (typeof text !== "string" || text.length === 0 || text.length > MAX_INPUT) return null
  var doc
  try { doc = JSON.parse(text) } catch (e) { return null }
  if (!doc || doc.schema !== SCHEMA || !doc.summary || !Array.isArray(doc.findings)) return null
  var findings = []
  for (var i = 0; i < doc.findings.length; i++) {
    var f = doc.findings[i]
    if (!f || typeof f.id !== "string" || LEVELS.indexOf(f.level) < 0 || KINDS.indexOf(f.kind) < 0) continue
    findings.push(f)
  }
  doc.findings = findings
  return doc
}

// Printf-style fill: "%1" and "%2" become the arguments in order.
function fill(template, args) {
  var out = String(template)
  for (var i = 0; i < args.length; i++) out = out.split("%" + (i + 1)).join(String(args[i]))
  return out
}

// Active findings in panel order, then the snoozed ones. hidden counts the
// quiet and snoozed rows left out past QUIET_ROWS.
function groups(findings) {
  var out = { urgent: [], warning: [], quiet: [], snoozed: [], hidden: 0 }
  for (var i = 0; i < findings.length; i++) {
    var f = findings[i]
    if (f.snoozed) out.snoozed.push(f)
    else out[f.level].push(f)
  }
  var capped = ["quiet", "snoozed"]
  for (var j = 0; j < capped.length; j++) {
    var rows = out[capped[j]]
    if (rows.length > QUIET_ROWS) {
      out.hidden += rows.length - QUIET_ROWS
      out[capped[j]] = rows.slice(0, QUIET_ROWS)
    }
  }
  return out
}

function listText(items, t) {
  if (items.length === 0) return ""
  if (items.length <= 2) return items.join(", ")
  return fill(t("cve.more"), [items.slice(0, 2).join(", "), items.length - 2])
}

// Title, plain-English reason, and reach for one finding. t(key) returns the
// English template or a translation of it.
function describe(f, t) {
  var p = f.params || {}
  var out = { title: "", why: "", reach: reachText(f, t) }
  switch (f.kind) {
    case "cve-package":
      var cves = listText(f.cves || [], t)
      out.title = cves === "" ? (p.package || "") : fill(t("cve.title"), [p.package || "", cves])
      if (f.kev && f.kev.length > 0) out.why = fill(t("cve.kev.why"), [p.package || ""])
      else if (f.level === "urgent") out.why = fill(t("cve.loaded.why"), [p.package || ""])
      else if (f.level === "warning") out.why = fill(t("cve.warning.why"), [p.package || ""])
      else if (!f.fixable) out.why = fill(t("cve.unpatched.why"), [p.package || ""])
      else out.why = fill(t("cve.quiet.why"), [p.package || ""])
      break
    case "kernel-reboot":
      out.title = fill(t("kernel.title"), [p.newest || ""])
      out.why = fill(t("kernel.why"), [p.running || ""])
      break
    case "firewall-off":
      out.title = t(p.state === "missing" ? "firewall.missing.title" : "firewall.off.title")
      out.why = t("firewall.why")
      break
    case "exposure-docker":
      var proto = String(p.proto || "").toUpperCase()
      out.title = p.last > p.port
        ? fill(t("docker.range.title"), [proto, p.port + "-" + p.last])
        : fill(t("docker.title"), [proto, p.port])
      out.why = (p.containers && p.containers.length > 0)
        ? fill(t("docker.why"), [p.containers.join(", ")])
        : t("docker.why.nocontainer")
      break
    case "exposure-listener":
      var listening = fill(t("listener.title"), [String(p.proto || "").toUpperCase(), p.port])
      out.title = f.new ? fill(t("listener.new"), [listening]) : listening
      out.why = p.blocked ? t("listener.blocked.why") : t("listener.open.why")
      break
    case "tool-arch-audit-missing":
      out.title = t("tool.arch-audit.missing.title")
      out.why = t("tool.arch-audit.missing.why")
      break
    case "tool-arch-audit-failed":
      out.title = t("tool.arch-audit.failed.title")
      out.why = fill(t("tool.arch-audit.failed.why"), [p.error || t("tool.arch-audit.failed.unknown")])
      break
    case "tool-kev-unavailable":
      out.title = t("tool.kev.unavailable.title")
      out.why = t("tool.kev.unavailable.why")
      break
    case "tool-kev-stale":
      out.title = t("tool.kev.stale.title")
      out.why = t("tool.kev.stale.why")
      break
    case "tool-firewall-unknown":
      out.title = t("tool.ufw.unknown.title")
      out.why = t("tool.ufw.unknown.why")
      break
    case "tool-ss-unavailable":
      out.title = t("tool.ss.unavailable.title")
      out.why = t("tool.ss.unavailable.why")
      break
  }
  return out
}

function reachText(f, t) {
  var key = "reach." + (f.reach || "none")
  var text = t(key)
  return text === key ? "" : text
}

// Why a snooze ended early, in words for the panel.
function wakeText(entry, t) {
  var reason = WAKE_REASONS.indexOf(entry.reason) >= 0 ? entry.reason : "changed"
  return fill(t("woke"), [entry.id, t("woke." + reason)])
}

function copyable(f) {
  return typeof f.fix === "string" && f.fix.length > 0 && f.fix.length <= 400 ? f.fix : ""
}

// The bar's tooltip, as the count of active urgent and warning findings.
function tooltip(summary, t) {
  return fill(t("bar.tooltip"), [summary.urgent, summary.warning])
}

function summaryLine(summary, t) {
  return fill(t("summary"), [summary.urgent, summary.warning, summary.quiet])
}

function driftLine(drift, t) {
  if (!drift) return ""
  return fill(t("drift"), [drift.newCount, drift.resolvedCount])
}

// Whether the bar icon is shown. It shows while something is urgent or a
// warning, and while its card is open. The alwaysShow setting keeps it up
// while the scan is clean too. The setting arrives from shell.json: a JSON
// true, or the string "true" when it was set without --json.
function barShown(hasAlert, popupOpen, alwaysShow) {
  return hasAlert === true || popupOpen === true || alwaysShow === true || alwaysShow === "true"
}

// A CVE id the trackers accept: CVE-YYYY-N..., with at least four digits
// after the year. Anything else is dropped before a URL is built.
function isCveId(value) {
  return typeof value === "string" && CVE_ID.test(value)
}

// Allowlisted tracker URLs only. The CVE id is the whole path, so a crafted
// id cannot leave the two hosts the board is allowed to open.
function safeUrl(url) {
  if (typeof url !== "string" || url.length === 0 || url.length > 80) return ""
  if (url.indexOf(ARCH_CVE) === 0) return isCveId(url.slice(ARCH_CVE.length)) ? url : ""
  if (url.indexOf(NVD_CVE) === 0) return isCveId(url.slice(NVD_CVE.length)) ? url : ""
  return ""
}

// Clickable CVE rows from the full finding.cves list. params.cves is capped
// at 20 by the scanner and is not read here, so a long advisory still lists
// every id. Invalid ids never become links.
function cveLinks(finding) {
  var cves = finding && Array.isArray(finding.cves) ? finding.cves : []
  var kev = finding && Array.isArray(finding.kev) ? finding.kev : []
  var kevSet = {}
  for (var k = 0; k < kev.length; k++) {
    if (isCveId(kev[k])) kevSet[kev[k]] = true
  }
  var out = []
  var seen = {}
  for (var i = 0; i < cves.length; i++) {
    var id = cves[i]
    if (!isCveId(id) || seen[id]) continue
    var arch = safeUrl(ARCH_CVE + id)
    var nvd = safeUrl(NVD_CVE + id)
    if (arch === "" || nvd === "") continue
    seen[id] = true
    out.push({ id: id, arch: arch, nvd: nvd, kev: kevSet[id] === true })
  }
  return out
}

function findingStatus(finding) {
  if (!finding) return ""
  return finding.snoozed === true ? "snoozed" : String(finding.level || "")
}

function haystack(finding) {
  var p = finding && finding.params ? finding.params : {}
  var parts = [
    finding && finding.id, p.package, p.proto, p.port, p.last,
    finding && finding.installed, finding && finding.fixed, finding && finding.severity
  ]
  var lists = [finding && finding.cves, p.processes, p.containers, p.addresses, p.cves]
  var text = []
  for (var i = 0; i < parts.length; i++) {
    if (parts[i] !== undefined && parts[i] !== null && parts[i] !== "") text.push(String(parts[i]))
  }
  for (var j = 0; j < lists.length; j++) {
    if (!Array.isArray(lists[j])) continue
    for (var n = 0; n < lists[j].length; n++) text.push(String(lists[j][n]))
  }
  return text.join(" ").toLowerCase()
}

// True when the query is empty or appears in the package, a CVE id, a port,
// a process, a container, or the finding id.
function matchesQuery(finding, query) {
  var needle = String(query || "").trim().toLowerCase()
  if (needle === "") return true
  return haystack(finding).indexOf(needle) >= 0
}

function matchesFilter(finding, filter) {
  var key = BOARD_FILTERS.indexOf(filter) >= 0 ? filter : "all"
  if (key === "all") return true
  return findingStatus(finding) === key
}

// Every finding the board should list, in scan order, after the status tab
// and the search box. Unlike groups(), this never hides quiet rows.
function boardFindings(findings, filter, query) {
  var list = Array.isArray(findings) ? findings : []
  var out = []
  for (var i = 0; i < list.length; i++) {
    var f = list[i]
    if (!f) continue
    if (!matchesFilter(f, filter)) continue
    if (!matchesQuery(f, query)) continue
    out.push(f)
  }
  return out
}

// Urgent and warning titles for the bar popover. Quiet and snoozed findings
// stay off this list so the card never grows into a long scroll. Urgent
// titles come first: the scanner lists packages by name, so a warning can
// otherwise fill the peek while a later urgent finding is only counted.
function barPreview(findings, limit) {
  var cap = typeof limit === "number" && limit > 0 ? limit : BAR_PREVIEW
  var urgent = []
  var warning = []
  var list = Array.isArray(findings) ? findings : []
  for (var i = 0; i < list.length; i++) {
    var f = list[i]
    if (!f || f.snoozed) continue
    if (f.level === "urgent") urgent.push(f)
    else if (f.level === "warning") warning.push(f)
  }
  var highlights = urgent.concat(warning)
  return {
    highlights: highlights.slice(0, cap),
    extra: Math.max(0, highlights.length - cap),
    total: highlights.length,
    quietOnly: highlights.length === 0
  }
}

// Index of a finding id in a board list, or -1 when it is gone.
function indexOfFinding(rows, findingId) {
  if (!Array.isArray(rows) || typeof findingId !== "string" || findingId === "") return -1
  for (var i = 0; i < rows.length; i++) {
    if (rows[i] && rows[i].id === findingId) return i
  }
  return -1
}

function summaryLineFull(summary, t) {
  if (!summary) return ""
  return fill(t("summary.full"), [summary.urgent, summary.warning, summary.quiet, summary.snoozed])
}

function quietSummary(summary, t) {
  var quiet = summary && summary.quiet ? summary.quiet : 0
  var snoozed = summary && summary.snoozed ? summary.snoozed : 0
  if (quiet === 0 && snoozed === 0) return t("clear")
  if (snoozed === 0) return fill(t("bar.quiet"), [quiet])
  if (quiet === 0) return fill(t("bar.snoozed"), [snoozed])
  return fill(t("bar.quiet.snoozed"), [quiet, snoozed])
}

function reachDetail(finding, t) {
  var p = finding && finding.params ? finding.params : {}
  var lines = []
  var reach = reachText(finding, t)
  if (reach !== "") lines.push(reach)
  if (finding && finding.kind === "cve-package") {
    lines.push(t(finding.loaded ? "detail.loaded" : "detail.installed"))
  }
  if (Array.isArray(p.addresses) && p.addresses.length > 0) {
    lines.push(fill(t("detail.addresses"), [p.addresses.join(", ")]))
  }
  if (Array.isArray(p.processes) && p.processes.length > 0) {
    lines.push(fill(t("detail.processes"), [p.processes.join(", ")]))
  }
  if (Array.isArray(p.containers) && p.containers.length > 0) {
    lines.push(fill(t("detail.containers"), [p.containers.join(", ")]))
  }
  if (p.firewall) lines.push(fill(t("detail.firewall"), [p.firewall]))
  if (finding && finding.kind === "exposure-listener") {
    lines.push(t(finding.blocked ? "detail.blocked" : "detail.unblocked"))
  }
  return lines
}
