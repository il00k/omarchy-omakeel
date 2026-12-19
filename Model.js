.pragma library

// Pure view logic for OmaKeel: it reads latest.json and turns findings into
// the words, bar preview, board filters, and CVE links the UI shows.
// No QML and no I/O, so tests/ can run it under node.

var SCHEMA = 1
var MAX_INPUT = 16 * 1024 * 1024
// The bar popover shows this many urgent/warning titles, then a count of the rest.
var BAR_PREVIEW = 3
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

// Findings that mean a check could not run, so a quiet scan says nothing about
// it. A stale KEV copy still covers its check, so it is not a gap.
var COVERAGE_GAPS = {
  "tool-arch-audit-missing": "coverage.arch-audit-missing",
  "tool-arch-audit-failed": "coverage.arch-audit-failed",
  "tool-kev-unavailable": "coverage.kev-unavailable"
}

function coverageGaps(findings) {
  var list = Array.isArray(findings) ? findings : []
  return list.filter(function (f) { return f && COVERAGE_GAPS.hasOwnProperty(f.kind) })
}

// What the bar shows: "alert" for urgent or warning findings, "unknown" when
// nothing alerts but a check could not run, else "clear". A snooze does not
// hide a gap; switching the check off is how to opt out of it.
function barState(summary, findings) {
  if (summary && summary.barVisible === true) return "alert"
  return coverageGaps(findings).length > 0 ? "unknown" : "clear"
}

// The bar card's one headline: the alert count, else what could not be
// checked, else the all-clear. "" before the first scan.
function barHeadline(summary, findings, t) {
  if (!summary) return ""
  var state = barState(summary, findings)
  if (state === "alert") return fill(t("bar.headline"), [summary.urgent, summary.warning])
  if (state === "unknown") return coverageLine(findings, t)
  return quietSummary(summary, t)
}

// One line naming the checks that could not run, or "" when all of them ran.
function coverageLine(findings, t) {
  var parts = coverageGaps(findings).map(function (f) { return t(COVERAGE_GAPS[f.kind]) })
  return parts.length > 0 ? fill(t("coverage.line"), [parts.join(", ")]) : ""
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
// every id. Invalid ids never become links. Each row also carries the advisory
// type, advisory name, fixed version and a plain-English description from
// finding.cveDetails, when the scanner recorded one.
function cveLinks(finding, t) {
  var tr = typeof t === "function" ? t : identity
  var cves = finding && Array.isArray(finding.cves) ? finding.cves : []
  var kev = finding && Array.isArray(finding.kev) ? finding.kev : []
  var details = finding && Array.isArray(finding.cveDetails) ? finding.cveDetails : []
  var kevSet = {}
  for (var k = 0; k < kev.length; k++) {
    if (isCveId(kev[k])) kevSet[kev[k]] = true
  }
  var byId = {}
  for (var d = 0; d < details.length; d++) {
    if (details[d] && typeof details[d].id === "string") byId[details[d].id] = details[d]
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
    var detail = byId[id] || {}
    out.push({
      id: id,
      arch: arch,
      nvd: nvd,
      kev: kevSet[id] === true,
      type: typeof detail.type === "string" ? detail.type : "unknown",
      advisory: typeof detail.advisory === "string" ? detail.advisory : "",
      fixed: typeof detail.fixed === "string" && detail.fixed !== "" ? detail.fixed : null,
      status: typeof detail.status === "string" ? detail.status : "",
      description: typeText(detail.type, tr)
    })
  }
  return out
}

function identity(key) { return key }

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
// and the search box. It never hides quiet rows.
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
    if (finding.loaded) lines.push(t("detail.loaded"))
    else if (finding.hiddenProcesses > 0) lines.push(fill(t("detail.installed.hidden"), [finding.hiddenProcesses]))
    else lines.push(t("detail.installed"))
  }
  if (Array.isArray(p.addresses) && p.addresses.length > 0) {
    lines.push(fill(t("detail.addresses"), [p.addresses.join(", ")]))
  }
  if (Array.isArray(p.processes) && p.processes.length > 0) {
    lines.push(fill(t("detail.processes"), [p.processes.join(", ")]))
  } else if (finding && finding.kind === "exposure-listener") {
    lines.push(t("detail.processes.hidden"))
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

// ---- Counts, posture, and the summary strip

// Text drawn over the card and its tinted tiles. Foreground at this alpha
// keeps 4.5:1 contrast on every stock Omarchy theme, light ones such as
// rose-pine and catppuccin-latte included (0.85 fails on their tiles; see
// tests/model.test.js). The theme's muted token does not, so readable text
// never uses it.
var SECONDARY_ALPHA = 0.9

// Links and badges draw foreground text. The accent token fails 4.5:1 on
// light themes (rose-pine 3.14), and red text on its own tint fails on most
// themes, so color lives in the underline, fill and outline, never the text.
// BADGE_TINT is the red fill behind the KEV badge.
var BADGE_TINT = 0.2

// Live counts for every board tab. All includes snoozed findings; each status
// tab counts the same rows boardFindings() lists for it.
function filterCounts(findings) {
  var out = { all: 0, urgent: 0, warning: 0, quiet: 0, snoozed: 0 }
  var list = Array.isArray(findings) ? findings : []
  for (var i = 0; i < list.length; i++) {
    var f = list[i]
    if (!f) continue
    out.all += 1
    var status = findingStatus(f)
    if (out.hasOwnProperty(status)) out[status] += 1
  }
  return out
}

// The three posture items for the board strip: kernel, reboot and firewall.
// Each has a tone: ok, warning, urgent, or muted when that check is off or
// missing from an older document.
function postureRows(doc, t) {
  var posture = doc && doc.posture ? doc.posture : null
  var kernel = posture && posture.kernel ? posture.kernel : null
  var firewall = posture && posture.firewall ? posture.firewall : null
  var off = t("posture.off")
  var rows = [{
    key: "kernel",
    label: t("posture.kernel"),
    value: kernel ? String(kernel.running || "") : off,
    tone: kernel ? "ok" : "muted"
  }]
  if (kernel && kernel.newest) {
    rows.push({ key: "reboot", label: t("posture.reboot"), value: fill(t("posture.reboot.needed"), [kernel.newest]), tone: "urgent" })
  } else {
    rows.push({ key: "reboot", label: t("posture.reboot"), value: kernel ? t("posture.reboot.none") : off, tone: kernel ? "ok" : "muted" })
  }
  var fw = { key: "firewall", label: t("posture.firewall"), value: off, tone: "muted" }
  if (firewall) {
    if (firewall.state === "active") fw = { key: "firewall", label: fw.label, value: fill(t("posture.firewall.active"), [firewall.policy || "?"]), tone: "ok" }
    else if (firewall.state === "inactive") fw = { key: "firewall", label: fw.label, value: t("posture.firewall.inactive"), tone: "warning" }
    else if (firewall.state === "missing") fw = { key: "firewall", label: fw.label, value: t("posture.firewall.missing"), tone: "warning" }
    else fw = { key: "firewall", label: fw.label, value: t("posture.firewall.unknown"), tone: "muted" }
  }
  rows.push(fw)
  return rows
}

// Plain-English line for a CVE advisory type. Arch's types are free text, so
// each known type maps to a key by its slug; an unknown or unmapped type says
// so rather than guessing.
function typeText(type, t) {
  var tr = typeof t === "function" ? t : identity
  var raw = typeof type === "string" ? type.trim() : ""
  if (raw === "" || raw === "unknown") return tr("cve.type.unknown")
  var key = "cve.type." + raw.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "")
  var text = tr(key)
  if (text !== key) return text
  return fill(tr("cve.type.other"), [raw])
}

// ---- Evidence: local paths, proof text, and the safe open target

// Must match lib/omakeel/model.py: MAX_PATH_CHARS, MAX_PROOF_LINES and
// TEXT_SUFFIXES. The scanner already checked each path on disk; this check
// stops a malformed or hostile document from opening anything else.
var MAX_PATH = 4096
var PROOF_LINES = 6
var TEXT_SUFFIXES = [
  ".conf", ".cfg", ".ini", ".json", ".toml", ".yaml", ".yml", ".txt", ".md",
  ".rules", ".list", ".env", ".service", ".socket", ".timer", ".hook"
]

function isLocalPath(value) {
  if (typeof value !== "string" || value.charAt(0) !== "/" || value.length > MAX_PATH) return false
  if (value.indexOf("\u0000") >= 0 || value.indexOf("\n") >= 0) return false
  return value.split("/").indexOf("..") < 0
}

// Folders that hold programs. The folder itself may open; nothing inside it
// may, whatever kind the document claims.
var PROGRAM_DIRS = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec"]

// The path with repeated slashes and "." segments collapsed, so "//proc"
// cannot slip past the checks below. "" when the path is not local.
function canonicalPath(value) {
  if (!isLocalPath(value)) return ""
  return "/" + value.split("/").filter(function (part) { return part !== "" && part !== "." }).join("/")
}

function inProgramDir(path) {
  for (var i = 0; i < PROGRAM_DIRS.length; i++) {
    if (path.indexOf(PROGRAM_DIRS[i] + "/") === 0) return true
  }
  return false
}

// Under /proc, /sys or /dev: never listed, copied or opened. path is canonical.
function inKernelTree(path) {
  return /^\/(proc|sys|dev)(\/|$)/.test(path)
}

// Never opened, whatever the scanner says: kernel and device trees, desktop
// launchers (xdg-open runs them) and shared libraries. path is canonical.
function isClosedPath(path) {
  if (inKernelTree(path)) return true
  var name = path.slice(path.lastIndexOf("/") + 1).toLowerCase()
  return /\.desktop$/.test(name) || /\.so(\.|$)/.test(name)
}

// True for a config or text file. A program is never a text file, so the
// board never opens one. The scanner also checked the file is regular and
// not executable after resolving symlinks (collect.kinds).
function isTextPath(path) {
  if (isClosedPath(path)) return false
  if (path.indexOf("/etc/") === 0) return true
  var lower = path.toLowerCase()
  for (var i = 0; i < TEXT_SUFFIXES.length; i++) {
    var suffix = TEXT_SUFFIXES[i]
    if (lower.slice(-suffix.length) === suffix) return true
  }
  return false
}

// A file:// URL with each path segment encoded, so '#', '?' and spaces in a
// name cannot change where the URL points. "" when the path is not local.
function fileUrl(path) {
  if (!isLocalPath(path)) return ""
  try {
    return "file://" + path.split("/").map(function (part) { return encodeURIComponent(part) }).join("/")
  } catch (e) {
    return ""
  }
}

// What the Open button may offer: a folder, or a text file. Anything else (a
// program, a path inside a program folder, an unknown kind, a traversal path)
// gives null and no button. This only reads the document, so the board asks
// the scanner to check the path on disk again before opening it.
function openTarget(evidence) {
  var path = canonicalPath(evidence ? evidence.openPath : "")
  if (path === "" || isClosedPath(path) || inProgramDir(path)) return null
  var url = fileUrl(path)
  if (url === "") return null
  if (evidence.openKind === "folder") return { kind: "folder", path: path, url: url }
  if (evidence.openKind === "file" && isTextPath(path)) return { kind: "file", path: path, url: url }
  return null
}

// The local paths the card lists and Copy path may copy: valid ones only, a
// few at most, and never a /proc, /sys or /dev path.
function evidencePaths(evidence) {
  var list = evidence && Array.isArray(evidence.paths) ? evidence.paths : []
  var out = []
  for (var i = 0; i < list.length && out.length < 5; i++) {
    var path = canonicalPath(list[i])
    if (path !== "" && !inKernelTree(path) && out.indexOf(path) < 0) out.push(path)
  }
  return out
}

// The proof snippet, one line per entry, capped as the scanner caps it.
function proofLines(evidence) {
  var text = evidence && typeof evidence.proof === "string" ? evidence.proof : ""
  if (text === "") return []
  return text.split("\n").slice(0, PROOF_LINES)
}

// The text the Copy path button puts on the clipboard: the open target when
// there is one, otherwise the first listed path. "" when neither is valid.
function copyablePath(evidence) {
  var target = openTarget(evidence)
  if (target) return target.path
  var paths = evidencePaths(evidence)
  return paths.length > 0 ? paths[0] : ""
}

// ---- Recommended fix

// The fix text the board shows, with the verified guidance beside it. The
// command is null for a finding that has no single command, and the guidance
// is never empty, so the Recommended fix card always has something to say.
function fixPlan(f, t) {
  var tr = typeof t === "function" ? t : identity
  var p = f && f.params ? f.params : {}
  var check = f && f.fixCheck ? f.fixCheck : {}
  var guidance = ""
  switch (f ? f.kind : "") {
    case "cve-package":
      var pkg = typeof p.package === "string" ? p.package : ""
      var mirror = typeof check.mirrorVersion === "string" ? check.mirrorVersion : ""
      var needed = typeof check.fixedVersion === "string" ? check.fixedVersion : (f.fixed || "")
      if (!f.fixCheck) guidance = tr("fix.cve.unchecked")
      else if (check.state === "available") guidance = fill(tr("fix.cve.available"), [mirror, pkg])
      else if (check.state === "partial") guidance = fill(tr("fix.cve.partial"), [mirror, pkg])
      else if (check.state === "partial-pending" && check.reason === "unreleased-rest") guidance = fill(tr("fix.cve.partial-pending.unreleased"), [mirror, needed, pkg])
      else if (check.state === "partial-pending") guidance = fill(tr("fix.cve.partial-pending"), [mirror, needed, pkg])
      else if (check.state === "pending" && mirror !== "") guidance = fill(tr("fix.cve.pending.behind"), [needed, mirror])
      else if (check.state === "pending") guidance = fill(tr("fix.cve.pending"), [needed])
      else if (check.state === "not-in-repos") guidance = fill(tr("fix.cve.not-in-repos"), [pkg])
      else if (check.state === "no-arch-fix") guidance = fill(tr("fix.cve.no-arch-fix"), [pkg])
      else guidance = tr(check.reason === "missing" ? "fix.cve.unverified.missing" : "fix.cve.unverified")
      break
    case "kernel-reboot":
      guidance = fill(tr("fix.kernel"), [p.newest || ""])
      break
    case "firewall-off":
      guidance = tr(p.state === "missing" ? "fix.firewall.missing" : "fix.firewall.off")
      break
    case "exposure-listener":
      guidance = tr(f.blocked ? "fix.listener.blocked" : "fix.listener.open")
      break
    case "exposure-docker":
      guidance = fill(tr("fix.docker"), [p.last > p.port ? p.port + "-" + p.last : p.port])
      break
    case "tool-arch-audit-missing":
      guidance = tr("fix.tool.arch-audit-missing")
      break
    case "tool-arch-audit-failed":
      guidance = tr("fix.tool.arch-audit-failed")
      break
    case "tool-kev-unavailable":
    case "tool-kev-stale":
      guidance = tr("fix.tool.kev")
      break
    case "tool-firewall-unknown":
      guidance = tr("fix.tool.ufw")
      break
    case "tool-ss-unavailable":
      guidance = tr("fix.tool.ss")
      break
    default:
      guidance = tr("fix.none")
  }
  return { command: copyable(f), guidance: guidance }
}

// ---- List rows and details

// One context line under a row's title. It names what the finding is about
// in numbers or words, so the subtitle is never just the severity.
function rowContext(f, t) {
  if (!f) return ""
  var p = f.params || {}
  switch (f.kind) {
    case "cve-package":
      var ids = (f.cves || []).filter(isCveId).length
      return fill(t("row.cve"), [f.installed || "?", ids])
    case "kernel-reboot":
      return fill(t("row.kernel"), [p.running || "", p.newest || ""])
    case "firewall-off":
      return t(p.state === "missing" ? "row.firewall.missing" : "row.firewall.off")
    case "exposure-listener":
      var where = String(p.proto || "").toUpperCase() + " " + (Array.isArray(p.addresses) && p.addresses[0] ? p.addresses[0] : "*")
      var processes = Array.isArray(p.processes) && p.processes.length > 0 ? p.processes.join(", ") : t("row.noprocess")
      return fill(t("row.listener"), [where, processes])
    case "exposure-docker":
      return fill(t("row.docker"), [Array.isArray(p.containers) && p.containers.length > 0 ? p.containers.join(", ") : t("row.docker.noname")])
    default:
      return ""
  }
}

// The subtitle under a board row: its context line, after "Snoozed" when the
// finding is snoozed. The separator appears only between two parts.
function rowSubtitle(f, t) {
  var context = rowContext(f, t)
  if (!f || f.snoozed !== true) return context
  return context === "" ? t("section.snoozed") : t("section.snoozed") + " · " + context
}

// The version line for the detail pane. It names the installed version, the
// fixed version from the advisory, and the newest version in the local repos.
function versionLine(f, t) {
  if (!f) return ""
  var installed = f.installed ? String(f.installed) : ""
  var fixed = f.fixed ? String(f.fixed) : ""
  if (installed !== "" && fixed !== "") return fill(t("detail.versions"), [installed, fixed])
  if (installed !== "") return fill(t("detail.installed-only"), [installed])
  return ""
}

// The update your mirror offers right now, from checkupdates. "" when there is
// none or the mirror could not be checked.
function mirrorLine(f, t) {
  var check = f && f.fixCheck ? f.fixCheck : null
  if (!check || typeof check.mirrorVersion !== "string" || check.mirrorVersion === "") return ""
  return fill(t("detail.mirror"), [check.mirrorVersion])
}
