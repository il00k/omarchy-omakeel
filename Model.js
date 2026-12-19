.pragma library

// Pure view logic for OmaKeel: it reads latest.json and turns findings into
// the words and groups the panel shows. No QML and no I/O, so tests/ can run
// it under node.

var SCHEMA = 1
var MAX_INPUT = 16 * 1024 * 1024
// Quiet and snoozed rows past this many are counted, not drawn. Urgent and
// warning rows are always all drawn.
var QUIET_ROWS = 50
var LEVELS = ["urgent", "warning", "quiet"]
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
