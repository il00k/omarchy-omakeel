.pragma library

// Pure view logic for OmaKeel: it reads latest.json and turns findings into
// the words, bar preview, board filters, and CVE links the UI shows.
// No QML and no I/O, so tests/ can run it under node.

var SCHEMA = 1
var MAX_INPUT = 16 * 1024 * 1024
// The bar popover shows this many urgent/warning titles, then a count of the rest.
var BAR_PREVIEW = 3
var LEVELS = ["urgent", "warning", "quiet"]
var BOARD_FILTERS = ["all", "urgent", "warning", "quiet", "snoozed", "dismissed"]
var CVE_ID = /^CVE-\d{4}-\d{4,}$/
var ARCH_CVE = "https://security.archlinux.org/"
var NVD_CVE = "https://nvd.nist.gov/vuln/detail/"
// AI agent audit kinds (category ai-agents). Their text comes from agent.<short>.*
// keys, where <short> is the kind without its "agent-" prefix.
var AGENT_KINDS = [
  "agent-credential-perms", "agent-plaintext-secret", "agent-risky-flag", "agent-base-url",
  "agent-hidden-unicode", "agent-injection", "agent-symlink-escape", "agent-mcp-drift", "agent-skill-drift",
  "agent-config-drift"
]
// Opt-in intel kinds. Their text comes from intel.<kind>.* keys.
var INTEL_KINDS = [
  "osv-malicious", "osv-advisory", "firmware-update", "stale-app", "tool-osv-unavailable",
  "tool-circl-unavailable", "tool-notify-missing", "tool-fwupd-missing", "tool-fwupd-failed"
]
// Docker posture kinds (category docker), each with its catalog prefix.
var DOCKER_KEYS = {
  "docker-image-replaced": "docker.replaced",
  "docker-image-old": "docker.old",
  "docker-image-update": "docker.update",
  "docker-dangling-images": "docker.dangling",
  "tool-docker-denied": "docker.tool.denied",
  "tool-docker-failed": "docker.tool.failed",
  "tool-docker-hub-unavailable": "docker.tool.hub-unavailable"
}
var DOCKER_KINDS = Object.keys(DOCKER_KEYS)
// Machine scan kinds (categories runtimes and kernel), each with its catalog prefix.
var MACHINE_KEYS = {
  "runtime-cve": "machine.runtime",
  "kernel-cve": "machine.kernel",
  "tool-mise-failed": "machine.tool.mise",
  "tool-machine-feeds-unavailable": "machine.tool.feeds",
  "tool-machine-feeds-stale": "machine.tool.feeds-stale"
}
var MACHINE_KINDS = Object.keys(MACHINE_KEYS)
// A kernel flaw's exposure, from its reach: the one place each state maps to
// a shape and its words. The shapes are not the level shapes, so a row never
// reads as two levels.
var EXPOSURE = {
  "exposure-active": { glyph: "\u25A0", label: "exposure.active" },
  "exposure-not-loaded": { glyph: "\u25A1", label: "exposure.not-loaded" },
  "exposure-reboot": { glyph: "\u25A3", label: "exposure.reboot" },
  "exposure-unknown": { glyph: "?", label: "exposure.unknown" }
}
// How a developer tool was installed, for the words on its card.
var MANAGERS = ["mise", "nvm", "asdf", "pyenv", "path"]
// The Docker kinds about one running container.
var CONTAINER_KINDS = ["docker-image-replaced", "docker-image-old", "docker-image-update"]
// ---- Deep Docker security scan kinds (opt-in docker_deep, lib/omakeel/dockerscan.py)
// Category docker too, each with its catalog prefix under deep.*.
var DEEP_KEYS = {
  "docker-image-vulns": "deep.vulns",
  "docker-image-secret": "deep.secret",
  "docker-image-root": "deep.root",
  "docker-image-misconfig": "deep.misconfig",
  "docker-privileged": "deep.privileged",
  "docker-socket": "deep.socket",
  "docker-host-network": "deep.host-network",
  "tool-trivy-missing": "deep.tool.trivy-missing",
  "tool-trivy-db-stale": "deep.tool.db-stale",
  "tool-trivy-db-failed": "deep.tool.db-failed",
  "tool-docker-scan-failed": "deep.tool.scan-failed",
  "tool-docker-scan-pending": "deep.tool.scan-pending",
  "tool-docker-host-failed": "deep.tool.host-failed",
  "tool-docker-host-partial": "deep.tool.host-partial",
  "tool-docker-scan-over": "deep.tool.scan-over",
  "tool-docker-kev-unavailable": "deep.tool.kev-unavailable",
  "tool-docker-deep-blocked": "deep.tool.blocked",
  "tool-docker-images-unread": "deep.tool.images-unread"
}
var DEEP_KINDS = Object.keys(DEEP_KEYS)
// The deep kinds about one image, and about one running container's settings.
var DEEP_IMAGE_KINDS = ["docker-image-secret", "docker-image-root", "docker-image-misconfig", "tool-docker-scan-failed"]
var DEEP_CONTAINER_KINDS = ["docker-privileged", "docker-socket", "docker-host-network"]
// ---- end of the deep Docker scan kinds
var KINDS = [
  "cve-package", "kernel-reboot", "firewall-off", "exposure-docker",
  "exposure-listener", "tool-arch-audit-missing", "tool-arch-audit-failed",
  "tool-kev-unavailable", "tool-kev-stale", "tool-firewall-unknown", "tool-ss-unavailable"
].concat(AGENT_KINDS, INTEL_KINDS, DOCKER_KINDS, MACHINE_KINDS, DEEP_KINDS)
var WAKE_REASONS = ["fix-available", "severity-changed", "changed", "expired", "urgent", "cannot-dismiss"]

// The latest.json document, or null when the text is missing, too large, or
// not the schema this plugin reads. Findings with unknown levels or kinds are
// dropped rather than shown with a guess.
function parseDocument(text) {
  if (typeof text !== "string" || text.length === 0 || text.length > MAX_INPUT) return null
  var doc
  try { doc = JSON.parse(text) } catch (e) { return null }
  if (!doc || doc.schema !== SCHEMA || !doc.summary || typeof doc.summary !== "object" || !Array.isArray(doc.findings)) return null
  doc.summary = parseSummary(doc.summary)
  var findings = []
  for (var i = 0; i < doc.findings.length; i++) {
    var f = doc.findings[i]
    if (!f || typeof f.id !== "string" || LEVELS.indexOf(f.level) < 0 || KINDS.indexOf(f.kind) < 0) continue
    findings.push(f)
  }
  doc.findings = findings
  return doc
}

var SUMMARY_COUNTS = ["urgent", "warning", "quiet", "snoozed", "dismissed"]

// The summary with every count a whole number from 0 up, so the bar's count
// and tooltip never show NaN, a negative, or a string from a corrupt file.
function parseSummary(raw) {
  var out = {}
  for (var key in raw) out[key] = raw[key]
  for (var i = 0; i < SUMMARY_COUNTS.length; i++) {
    var value = raw[SUMMARY_COUNTS[i]]
    out[SUMMARY_COUNTS[i]] = typeof value === "number" && isFinite(value) && value >= 0 ? Math.floor(value) : 0
  }
  out.barVisible = raw.barVisible === true
  out.woke = Array.isArray(raw.woke) ? raw.woke.filter(function (w) { return w && typeof w.id === "string" }) : []
  // The drift line prints both counts as they are, so a drift that is not two
  // whole numbers from 0 up is dropped rather than shown as NaN or -1.
  var drift = raw.drift
  out.drift = drift && typeof drift === "object" && isWholeCount(drift.newCount) && isWholeCount(drift.resolvedCount)
    ? drift : null
  return out
}

function isWholeCount(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0
}

// Printf-style fill: "%1" and "%2" become the arguments in order, in one pass
// so a "%2" inside an earlier value (such as a percent-escaped id) is never expanded.
function fill(template, args) {
  return String(template).replace(/%([1-9])/g, function (match, digit) {
    var index = Number(digit) - 1
    return index < args.length ? String(args[index]) : match
  })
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
  if (keyBase(f) !== "") {
    // Scanner-written kinds: the catalog owns the words. A missing key falls
    // back to the kind name and a generic note, never to a crash.
    var titleText = kindText(f, "title", t)
    var whyText = kindText(f, whySuffix(f), t)
    out.title = titleText !== "" ? fill(titleText, i18nArgs(f)) : String(f.kind)
    out.why = whyText !== "" ? fill(whyText, i18nArgs(f)) : t("board.why.fallback")
  }
  return out
}

// The i18n prefix for a scanner-written kind: agent.<short>, intel.<kind>,
// or the Docker kind's entry in DOCKER_KEYS. "" for every other kind.
function kindKeyBase(kind) {
  if (typeof kind !== "string") return ""
  if (kind.indexOf("agent-") === 0 && AGENT_KINDS.indexOf(kind) >= 0) return "agent." + kind.slice("agent-".length)
  if (INTEL_KINDS.indexOf(kind) >= 0) return "intel." + kind
  if (DOCKER_KEYS.hasOwnProperty(kind)) return DOCKER_KEYS[kind]
  if (MACHINE_KEYS.hasOwnProperty(kind)) return MACHINE_KEYS[kind]
  if (DEEP_KEYS.hasOwnProperty(kind)) return DEEP_KEYS[kind]
  return ""
}

// The why key under a kind's prefix. An OSV advisory's depends on its fix
// status: "" means OSV lists no fix, null means the detail could not be read
// this scan. A container's depends on how old its image is.
function whySuffix(f) {
  if (f && f.kind === "docker-image-vulns") return deepVulnSuffix(f, "why")
  if (f && (f.kind === "docker-image-old" || f.kind === "docker-image-replaced")) return f.params && f.params.age === "very-old" ? "very-old.why" : "why"
  // A developer tool: in use or only installed, and whether a fixed release exists.
  if (f && f.kind === "runtime-cve") {
    if (f.reach === "runtime-active" && isText(f.fixed) && f.params && f.params.newLine === true) return "newline.why"
    var where = f.reach === "runtime-installed" ? "installed." : f.reach === "runtime-unsure" ? "unsure." : ""
    return where + (isText(f.fixed) ? "" : "nofix.") + "why"
  }
  // A kernel flaw: its exposure state.
  if (f && f.kind === "kernel-cve") return exposureKey(f) + ".why"
  if (!f || f.kind !== "osv-advisory") return "why"
  if (f.fixed === "") return "unfixed.why"
  if (!isText(f.fixed)) return "unknown.why"
  return "why"
}

// The fix key under a kind's prefix. A container started by Docker Compose
// is fixed from its folder, and one pinned to an exact copy by changing the
// pin. A card whose image name now points at a different, not newer, copy
// says to choose and pin first. A Compose card names "the folder shown" only when it shows one. When
// the scanner offers no command where one is expected (a container
// started from an image id, or a name shaped like a key that is never
// copied), the words must not point to "the command shown".
function fixSuffix(f) {
  var p = f && f.params ? f.params : {}
  if (f && f.kind === "docker-image-vulns") return deepVulnSuffix(f, "fix")
  // An image built on this computer is fixed by building it again, never by a download.
  if (f && DEEP_IMAGE_KINDS.indexOf(f.kind) >= 0 && f.kind !== "tool-docker-scan-failed") return p.local === true ? "local.fix" : "fix"
  if (f && f.kind === "runtime-cve") {
    // OmaKeel could not tell whether this is the default, so it offers no command and says why.
    if (f.reach === "runtime-unsure") return isText(f.fixed) ? "unsure.fix" : "unsure.nofix.fix"
    if (!isText(f.fixed) && f.reach !== "runtime-installed") return "nofix.fix"
    if (copyable(f) === "") return "manual.fix"
    if (f.reach === "runtime-installed") return "installed.fix"
    return p.newLine === true ? "newline.fix" : "fix"
  }
  if (f && f.kind === "kernel-cve") {
    if (f.reach === "exposure-reboot") return "reboot.fix"
    return isText(f.fixed) ? "fix" : "nofix.fix"
  }
  if (!f || CONTAINER_KINDS.indexOf(f.kind) < 0) return "fix"
  if (p.pinned === true && f.kind === "docker-image-old") return "pinned.fix"
  // The image's name now points at another copy, so recreating "as before" would start that one.
  if (p.moved === true) return "moved.fix"
  var expected = p.compose === true || f.kind !== "docker-image-replaced"
  if (expected && copyable(f) === "") return "manual.fix"
  if (p.compose !== true) return "fix"
  // Point at the folder only when the card shows one.
  return evidencePaths(f.evidence).length > 0 ? "compose.fix" : "compose.nofolder.fix"
}

// The why or fix key of an image's known security holes. Known to be
// exploited comes first; with no fix listed there is nothing to download yet;
// an image built here is built again; with no command to copy the words never
// point at one.
function deepVulnSuffix(f, part) {
  var p = f.params || {}
  if (part === "why") {
    // Urgent only while a running container uses the image; otherwise the words say Warning.
    if (Array.isArray(f.kev) && f.kev.length > 0) return f.loaded === true ? "kev.why" : "kev.idle.why"
    return f.fixable === true ? "why" : "unfixed.why"
  }
  if (f.fixable !== true) return "unfixed.fix"
  if (p.local === true) return "local.fix"
  if (f.pinned === true) return "pinned.fix"
  return copyable(f) === "" ? "manual.fix" : "fix"
}

// The translated text under one kind key, or "" when the catalog lacks it.
// The catalog prefix for a finding. Intel tool notices live under intel.tool.*,
// and an AppImage stale-app entry has its own keys.
function keyBase(f) {
  var kind = f && typeof f.kind === "string" ? f.kind : ""
  if (kind.indexOf("tool-") === 0 && INTEL_KINDS.indexOf(kind) >= 0) return "intel.tool." + kind.slice("tool-".length)
  if (kind === "stale-app" && f.params && f.params.kind === "appimage") return "intel.stale-appimage"
  return kindKeyBase(kind)
}

// The values for a catalog's %1, %2 and %3, taken from the finding. Each
// kind lists them in the order its catalog entry uses them.
function i18nArgs(f) {
  var p = f.params || {}
  var name = pathBase(typeof p.path === "string" ? p.path : "")
  var kind = f.kind || ""
  if (kind === "agent-mcp-drift") return [p.server || name]
  if (kind === "agent-base-url") return [p.host || name]
  if (kind.indexOf("agent-") === 0) return [name]
  if (kind === "osv-malicious" || kind === "osv-advisory") return [p.package || "", p.version || "", f.fixed || ""]
  if (kind === "firmware-update") return [p.device || "", f.installed || "", p.release || f.fixed || ""]
  if (kind === "stale-app") return [p.name || "", p.program || p.age_days || ""]
  if (kind === "tool-fwupd-failed") return [p.error || ""]
  if (CONTAINER_KINDS.indexOf(kind) >= 0) return [p.container || "", p.image || "", p.built || ""]
  if (kind === "docker-dangling-images") return [p.gb || ""]
  if (kind === "docker-image-vulns") return [p.image || "", countOf(p.critical), countOf(p.high), countOf(p.fixable), countOf(p.total)]
  if (DEEP_IMAGE_KINDS.indexOf(kind) >= 0) return [p.image || "", countOf(p.count)]
  if (DEEP_CONTAINER_KINDS.indexOf(kind) >= 0) return [p.container || "", p.image || ""]
  if (kind === "tool-docker-scan-pending" || kind === "tool-docker-host-partial" || kind === "tool-docker-images-unread") return [countOf(p.count)]
  if (kind === "tool-docker-scan-over") return [countOf(p.count), countOf(p.max)]
  if (kind === "runtime-cve") return [p.label || "", f.installed || "", f.fixed || "", p.name || "", p.where || ""]
  if (kind === "kernel-cve") return [p.running || "", f.fixed || "", p.cve || "", moduleList(p.modules), p.installed || ""]
  if (kind === "tool-machine-feeds-stale") return [dayText(p.savedAt)]
  return []
}

// A whole number from 0 up for a catalog blank, so a corrupt file never prints NaN or -1.
function countOf(value) {
  return isWholeCount(value) ? value : 0
}

// The kernel modules a flaw needs, as words ("tls", "tls and nf_tables").
function moduleList(modules) {
  var names = Array.isArray(modules) ? modules.filter(function (m) { return typeof m === "string" && /^[A-Za-z0-9_]{1,64}$/.test(m) }) : []
  return names.join(", ")
}

// A scanner timestamp as its UTC day (2026-12-21), or "" for anything else.
function dayText(stamp) {
  if (typeof stamp !== "number" || !isFinite(stamp) || stamp <= 0 || stamp > 4102444800) return ""
  return new Date(stamp * 1000).toISOString().slice(0, 10)
}

// "active", "not-loaded", "reboot" or "unknown" for a kernel flaw; "unknown" for any reach it does not know.
function exposureKey(f) {
  var reach = f && typeof f.reach === "string" ? f.reach : ""
  return EXPOSURE.hasOwnProperty(reach) ? reach.slice("exposure-".length) : "unknown"
}

// A kernel flaw's exposure as its shape and words, such as "\u25A1 Not exposed right now (module not loaded)".
function exposureText(f, t) {
  var tr = typeof t === "function" ? t : identity
  var spec = EXPOSURE["exposure-" + exposureKey(f)]
  return spec.glyph + " " + tr(spec.label)
}

// The last segment of a path, for a title. Never empty when the path is not.
function pathBase(path) {
  var parts = String(path || "").split("/")
  return parts[parts.length - 1] || String(path || "")
}

function kindText(f, suffix, t) {
  var tr = typeof t === "function" ? t : identity
  var base = keyBase(f)
  if (base === "") return ""
  var key = base + "." + suffix
  var text = tr(key)
  return typeof text === "string" && text !== key ? text : ""
}

// Control characters out, length capped: text from the scanner is untrusted.
function clip(value, max) {
  return String(value).replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, max)
}

var ERROR_LINE_MAX = 200

// The first non-empty line of the scanner's error output, clipped, for the
// scan failed notice. The full text is in a terminal run.
function errorLine(text) {
  var lines = String(text || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var line = clip(lines[i], ERROR_LINE_MAX).trim()
    if (line !== "") return line
  }
  return ""
}

function baseName(path) {
  var text = typeof path === "string" ? path : ""
  return text.slice(text.lastIndexOf("/") + 1)
}

function reachText(f, t) {
  if (f && f.kind === "kernel-cve") return exposureText(f, t)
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
// while the scan is clean too; alwaysShowOn reads it.
function barShown(hasAlert, popupOpen, alwaysShow) {
  return hasAlert === true || popupOpen === true || alwaysShowOn(alwaysShow)
}

// Findings that mean a check could not run, so a quiet scan says nothing about
// it. A stale KEV copy still covers its check, so it is not a gap.
var COVERAGE_GAPS = {
  "tool-arch-audit-missing": "coverage.arch-audit-missing",
  "tool-arch-audit-failed": "coverage.arch-audit-failed",
  "tool-kev-unavailable": "coverage.kev-unavailable",
  // ---- the opt-in deep Docker scan: images or running containers it could not read
  "tool-trivy-missing": "deep.coverage.trivy-missing",
  "tool-trivy-db-failed": "deep.coverage.db-failed",
  "tool-docker-scan-failed": "deep.coverage.scan-failed",
  "tool-docker-scan-pending": "deep.coverage.scan-pending",
  "tool-docker-host-failed": "deep.coverage.host-failed",
  "tool-docker-host-partial": "deep.coverage.host-partial",
  "tool-docker-scan-over": "deep.coverage.scan-over",
  "tool-docker-kev-unavailable": "deep.coverage.kev-unavailable",
  "tool-docker-deep-blocked": "deep.coverage.blocked",
  "tool-docker-images-unread": "deep.coverage.images-unread"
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

var READ_NO_SCAN = 3
var READ_REFUSED = 4

// What a `read-latest` run means. load is "ok" with the parsed document,
// "none" when there is no scan yet (exit 3), "error" when the reader refused
// the file (exit 4: over 4 MiB, a symlink, not a regular file) or printed
// something that is not a document this plugin reads, and "unavailable" when
// the reader itself failed (python3 or the scanner missing or crashing), so
// the file was never judged. An error must never look like "No scan yet".
function readLatestResult(exitCode, text) {
  if (exitCode === READ_NO_SCAN) return { load: "none", doc: null }
  if (exitCode === READ_REFUSED) return { load: "error", doc: null }
  if (exitCode !== 0) return { load: "unavailable", doc: null }
  var doc = parseDocument(text)
  return doc ? { load: "ok", doc: doc } : { load: "error", doc: null }
}

// The notice the bar card and the board show for a load that has no document.
var LOAD_NOTICES = { error: "load.failed", unavailable: "reader.failed" }

function loadNotice(load) {
  return Object.prototype.hasOwnProperty.call(LOAD_NOTICES, load) ? LOAD_NOTICES[load] : ""
}

// What the bar and board say about the scan as a whole. A read document
// decides with barState (alert, unknown or clear). Without one: "load-error"
// when latest.json could not be read, "reader-error" when the reader could not
// run, "scan-error" when the scan meant to
// write it failed, "scanning" while it runs, and "none" before it starts.
function surfaceState(load, busy, scanFailed, summary, findings) {
  if (load === "ok") return barState(summary, findings)
  if (load === "error") return "load-error"
  if (load === "unavailable") return "reader-error"
  if (scanFailed) return "scan-error"
  if (busy) return "scanning"
  return "none"
}

// Every state but an all-clear and "nothing yet" marks the bar icon, so a
// failed read, a failed first scan, or one in progress is never hidden.
function surfaceMarked(state) {
  return state !== "clear" && state !== "none"
}

var SURFACE_TOOLTIPS = {
  unknown: "bar.unknown.tooltip",
  "load-error": "load.failed.tooltip",
  "reader-error": "reader.failed.tooltip",
  "scan-error": "scan.failed.tooltip",
  scanning: "scanning"
}

function surfaceTooltip(state, summary, t) {
  if (SURFACE_TOOLTIPS.hasOwnProperty(state)) return t(SURFACE_TOOLTIPS[state])
  return summary ? tooltip(summary, t) : t("title")
}

// A CVE id the trackers accept: CVE-YYYY-N..., with at least four digits
// after the year. Anything else is dropped before a URL is built.
function isCveId(value) {
  return typeof value === "string" && CVE_ID.test(value)
}

// Allowlisted tracker URLs only. The CVE id is the whole path, so a crafted
// id cannot leave the two hosts the board is allowed to open.
function safeUrl(url) {
  if (typeof url !== "string" || url.length === 0 || url.length > DOC_MAX) return ""
  if (isDocUrl(url)) return url
  if (url.length > 80) return ""
  if (url.indexOf(ARCH_CVE) === 0) return isCveId(url.slice(ARCH_CVE.length)) ? url : ""
  if (url.indexOf(NVD_CVE) === 0) return isCveId(url.slice(NVD_CVE.length)) ? url : ""
  return ""
}

// Reference pages for OWASP tags and MCP. Exact hosts only, a plain path with
// no query, fragment, escapes or dot segments. Anything else gives false.
var DOC_PREFIXES = ["https://owasp.org/", "https://genai.owasp.org/", "https://modelcontextprotocol.io/"]
var DOC_PATH = /^https:\/\/[a-z0-9.-]+\/[A-Za-z0-9._~\/-]*$/
var DOC_MAX = 200

function isDocUrl(url) {
  if (typeof url !== "string" || url.length > DOC_MAX) return false
  if (url.indexOf("..") >= 0 || !DOC_PATH.test(url)) return false
  for (var i = 0; i < DOC_PREFIXES.length; i++) {
    if (url.indexOf(DOC_PREFIXES[i]) === 0) return true
  }
  return false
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
    var nvd = safeUrl(NVD_CVE + id)
    var arch = safeUrl(ARCH_CVE + id)
    if (arch === "" || nvd === "") continue
    seen[id] = true
    var detail = byId[id] || {}
    var circl = detail.circl && typeof detail.circl === "object" ? detail.circl : {}
    // A CVE from an upstream list (a developer tool or the kernel), or inside a Docker image, is not an Arch
    // package's: its id opens NVD and the board shows no Arch link.
    var upstreamOnly = detail.type === "upstream" || finding.kind === "docker-image-vulns"
    out.push({
      id: id,
      arch: arch,
      nvd: nvd,
      primary: upstreamOnly ? nvd : arch,
      showArch: !upstreamOnly,
      kev: kevSet[id] === true,
      type: typeof detail.type === "string" ? detail.type : "unknown",
      advisory: typeof detail.advisory === "string" ? detail.advisory : "",
      fixed: typeof detail.fixed === "string" && detail.fixed !== "" ? detail.fixed : null,
      status: typeof detail.status === "string" ? detail.status : "",
      // An image's CVE is not an Arch advisory, so it never borrows Arch's wording.
      description: finding.kind === "docker-image-vulns" ? tr("deep.cve.description") : typeText(detail.type, tr),
      cvss: typeof circl.cvss === "number" && isFinite(circl.cvss) && circl.cvss >= 0 && circl.cvss <= 10
        ? Math.round(circl.cvss * 10) / 10 : null,
      circlSummary: typeof circl.summary === "string" ? clip(circl.summary, 240) : "",
      published: typeof circl.published === "string" ? clip(circl.published, 32) : ""
    })
  }
  return out
}

function identity(key) { return key }

// A finding's board tab. A dismissed finding is never also snoozed; an older
// document without the field is read as not dismissed.
function findingStatus(finding) {
  if (!finding) return ""
  if (finding.dismissed === true) return "dismissed"
  return finding.snoozed === true ? "snoozed" : String(finding.level || "")
}

// Whether a finding is hidden from the bar: snoozed or dismissed.
function isHidden(finding) {
  return !!finding && (finding.snoozed === true || finding.dismissed === true)
}

function haystack(finding) {
  var p = finding && finding.params ? finding.params : {}
  var parts = [
    finding && finding.id, p.package, p.proto, p.port, p.last,
    finding && finding.installed, finding && finding.fixed, finding && finding.severity,
    p.agent, p.rule, p.name, p.device, p.server, p.host, p.container, p.image, p.label, p.cve, p.manager
  ]
  var lists = [finding && finding.cves, p.processes, p.containers, p.addresses, p.cves, finding && finding.owasp, p.owasp]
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
// a process, a container, an OWASP tag, an MCP server name, a base URL host,
// or the finding id.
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

var VIEWS = ["findings", "mcp", "checks"]

// The full Help page, opened by the Quick Start's Help button. A fixed HTTPS
// address: the board never builds it from latest.json or any other input.
var HELP_URL = "https://github.com/il00k/omarchy-omakeel/wiki/Help"

// The in-app Quick Start, as i18n keys: one card per topic, a heading and a
// few short lines. The full Help page holds everything else.
var QUICK_START = [
  { heading: "quickstart.status", lines: ["quickstart.status.urgent", "quickstart.status.warning", "quickstart.status.quiet", "quickstart.status.colors", "quickstart.status.hidden", "quickstart.status.unknown", "quickstart.status.scanning"] },
  { heading: "quickstart.board", lines: ["quickstart.board.move", "quickstart.board.grip", "quickstart.board.expand", "quickstart.board.remember"] },
  { heading: "quickstart.checks", lines: ["quickstart.checks.cves", "quickstart.checks.kernel", "quickstart.checks.ports", "quickstart.checks.agents", "quickstart.checks.docker", "quickstart.checks.optin"] },
  { heading: "quickstart.safe", lines: ["quickstart.safe.read", "quickstart.safe.agents", "quickstart.safe.fixes"] }
]

// The tab to show. The MCP tab needs servers, so a request for it, or a
// rescan that removes the last server while it is open, lands on findings.
function boardView(requested, mcp) {
  if (VIEWS.indexOf(requested) < 0) return "findings"
  return requested === "mcp" && !mcp ? "findings" : requested
}

// The list step for a key: j and Down move down, k and Up move up. Only the
// findings tab has a list, the Quick Start covers it while open, and j and k
// are letters while the search box has focus.
function listStep(view, key, searchFocused, quickStart) {
  if (view !== "findings" || quickStart === true) return 0
  if (key === "down" || (key === "j" && !searchFocused)) return 1
  if (key === "up" || (key === "k" && !searchFocused)) return -1
  return 0
}

// The board's scroll bars: their handle and track, as alphas of the popup
// foreground. The handle clears 3:1 against the track on the stock themes.
var SCROLL_HANDLE_ALPHA = 0.75
var SCROLL_TRACK_ALPHA = 0.08

// The pane a key scrolls, if any. The Quick Start, while open, takes every
// scroll key. The MCP and Checks tabs have no list, so j, k and the arrows
// scroll them. On the findings tab those move the list, so Page Up, Page Down
// and Shift with an arrow scroll the finding's detail instead.
var SCROLL_LINES = { down: 1, j: 1, up: -1, k: -1, shiftdown: 1, shiftup: -1 }

function scrollPane(view, key, quickStart) {
  var page = key === "pagedown" || key === "pageup"
  if (!page && !SCROLL_LINES.hasOwnProperty(key)) return ""
  if (quickStart === true) return "quickstart"
  if (view !== "findings") return "other"
  return page || key === "shiftdown" || key === "shiftup" ? "detail" : ""
}

// Where a key scrolls a pane: a line for j, k and the arrows, a page for
// Page Up and Page Down, never past either end. Other keys leave it.
function scrollTo(contentY, key, height, contentHeight, line) {
  var step = key === "pagedown" ? height : key === "pageup" ? -height
    : SCROLL_LINES.hasOwnProperty(key) ? SCROLL_LINES[key] * line : 0
  return Math.max(0, Math.min(contentY + step, Math.max(0, contentHeight - height)))
}

// Urgent and warning titles for the bar popover. Quiet, snoozed and dismissed findings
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
    if (!f || isHidden(f)) continue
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

// The all-clear line, with what is still on the board: quiet, snoozed, and
// dismissed as expected.
function quietSummary(summary, t) {
  var line = clearLine(summary, t)
  var dismissed = summary && summary.dismissed ? summary.dismissed : 0
  return dismissed === 0 ? line : line + " " + fill(t("bar.dismissed"), [dismissed])
}

function clearLine(summary, t) {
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
  if (finding && finding.kind === "runtime-cve" && MANAGERS.indexOf(p.manager) >= 0 && isText(p.where)) {
    lines.push(fill(t("detail.runtime." + p.manager), [clip(p.where, 300)]))
  }
  if (finding && finding.kind === "kernel-cve" && moduleList(p.modules) !== "") {
    lines.push(fill(t("detail.kernel.modules"), [moduleList(p.modules)]))
  }
  if (p.firewall) lines.push(fill(t("detail.firewall"), [p.firewall]))
  if (finding && finding.kind === "exposure-listener") {
    lines.push(t(finding.blocked ? "detail.blocked" : "detail.unblocked"))
    if (p.mcp === true) lines.push(t("board.detail.mcp"))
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

// Live counts for every board tab. All includes snoozed and dismissed
// findings; each status tab counts the same rows boardFindings() lists for it.
function filterCounts(findings) {
  var out = { all: 0, urgent: 0, warning: 0, quiet: 0, snoozed: 0, dismissed: 0 }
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

// The four posture items for the board strip: kernel, reboot, firewall and the machine scan.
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
  rows.push(machinePosture(doc, t))
  return rows
}

// The Machine scan tile: how many developer tools and which kernel were checked.
// Muted when both checks are off, the document is older than the check, or no list answered.
function machinePosture(doc, t) {
  var m = doc && doc.machine && typeof doc.machine === "object" ? doc.machine : null
  var row = { key: "machine", label: t("posture.machine"), value: t("posture.off"), tone: "muted" }
  if (!m || (!m.runtimes && !m.kernel)) return row
  if (m.feeds && m.feeds.state === "unavailable" && m.feeds.answered !== true) return { key: "machine", label: row.label, value: t("posture.machine.offline"), tone: "muted" }
  var parts = []
  if (m.runtimes) {
    var count = checkedTools(m).length
    var found = machineTools(m).length
    parts.push(count > 0 ? fill(t("posture.machine.tools"), [count])
      : found > 0 ? fill(t("posture.machine.found"), [found]) : t("posture.machine.notools"))
  }
  var kernel = machineKernel(m)
  if (kernel) parts.push(fill(t("posture.machine.kernel"), [kernel]))
  return { key: "machine", label: row.label, value: parts.join(", "), tone: "ok" }
}

var MACHINE_MANAGERS = ["mise", "nvm", "asdf", "pyenv", "path", "pacman"]
var MACHINE_STATUSES = ["checked", "partial", "arch", "no-feed", "unknown"]
var MACHINE_TOOL_LINES = 20

// The developer tools the scanner listed, each with only the fields the card shows, checked.
function machineTools(m) {
  var list = m && m.runtimes && Array.isArray(m.runtimes.tools) ? m.runtimes.tools : []
  return list.filter(function (tool) {
    return tool && isText(tool.label) && isText(tool.version) && MACHINE_MANAGERS.indexOf(tool.manager) >= 0 &&
      MACHINE_STATUSES.indexOf(tool.status) >= 0
  })
}

// The tools a list (or the Arch check) actually looked at. A tool with no list, or one not checked this time, is only found.
function checkedTools(m) {
  return machineTools(m).filter(function (tool) { return tool.status === "checked" || tool.status === "partial" || tool.status === "arch" })
}

// The running kernel's upstream version when OSV answered for it this scan or from a saved answer, else "".
// A kernel OmaKeel read but could not look up is never shown as checked.
function machineKernel(m) {
  var kernel = m && m.kernel && typeof m.kernel === "object" ? m.kernel : null
  if (!kernel || kernel.state !== "ok" || !isText(kernel.upstream)) return ""
  return kernel.complete === true || machineCount(kernel.checked) > 0 ? clip(kernel.upstream, 40) : ""
}

function machineCount(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : 0
}

// The Checks tab's Machine scan card: one summary line, then a line per
// developer tool, the kernel, a pending reboot, and how the lists answered.
// when is the scan's date, already formatted for the reader.
function machineCard(doc, t, when) {
  var tr = typeof t === "function" ? t : identity
  var m = doc && doc.machine && typeof doc.machine === "object" ? doc.machine : null
  var config = doc ? doc.config : null
  if (!switchOn(config, "runtimes") && !switchOn(config, "kernel_cves")) return { summary: tr("machine.card.off"), lines: [] }
  if (!m || (!m.runtimes && !m.kernel)) return { summary: tr("machine.card.waiting"), lines: [] }
  var tools = machineTools(m)
  var checked = checkedTools(m).length
  var kernelVersion = machineKernel(m)
  var day = clip(when || "", 60)
  var summary
  if (m.runtimes && checked > 0 && kernelVersion) summary = fill(tr("machine.card.summary"), [checked, kernelVersion, day])
  else if (m.runtimes && tools.length > 0 && kernelVersion) summary = fill(tr("machine.card.summary.unchecked.kernel"), [tools.length, kernelVersion, day])
  else if (m.runtimes && kernelVersion) summary = fill(tr("machine.card.summary.notools"), [kernelVersion, day])
  else if (checked > 0) summary = fill(tr("machine.card.summary.tools"), [checked, day])
  else if (tools.length > 0) summary = fill(tr("machine.card.summary.unchecked"), [tools.length, day])
  else if (kernelVersion) summary = fill(tr("machine.card.summary.kernel"), [kernelVersion, day])
  else summary = fill(tr("machine.card.summary.none"), [day])
  var lines = tools.slice(0, MACHINE_TOOL_LINES).map(function (tool) {
    var status = tool.flagged === true ? "flagged" : tool.status
    return fill(tr("machine.card.tool"), [clip(tool.label, 40), clip(tool.version, 40), tr("machine.manager." + tool.manager),
      tr(tool.active === true ? "machine.card.active" : tool.sure === false ? "machine.card.unsure" : "machine.card.installed"),
      tr("machine.status." + status)])
  })
  if (tools.length > MACHINE_TOOL_LINES) lines.push(fill(tr("machine.card.more"), [tools.length - MACHINE_TOOL_LINES]))
  var kernel = m.kernel && typeof m.kernel === "object" ? m.kernel : null
  if (kernel && kernel.state === "unknown-version") lines.push(tr("machine.card.kernel.unknown"))
  else if (kernel && kernel.state === "ok" && isText(kernel.upstream)) {
    var flagged = machineCount(kernel.flagged)
    var listed = machineCount(kernel.listed)
    var looked = machineCount(kernel.checked)
    var verdict
    if (flagged > 0) verdict = fill(tr("machine.card.kernel.flagged"), [flagged])
    else if (!kernelVersion) verdict = tr("machine.card.kernel.unchecked")
    else if (listed === 0) verdict = tr("machine.card.kernel.none")
    else if (looked < listed) verdict = fill(tr("machine.card.kernel.some"), [looked, listed])
    else verdict = fill(tr("machine.card.kernel.clean"), [listed])
    if (kernelVersion && machineCount(kernel.unreadable) > 0) verdict += " · " + fill(tr("machine.card.kernel.unreadable"), [machineCount(kernel.unreadable)])
    lines.push(fill(tr("machine.card.kernel"), [clip(kernel.upstream, 40), clip(kernel.release || "", 100), verdict]))
    if (isText(kernel.installed)) lines.push(fill(tr("machine.card.reboot"), [clip(kernel.installed, 40)]))
  }
  var feeds = m.feeds && typeof m.feeds === "object" ? m.feeds : {}
  if (feeds.state === "stale" && dayText(feeds.savedAt) !== "") lines.push(fill(tr("machine.card.stale"), [dayText(feeds.savedAt)]))
  else if (feeds.state === "unavailable") lines.push(tr("machine.card.offline"))
  else if (feeds.state === "partial") lines.push(tr("machine.card.partial"))
  return { summary: summary, lines: lines }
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
  if (keyBase(f) !== "") {
    // Agent findings are fixed by hand: the scanner's instruction, then the
    // standing note. Intel findings carry their own fix text from the catalog.
    if (keyBase(f).indexOf("agent.") === 0) {
      var by = typeof f.fixText === "string" ? f.fixText.slice(0, 400) : ""
      guidance = by === "" ? tr("board.fix.agent") : by + " " + tr("board.fix.agent")
    } else {
      guidance = fill(kindText(f, fixSuffix(f), tr), i18nArgs(f)) || tr("fix.none")
    }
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
      var listener = fill(t("row.listener"), [where, processes])
      return p.mcp === true ? listener + " · " + t("board.row.mcp") : listener
    case "exposure-docker":
      return fill(t("row.docker"), [Array.isArray(p.containers) && p.containers.length > 0 ? p.containers.join(", ") : t("row.docker.noname")])
    case "docker-image-replaced":
    case "docker-image-old":
    case "docker-image-update":
      return [clip(p.image || "", 120), isText(p.built) ? fill(t("row.docker.built"), [p.built]) : ""].filter(isText).join(" · ")
    case "docker-dangling-images":
      return fill(t("row.docker.dangling"), [p.gb || ""])
    case "docker-image-vulns":
      return fill(t("deep.row.vulns"), [clip(p.image || "", 120), countOf(p.fixable)])
    case "docker-image-secret":
    case "docker-image-root":
    case "docker-image-misconfig":
    case "tool-docker-scan-failed":
      return clip(p.image || "", 120)
    case "docker-privileged":
    case "docker-socket":
    case "docker-host-network":
      return fill(t("deep.row.container"), [clip(p.image || "", 120)])
    case "runtime-cve":
      var use = f.reach === "runtime-installed" ? "row.runtime.installed" : f.reach === "runtime-unsure" ? "row.runtime.unsure" : "row.runtime.active"
      return [clip(f.installed || "", 40), MANAGERS.indexOf(p.manager) >= 0 ? t("row.runtime." + p.manager) : "", t(use)].filter(isText).join(" · ")
    case "kernel-cve":
      return [clip(p.cve || "", 40), exposureText(f, function (key) { return t(key + ".short") })].filter(isText).join(" · ")
    default:
      return keyBase(f) !== "" ? scannedRowContext(f) : ""
  }
}

// Agent findings name the agent and the file (with its line). Intel findings
// name the package or device and its version. Both are scanner data, not prose.
function scannedRowContext(f) {
  var p = f.params || {}
  if (f.kind.indexOf("agent-") === 0) {
    var where = baseName(p.path)
    if (where !== "" && isLine(p.line)) where += ":" + p.line
    return [p.agent, where].filter(isText).join(" · ")
  }
  return [p.package, p.version || p.device || p.name].filter(isText).join(" ")
}

function isText(value) { return typeof value === "string" && value !== "" }

// A line number from the scanner: a whole number from 1 up.
function isLine(value) { return typeof value === "number" && value >= 1 && Math.floor(value) === value }

// The subtitle under a board row: its context line, after "Snoozed" or
// "Dismissed" when the finding is hidden. The separator appears only between
// two parts.
function rowSubtitle(f, t) {
  var context = rowContext(f, t)
  var status = findingStatus(f)
  if (status !== "snoozed" && status !== "dismissed") return context
  var label = t("section." + status)
  return context === "" ? label : label + " · " + context
}

// The board's level badge and dot level for a finding: hidden ones read as quiet.
function shownLevel(f) {
  if (!f) return "quiet"
  return isHidden(f) ? "quiet" : String(f.level || "quiet")
}

// Why Dismiss is missing, for a key or password in a file and for urgent
// findings. A drift has Pin instead, so it needs no note.
var DISMISS_BLOCKS = { secret: "dismiss.block.secret", urgent: "dismiss.block.urgent", coverage: "dismiss.block.coverage" }

// Which actions the detail pane offers for a finding. The scanner decides
// canPin, canDismiss and dismissBlock (snooze.dismiss_refusal); the board
// never keeps its own list of kinds. An older document without those fields,
// or a drift without the pinToken of the change it shows, offers neither.
function findingActions(f) {
  var open = !!f && !isHidden(f)
  var block = open && typeof f.dismissBlock === "string" ? f.dismissBlock : ""
  return {
    acknowledge: open,
    pin: open && f.canPin === true && isText(f.pinToken),
    dismiss: open && f.canDismiss === true && isText(f.fingerprint),
    blocked: DISMISS_BLOCKS.hasOwnProperty(block) ? DISMISS_BLOCKS[block] : "",
    restore: !!f && f.dismissed === true,
    unsnooze: !!f && f.snoozed === true && f.dismissed !== true
  }
}

// Pin, Dismiss and Restore from the board, as a small state machine. Each
// action keeps the finding it was started on and a serial, so a result never
// lands on a later action. phase: running while the scanner runs, rescanning
// after a pin until the board has read the new scan, then done, changed
// (the drift moved since the board showed it) or failed.
var ACTION_IDLE = { kind: "", finding: "", phase: "", error: "", serial: 0 }
var ACTION_TEXT = {
  pin: { running: "action.pin.running", rescanning: "action.pin.rescanning", changed: "action.pin.changed", failed: "action.pin.failed" },
  dismiss: { running: "action.dismiss.running", done: "action.dismiss.done", failed: "action.dismiss.failed" },
  restore: { running: "action.restore.running", done: "action.restore.done", failed: "action.restore.failed" }
}
var ACTION_EXIT_CHANGED = 5

// A pin names the card's pinToken, and a dismiss the card's fingerprint, so
// the scanner acts only on what this card showed, even when a scan rewrote
// latest.json in between.
function actionArgs(kind, findingId, expect) {
  if (typeof findingId !== "string" || findingId === "") return null
  if (kind === "pin") return isText(expect) ? ["agents-pin", "--finding", findingId, "--expect", expect] : null
  if (kind === "dismiss") return isText(expect) ? ["dismiss", findingId, "--expect", expect] : null
  if (kind === "restore") return ["unsnooze", findingId]
  return null
}

function actionWith(action, changes) {
  var out = {}
  for (var key in ACTION_IDLE) out[key] = changes.hasOwnProperty(key) ? changes[key] : action[key]
  return out
}

function actionReduce(action, event) {
  var current = action || ACTION_IDLE
  if (!event) return current
  if (event.type === "start") {
    if (actionArgs(event.kind, event.finding, event.expect) === null || current.phase === "running") return current
    return actionWith(current, { kind: event.kind, finding: event.finding, phase: "running", error: "", serial: current.serial + 1 })
  }
  if (event.type === "exited") {
    if (event.serial !== current.serial || current.phase !== "running") return current
    if (event.exitCode === 0) return actionWith(current, { phase: current.kind === "pin" ? "rescanning" : "done" })
    if (current.kind === "pin" && event.exitCode === ACTION_EXIT_CHANGED) return actionWith(current, { phase: "changed" })
    return actionWith(current, { phase: "failed", error: typeof event.error === "string" ? event.error : "" })
  }
  // The board has read the scan the pin started, so the card is gone.
  if (event.type === "read") return current.phase === "rescanning" ? actionWith(ACTION_IDLE, { serial: current.serial }) : current
  // A result belongs to the card it came from; picking another clears it.
  if (event.type === "select") {
    if (current.phase === "running" || current.phase === "rescanning" || event.finding === current.finding) return current
    return actionWith(ACTION_IDLE, { serial: current.serial })
  }
  return current
}

// The action's progress or result in words, or "" when there is none to show
// on this card. Running and rescanning show on any card, as the board is busy.
function actionText(action, selectedId, t) {
  if (!action || action.phase === "") return ""
  var busy = action.phase === "running" || action.phase === "rescanning"
  if (!busy && action.finding !== selectedId) return ""
  var keys = ACTION_TEXT.hasOwnProperty(action.kind) ? ACTION_TEXT[action.kind] : null
  if (!keys || !keys.hasOwnProperty(action.phase)) return ""
  if (action.phase !== "failed") return t(keys[action.phase])
  return fill(t(keys.failed), [action.error !== "" ? action.error : t("action.failed.unknown")])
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

// ---- OWASP tags and reference links

var OWASP_TAG = /^[A-Z]{2,5}[0-9]{2}$/
var OWASP_MAX = 12
var DOC_MAX_LINKS = 6
// A tag family maps to the reference page that names it. Without a match the
// tag links to the finding's first reference page.
var TAG_DOC_HINTS = { MCP: "mcp", AST: "agentic" }

// Tags the scanner wrote, valid shape only, de-duplicated, capped.
function owaspTags(f) {
  var out = []
  var sources = [f && f.owasp, f && f.params ? f.params.owasp : null]
  for (var s = 0; s < sources.length; s++) {
    var list = Array.isArray(sources[s]) ? sources[s] : []
    for (var i = 0; i < list.length && out.length < OWASP_MAX; i++) {
      var tag = list[i]
      if (typeof tag === "string" && OWASP_TAG.test(tag) && out.indexOf(tag) < 0) out.push(tag)
    }
  }
  return out
}

// Reference pages the finding lists, each through safeUrl. Unsafe ones drop out.
function docLinks(f) {
  var out = []
  var sources = [f && f.docs, f && f.params ? f.params.docs : null]
  for (var s = 0; s < sources.length; s++) {
    var list = Array.isArray(sources[s]) ? sources[s] : []
    for (var i = 0; i < list.length && out.length < DOC_MAX_LINKS; i++) {
      var safe = safeUrl(list[i])
      if (safe !== "" && out.indexOf(safe) < 0) out.push(safe)
    }
  }
  return out
}

// Each tag with the reference page it links to ("" when there is none).
function owaspChips(f) {
  var docs = docLinks(f)
  return owaspTags(f).map(function (tag) {
    var hint = (TAG_DOC_HINTS[tag.replace(/[0-9]+$/, "")] || "").toLowerCase()
    var url = docs.length > 0 ? docs[0] : ""
    for (var i = 0; i < docs.length && hint !== ""; i++) {
      if (docs[i].toLowerCase().indexOf(hint) >= 0) { url = docs[i]; break }
    }
    return { tag: tag, url: url }
  })
}

// ---- Copy fix prompt and Send to agent

var PROMPT_MAX = 4000
var TARGETS = [
  { id: "t3", label: "T3 Code" },
  { id: "claude", label: "Claude Code" },
  { id: "codex", label: "Codex" },
  { id: "gemini", label: "Gemini" },
  { id: "grok", label: "Grok" }
]

function targetLabel(id) {
  for (var i = 0; i < TARGETS.length; i++) {
    if (TARGETS[i].id === id) return TARGETS[i].label
  }
  return TARGETS[0].label
}

// Block text with control characters removed. Newlines and tabs stay.
function blockText(value) {
  return String(value).replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "")
}

// A fenced block whose fence is longer than any backtick run inside it.
function fence(text) {
  var longest = 0
  var runs = String(text).match(/`+/g) || []
  for (var i = 0; i < runs.length; i++) longest = Math.max(longest, runs[i].length)
  var mark = new Array(Math.max(3, longest + 1) + 1).join("`")
  return mark + "\n" + text + "\n" + mark
}

// The Markdown prompt for one finding. It reads only the fields the board
// shows in the open card: the title, the local paths, the line, the reason,
// the OWASP tags, and the fix. The proof is never included, so no snippet of
// evidence can leave through the clipboard.
function fixPrompt(f, harness, t) {
  var tr = typeof t === "function" ? t : identity
  var p = f && f.params ? f.params : {}
  var described = describe(f, tr)
  var fix = fixPlan(f, tr)
  var paths = evidencePaths(f ? f.evidence : null)
  var tags = owaspTags(f)
  var lines = [
    "# " + fill(tr("prompt.heading"), [clip(described.title, 200)]),
    "",
    fill(tr("prompt.harness"), [clip(harness, 40)]),
    "",
    "- " + (paths.length > 0 ? fill(tr("prompt.file"), [paths.join(", ")]) : tr("prompt.file.none"))
  ]
  if (isLine(p.line)) lines.push("- " + fill(tr("prompt.line"), [p.line]))
  if (tags.length > 0) lines.push("- " + fill(tr("prompt.owasp"), [tags.join(", ")]))
  lines.push("", "## " + tr("prompt.why"), clip(described.why, 600), "", "## " + tr("prompt.fix"))
  if (fix.command !== "") lines.push(tr("prompt.fix.command"), fence(blockText(fix.command)))
  lines.push(clip(fix.guidance, 600))
  var text = lines.join("\n")
  return text.length > PROMPT_MAX ? text.slice(0, PROMPT_MAX) : text
}

// The command each known agent id runs with the prompt. The prompt only asks
// the agent to ask before changing anything; it cannot enforce that. Where a
// harness has a flag, checked against its own --help, that limits edits, the
// launch passes it:
//   claude  --permission-mode plan   plan mode
//   codex   --sandbox read-only      model commands run in a read-only sandbox
//   grok    --sandbox read-only      writes limited to ~/.grok and temp dirs
//   agy     --mode plan              plan mode
//   pi      --tools read,grep,find,ls --no-mcp --no-extensions   read-only tools
// OpenCode, Oh My Pi and the local model (through omarchy-agent, which takes
// no extra flags) have no such verified flag, so they start with their own
// configured permissions. The board asks the user to confirm before any launch.
var AGENT_LAUNCH = {
  claude: function (prompt) { return ["omarchy-launch-tui", "claude", "--permission-mode", "plan", "--", prompt] },
  codex: function (prompt) { return ["omarchy-launch-tui", "codex", "--sandbox", "read-only", "--", prompt] },
  grok: function (prompt) { return ["omarchy-launch-tui", "grok", "--sandbox", "read-only", "--", prompt] },
  opencode: function (prompt) { return ["omarchy-launch-tui", "opencode", "--prompt", prompt] },
  agy: function (prompt) { return ["omarchy-launch-tui", "agy", "--mode", "plan", "--prompt-interactive", prompt] },
  pi: function (prompt) { return ["omarchy-launch-tui", "pi", "--tools", "read,grep,find,ls", "--no-mcp", "--no-extensions", "--", prompt] },
  omp: function (prompt) { return ["omarchy-launch-tui", "omp", "--", prompt] },
  local: function (prompt) { return ["omarchy-agent", "--prompt", prompt] }
}
var AGENT_LABELS = {
  claude: "Claude Code", codex: "Codex", grok: "Grok", opencode: "OpenCode", agy: "Antigravity",
  pi: "Pi", omp: "Oh My Pi", local: "Local model"
}
var AGENT_ID = /^[a-z][a-z0-9-]{0,31}$/

function sendPrompt(f, label, t) {
  var tr = typeof t === "function" ? t : identity
  return tr("send.ask") + "\n\n" + fixPrompt(f, label, tr)
}

// What Send to agent does with omarchy-default-agent's output. The output is
// the id alone, or "" when no default is chosen. Nothing launches unless
// state is "ok", and the argv is an array, never a shell string.
function sendPlan(output, f, t) {
  var tr = typeof t === "function" ? t : identity
  var id = typeof output === "string" ? output.trim() : ""
  if (id === "") return { state: "none" }
  if (!AGENT_ID.test(id) || !Object.prototype.hasOwnProperty.call(AGENT_LAUNCH, id)) {
    return { state: "unsupported", agent: AGENT_ID.test(id) ? id : "" }
  }
  var label = AGENT_LABELS[id]
  var prompt = sendPrompt(f, label, tr)
  return { state: "ok", agent: id, label: label, prompt: prompt, argv: AGENT_LAUNCH[id](prompt) }
}

// Fallback translator used only when a caller omits t on a rows event: keeps
// placeholder substitutions (CVE ids, mirror versions, etc.) in the comparison.
function promptFallback(key) { return key + ":%1:%2:%3" }

function sameSendPrompt(send, next, t) {
  if (typeof t === "function") {
    if (send.state === "confirm") return send.prompt === sendPrompt(next, send.agent, t)
    return sendPrompt(send.finding, send.agent, t) === sendPrompt(next, send.agent, t)
  }
  return sendPrompt(send.finding, send.agent, promptFallback) === sendPrompt(next, send.agent, promptFallback)
}

// Send to agent is one state machine. state is "" | reading | confirm | sent
// | cancelled | none | unsupported | failed. finding is the card the click
// came from, argv the launch waiting for Confirm, prompt the exact rendered
// prompt built for argv, and serial counts sends so a late reply or exit from
// an earlier one is ignored.
var SEND_IDLE = { state: "", agent: "", argv: [], prompt: "", finding: null, serial: 0 }

function sendWith(send, changes) {
  var out = {}
  for (var key in SEND_IDLE) out[key] = send[key]
  for (var change in changes) out[change] = changes[change]
  return out
}

// The next send state for an event:
//   start {finding}        a Send to agent click
//   agent {serial, exitCode, output, t}  omarchy-default-agent exited
//   confirm, cancel        the confirmation buttons
//   launched {serial, exitCode}  a launched terminal exited
//   rows {finding, t}      the board rebuilt its list; finding is the selected row
//   reset                  the board opened, closed, or moved to another card
function sendReduce(send, event) {
  var s = send && typeof send === "object" ? send : SEND_IDLE
  switch (event.type) {
    case "start":
      if (s.state === "reading" || !event.finding) return s
      return sendWith(SEND_IDLE, { state: "reading", finding: event.finding, serial: s.serial + 1 })
    case "agent":
      if (event.serial !== s.serial || s.state !== "reading" || !s.finding) return s
      // Only the exit decides, after stdout has ended: a failed read with no
      // output is a failure, not "no default agent".
      if (event.exitCode !== 0) return sendWith(s, { state: "failed" })
      var plan = sendPlan(event.output, s.finding, event.t)
      if (plan.state === "none") return sendWith(s, { state: "none" })
      if (plan.state === "unsupported") return sendWith(s, { state: "unsupported", agent: plan.agent })
      return sendWith(s, { state: "confirm", agent: plan.label, argv: plan.argv, prompt: plan.prompt })
    case "confirm":
      if (s.state !== "confirm" || s.argv.length === 0) return s
      return sendWith(s, { state: "sent", argv: [], prompt: "" })
    case "cancel":
      if (s.state !== "confirm") return s
      return sendWith(s, { state: "cancelled", argv: [], prompt: "" })
    case "launched":
      if (event.serial !== s.serial || s.state !== "sent" || event.exitCode === 0) return s
      return sendWith(s, { state: "failed" })
    case "rows":
      // A rebuilt list keeps a send on its own card. A send still reading or
      // waiting for Confirm launches what was built from s.finding, so it is
      // kept only while the rendered prompt (including translated substitutions)
      // is unchanged.
      var next = event.finding
      var same = !!(s.finding && next && s.finding.id === next.id)
      var waiting = s.state === "reading" || s.state === "confirm"
      if (s.state === "" || (same && (!waiting || sameSendPrompt(s, next, event.t)))) return s
      return sendWith(SEND_IDLE, { serial: s.serial + 1 })
    case "reset":
      return sendWith(SEND_IDLE, { serial: s.serial + 1 })
  }
  return s
}

// ---- Board size

// The scanner's limit for a saved board side (model.MAX_BOARD_SIZE).
var MAX_BOARD_SIZE = 16384

// One saved side of the board, in pixels, or 0 for the default size when the
// config has none or holds anything but a whole number in range.
function savedSide(config, key) {
  var value = config && typeof config === "object" ? config[key] : 0
  return isWholeCount(value) && value <= MAX_BOARD_SIZE ? value : 0
}

// The board size is one state machine. width and height are the size the user
// dragged out, 0 for the default, and expanded is whether the board fills the
// screen instead. owned turns true once the user changes one of them: from then
// on latest.json never changes what this board draws, so a read that started
// before the save finished cannot snap it back.
//
// pending holds what the user changed and the scanner has not confirmed, such
// as { width: 1100 }. A side enters it only when a drag ends or resets, never
// in the middle of one, and leaves it only when a save of that same value
// succeeds. What is not in it is not written, so a change from a terminal
// stays. saving is the pending a running save carries, so only one save runs
// at a time.
//
// loaded is the size in the last document. pressed is the state when the grip
// was pressed, how the card was shown then, and whether it has moved since, or
// null when it is not held.
var SIZE_START = {
  width: 0, height: 0, expanded: false, owned: false, pending: {}, loaded: null, pressed: null, saving: null
}
var SIDES = ["width", "height"]
var SIZE_KEYS = ["width", "height", "expanded"]

function copyWith(from, changes) {
  var out = {}
  for (var key in from) out[key] = from[key]
  for (var change in changes) out[change] = changes[change]
  return out
}

function sameSize(a, b) {
  return a.width === b.width && a.height === b.height
}

// Starts a save of what is pending, unless there is nothing, a save is
// running, or the grip is held. The end of either starts the next.
function sizeSave(size) {
  if (size.saving || size.pressed || Object.keys(size.pending).length === 0) return size
  return copyWith(size, { saving: size.pending })
}

// The next size state for an event:
//   document {config}      latest.json was read
//   press {width, height}  the grip was pressed, with the card shown at that size
//   release                the drag ended; again, or without a press, it does nothing
//   move {width, height}   the drag drew the board at a new size
//   reset                  the grip was double-clicked
//   toggle                 Expand or Restore
//   saved {exitCode}       the save in size.saving ended
//   handoff                a detached run now carries sizeUnsaved(size)
// A new saving object in the result is a save for the board to start.
function sizeReduce(size, event) {
  switch (event.type) {
    case "document":
      var loaded = {
        width: savedSide(event.config, "board_width"), height: savedSide(event.config, "board_height"),
        expanded: !!event.config && event.config.board_expanded === true
      }
      // A held grip keeps the size it was pressed at; release catches up.
      return copyWith(size, size.owned || size.pressed ? { loaded: loaded } : copyWith(loaded, { loaded: loaded }))
    case "press":
      // A drag whose end never arrived ends here, so it is not lost.
      if (size.pressed) return sizeReduce(sizeReduce(size, { type: "release" }), event)
      return copyWith(size, { pressed: {
        width: size.width, height: size.height, expanded: size.expanded, owned: size.owned, moved: false,
        shown: { width: event.width, height: event.height }
      } })
    case "move":
      if (!size.pressed) return size
      return copyWith(size, {
        width: event.width, height: event.height, expanded: false, owned: true,
        pressed: copyWith(size.pressed, { moved: true })
      })
    case "release":
      if (!size.pressed) return size
      var from = size.pressed
      // The size from before the press. It may be larger than this screen
      // shows, or the default.
      var kept = !from.owned && size.loaded ? size.loaded : from
      // Not moved, or dragged out and back to how it was shown. Ending at the
      // size from before the press is not enough: from the expanded board that
      // is a resize like any other.
      if (!from.moved || sameSize(size, from.shown)) return sizeSave(copyWith(size, {
        pressed: null, owned: from.owned, width: kept.width, height: kept.height, expanded: kept.expanded
      }))
      var next = { pressed: null, pending: copyWith(size.pending, from.expanded ? { expanded: false } : {}) }
      SIDES.forEach(function (side) {
        // A side the drag left alone keeps its size and is not saved. Not from
        // the expanded board, whose sides are not the ones it stands for.
        if (!from.expanded && size[side] === from.shown[side]) next[side] = kept[side]
        else next.pending[side] = size[side]
      })
      return sizeSave(copyWith(size, next))
    case "reset":
      // The button is still down here, so this ends the drag too, or a small
      // move before the release would undo the reset. A reset is always saved.
      var fresh = { width: 0, height: 0, expanded: false }
      return sizeSave(copyWith(size, copyWith(fresh, { owned: true, pending: fresh, pressed: null })))
    case "toggle":
      // F11 during a drag ends the drag first.
      if (size.pressed) return sizeReduce(sizeReduce(size, { type: "release" }), event)
      return sizeSave(copyWith(size, {
        expanded: !size.expanded, owned: true, pending: copyWith(size.pending, { expanded: !size.expanded })
      }))
    case "saved":
      var saving = size.saving
      var left = {}
      SIZE_KEYS.forEach(function (key) {
        if (key in size.pending && !(event.exitCode === 0 && size.pending[key] === saving[key])) left[key] = size.pending[key]
      })
      var done = copyWith(size, { saving: null, pending: left })
      // A failed save is not repeated for the same values until the next change.
      var same = SIZE_KEYS.every(function (key) { return size.pending[key] === saving[key] })
      return event.exitCode !== 0 && same ? done : sizeSave(done)
    case "handoff":
      return copyWith(sizeReduce(copyWith(size, { saving: null }), { type: "release" }), { pending: {}, saving: size.saving })
  }
  return size
}

// What is still to be saved if the board closed now, or null. A drag that was
// never let go counts as let go.
function sizeUnsaved(size) {
  var pending = sizeReduce(size, { type: "release" }).pending
  return Object.keys(pending).length > 0 ? pending : null
}

// The scanner arguments that save these values. 0 clears a side and off clears
// expanded, which brings back the default.
function sizeArgs(values) {
  var args = ["config"]
  SIDES.forEach(function (side) {
    if (side in values) args.push("--set", "board_" + side + "=" + values[side])
  })
  if ("expanded" in values) args.push("--set", "board_expanded=" + (values.expanded ? "on" : "off"))
  return args
}

// ---- MCP posture and prerequisites

var MCP_MAX = 60

// The shared MCP servers for the MCP view, read-only. Commands and arguments
// are never read here. null when the document has no servers, so the view
// stays hidden.
function mcpView(doc) {
  var mcp = doc && doc.mcp && typeof doc.mcp === "object" ? doc.mcp : null
  var list = mcp && Array.isArray(mcp.servers) ? mcp.servers : []
  var servers = []
  for (var i = 0; i < list.length && servers.length < MCP_MAX; i++) {
    var s = list[i]
    if (!s || typeof s.name !== "string" || s.name === "") continue
    var agents = Array.isArray(s.agents) ? s.agents.filter(isText).slice(0, 8).map(function (a) { return clip(a, 40) }) : []
    var linked = Array.isArray(s.findings) ? s.findings.filter(isText).length : 0
    servers.push({ name: clip(s.name, 80), agents: agents, shared: s.shared === true, drift: s.drift === true, findings: linked })
  }
  if (servers.length === 0) return null
  return {
    servers: servers,
    shared: servers.filter(function (s) { return s.shared }).length,
    drift: servers.filter(function (s) { return s.drift }).length
  }
}

// The config switches the Checks list shows, with the labels and hints the
// board draws. The first seven are on by default; the rest are off.
var DEFAULT_ON = ["host_cves", "kernel", "exposure", "agents", "docker", "runtimes", "kernel_cves"]
var SWITCHES = [
  { key: "host_cves", label: "check.host-cves", hint: "check.host-cves.hint" },
  { key: "kernel", label: "check.kernel", hint: "check.kernel.hint" },
  { key: "exposure", label: "check.exposure", hint: "check.exposure.hint" },
  { key: "agents", label: "board.check.agents", hint: "board.check.agents.hint" },
  { key: "docker", label: "board.check.docker", hint: "board.check.docker.hint" },
  { key: "runtimes", label: "board.check.runtimes", hint: "board.check.runtimes.hint" },
  { key: "kernel_cves", label: "board.check.kernel-cves", hint: "board.check.kernel-cves.hint" },
  { key: "osv", label: "board.check.osv", hint: "board.check.osv.hint" },
  { key: "circl", label: "board.check.circl", hint: "board.check.circl.hint" },
  { key: "kev_notify", label: "board.check.kev-notify", hint: "board.check.kev-notify.hint" },
  { key: "firmware", label: "board.check.firmware", hint: "board.check.firmware.hint" },
  { key: "stale_apps", label: "board.check.stale-apps", hint: "board.check.stale-apps.hint" },
  { key: "docker_updates", label: "board.check.docker-updates", hint: "board.check.docker-updates.hint" },
  { key: "docker_deep", label: "deep.check", hint: "deep.check.hint" }
]

function switchSpec(key) {
  for (var i = 0; i < SWITCHES.length; i++) {
    if (SWITCHES[i].key === key) return SWITCHES[i]
  }
  return null
}

// A switch's state from the document config: a JSON boolean, the string
// "on" or "off", or the default when the scanner did not write it.
function switchOn(config, key) {
  var value = config && typeof config === "object" ? config[key] : undefined
  if (value === true || value === false) return value
  if (value === "on" || value === "off") return value === "on"
  return DEFAULT_ON.indexOf(key) >= 0
}

function switchRows(config, t) {
  var tr = typeof t === "function" ? t : identity
  return SWITCHES.map(function (s) {
    return {
      key: s.key,
      label: tr(s.label),
      hint: tr(s.hint),
      on: switchOn(config, s.key),
      defaultOn: DEFAULT_ON.indexOf(s.key) >= 0
    }
  })
}

// ---- Deep Docker security scan card (Checks tab)

// What the Deep Docker security scan card says: one line per part of the
// scan, each with the shape of its state and words that name it, so color is
// never the only cue. lastRead is when an image was last read (0 for never).
function deepScanView(doc, busy, t) {
  var tr = typeof t === "function" ? t : identity
  var config = doc ? doc.config : null
  var on = switchOn(config, "docker_deep")
  var raw = doc && doc.dockerDeep && typeof doc.dockerDeep === "object" && !Array.isArray(doc.dockerDeep) ? doc.dockerDeep : {}
  var n = function (key) { return countOf(raw[key]) }
  var lines = []
  var line = function (status, key, args) { lines.push({ status: status, text: fill(tr(key), args || []) }) }
  if (!on) line("quiet", "deep.card.off")
  else if (busy === true) line("scanning", "deep.card.scanning")
  else if (!switchOn(config, "docker")) line("quiet", "deep.card.needs-docker")
  else if (raw.state === "no-docker") line("quiet", "deep.card.no-docker")
  else if (raw.state === "blocked") line("unknown", "deep.card.blocked")
  else if (raw.state !== "ok") line("unknown", "deep.card.not-yet")
  else {
    if (raw.host === "failed") line("unknown", "deep.card.host-failed")
    else if (n("risky") > 0) line("warning", "deep.card.risky", [n("risky"), n("containers")])
    else if (raw.hostComplete === true) line("ok", "deep.card.no-risky", [n("containers")])
    // Some running containers were not read, so no all clear, only what was found.
    if (raw.host !== "failed" && raw.hostComplete !== true) {
      if (n("hostUnchecked") > 0) line("unknown", "deep.card.host-unchecked", [n("hostUnchecked")])
      else line("unknown", "deep.card.host-partial")
    }
    if (raw.host !== "failed" && n("hostNetwork") > 0) line("quiet", "deep.card.host-network", [n("hostNetwork")])
    if (raw.trivy === "missing") line("unknown", "deep.card.trivy-missing")
    else {
      // One line per level the image cards really have, with that level's shape, counted from the cards.
      var holes = deepHoleLevels(doc)
      if (holes.urgent > 0) line("urgent", "deep.card.vulns.urgent", [holes.urgent])
      if (holes.warning > 0) line("warning", "deep.card.vulns.warning", [holes.warning])
      if (holes.quiet > 0) line("quiet", "deep.card.vulns.quiet", [holes.quiet])
      if (holes.urgent + holes.warning + holes.quiet === 0 && n("withVulns") === 0 && n("read") > 0)
        line("ok", "deep.card.no-vulns", [n("read"), n("images")])
      if (n("withSecrets") > 0) line("warning", "deep.card.secrets", [n("withSecrets")])
      if (n("pending") > 0) line("unknown", "deep.card.pending", [n("pending")])
      if (n("failed") > 0) line("unknown", "deep.card.failed", [n("failed")])
      if (n("over") > 0) line("unknown", "deep.card.over", [n("over")])
      if (n("imagesUnread") > 0) line("unknown", "deep.card.images-unread", [n("imagesUnread")])
      if (n("read") > 0 && raw.kevStatus === "unavailable") line("unknown", "deep.card.no-kev")
      if (n("read") > 0 && raw.java !== true) line("quiet", "deep.card.no-java")
      if (raw.db === "stale") line("unknown", "deep.card.db-stale")
      if (raw.db === "failed") line("unknown", "deep.card.db-failed")
    }
  }
  var last = raw.lastRead
  return {
    on: on,
    lines: lines,
    lastRead: on && typeof last === "number" && isFinite(last) && last > 0 ? last : 0,
    covers: tr("deep.card.covers")
  }
}

// How many image security-hole cards are shown at each level. Snoozed and
// dismissed cards are hidden on purpose, so they are left out.
function deepHoleLevels(doc) {
  var out = { urgent: 0, warning: 0, quiet: 0 }
  var list = doc && Array.isArray(doc.findings) ? doc.findings : []
  for (var i = 0; i < list.length; i++) {
    var f = list[i]
    if (!f || f.kind !== "docker-image-vulns") continue
    var status = rowStatus(f)
    if (out.hasOwnProperty(status)) out[status]++
  }
  return out
}

// ---- end of the deep Docker scan card

// Missing tools for checks that are switched on. Each row shows the command
// to copy; the board never runs it.
function prereqRows(doc, t) {
  var tr = typeof t === "function" ? t : identity
  var list = doc && Array.isArray(doc.prereqs) ? doc.prereqs : []
  var config = doc ? doc.config : null
  var out = []
  for (var i = 0; i < list.length && out.length < 20; i++) {
    var item = list[i]
    // needed is false when another tool already does this job; a document
    // from before the field existed falls back to present alone.
    if (!item || !isText(item.tool) || item.present !== false || item.needed === false) continue
    var spec = switchSpec(item.feature)
    if (!spec || !switchOn(config, spec.key)) continue
    var command = isText(item.command) && item.command.length <= 300 && !/[\u0000-\u001f\u007f]/.test(item.command)
      ? item.command : ""
    out.push({
      tool: clip(item.tool, 40),
      package: isText(item.package) ? clip(item.package, 80) : "",
      feature: spec.key,
      // The scanner's label names the part of the check the tool serves
      // ("verified fixes", "Docker publishing"); the switch label is the fallback.
      featureLabel: isText(item.label) ? clip(item.label, 60) : tr(spec.label),
      command: command
    })
  }
  return out
}

// ---- Display: palettes, status shapes, text size and borders

// The look a colorblind or low-vision user can pick on the board, read from
// document.config, where the scanner copies it from config.json. The default
// is the theme's own colors with normal text and borders. Every status shows
// its shape in every palette, so color is never the only cue.
var DISPLAY_DEFAULT = { palette: "theme", textScale: 1, strongBorders: false }
var PALETTE_CHOICES = ["theme", "colorblind", "contrast"]
var TEXT_SCALES = { normal: 1, large: 1.25 }

// One display key of config, if it is a string the scanner would write;
// inherited and odd-typed values do not count.
function displayValue(config, key) {
  if (!config || typeof config !== "object" || Array.isArray(config)) return ""
  if (!Object.prototype.hasOwnProperty.call(config, key)) return ""
  var value = config[key]
  return typeof value === "string" && value.length <= 16 ? value : ""
}

// Parsed once where the document comes in, so the QML trusts it: anything
// missing, misspelled or of another type is the default.
function displaySettings(config) {
  var palette = displayValue(config, "palette")
  if (PALETTE_CHOICES.indexOf(palette) < 0) palette = DISPLAY_DEFAULT.palette
  return {
    palette: palette,
    textScale: displayValue(config, "text_size") === "large" ? TEXT_SCALES.large : TEXT_SCALES.normal,
    strongBorders: displayValue(config, "borders") === "strong"
  }
}

// Every state the bar and the board show, with its shape and the label that
// names it. The one place a state maps to a glyph. Each glyph is its own shape,
// or for dismissed the hollow form of quiet, and all are in JetBrainsMono Nerd Font.
var STATUS = {
  urgent: { glyph: "\u25B2", label: "section.urgent" },
  warning: { glyph: "\u25C6", label: "section.warning" },
  quiet: { glyph: "\u25CF", label: "section.quiet" },
  ok: { glyph: "\u2713", label: "status.ok" },
  dismissed: { glyph: "\u25CB", label: "section.dismissed" },
  snoozed: { glyph: "\u25D4", label: "section.snoozed" },
  unknown: { glyph: "?", label: "status.unknown" },
  scanning: { glyph: "\u2026", label: "scanning" }
}

function statusGlyph(state) {
  return Object.prototype.hasOwnProperty.call(STATUS, state) ? STATUS[state].glyph : ""
}

// The state a board row shows: dismissed and snoozed have shapes of their
// own, and are drawn in the quiet color.
function rowStatus(f) {
  if (f && f.dismissed === true) return "dismissed"
  if (f && f.snoozed === true) return "snoozed"
  return shownLevel(f)
}

// A posture tone as a state: muted means the check is off or unknown.
function toneStatus(tone) {
  return tone === "ok" || tone === "warning" || tone === "urgent" ? tone : "quiet"
}

// Whether a surface is light, by its WCAG relative luminance, from sRGB
// channels 0 to 1 as a Qt color gives them. A light surface takes the darker
// colors of each palette.
function isLight(r, g, b) {
  return luminance(r, g, b) > 0.179
}

// WCAG relative luminance of sRGB channels 0 to 1.
function luminance(r, g, b) {
  var lin = function (c) { return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4) }
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

// The WCAG contrast ratio of two colors given as { r, g, b }, 0 to 1.
function contrastRatio(a, b) {
  var la = luminance(a.r, a.g, a.b)
  var lb = luminance(b.r, b.g, b.b)
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

// fg at alpha over bg, as Qt draws a tint.
function blend(fg, bg, alpha) {
  return { r: fg.r * alpha + bg.r * (1 - alpha), g: fg.g * alpha + bg.g * (1 - alpha), b: fg.b * alpha + bg.b * (1 - alpha) }
}

// The tints a shape sits on: its own status tint, at most 0.2, and a
// selected row, the text color at 0.12.
var SHAPE_TINT = 0.2
var SHAPE_ROW = 0.12
// 3:1 with a little room, since Qt draws the tints in 8-bit color, which can
// round a pair that is just over 3:1 to just under it.
var SHAPE_MIN = 3.1

// Whether a theme's status color can draw a status shape: it must clear 3:1
// (WCAG 1.4.11) on the background, on its own tint and on a selected row. A
// faint theme color, such as a muted gray, cannot carry a status alone, so
// the shape then takes the text color and the tint keeps the theme's color.
function shapeReadable(color, background, text) {
  var surfaces = [background, blend(color, background, SHAPE_TINT), blend(text, background, SHAPE_ROW)]
  for (var i = 0; i < surfaces.length; i++) if (contrastRatio(color, surfaces[i]) < SHAPE_MIN) return false
  return true
}

// The status colors of the accessible palettes, for dark and light surfaces.
// Colorblind-safe keeps ok, warning and urgent apart under protan, deutan and
// tritan vision, and none of them is green. High contrast also draws text in
// pure white or black. tests/accessibility.test.js measures every value.
var STATUS_PALETTES = {
  colorblind: {
    dark: { ok: "#56b4e9", warning: "#f0c400", urgent: "#ff4f6e", quiet: "#9a9a9a", text: "" },
    light: { ok: "#005a9c", warning: "#a36a00", urgent: "#c63971", quiet: "#6e6e6e", text: "" }
  },
  contrast: {
    dark: { ok: "#7cc8ff", warning: "#ffd34d", urgent: "#ff6b9a", quiet: "#c0c0c0", text: "#ffffff" },
    light: { ok: "#00457a", warning: "#6b4500", urgent: "#a0003c", quiet: "#4a4a4a", text: "#000000" }
  }
}

// The palette's colors for a surface, or null for the theme's own tokens.
// text is "" where the theme's text color stays.
function statusPalette(palette, light) {
  if (!Object.prototype.hasOwnProperty.call(STATUS_PALETTES, palette)) return null
  return STATUS_PALETTES[palette][light === true ? "light" : "dark"]
}

// Secondary text alpha: High contrast draws it at full strength.
function secondaryAlpha(palette) {
  return palette === "contrast" ? 1 : SECONDARY_ALPHA
}

// Borders on count tiles, cards, badges, OWASP chips and notices. Normal keeps
// each item's own width and alpha. Strong is 2px and opaque, and keeps the
// status color only in an accessible palette, whose colors are measured to
// clear 3:1; with the theme's colors it draws in the text color instead.
var BORDER_STYLES = {
  normal: { width: 1, alpha: 0, tint: true },
  strong: { width: 2, alpha: 1, tint: false }
}

function borderStyle(strong, palette) {
  if (strong !== true) return BORDER_STYLES.normal
  var style = BORDER_STYLES.strong
  return { width: style.width, alpha: style.alpha, tint: statusPalette(palette, false) !== null }
}

// The bar's label: the shield, then the state's shape. An alert leads its
// count with the shape of the worst level, so urgent and warnings-only differ
// in more than color, and a clean scan shows a check mark. format writes the
// number.
function barText(surface, summary, icon, format) {
  var parts = barTextParts(surface, summary, icon, format)
  return parts.lead + parts.glyph + parts.tail
}

// The bar label in three parts: the shield, the state's shape, and the
// count. The bar can color the shape alone, and keep the count in its own
// text color, which is what clears 4.5:1 on the bar.
function barTextParts(surface, summary, icon, format) {
  var fmt = typeof format === "function" ? format : String
  if (surface === "alert" && summary) {
    var level = summary.urgent > 0 ? "urgent" : "warning"
    return { lead: icon + " ", glyph: statusGlyph(level), tail: " " + fmt(summary.urgent + summary.warning), state: level }
  }
  var state = surface === "scanning" ? "scanning" : surfaceMarked(surface) ? "unknown" : surface === "clear" ? "ok" : ""
  return state !== "" ? { lead: icon + " ", glyph: statusGlyph(state), tail: "", state: state } : { lead: icon, glyph: "", tail: "", state: "" }
}

// Which level colors the bar label: urgent, as always, and in an accessible
// palette also warning, whose color there is told apart from urgent. "" for none.
function barAlert(summary, palette) {
  if (!summary) return ""
  if (summary.urgent > 0) return "urgent"
  if (palette !== "theme" && palette !== undefined && summary.warning > 0) return "warning"
  return ""
}

// The alwaysShow bar setting: a JSON true, or the string "true" that
// `omarchy bar set` writes without --json. Anything else, such as "yes", is off.
function alwaysShowOn(value) {
  return value === true || value === "true"
}

// What `omarchy-bar get <id> alwaysShow` says: on only for exit 0 and the
// exact output true, with the newline jq ends it with. Exit 1 means it is
// unset, which is off. Longer output is not read at all.
function barSettingOn(exitCode, text) {
  if (exitCode !== 0 || typeof text !== "string" || text.length > 8) return false
  return text === "true" || text === "true\n"
}

// The argv that turns the bar icon's alwaysShow on or off through Omarchy's
// own CLI, which writes shell.json through the shell. Never a shell line.
// Each write holds lock, a file in the user's runtime folder, through flock.
// Every process the write starts inherits the lock, so a later write waits
// until all of an earlier one is done, even one the board's unload killed
// while omarchy-shell, its child, still delivered the old value.
function barIconArgs(pluginId, on, lock) {
  return ["flock", String(lock), "omarchy-bar", "set", String(pluginId), "alwaysShow", on === true ? "true" : "false", "--json"]
}

// The lock the bar icon writes share, in the runtime folder, else the state folder.
function barIconLock(runtimeDir, stateDir) {
  return (runtimeDir ? String(runtimeDir) : String(stateDir)) + "/omakeel-bar-icon.lock"
}

function barIconReadArgs(pluginId) {
  return ["omarchy-bar", "get", String(pluginId), "alwaysShow"]
}

// The bar icon switch, as a state machine, for the board and the bar card.
// shown is what the switch says. A choice shows at once and is written by one
// omarchy-bar set at a time: writing is the value being written, queued the
// latest choice made meanwhile, which is written next, so no click is lost.
// gen counts the choices and the writes that ended; a read reports the gen it
// started at, and one that started before a later choice or write is stale and
// changes nothing, so an old read never undoes a newer choice.
var BAR_ICON_IDLE = { shown: false, writing: null, queued: null, failed: false, gen: 0 }

function barIconReduce(state, event) {
  var s = state || BAR_ICON_IDLE
  if (!event) return s
  if (event.type === "choose") {
    var on = event.on === true
    var idle = s.writing === null
    return { shown: on, writing: idle ? on : s.writing, queued: idle ? null : on, failed: false, gen: s.gen + 1 }
  }
  if (event.type === "written") {
    return { shown: s.shown, writing: s.queued, queued: null, failed: event.ok !== true, gen: s.gen + 1 }
  }
  if (event.type === "read") {
    if (event.gen !== s.gen || s.writing !== null) return s
    return { shown: event.on === true, writing: null, queued: null, failed: s.failed, gen: s.gen }
  }
  return s
}

// The rows of the board's Display section, each with its choices. bar_icon is
// the bar's own setting, written through omarchy-bar; the rest are scanner
// config keys.
var DISPLAY_ROWS = [
  { key: "palette", label: "board.display.palette", hint: "board.display.palette.hint", choices: [
    { value: "theme", label: "board.display.palette.theme" },
    { value: "colorblind", label: "board.display.palette.colorblind" },
    { value: "contrast", label: "board.display.palette.contrast" }
  ] },
  { key: "text_size", label: "board.display.text", hint: "board.display.text.hint", choices: [
    { value: "normal", label: "board.display.text.normal" },
    { value: "large", label: "board.display.text.large" }
  ] },
  { key: "borders", label: "board.display.borders", hint: "board.display.borders.hint", choices: [
    { value: "normal", label: "board.display.borders.normal" },
    { value: "strong", label: "board.display.borders.strong" }
  ] },
  { key: "bar_icon", label: "board.display.bar", hint: "board.display.bar.hint", choices: [
    { value: "always", label: "board.display.bar.always" },
    { value: "clear", label: "board.display.bar.clear" }
  ] }
]

// The value each Display row has now, from displaySettings and the bar setting.
function displayChosen(key, display, alwaysShow) {
  var d = display || DISPLAY_DEFAULT
  if (key === "palette") return d.palette
  if (key === "text_size") return d.textScale > 1 ? "large" : "normal"
  if (key === "borders") return d.strongBorders ? "strong" : "normal"
  return alwaysShow === true ? "always" : "clear"
}

function displayRows(display, alwaysShow, t) {
  var tr = typeof t === "function" ? t : identity
  return DISPLAY_ROWS.map(function (row) {
    var chosen = displayChosen(row.key, display, alwaysShow)
    return {
      key: row.key,
      label: tr(row.label),
      hint: tr(row.hint),
      choices: row.choices.map(function (c) { return { value: c.value, label: tr(c.label), selected: c.value === chosen } })
    }
  })
}

// The board's Display saves, as a state machine. pending holds the choices
// not handed to a run yet, the latest per key; saving the ones a run is
// saving now. Only one run saves at a time, outside the scan queue, so a save
// never waits behind a scan. What is not saved when the board closes is
// handed to a detached run, so a choice is never lost.
var DISPLAY_SAVE_IDLE = { pending: {}, saving: null }

function displaySaveReduce(state, event) {
  var s = state || DISPLAY_SAVE_IDLE
  if (!event) return s
  if (event.type === "choose") {
    var pending = {}
    for (var k in s.pending) pending[k] = s.pending[k]
    pending[String(event.key)] = String(event.value)
    return { pending: pending, saving: s.saving }
  }
  if (event.type === "start") {
    if (s.saving !== null || Object.keys(s.pending).length === 0) return s
    return { pending: {}, saving: s.pending }
  }
  if (event.type === "saved") return { pending: s.pending, saving: null }
  if (event.type === "handoff") return DISPLAY_SAVE_IDLE
  return s
}

// Every choice not saved yet, the newest winning, or null for none.
function displayUnsaved(state) {
  var s = state || DISPLAY_SAVE_IDLE
  var out = {}
  var k
  for (k in (s.saving || {})) out[k] = s.saving[k]
  for (k in s.pending) out[k] = s.pending[k]
  return Object.keys(out).length > 0 ? out : null
}

// One scanner run that saves these display choices, in a stable order. It
// only writes config.json and copies the look into latest.json; it never rescans.
function displaySaveArgs(values) {
  var args = ["config"]
  var keys = Object.keys(values || {}).sort()
  for (var i = 0; i < keys.length; i++) args.push("--set", keys[i] + "=" + values[keys[i]])
  return args
}
