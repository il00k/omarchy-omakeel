// Machine scan findings in the shape lib/omakeel/runtimes.py and kernel.py write
// them, one for every catalog variant: a developer tool in use, only installed,
// with no fix and found by hand; a kernel flaw in each exposure state; and the
// three notices. Shared by the board tests and the live board test.

function machineFinding(kind, params, overrides) {
  return Object.assign({
    id: "x", category: kind === "kernel-cve" ? "kernel" : "runtimes", kind, level: "quiet", reach: "none",
    params, fix: null, severity: null, installed: null, fixed: null, cves: [], kev: [], loaded: false, fixable: false,
    blocked: false, new: false, snoozed: false, snoozeUntil: null, dismissed: false, dismissedAt: null,
    fingerprint: "fp-" + kind + "-" + JSON.stringify(params).length, canDismiss: true, dismissBlock: null, canPin: false,
    cveDetails: [], fixCheck: null,
    evidence: { paths: [], openPath: null, openKind: null, proof: "" },
  }, overrides || {})
}

const where = "~/.local/share/mise/installs/node/26.13.1"
const nodeProof = "mise ls --json: Node.js 26.13.1 at " + where + ", in use\nNode.js security list: CVE-2026-143945 Critical, fixed in 26.15.1\nFirst fixed release: 26.15.1"

function runtime(id, extra, overrides) {
  const params = Object.assign({ tool: "node", label: "Node.js", version: "26.13.1", manager: "mise", where, name: "node",
    severity: "Critical", cves: ["CVE-2026-143945"], fixed: "26.15.1" }, extra || {})
  const cve = params.cves[0]
  return machineFinding("runtime-cve", params, Object.assign({
    id, severity: params.severity, installed: params.version, fixed: params.fixed, cves: params.cves, fixable: params.fixed !== null,
    cveDetails: [{ id: cve, type: "upstream", advisory: "", fixed: params.fixed, status: "Vulnerable" }],
    evidence: { paths: ["/home/alice/.local/share/mise/installs/node/" + params.version], openPath: "/home/alice/.local/share/mise/installs/node/" + params.version, openKind: "folder", proof: nodeProof },
  }, overrides || {}))
}

const kernelProof = (line) => "/proc/sys/kernel/osrelease: 7.3.10-4-omarchy (upstream Linux 7.3.10)\nOSV (Linux kernel): CVE-2026-145930 affects 7.3.10, fixed in 7.3.11\nSeverity: High (CVSS 7.8, from OSV)\n" + line

function kernelFlaw(reach, extra, overrides) {
  const params = Object.assign({ cve: "CVE-2026-145930", severity: "High", running: "7.3.10", fixed: "7.3.11", modules: ["tls"], installed: null }, extra || {})
  return machineFinding("kernel-cve", params, Object.assign({
    id: "kernel-cve:" + params.cve + ":" + reach, reach, severity: params.severity, installed: "7.3.10", fixed: params.fixed,
    cves: [params.cve], fixable: params.fixed !== null, fix: params.fixed ? "omarchy update" : null,
    cveDetails: [{ id: params.cve, type: "upstream", advisory: "", fixed: params.fixed, status: "Vulnerable" }],
    evidence: { paths: ["/usr/lib/modules/7.3.10-4-omarchy"], openPath: "/usr/lib/modules/7.3.10-4-omarchy", openKind: "folder", proof: kernelProof("/proc/modules: tls is not loaded right now") },
  }, overrides || {}))
}

const MACHINE_SAMPLES = [
  runtime("runtime:node:26.13.1", {}, { reach: "runtime-active", level: "urgent", loaded: true, fix: "mise use -g node@26.15.1", canDismiss: false, dismissBlock: "urgent" }),
  runtime("runtime:node:26.15.0", { version: "26.15.0" }, { reach: "runtime-installed", level: "warning", fix: "mise uninstall node@26.15.0" }),
  runtime("runtime:node:18.20.0", { version: "18.20.0", fixed: null }, { reach: "runtime-active", level: "quiet", loaded: true }),
  runtime("runtime:node:26.12.0", { version: "26.12.0", manager: "nvm", where: "~/.nvm/versions/node/v26.12.0" }, { reach: "runtime-unsure", level: "warning" }),
  runtime("runtime:node:26.14.0", { version: "26.14.0", manager: "path", where: "/opt/node/bin/node" }, { reach: "runtime-active", level: "urgent", loaded: true, canDismiss: false, dismissBlock: "urgent" }),
  kernelFlaw("exposure-active", {}, { level: "urgent", loaded: true, canDismiss: false, dismissBlock: "urgent", evidence: { paths: [], openPath: null, openKind: null, proof: kernelProof("/proc/modules: tls is loaded right now") } }),
  kernelFlaw("exposure-not-loaded", {}, { level: "quiet" }),
  kernelFlaw("exposure-reboot", { installed: "7.3.11" }, { level: "warning", fix: "systemctl reboot" }),
  kernelFlaw("exposure-unknown", { cve: "CVE-2026-150002", severity: "Critical", modules: [], fixed: null }, { level: "warning", fix: null }),
  machineFinding("tool-mise-failed", {}, { id: "tool:mise", canDismiss: false, dismissBlock: "coverage", evidence: { paths: [], openPath: null, openKind: null, proof: "mise ls --json did not answer in a shape OmaKeel reads" } }),
  machineFinding("tool-machine-feeds-unavailable", {}, { id: "tool:machine-feeds", canDismiss: false, dismissBlock: "coverage", evidence: { paths: [], openPath: null, openKind: null, proof: "Upstream security lists: offline" } }),
  machineFinding("tool-machine-feeds-stale", { savedAt: 1766300000 }, { id: "tool:machine-feeds-stale", canDismiss: false, dismissBlock: "coverage", evidence: { paths: [], openPath: null, openKind: null, proof: "Upstream security lists: offline" } }),
]

const MACHINE_SUMMARY = {
  runtimes: { tools: [
    { tool: "node", label: "Node.js", version: "26.13.1", manager: "mise", active: true, status: "checked", flagged: true, other: 0 },
    { tool: "node", label: "Node.js", version: "26.15.1", manager: "mise", active: false, status: "checked", flagged: false, other: 0 },
    { tool: "python", label: "Python", version: "3.14.10", manager: "pacman", active: true, status: "arch", flagged: false, other: 0 },
    { tool: "ruby", label: "Ruby", version: "3.4.1", manager: "path", active: true, status: "no-feed", flagged: false, other: 0 },
    { tool: "pnpm", label: "pnpm", version: "10.30.3", manager: "asdf", active: false, sure: false, status: "partial", flagged: false, other: 0 },
  ], unknownVersions: 0, complete: true },
  kernel: { state: "ok", release: "7.3.10-4-omarchy", upstream: "7.3.10", installed: "7.3.11", listed: 1, checked: 1, flagged: 1, other: 0, unreadable: 0, complete: true },
  feeds: { state: "fresh", savedAt: null },
}

module.exports = { MACHINE_SAMPLES, MACHINE_SUMMARY, machineFinding, runtime, kernelFlaw }
