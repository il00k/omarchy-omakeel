// Deep Docker security scan findings in the shape lib/omakeel/dockerscan.py
// writes them, one for every catalog variant: each kind, known-exploited,
// unfixed, built locally, and no command to copy. Shared by the board tests
// and the live board test.
const { dockerFinding } = require("./docker-samples")

const IMAGE = "0123456789ab"
// A second image, built on this computer.
const MINE = "fedcba987654"

function image(name, extra) {
  return Object.assign({ image: name, imageId: IMAGE, local: false }, extra || {})
}

function proof(lines) {
  return { paths: [], openPath: null, openKind: null, proof: lines.join("\n") }
}

function cve(id, pkg, fixed, status) {
  return { id, type: "unknown", advisory: pkg, fixed: fixed || null, status: status || "High" }
}

const vulns = (name, overrides, extra) => dockerFinding("docker-image-vulns",
  image(name, Object.assign({ critical: 1, high: 3, fixable: 2, total: 5, kevCount: 0 }, extra)), Object.assign({
    id: "docker:vuln:" + name.replace(/[^a-z0-9]/g, "").slice(0, 12).padEnd(12, "0"), level: "warning", reach: "container",
    severity: "Critical", fixable: true, loaded: true, fix: "docker pull " + name,
    cves: ["CVE-2026-1111", "CVE-2026-2222"],
    cveDetails: [cve("CVE-2026-1111", "openssl 3.5.1-1", "3.5.1-2", "Critical"), cve("CVE-2026-2222", "bsdutils 2.41")],
    evidence: proof(["Trivy, " + name + " (" + IMAGE + "): 5 known security holes, 1 critical, 2 with a fix",
      "Used by running containers: web"]),
  }, overrides))

const container = (kind, prefix, name, level) => dockerFinding(kind, { container: name, image: "shop:latest" }, {
  id: prefix + name, level, reach: "container",
  evidence: proof(["docker container inspect: " + name + " runs shop:latest", "HostConfig.Privileged: true"]),
})

const notice = (kind, id, params) => dockerFinding(kind, params || {}, {
  id, reach: "none", canDismiss: false, dismissBlock: "coverage", evidence: proof(["trivy: " + kind]),
})

const DEEP_SAMPLES = [
  vulns("shop:latest"),
  vulns("api:2", { level: "urgent", kev: ["CVE-2026-1111"], canDismiss: false, dismissBlock: "urgent" }, { kevCount: 1 }),
  vulns("old:1", { level: "quiet", fixable: false, fix: null }, { fixable: 0 }),
  vulns("mine:dev", { fix: null }, { local: true }),
  vulns("hidden:1", { fix: null }),
  vulns("pin:1", { fix: null }, { pinned: true }),
  vulns("idle:1", { level: "warning", kev: ["CVE-2026-1111"], loaded: false, reach: "image" }, { kevCount: 1 }),
  dockerFinding("docker-image-secret", image("shop:latest", { count: 2, files: ["/app/config/.env"], rules: ["aws-secret-access-key"] }), {
    id: "docker:secret:" + IMAGE, level: "warning", severity: "Critical", reach: "container",
    evidence: proof(["Trivy, shop:latest (" + IMAGE + "): 2 possible keys or passwords", "Trivy: /app/config/.env looks like it holds AWS aws-secret-access-key (Critical)"]),
  }),
  dockerFinding("docker-image-secret", image("mine:dev", { count: 1, local: true }), {
    id: "docker:secret:" + MINE, level: "warning", reach: "image",
    evidence: proof(["Trivy, mine:dev (" + MINE + "): 1 possible keys or passwords"]),
  }),
  dockerFinding("docker-image-root", image("shop:latest"), { id: "docker:root:" + IMAGE, reach: "container",
    evidence: proof(["Trivy, shop:latest (" + IMAGE + "): DS-0002 Image user should not be 'root'"]) }),
  dockerFinding("docker-image-root", image("mine:dev", { local: true }), { id: "docker:root:" + MINE, reach: "image",
    evidence: proof(["Trivy, mine:dev (" + MINE + "): DS-0002 Image user should not be 'root'"]) }),
  dockerFinding("docker-image-misconfig", image("shop:latest", { checks: ["DS-0029"] }), { id: "docker:misconfig:" + IMAGE,
    evidence: proof(["Trivy, shop:latest (" + IMAGE + "): 1 risky build settings", "DS-0029: 'apt-get' missing '--no-install-recommends' (High)"]) }),
  dockerFinding("docker-image-misconfig", image("mine:dev", { checks: ["DS-0029"], local: true }), { id: "docker:misconfig:" + MINE,
    evidence: proof(["Trivy, mine:dev (" + MINE + "): 1 risky build settings"]) }),
  container("docker-privileged", "docker:privileged:", "web", "warning"),
  container("docker-socket", "docker:socket:", "portainer", "warning"),
  container("docker-host-network", "docker:hostnet:", "homeassistant", "quiet"),
  Object.assign(notice("tool-trivy-missing", "tool:trivy-missing"), { fix: "sudo pacman -Syu --needed trivy" }),
  notice("tool-trivy-db-stale", "tool:trivy-db"),
  notice("tool-trivy-db-failed", "tool:trivy-db"),
  notice("tool-docker-scan-failed", "tool:docker-scan:" + IMAGE, image("big:1", { reason: "timed-out" })),
  notice("tool-docker-scan-pending", "tool:docker-scan-pending", { count: 3 }),
  notice("tool-docker-host-failed", "tool:docker-host-failed", { reason: "timed-out" }),
  notice("tool-docker-host-partial", "tool:docker-host-partial", { count: 2 }),
  notice("tool-docker-scan-over", "tool:docker-scan-over", { count: 5, max: 40 }),
  notice("tool-docker-kev-unavailable", "tool:docker-kev"),
  notice("tool-docker-deep-blocked", "tool:docker-deep"),
  notice("tool-docker-images-unread", "tool:docker-images-unread", { count: 1 }),
]

// The dockerDeep summary the scanner writes beside the findings.
const DEEP_VIEW = {
  state: "ok", scannedAt: 1800000000, trivy: "ok", db: "fresh", dbUpdatedAt: 1799990000, images: 4, read: 3,
  pending: 1, failed: 1, lastRead: 1800000000, withVulns: 2, withSecrets: 1, kev: 1, containers: 3, risky: 2, host: "ok", hostComplete: true, hostUnchecked: 0, imagesUnread: 0, java: true,
}

module.exports = { DEEP_SAMPLES, DEEP_VIEW }
