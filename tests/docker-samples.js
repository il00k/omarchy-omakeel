// Docker posture findings in the shape lib/omakeel/docker.py writes them,
// one for every catalog variant: each kind, Compose, a pinned image, and an
// image over a year old. Shared by the board tests and the live board test.

function dockerFinding(kind, params, overrides) {
  return Object.assign({
    id: "docker:image:" + (params.container || "x"), category: "docker", kind, level: "quiet", reach: "container",
    params, fix: null, severity: null, installed: null, fixed: null, cves: [], kev: [], loaded: false, fixable: false,
    blocked: false, new: false, snoozed: false, snoozeUntil: null, dismissed: false, dismissedAt: null,
    fingerprint: "fp-" + kind + "-" + (params.container || ""), canDismiss: true, dismissBlock: null, canPin: false,
    cveDetails: [], fixCheck: null,
    evidence: { paths: [], openPath: null, openKind: null, proof: "docker container inspect: image " + (params.imageId || "0123456789ab") + " runs in " + (params.container || "") + " as " + (params.image || "") },
  }, overrides || {})
}

function container(name, extra) {
  return Object.assign({
    container: name, image: "nginx:latest", built: "2025-01-02", age: "old", imageId: "0123456789ab",
    newer: "", compose: false, pinned: false, moved: false,
  }, extra || {})
}

const folder = (name) => ({ paths: ["/home/alice/site"], openPath: "/home/alice/site", openKind: "folder", proof: "docker container inspect: image 0123456789ab runs in " + name + " as nginx:latest" })

const DOCKER_SAMPLES = [
  dockerFinding("docker-image-replaced", container("web-folder", { newer: "fedcba987654", compose: true }), { fix: "docker compose -p site up -d", evidence: folder("web-folder") }),
  dockerFinding("docker-image-update", container("cache-folder", { image: "redis:7", age: "", compose: true }), { id: "docker:update:cache-folder", fix: "docker compose -p site pull && docker compose -p site up -d", evidence: folder("cache-folder") }),
  dockerFinding("docker-image-replaced", container("web", { newer: "fedcba987654", age: "" }), { fix: null }),
  dockerFinding("docker-image-replaced", container("web-compose", { newer: "fedcba987654", compose: true }), { fix: "docker compose -p site up -d" }),
  dockerFinding("docker-image-replaced", container("web-ancient", { newer: "fedcba987654", age: "very-old" }), { level: "warning" }),
  dockerFinding("docker-image-old", container("db", { image: "postgres:16" }), { fix: "docker pull postgres:16" }),
  dockerFinding("docker-image-old", container("db-ancient", { image: "postgres:9", built: "2019-05-06", age: "very-old" }), { level: "warning", fix: "docker pull postgres:9" }),
  dockerFinding("docker-image-old", container("db-compose", { compose: true }), { fix: "docker compose -p site pull && docker compose -p site up -d" }),
  dockerFinding("docker-image-old", container("db-folder", { compose: true }), {
    fix: "docker compose -p site pull && docker compose -p site up -d",
    evidence: folder("db-folder"),
  }),
  dockerFinding("docker-image-old", container("pinned", { image: "redis@sha256:" + "a".repeat(64), pinned: true })),
  dockerFinding("docker-image-old", container("pinned-compose", { image: "redis@sha256:" + "b".repeat(64), pinned: true, compose: true }), { fix: null }),
  dockerFinding("docker-image-update", container("cache", { image: "redis:7", age: "" }), { id: "docker:update:cache", fix: "docker pull redis:7" }),
  dockerFinding("docker-image-update", container("cache-compose", { image: "redis:7", age: "", compose: true }), { id: "docker:update:cache-compose", fix: "docker compose -p site pull && docker compose -p site up -d" }),
  // The image's name now points at a different copy, not a newer one: no command, and never "recreate as before".
  dockerFinding("docker-image-old", container("moved-old", { moved: true }), { fix: null }),
  dockerFinding("docker-image-update", container("moved-update", { image: "redis:7", age: "", moved: true }), { id: "docker:update:moved-update", fix: null }),
  // No command to copy: started from an image id, or a name shaped like a key that OmaKeel will not copy.
  dockerFinding("docker-image-old", container("by-id", { image: "image 0123456789ab" }), { fix: null }),
  dockerFinding("docker-image-replaced", container("hidden-compose", { newer: "fedcba987654", compose: true }), { fix: null }),
  dockerFinding("docker-image-update", container("hidden-update", { image: "[redacted]:latest", age: "" }), { id: "docker:update:hidden-update", fix: null }),
  dockerFinding("docker-dangling-images", { gb: 5 }, { id: "docker:dangling", reach: "disk", fix: "docker image prune" }),
  dockerFinding("tool-docker-denied", {}, { id: "tool:docker-cli", reach: "none", canDismiss: false, dismissBlock: "coverage" }),
  dockerFinding("tool-docker-failed", { reason: "timed-out" }, { id: "tool:docker-cli", reach: "none", canDismiss: false, dismissBlock: "coverage" }),
  dockerFinding("tool-docker-hub-unavailable", {}, { id: "tool:docker-hub", reach: "none", canDismiss: false, dismissBlock: "coverage" }),
]

module.exports = { DOCKER_SAMPLES, dockerFinding, container }
