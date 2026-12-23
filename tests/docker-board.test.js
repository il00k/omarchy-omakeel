// The board's words, actions and shapes for Docker posture findings.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")
const { DOCKER_SAMPLES, dockerFinding, container } = require("./docker-samples")

const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)
const sample = (kind, name) => DOCKER_SAMPLES.find((f) => f.kind === kind && (!name || f.params.container === name))

test("parseDocument keeps every Docker kind the scanner writes", () => {
  const doc = M.parseDocument(JSON.stringify({
    schema: M.SCHEMA, scannedAt: 1, summary: { urgent: 0, warning: 2, quiet: 11, snoozed: 0, dismissed: 0 },
    findings: DOCKER_SAMPLES.concat([{ id: "x", level: "quiet", kind: "docker-made-up" }]),
  }))
  assert.equal(doc.findings.length, DOCKER_SAMPLES.length)
  assert.deepEqual(new Set(DOCKER_SAMPLES.map((f) => f.kind)), new Set(M.DOCKER_KINDS))
})

test("every Docker finding has its own plain title, reason and fix, with every blank filled", () => {
  for (const f of DOCKER_SAMPLES) {
    const words = M.describe(f, t)
    const plan = M.fixPlan(f, t)
    assert.notEqual(words.title, f.kind, f.kind + " has a title")
    assert.notEqual(words.why, en["board.why.fallback"], f.kind + " has a reason")
    assert.notEqual(plan.guidance, en["fix.none"], f.kind + " has a fix")
    for (const text of [words.title, words.why, plan.guidance]) assert.doesNotMatch(text, /%\d/, f.kind + ": " + text)
  }
})

test("an old image names the container, its image and the day it was built, and a year-old one says so", () => {
  const old = M.describe(sample("docker-image-old", "db"), t)
  assert.equal(old.title, "db runs an old copy of its software")
  assert.match(old.why, /postgres:16, which was built on 2025-01-02, more than six months ago/)
  const ancient = M.describe(sample("docker-image-old", "db-ancient"), t)
  assert.match(ancient.why, /built on 2019-05-06, more than a year ago/)
  assert.match(M.describe(sample("docker-image-replaced", "web-ancient"), t).why, /more than a year ago/)
})

test("two containers on the same image get titles that name each container", () => {
  const a = M.describe(sample("docker-image-update", "cache"), t).title
  const b = M.describe(sample("docker-image-update", "cache-compose"), t).title
  assert.equal(a, "cache runs an older copy of redis:7 than Docker Hub has")
  assert.notEqual(a, b)
})

test("the fix is a command to copy, and Compose, a pinned image and a replaced copy each get their own guidance", () => {
  const plain = M.fixPlan(sample("docker-image-old", "db"), t)
  assert.equal(plain.command, "docker pull postgres:16")
  assert.match(plain.guidance, /never runs/)
  const compose = M.fixPlan(sample("docker-image-old", "db-folder"), t)
  assert.equal(compose.command, "docker compose -p site pull && docker compose -p site up -d")
  assert.match(compose.guidance, /folder shown under Proof & location/)
  // No folder shown: the words must not point at one, and must say where the command has to run.
  for (const name of ["db-compose", "web-compose", "cache-compose"]) {
    const plan = M.fixPlan(DOCKER_SAMPLES.find((x) => x.params.container === name), t)
    assert.notEqual(plan.command, "", name)
    assert.doesNotMatch(plan.guidance, /shown under Proof & location/, name)
    assert.match(plan.guidance, /in the folder that holds this project's Docker Compose file/, name)
  }
  const pinned = M.fixPlan(sample("docker-image-old", "pinned"), t)
  assert.equal(pinned.command, "")
  assert.match(pinned.guidance, /pinned digest/)
  const pinnedCompose = M.fixPlan(sample("docker-image-old", "pinned-compose"), t)
  assert.deepEqual([pinnedCompose.command, /pinned digest/.test(pinnedCompose.guidance)], ["", true],
    "a pinned image is fixed by changing the pin, with no pull to copy, in Compose too")
  const replaced = M.fixPlan(sample("docker-image-replaced", "web"), t)
  assert.equal(replaced.command, "")
  assert.match(replaced.guidance, /create it again with the same settings/)
})

test("when the image's name points at a different copy, the fix says to choose and pin first, never to recreate as before", () => {
  for (const name of ["moved-old", "moved-update"]) {
    const plan = M.fixPlan(DOCKER_SAMPLES.find((x) => x.params.container === name), t)
    assert.equal(plan.command, "", name)
    assert.match(plan.guidance, /not a newer one/, name)
    assert.match(plan.guidance, /image id/, name)
    assert.doesNotMatch(plan.guidance, /same settings/, name)
    assert.doesNotMatch(plan.guidance, /command shown/, name)
  }
})

test("a finding with no command to copy never tells you to run the command shown", () => {
  for (const name of ["by-id", "hidden-compose", "hidden-update"]) {
    const f = DOCKER_SAMPLES.find((x) => x.params.container === name)
    const plan = M.fixPlan(f, t)
    assert.equal(plan.command, "", name)
    assert.doesNotMatch(plan.guidance, /command shown/, name + ": " + plan.guidance)
    assert.match(plan.guidance, /no command to copy/, name)
  }
  for (const f of DOCKER_SAMPLES.filter((x) => M.fixPlan(x, t).command !== "")) {
    assert.doesNotMatch(M.fixPlan(f, t).guidance, /no command to copy/, f.params.container)
  }
})

test("cleaning unused images says it deletes them, asks first, and keeps the ones in use", () => {
  const plan = M.fixPlan(sample("docker-dangling-images"), t)
  assert.equal(plan.command, "docker image prune")
  assert.match(plan.guidance, /delete images/)
  assert.match(plan.guidance, /asks before it deletes/)
  assert.match(plan.guidance, /keeps every image a container uses/)
  // params.gb is the step at or below the measured total, so the words may never read as a maximum.
  assert.equal(M.describe(sample("docker-dangling-images"), t).title, "Unused Docker images are taking up disk space (5 GB or more)")
  assert.equal(M.rowContext(sample("docker-dangling-images"), t), "5 GB or more of unused images")
})

test("a permission-denied notice explains the docker group in plain words and warns what it gives away", () => {
  const plan = M.fixPlan(sample("tool-docker-denied"), t)
  assert.match(plan.guidance, /docker group/)
  assert.match(plan.guidance, /full control of this computer/)
  assert.match(plan.guidance, /switch .* off on the Checks tab/)
})

test("each row names the image and build day, and search finds a finding by container or image", () => {
  assert.equal(M.rowContext(sample("docker-image-old", "db"), t), "postgres:16 · built 2025-01-02")
  const list = DOCKER_SAMPLES
  assert.deepEqual(M.boardFindings(list, "all", "db-compose").map((f) => f.params.container), ["db-compose"])
  assert.ok(M.boardFindings(list, "all", "postgres:9").every((f) => f.params.image === "postgres:9"))
})

test("an image finding may be dismissed as expected, and a notice that Docker could not be checked may not", () => {
  const old = M.findingActions(sample("docker-image-old", "db"))
  assert.equal(old.dismiss, true)
  assert.equal(old.pin, false)
  assert.equal(old.blocked, "")
  const notice = M.findingActions(sample("tool-docker-denied"))
  assert.equal(notice.dismiss, false)
  assert.equal(notice.blocked, "dismiss.block.coverage")
  assert.equal(notice.acknowledge, true)
})

test("only a year-old image reaches the bar, and its row shows its level's shape in every palette", () => {
  const preview = M.barPreview(DOCKER_SAMPLES)
  assert.deepEqual(preview.highlights.map((f) => f.params.container).sort(), ["db-ancient", "web-ancient"])
  for (const f of DOCKER_SAMPLES) {
    const status = M.rowStatus(f)
    assert.ok(M.STATUS[status].glyph, f.kind)
    for (const palette of ["colorblind", "contrast"]) {
      for (const light of [true, false]) assert.ok(M.statusPalette(palette, light)[status], palette + " " + status)
    }
  }
  assert.equal(M.rowStatus(dockerFinding("docker-image-old", container("z"), { dismissed: true })), "dismissed")
})

test("the Docker check is on by default and local; the Docker Hub check is off by default and says what it sends", () => {
  const byKey = Object.fromEntries(M.switchRows({}, t).map((r) => [r.key, r]))
  assert.equal(byKey.docker.on, true)
  assert.equal(byKey.docker.defaultOn, true)
  assert.match(byKey.docker.hint, /read-only/)
  assert.match(byKey.docker.hint, /Never downloads, stops, removes or changes anything/)
  assert.equal(byKey.docker_updates.on, false)
  assert.equal(byKey.docker_updates.defaultOn, false)
  assert.match(byKey.docker_updates.hint, /Docker Hub/)
  assert.match(byKey.docker_updates.hint, /only the image names and tags/)
  assert.match(byKey.docker_updates.hint, /never downloads an image/)
  assert.equal(M.switchRows({ docker: false, docker_updates: true }, t).find((r) => r.key === "docker").on, false)
})
