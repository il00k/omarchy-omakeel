// The board's words, actions, shapes and Checks card for the opt-in Deep
// Docker security scan. Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")
const { DEEP_SAMPLES, DEEP_VIEW } = require("./docker-deep-samples")

const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)
const byId = (id) => DEEP_SAMPLES.find((f) => f.id === id)
const sample = (kind) => DEEP_SAMPLES.find((f) => f.kind === kind)

test("parseDocument keeps every deep scan kind the scanner writes", () => {
  const doc = M.parseDocument(JSON.stringify({
    schema: M.SCHEMA, scannedAt: 1, summary: { urgent: 1, warning: 4, quiet: 9, snoozed: 0, dismissed: 0 },
    findings: DEEP_SAMPLES.concat([{ id: "x", level: "quiet", kind: "docker-made-up-deep" }]),
  }))
  assert.equal(doc.findings.length, DEEP_SAMPLES.length)
  assert.deepEqual(new Set(DEEP_SAMPLES.map((f) => f.kind)), new Set(M.DEEP_KINDS))
})

test("every deep scan card has its own plain title, reason and fix, with every blank filled", () => {
  for (const f of DEEP_SAMPLES) {
    const words = M.describe(f, t)
    const plan = M.fixPlan(f, t)
    assert.notEqual(words.title, f.kind, f.id + " has a title")
    assert.notEqual(words.why, en["board.why.fallback"], f.id + " has a reason")
    assert.notEqual(plan.guidance, en["fix.none"], f.id + " has a fix")
    for (const text of [words.title, words.why, plan.guidance, M.rowContext(f, t)]) {
      assert.doesNotMatch(text, /%\d|undefined|NaN/, f.id + ": " + text)
    }
  }
})

test("every catalog key the deep scan can ask for exists, so no card ever falls back to a kind name", () => {
  const keys = Object.keys(en).filter((k) => k.indexOf("deep.") === 0)
  for (const kind of M.DEEP_KINDS) {
    const base = M.kindKeyBase(kind)
    assert.ok(keys.includes(base + ".title"), kind)
    assert.ok(keys.includes(base + ".why"), kind)
    assert.ok(keys.includes(base + ".fix"), kind)
  }
})

test("an image's security holes name the image and the counts, and say plainly what a CVE is", () => {
  const words = M.describe(sample("docker-image-vulns"), t)
  assert.equal(words.title, "shop:latest has known security holes: 1 critical, 3 high")
  assert.match(words.why, /published security holes \(CVEs\) in software inside the image shop:latest: 5 in all/)
  assert.match(words.why, /a fixed version already exists for 2 of them/)
  assert.equal(M.rowContext(sample("docker-image-vulns"), t), "shop:latest · with a fix: 2")
})

test("known-exploited, unfixed, built here and no command each get their own reason or fix", () => {
  assert.match(M.describe(byId("docker:vuln:api200000000"), t).why, /attackers are using right now \(the KEV list\)/)
  const unfixed = byId("docker:vuln:old100000000")
  assert.match(M.describe(unfixed, t).why, /none of them has a fixed version yet/)
  assert.match(M.fixPlan(unfixed, t).guidance, /Nothing to download yet/)
  const local = M.fixPlan(byId("docker:vuln:minedev00000"), t)
  assert.equal(local.command, "")
  assert.match(local.guidance, /built on this computer, so downloading cannot fix it/)
  const hidden = M.fixPlan(byId("docker:vuln:hidden100000"), t)
  assert.equal(hidden.command, "")
  assert.match(hidden.guidance, /no command to copy/)
  assert.doesNotMatch(hidden.guidance, /command shown/)
  const plain = M.fixPlan(sample("docker-image-vulns"), t)
  assert.equal(plain.command, "docker pull shop:latest")
  assert.match(plain.guidance, /command shown/)
  assert.match(plain.guidance, /never runs/)
})

test("an image a running container is pinned to says to change the pin, with no download to copy", () => {
  const plan = M.fixPlan(byId("docker:vuln:pin100000000"), t)
  assert.equal(plan.command, "")
  assert.match(plan.guidance, /pinned digest/)
  assert.match(plan.guidance, /downloading again gives the same copy/)
})

test("host networking, images past the cap and a missing exploited list each get their own card line", () => {
  const card = (view) => M.deepScanView({ config: { docker_deep: true }, dockerDeep: { ...DEEP_VIEW, ...view } }, false, t).lines
  const host = card({ risky: 0, hostNetwork: 2 })
  assert.equal(host[0].status, "ok", "host networking alone is not power over the computer")
  assert.deepEqual(host.find((l) => /network directly/.test(l.text)), { status: "quiet", text: "Running containers sharing your computer's network directly: 2. This is for your awareness." })
  const over = card({ over: 5 }).find((l) => /at most 40/.test(l.text))
  assert.deepEqual([over.status, /: 5\.$/.test(over.text)], ["unknown", true])
  const kev = card({ kevStatus: "unavailable" }).find((l) => /exploited/.test(l.text))
  assert.equal(kev.status, "unknown")
  assert.ok(!card({}).some((l) => /exploited|at most 40|network directly/.test(l.text)))
})

test("every image card built here says how to build it again, never to download", () => {
  for (const f of DEEP_SAMPLES.filter((x) => x.params.local === true)) {
    assert.match(M.fixPlan(f, t).guidance, /built on this computer/, f.id)
    assert.doesNotMatch(M.fixPlan(f, t).guidance, /download the newest/i, f.id)
  }
})

test("the risky settings name the container and say what power it has, with no command to copy", () => {
  const privileged = M.describe(sample("docker-privileged"), t)
  assert.equal(privileged.title, "web has full control of your computer (privileged)")
  assert.equal(M.describe(sample("docker-socket"), t).title, "portainer can control Docker, and through it your whole computer")
  assert.equal(M.describe(sample("docker-host-network"), t).title, "homeassistant shares your computer's network directly (host networking)")
  for (const kind of ["docker-privileged", "docker-socket", "docker-host-network"]) {
    const plan = M.fixPlan(sample(kind), t)
    assert.equal(plan.command, "", kind)
    assert.match(plan.guidance, /never changes your containers/, kind)
    assert.equal(M.rowContext(sample(kind), t), "runs shop:latest", kind)
  }
})

test("a key found in an image is named by its file and never asked to be pasted anywhere", () => {
  const words = M.describe(sample("docker-image-secret"), t)
  assert.match(words.why, /never the key itself/)
  assert.match(M.fixPlan(sample("docker-image-secret"), t).guidance, /Dismiss as expected/)
})

test("Trivy missing shows the install command as text and says the risky-settings check still ran", () => {
  const f = sample("tool-trivy-missing")
  assert.equal(M.describe(f, t).title, "Trivy is not installed, so images were not checked")
  assert.match(M.describe(f, t).why, /still ran/)
  const plan = M.fixPlan(f, t)
  assert.equal(plan.command, "sudo pacman -Syu --needed trivy")
  assert.match(plan.guidance, /never runs sudo/)
})

test("a could-not-scan row and a waiting row are never called all clear and can never be dismissed", () => {
  for (const kind of ["tool-docker-scan-failed", "tool-docker-scan-pending"]) {
    assert.match(M.describe(sample(kind), t).why, /not an all clear/, kind)
  }
  assert.equal(M.describe(sample("tool-docker-scan-failed"), t).title, "Could not check the image big:1")
  assert.equal(M.describe(sample("tool-docker-scan-pending"), t).title, "Images waiting for the next scan: 3")
  assert.equal(M.describe(sample("tool-trivy-db-stale"), t).title, "Using older vulnerability data")
  for (const f of DEEP_SAMPLES.filter((x) => x.kind.indexOf("tool-") === 0)) {
    const actions = M.findingActions(f)
    assert.equal(actions.dismiss, false, f.id)
    assert.equal(actions.blocked, "dismiss.block.coverage", f.id)
  }
})

test("a warning may be dismissed as expected and a known-exploited running image may not", () => {
  assert.equal(M.findingActions(sample("docker-privileged")).dismiss, true)
  assert.equal(M.findingActions(byId("docker:vuln:api200000000")).dismiss, false)
})

test("an image's CVEs open NVD, never the Arch tracker, and list the package, fix and severity", () => {
  const links = M.cveLinks(sample("docker-image-vulns"), t)
  assert.deepEqual(links.map((l) => l.id), ["CVE-2026-1111", "CVE-2026-2222"])
  for (const link of links) {
    // The id opens NVD and the board shows no Arch link, as for a developer tool's or the kernel's CVE.
    assert.equal(link.primary, link.nvd)
    assert.equal(link.showArch, false)
    assert.match(link.nvd, /^https:\/\/nvd\.nist\.gov\//)
  }
  assert.equal(links[0].advisory, "openssl 3.5.1-1")
  assert.equal(links[0].fixed, "3.5.1-2")
  assert.equal(links[0].status, "Critical")
  assert.equal(M.cveLinks(byId("docker:vuln:api200000000"), t)[0].kev, true)
  // A host package keeps both trackers.
  const host = M.cveLinks({ kind: "cve-package", cves: ["CVE-2026-1111"] }, t)[0]
  assert.deepEqual([host.primary, host.showArch], [host.arch, true])
  assert.notEqual(host.arch, host.nvd)
})

test("each row shows its level's shape in every palette", () => {
  for (const f of DEEP_SAMPLES) {
    const status = M.rowStatus(f)
    assert.ok(M.STATUS[status].glyph, f.id)
    for (const palette of ["colorblind", "contrast"]) {
      for (const light of [true, false]) assert.ok(M.statusPalette(palette, light)[status], palette + " " + status)
    }
  }
  const preview = M.barPreview(DEEP_SAMPLES)
  assert.ok(preview.highlights.some((f) => f.id === "docker:vuln:api200000000"), "known-exploited reaches the bar")
  assert.ok(!preview.highlights.some((f) => f.level === "quiet"))
})

test("the switch is off by default and its hint says what it costs", () => {
  const row = M.switchRows({}, t).find((r) => r.key === "docker_deep")
  assert.deepEqual([row.on, row.defaultOn, row.label], [false, false, "Deep Docker security scan"])
  assert.match(row.hint, /50 to 80 MB/)
  assert.match(row.hint, /spinning hard drive/)
  assert.match(row.hint, /at most once a day/)
  assert.match(row.hint, /never downloads, starts, stops or changes an image or a container/)
  assert.equal(M.switchRows({ docker_deep: true }, t).find((r) => r.key === "docker_deep").on, true)
})

test("the Checks card says off, scanning, or what was found, each line with a shape and words", () => {
  const card = (config, view, busy) => M.deepScanView({ config, dockerDeep: view }, busy, t)
  const off = card({}, DEEP_VIEW, false)
  assert.deepEqual(off.lines.map((l) => l.status), ["quiet"])
  assert.match(off.lines[0].text, /^Off\./)
  assert.equal(off.lastRead, 0)
  assert.deepEqual(card({ docker_deep: true }, DEEP_VIEW, true).lines, [{ status: "scanning", text: en["deep.card.scanning"] }])
  const on = M.deepScanView({ config: { docker_deep: true }, dockerDeep: DEEP_VIEW, findings: DEEP_SAMPLES }, false, t)
  assert.deepEqual(on.lines.map((l) => l.status), ["warning", "urgent", "warning", "quiet", "warning", "unknown", "unknown"])
  assert.equal(on.lines[0].text, "Running containers with settings that give them power over your computer: 2 of 3.")
  assert.match(on.lines[1].text, /^Urgent: .*attackers use right now: 1\.$/)
  assert.equal(on.lastRead, DEEP_VIEW.lastRead)
  assert.match(on.covers, /does not cover what programs inside a running container are doing right now/)
  assert.match(on.covers, /software outside Docker/)
  for (const line of on.lines) assert.ok(M.statusGlyph(line.status), line.status)
  const clean = card({ docker_deep: true }, { ...DEEP_VIEW, risky: 0, withVulns: 0, withSecrets: 0, pending: 0, failed: 0 }, false)
  assert.match(clean.lines[1].text, /^No known serious security holes/)
  assert.deepEqual(clean.lines.map((l) => l.status), ["ok", "ok"])
  const missing = card({ docker_deep: true }, { ...DEEP_VIEW, trivy: "missing" }, false)
  assert.match(missing.lines[1].text, /Trivy is not installed/)
  assert.match(card({ docker_deep: true }, { ...DEEP_VIEW, db: "stale" }, false).lines.map((l) => l.text).join(" "), /Using older vulnerability data/)
  const noJava = card({ docker_deep: true }, { ...DEEP_VIEW, java: false }, false).lines.find((l) => /Java/.test(l.text))
  assert.deepEqual([noJava.status, /\.jar files\) were skipped/.test(noJava.text)], ["quiet", true])
  assert.ok(!on.lines.some((l) => /Java/.test(l.text)), "with Java data there is no Java line")
  assert.match(card({ docker_deep: true, docker: false }, DEEP_VIEW, false).lines[0].text, /Turn on Docker containers and images/)
  assert.match(card({ docker_deep: true }, { state: "no-docker" }, false).lines[0].text, /Docker is not installed/)
  assert.match(card({ docker_deep: true }, undefined, false).lines[0].text, /Not scanned yet/)
})

test("the card's security-hole lines take the level, shape and count of the image cards themselves", () => {
  const vulns = DEEP_SAMPLES.filter((f) => f.kind === "docker-image-vulns")
  const doc = (findings) => ({ config: { docker_deep: true }, dockerDeep: DEEP_VIEW, findings })
  const lines = M.deepScanView(doc(vulns), false, t).lines.filter((l) => /^(Urgent|Warning|For your awareness): images/.test(l.text))
  const count = (level) => vulns.filter((f) => f.level === level).length
  assert.deepEqual(lines.map((l) => [l.status, l.text.endsWith(": " + count(l.status) + ".")]),
    [["urgent", true], ["warning", true], ["quiet", true]])
  assert.equal(M.statusGlyph(lines[0].status), "\u25B2", "Urgent is drawn as \u25B2, never as a warning")
  // A dismissed card is hidden on purpose, so it is not counted.
  const hidden = vulns.map((f) => (f.level === "urgent" ? { ...f, dismissed: true } : f))
  assert.ok(!M.deepScanView(doc(hidden), false, t).lines.some((l) => l.status === "urgent"))
  // Quiet holes alone never borrow the warning shape.
  const quiet = M.deepScanView(doc(vulns.filter((f) => f.level === "quiet")), false, t).lines.filter((l) => /^For your awareness: images/.test(l.text))
  assert.deepEqual(quiet.map((l) => l.status), ["quiet"])
})

test("the card never shows all clear for running containers it could not all read", () => {
  const card = (view) => M.deepScanView({ config: { docker_deep: true }, dockerDeep: { ...DEEP_VIEW, risky: 0, ...view } }, false, t).lines
  assert.equal(card({})[0].status, "ok", "every container read and none risky: all clear")
  const skipped = card({ hostComplete: false, hostUnchecked: 2 })
  assert.ok(!skipped.some((l) => l.status === "ok" && /risky settings/.test(l.text)), "no all clear")
  assert.deepEqual(skipped[0], { status: "unknown", text: "Running containers whose settings could not be read, so this is not an all clear: 2." })
  const capped = card({ hostComplete: false, hostUnchecked: 0 })
  assert.equal(capped[0].status, "unknown")
  assert.match(capped[0].text, /not an all clear/)
  // A risky one found is still shown, with the not-checked line after it.
  const both = card({ risky: 1, hostComplete: false, hostUnchecked: 1 })
  assert.deepEqual(both.slice(0, 2).map((l) => l.status), ["warning", "unknown"])
  // An older document without the field is not an all clear either.
  const old = { ...DEEP_VIEW, risky: 0 }
  delete old.hostComplete
  assert.equal(M.deepScanView({ config: { docker_deep: true }, dockerDeep: old }, false, t).lines[0].status, "unknown")
})

test("a known-exploited hole in an image no container runs says Warning, never most urgent", () => {
  const idle = byId("docker:vuln:idle10000000")
  const why = M.describe(idle, t).why
  assert.match(why, /so it is a Warning; it becomes Urgent if you start a container from it/)
  assert.doesNotMatch(why, /most urgent/)
  assert.match(M.describe(byId("docker:vuln:api200000000"), t).why, /most urgent kind/)
})

test("a deep scan gap is never all clear on the bar: it shows ? and names what was not checked", () => {
  const summary = { urgent: 0, warning: 0, quiet: 1, barVisible: false }
  const gaps = ["tool-trivy-missing", "tool-trivy-db-failed", "tool-docker-scan-failed", "tool-docker-scan-pending",
    "tool-docker-host-failed", "tool-docker-host-partial", "tool-docker-scan-over", "tool-docker-kev-unavailable",
    "tool-docker-deep-blocked", "tool-docker-images-unread"]
  for (const kind of gaps) {
    const f = sample(kind)
    assert.equal(M.barState(summary, [f]), "unknown", kind)
    const line = M.barHeadline(summary, [f], t)
    assert.match(line, /^Not checked: .+\. This is not an all-clear\.$/, kind)
    assert.doesNotMatch(line, /deep\.coverage/, kind + " has its words")
  }
  assert.match(M.barHeadline(summary, [sample("tool-docker-host-partial")], t), /some running containers' settings \(could not be read\)/)
  // Older vulnerability data still covers the check, like a stale KEV copy.
  assert.equal(M.barState(summary, [sample("tool-trivy-db-stale")]), "clear")
  assert.equal(M.describe(sample("tool-docker-host-partial"), t).title, "Some running containers' settings were not checked: 2")
  assert.equal(M.describe(sample("tool-docker-scan-over"), t).title, "Images not checked, because OmaKeel reads at most 40: 5")
})

test("the card says when Docker refused the deep scan or did not describe some images", () => {
  const card = (view) => M.deepScanView({ config: { docker_deep: true }, dockerDeep: view }, false, t).lines
  assert.deepEqual(card({ state: "blocked" }).map((l) => l.status), ["unknown"])
  assert.match(card({ state: "blocked" })[0].text, /not an all clear/)
  const unread = card({ ...DEEP_VIEW, imagesUnread: 2 }).find((l) => /did not describe/.test(l.text))
  assert.deepEqual([unread.status, /: 2\.$/.test(unread.text)], ["unknown", true])
})

test("an image's CVE rows never use Arch's wording", () => {
  for (const link of M.cveLinks(sample("docker-image-vulns"), t)) {
    assert.doesNotMatch(link.description, /Arch/)
    assert.match(link.description, /inside this image\. Open NVD/)
  }
  assert.match(M.cveLinks({ kind: "cve-package", cves: ["CVE-2026-1111"] }, t)[0].description, /Arch/)
})

test("a corrupt summary never prints NaN, a negative or a raw value", () => {
  const view = { state: "ok", risky: -3, containers: "lots", withVulns: NaN, read: 1.5, images: {}, lastRead: -1, trivy: "ok" }
  const card = M.deepScanView({ config: { docker_deep: true }, dockerDeep: view }, false, t)
  for (const line of card.lines) assert.doesNotMatch(line.text, /NaN|-\d|lots|undefined|object/, line.text)
  assert.equal(card.lastRead, 0)
  assert.doesNotThrow(() => M.deepScanView(null, false, t))
  assert.doesNotThrow(() => M.deepScanView({ config: { docker_deep: true }, dockerDeep: [1] }, false, t))
})
