// Board view models for the v1.4 kinds: AI agent audit, opt-in intel, the
// copy fix prompt, Send to agent, the shared MCP view, prerequisites, and the
// Checks switches. Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")
const { DOCKER_SAMPLES } = require("./docker-samples")
const { DEEP_SAMPLES } = require("./docker-deep-samples")

const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)
// A catalog with no scanner keys, as on a build that predates them.
const bare = (key) => key

const AGENT_KIND = "agent-plaintext-secret"

function scanned(overrides) {
  return Object.assign({
    id: "agent-1", category: "ai-agents", kind: AGENT_KIND, level: "warning", reach: "none",
    params: { path: "/home/alice/.claude/settings.json", line: 12, agent: "claude", rule: "plaintext-secret", owasp: ["MCP01"], docs: ["https://owasp.org/www-project-mcp-top-10/"] },
    owasp: ["MCP01"], docs: ["https://owasp.org/www-project-mcp-top-10/"], fix: "Move the key to an environment variable.",
    evidence: { paths: ["/home/alice/.claude/settings.json"], openPath: "/home/alice/.claude/settings.json", openKind: "file", proof: "\"apiKey\": \"[redacted]\"" },
    severity: null, installed: null, fixed: null, cves: [], kev: [], loaded: false, fixable: false,
    blocked: false, new: false, snoozed: false, snoozeUntil: null, fingerprint: "abc", fixCheck: null,
  }, overrides)
}

function intel(kind, params, overrides) {
  return Object.assign({
    id: kind + "-1", category: "intel", kind, level: "urgent", reach: "none", params: params || {},
    fix: null, evidence: { paths: [], openPath: "", openKind: "", proof: "" }, snoozed: false,
  }, overrides || {})
}

// ---- kinds and parsing

test("every agent and intel kind is a known kind, so parseDocument keeps it", () => {
  for (const kind of M.AGENT_KINDS.concat(M.INTEL_KINDS)) assert.ok(M.KINDS.indexOf(kind) >= 0, kind)
  assert.equal(M.AGENT_KINDS.length, 10)
  assert.equal(M.INTEL_KINDS.length, 9)
  const doc = {
    schema: M.SCHEMA, scannedAt: 1, summary: { urgent: 0, warning: 0, quiet: 0, snoozed: 0 },
    findings: [scanned({ id: "a" }), intel("osv-malicious", {}, { id: "b", level: "urgent" }), { id: "c", level: "urgent", kind: "made-up" }],
  }
  const parsed = M.parseDocument(JSON.stringify(doc))
  assert.deepEqual(parsed.findings.map((f) => f.id), ["a", "b"])
})

test("kindKeyBase maps agent kinds to agent.<short> and intel kinds to intel.<kind>", () => {
  assert.equal(M.kindKeyBase("agent-plaintext-secret"), "agent.plaintext-secret")
  assert.equal(M.kindKeyBase("osv-malicious"), "intel.osv-malicious")
  assert.equal(M.kindKeyBase("cve-package"), "")
  assert.equal(M.kindKeyBase("agent-unknown"), "")
  assert.equal(M.kindKeyBase(undefined), "")
})

// ---- describe: plain-English text with a fallback

test("describe reads the agent title and why from the catalog", () => {
  const catalog = (key) => (key === "agent.plaintext-secret.title" ? "Plaintext key" : key === "agent.plaintext-secret.why" ? "A key sits in plain text." : key)
  const out = M.describe(scanned({}), catalog)
  assert.equal(out.title, "Plaintext key")
  assert.equal(out.why, "A key sits in plain text.")
})

test("describe falls back to the kind name and a generic note when the catalog has no key", () => {
  const out = M.describe(scanned({}), bare)
  assert.equal(out.title, AGENT_KIND)
  assert.equal(out.why, "board.why.fallback")
  const withheld = (key) => (key === "agent.plaintext-secret.why" ? key : t(key))
  const real = M.describe(scanned({}), withheld)
  assert.equal(real.why, en["board.why.fallback"], "a known kind with its why key missing gets the shipped fallback")
  assert.notEqual(M.describe(scanned({}), t).why, "", "the shipped catalog has the why key")
})

test("an OSV advisory says no fix is listed only when OSV lists none, and says unknown when the detail was not read", () => {
  const params = { package: "openssl", version: "3.2.1" }
  const unfixed = M.describe(intel("osv-advisory", params, { fixed: "" }), t)
  assert.equal(unfixed.why, en["intel.osv-advisory.unfixed.why"].replace("%1", "openssl").replace("%2", "3.2.1"))
  const unknown = M.describe(intel("osv-advisory", params, { fixed: null }), t)
  assert.equal(unknown.why, en["intel.osv-advisory.unknown.why"].replace("%1", "openssl").replace("%2", "3.2.1"))
  const fixed = M.describe(intel("osv-advisory", params, { fixed: "3.2.2" }), t)
  assert.match(fixed.why, /3\.2\.2/)
})

test("describe reads intel text by its full kind and never crashes on an unknown kind", () => {
  const catalog = (key) => (key === "intel.osv-malicious.title" ? "Malicious package" : key)
  assert.equal(M.describe(intel("osv-malicious", {}), catalog).title, "Malicious package")
  assert.equal(M.describe(intel("stale-app", {}), bare).title, "stale-app")
  assert.doesNotThrow(() => M.describe(scanned({ kind: "agent-nonsense" }), bare))
})

test("kindText is empty for a key the catalog lacks, and for a non-scanner kind", () => {
  const unknown = scanned({ kind: "agent-not-in-catalog" })
  assert.equal(M.kindText(unknown, "title", bare), "")
  assert.equal(M.kindText(unknown, "title", t), "")
  assert.equal(M.kindText(unknown, "why", (k) => k), "")
  assert.equal(M.kindText({ kind: "cve-package" }, "title", (k) => k + "!"), "")
})

// ---- rows and detail

test("rowContext names the agent, the file and its line for an agent finding", () => {
  assert.equal(M.rowContext(scanned({}), t), "claude · settings.json:12")
  assert.equal(M.rowContext(scanned({ params: { path: "/x/y.json", agent: "codex" } }), t), "codex · y.json")
  assert.equal(M.rowContext(scanned({ params: { path: "/x/y.json", line: 0 } }), t), "y.json")
})

test("rowContext names the package and version for an intel finding", () => {
  assert.equal(M.rowContext(intel("osv-advisory", { package: "openssl", version: "3.2.1" }), t), "openssl 3.2.1")
  assert.equal(M.rowContext(intel("firmware-update", { device: "SSD", version: "" }), t), "SSD")
})

test("an exposure port flagged as an AI or MCP tool says so in its row and detail", () => {
  const port = { id: "e", kind: "exposure-listener", level: "warning", params: { proto: "tcp", port: 8080, addresses: ["0.0.0.0"], processes: ["mcp-server"], mcp: true }, reach: "none", blocked: false }
  assert.ok(M.rowContext(port, t).indexOf(en["board.row.mcp"]) >= 0)
  assert.ok(M.reachDetail(port, t).indexOf(en["board.detail.mcp"]) >= 0)
  const plain = Object.assign({}, port, { params: Object.assign({}, port.params, { mcp: false }) })
  assert.equal(M.rowContext(plain, t).indexOf(en["board.row.mcp"]), -1)
  assert.equal(M.reachDetail(plain, t).indexOf(en["board.detail.mcp"]), -1)
})

test("search finds an agent finding by its agent name and rule", () => {
  assert.equal(M.matchesQuery(scanned({}), "claude"), true)
  assert.equal(M.matchesQuery(scanned({}), "plaintext-secret"), true)
  assert.equal(M.matchesQuery(scanned({}), "nothing-like-this"), false)
})

// ---- safeUrl for doc links

test("safeUrl allows the OWASP and MCP reference hosts and still refuses everything else", () => {
  assert.equal(M.safeUrl("https://owasp.org/www-project-mcp-top-10/"), "https://owasp.org/www-project-mcp-top-10/")
  assert.equal(M.safeUrl("https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/"), "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/")
  assert.equal(M.safeUrl("https://modelcontextprotocol.io/specification/"), "https://modelcontextprotocol.io/specification/")
  assert.equal(M.safeUrl("https://owasp.org.evil/x/"), "")
  assert.equal(M.safeUrl("https://evil.example/owasp.org/"), "")
  assert.equal(M.safeUrl("http://owasp.org/x/"), "")
  assert.equal(M.safeUrl("https://owasp.org/x/?q=1"), "")
  assert.equal(M.safeUrl("https://owasp.org/x/#frag"), "")
  assert.equal(M.safeUrl("https://owasp.org/../etc/"), "")
  assert.equal(M.safeUrl("https://owasp.org/x%2Fy"), "")
  assert.equal(M.safeUrl("https://owasp.org/" + "a".repeat(200)), "")
  assert.equal(M.safeUrl("javascript:https://owasp.org/x/"), "")
  assert.equal(M.isDocUrl(null), false)
})

test("the tracker links keep their 80-character limit after the doc allowance", () => {
  const long = "https://security.archlinux.org/CVE-2026-1234" + "x".repeat(60)
  assert.equal(M.safeUrl(long), "")
})

// ---- OWASP tags, doc links, chips

test("owaspTags keeps only well-formed tags, without duplicates, at most twelve", () => {
  const f = scanned({ owasp: ["MCP01", "MCP01", "bad tag", "mcp01", "AST07", "<img>", 7], params: { owasp: ["MCP04"] } })
  assert.deepEqual(M.owaspTags(f), ["MCP01", "AST07", "MCP04"])
  const many = []
  for (let i = 0; i < 30; i++) many.push("MCP" + String(10 + i))
  assert.equal(M.owaspTags({ owasp: many }).length, 12)
  assert.deepEqual(M.owaspTags({}), [])
})

test("docLinks passes only safe reference URLs and removes duplicates", () => {
  const f = scanned({ docs: ["https://owasp.org/a/", "https://owasp.org/a/", "https://evil.example/x"], params: { docs: ["https://modelcontextprotocol.io/s/"] } })
  assert.deepEqual(M.docLinks(f), ["https://owasp.org/a/", "https://modelcontextprotocol.io/s/"])
})

test("owaspChips links each tag to a reference page, preferring the one that names its family", () => {
  const f = scanned({
    owasp: ["MCP01", "AST07"],
    docs: ["https://owasp.org/www-project-agentic-skills-top-10/", "https://modelcontextprotocol.io/mcp-spec/"],
  })
  const chips = M.owaspChips(f)
  assert.deepEqual(chips.map((c) => c.tag), ["MCP01", "AST07"])
  assert.equal(chips[0].url, "https://modelcontextprotocol.io/mcp-spec/")
  assert.equal(chips[1].url, "https://owasp.org/www-project-agentic-skills-top-10/")
})

test("owaspChips leaves the link empty when the finding has no safe page", () => {
  const bareParams = { path: "/x/y" }
  assert.deepEqual(M.owaspChips(scanned({ owasp: ["MCP01"], docs: ["https://evil.example/x"], params: bareParams })), [{ tag: "MCP01", url: "" }])
  assert.deepEqual(M.owaspChips(scanned({ owasp: ["MCP01"], docs: [], params: bareParams })), [{ tag: "MCP01", url: "" }])
})

// ---- fix plan for the new kinds

test("fixPlan gives agent findings the by-hand guidance and keeps the scanner's fix command", () => {
  const plan = M.fixPlan(scanned({}), t)
  assert.equal(plan.guidance, en["board.fix.agent"])
  assert.equal(plan.command, "Move the key to an environment variable.")
  assert.equal(M.fixPlan(scanned({ fix: null }), t).command, "")
})

test("fixPlan reads intel guidance from its fix key and falls back when it is missing", () => {
  const catalog = (key) => (key === "intel.osv-advisory.fix" ? "Update openssl." : key)
  assert.equal(M.fixPlan(intel("osv-advisory", {}), catalog).guidance, "Update openssl.")
  assert.equal(M.fixPlan(intel("osv-advisory", {}), bare).guidance, "fix.none")
  assert.ok(M.fixPlan(intel("tool-osv-unavailable", {}), t).guidance.length > 0)
})

// One finding for each intel catalog prefix: the nine kinds plus the AppImage
// form of stale-app, which has its own keys.
const INTEL_SAMPLES = [
  intel("osv-malicious", { ecosystem: "npm", package: "evil-mcp", version: "1.0.0" }),
  intel("osv-advisory", { ecosystem: "npm", package: "example-tool", version: "0.3.1" }, { fixed: "0.3.2" }),
  intel("firmware-update", { device: "System Firmware", release: "1.2.3" }, { installed: "1.0.0" }),
  intel("stale-app", { name: "old.desktop", program: "oldtool" }),
  intel("stale-app", { name: "Old.AppImage", kind: "appimage", age_days: 400 }),
  intel("tool-osv-unavailable", {}),
  intel("tool-circl-unavailable", {}),
  intel("tool-fwupd-missing", {}, { fix: "sudo pacman -Syu --needed fwupd" }),
  intel("tool-fwupd-failed", { error: "daemon not running" }),
  intel("tool-notify-missing", {}, { fix: "sudo pacman -Syu --needed libnotify" }),
]

test("every intel kind has its own Recommended fix text, filled from the finding", () => {
  const kinds = new Set(INTEL_SAMPLES.map((f) => f.kind))
  assert.deepEqual([...kinds].sort(), [...M.INTEL_KINDS].sort(), "a sample for every intel kind")
  for (const f of INTEL_SAMPLES) {
    const guidance = M.fixPlan(f, t).guidance
    assert.notEqual(guidance, en["fix.none"], f.kind + " falls back to no known fix")
    assert.doesNotMatch(guidance, /%\d/, f.kind + ": " + guidance)
  }
  assert.match(M.fixPlan(INTEL_SAMPLES[0], t).guidance, /evil-mcp 1\.0\.0/)
  assert.match(M.fixPlan(INTEL_SAMPLES[2], t).guidance, /1\.2\.3 for System Firmware/)
  assert.match(M.fixPlan(INTEL_SAMPLES[3], t).guidance, /provides oldtool/)
  assert.match(M.fixPlan(INTEL_SAMPLES[4], t).guidance, /Old\.AppImage/)
})

// ---- the copy fix prompt

const SECRET_PATTERN = /sk-ant-[A-Za-z0-9_-]{6,}|sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|Bearer\s+[A-Za-z0-9._-]{8,}|password\s*[=:]\s*\S+/i

test("the copy fix prompt has the path, line, reason, OWASP tags, fix and the harness, in Markdown", () => {
  const text = M.fixPrompt(scanned({}), "Claude Code", t)
  assert.ok(text.startsWith("# OmaKeel finding: "), text)
  assert.ok(text.indexOf("Harness: Claude Code.") >= 0)
  assert.ok(text.indexOf("/home/alice/.claude/settings.json") >= 0)
  assert.ok(text.indexOf("Line: 12") >= 0)
  assert.ok(text.indexOf("OWASP tags: MCP01") >= 0)
  assert.ok(text.indexOf("## " + en["prompt.why"]) >= 0)
  assert.ok(text.indexOf("Move the key to an environment variable.") >= 0)
  assert.ok(text.indexOf("Ask before you change any file") >= 0)
})

test("the copy fix prompt never carries a secret: the proof and secret-like values stay out", () => {
  const leaky = scanned({
    evidence: {
      paths: ["/home/alice/.claude/settings.json"], openPath: "/home/alice/.claude/settings.json", openKind: "file",
      proof: "\"apiKey\": \"sk-ant-api03-ABCDEFGHIJKLMNOP\"\nAuthorization: Bearer abcdefghijkl12345",
    },
    params: Object.assign({}, scanned({}).params, { value: "ghp_1234567890abcdef", password: "password=hunter22" }),
    fix: "export KEY=redacted",
  })
  const text = M.fixPrompt(leaky, "Codex", t)
  assert.equal(SECRET_PATTERN.test(text), false, text)
  assert.equal(text.indexOf("sk-ant-api03"), -1)
  assert.equal(text.indexOf("hunter22"), -1)
  assert.equal(text.indexOf("[redacted]"), -1, "the proof is not copied at all")
})

test("the copy fix prompt is capped and never includes a control character from the scanner", () => {
  const f = scanned({ fix: "echo one\u0007two", params: { path: "/x/y", line: 3, agent: "codex" } })
  const text = M.fixPrompt(f, "Grok", t)
  assert.ok(text.length <= 4000)
  assert.ok(text.indexOf("echo onetwo") >= 0, "control characters are dropped from the fix")
  assert.equal(text.indexOf("\u0007"), -1)
  const huge = M.fixPrompt(scanned({ fix: "x".repeat(400) }), "T3 Code", t)
  assert.ok(huge.length <= 4000)
})

test("the fence in a copied fix grows past any backtick run inside the command", () => {
  const text = M.fixPrompt(scanned({ fix: "echo ```hi```" }), "Gemini", t)
  assert.ok(text.indexOf("````\necho ```hi```\n````") >= 0, text)
})

test("targetLabel names each target and falls back to T3 Code for an unknown id", () => {
  assert.deepEqual(M.TARGETS.map((x) => x.label), ["T3 Code", "Claude Code", "Codex", "Gemini", "Grok"])
  assert.equal(M.targetLabel("codex"), "Codex")
  assert.equal(M.targetLabel("nope"), "T3 Code")
  assert.equal(M.targetLabel(undefined), "T3 Code")
})

// ---- Send to agent

test("sendPlan says nothing was sent when no default agent is chosen", () => {
  assert.deepEqual(M.sendPlan("", scanned({}), t), { state: "none" })
  assert.deepEqual(M.sendPlan("   \n", scanned({}), t), { state: "none" })
  assert.deepEqual(M.sendPlan(undefined, scanned({}), t), { state: "none" })
})

test("sendPlan builds an argv array for every known agent, with the explain prompt", () => {
  const cases = {
    claude: ["omarchy-launch-tui", "claude", "--permission-mode", "plan", "--"],
    codex: ["omarchy-launch-tui", "codex", "--sandbox", "read-only", "--"],
    grok: ["omarchy-launch-tui", "grok", "--sandbox", "read-only", "--"],
    opencode: ["omarchy-launch-tui", "opencode", "--prompt"],
    agy: ["omarchy-launch-tui", "agy", "--mode", "plan", "--prompt-interactive"],
    pi: ["omarchy-launch-tui", "pi", "--tools", "read,grep,find,ls", "--no-mcp", "--no-extensions", "--"],
    omp: ["omarchy-launch-tui", "omp", "--"],
    local: ["omarchy-agent", "--prompt"],
  }
  for (const [id, head] of Object.entries(cases)) {
    const plan = M.sendPlan(id + "\n", scanned({}), t)
    assert.equal(plan.state, "ok", id)
    assert.equal(plan.agent, id)
    assert.ok(Array.isArray(plan.argv), id)
    assert.deepEqual(plan.argv.slice(0, -1), head, id)
    const prompt = plan.argv[plan.argv.length - 1]
    assert.ok(prompt.indexOf(en["send.ask"]) === 0, id)
    assert.ok(prompt.indexOf("# OmaKeel finding:") >= 0, id)
    for (const flag of ["--yolo", "--auto", "--approve", "bypassPermissions", "--dangerously", "acceptEdits", "--allow-all", "--auto-approve", "danger-full-access", "workspace-write"]) {
      assert.equal(plan.argv.join(" ").indexOf(flag), -1, id + " must not auto-approve: " + flag)
    }
    // --permission-mode is only ever "plan".
    const mode = plan.argv.indexOf("--permission-mode")
    if (mode >= 0) assert.equal(plan.argv[mode + 1], "plan", id)
  }
})

test("sendPlan labels the harness, so the confirmation can name it", () => {
  assert.equal(M.sendPlan("grok", scanned({}), t).label, "Grok")
  assert.equal(M.sendPlan("local", scanned({}), t).label, "Local model")
})

test("the board launches Send to agent only from the confirmation", () => {
  // Only a confirm event on a waiting confirmation reaches "sent".
  const finding = { id: "agent:a", kind: "agent-plaintext-secret", level: "warning", params: {}, evidence: {} }
  const reading = M.sendReduce(M.SEND_IDLE, { type: "start", finding })
  const waiting = M.sendReduce(reading, { type: "agent", serial: reading.serial, exitCode: 0, output: "claude", t })
  assert.equal(waiting.state, "confirm", "reading the agent never launches")
  for (const s of [M.SEND_IDLE, reading]) assert.notEqual(M.sendReduce(s, { type: "confirm" }).state, "sent")
  assert.equal(M.sendReduce(waiting, { type: "confirm" }).state, "sent")
  // And the board calls launchAgent in one place, behind that state.
  const panel = fs.readFileSync(path.join(root, "Panel.qml"), "utf8")
  const confirm = panel.slice(panel.indexOf("function confirmSend"), panel.indexOf("function cancelSend"))
  assert.match(confirm, /root\.sendEvent\(\{ type: "confirm" \}\)\s+if \(root\.sendState === "sent"\) root\.launchAgent\(argv, root\.send\.serial\)/)
  assert.ok(panel.indexOf("onClicked: root.confirmSend()") >= 0)
  assert.ok(panel.indexOf("onClicked: root.cancelSend()") >= 0)
  assert.equal((panel.match(/root\.launchAgent\(/g) || []).length, 1)
})

test("Send to agent copy says the agent keeps its own tool permissions and never claims it asks first", () => {
  assert.ok(en["send.confirm"].indexOf("Launches %1 in an interactive terminal with its own configured tool permissions") === 0)
  assert.ok(en["send.confirm"].indexOf("Use Copy fix prompt if you want to review or paste it yourself.") > 0)
  for (const key of ["send.confirm.launch", "send.cancel", "send.cancelled"]) assert.equal(typeof en[key], "string", key)
  const files = ["Panel.qml", "Model.js", "i18n/en.json", "README.md", "docs/board.md"]
  for (const file of files) {
    const text = fs.readFileSync(path.join(root, file), "utf8")
    assert.equal(/asks before it changes|ask-first|It is ask-first/i.test(text), false, file + " claims ask-before-changing")
  }
})

test("sendPlan never passes the prompt through a shell: it stays one argv element", () => {
  const plan = M.sendPlan("claude", scanned({ fix: "rm -rf $HOME; echo 'x'" }), t)
  assert.equal(plan.argv[0], "omarchy-launch-tui")
  assert.equal(plan.argv.indexOf("sh"), -1)
  assert.equal(plan.argv.indexOf("-c"), -1)
  assert.equal(plan.argv.filter((part) => part.indexOf("$HOME") >= 0).length, 1)
})

test("sendPlan refuses an unknown or malformed agent id and never launches it", () => {
  assert.deepEqual(M.sendPlan("nonesuch", scanned({}), t), { state: "unsupported", agent: "nonesuch" })
  assert.deepEqual(M.sendPlan("dsh", scanned({}), t), { state: "unsupported", agent: "dsh" })
  assert.deepEqual(M.sendPlan("claude; rm -rf ~", scanned({}), t), { state: "unsupported", agent: "" })
  assert.deepEqual(M.sendPlan("../../bin/evil", scanned({}), t), { state: "unsupported", agent: "" })
  assert.deepEqual(M.sendPlan("constructor", scanned({}), t), { state: "unsupported", agent: "constructor" })
  assert.equal(M.sendPlan("claude\nextra", scanned({}), t).state, "unsupported")
  assert.equal(M.sendPlan("A".repeat(40), scanned({}), t).agent, "")
})

test("sendPlan's explain line is the catalog's, so a translation carries it too", () => {
  const plan = M.sendPlan("pi", scanned({}), bare)
  assert.ok(plan.argv[plan.argv.length - 1].indexOf("send.ask") === 0)
})

// ---- MCP posture view

function mcpDoc(servers) {
  return { mcp: { servers } }
}

test("mcpView is null when the document has no MCP block or no servers", () => {
  assert.equal(M.mcpView({}), null)
  assert.equal(M.mcpView({ mcp: {} }), null)
  assert.equal(M.mcpView(mcpDoc([])), null)
  assert.equal(M.mcpView(mcpDoc([null, { name: "" }])), null)
  assert.equal(M.mcpView(null), null)
})

test("mcpView lists each server with its agents, Shared and Drift flags, and linked finding count", () => {
  const view = M.mcpView(mcpDoc([
    { name: "github", command: "npx -y secret-server --token=abc", agents: ["claude", "codex"], shared: true, drift: false, hash: "0123456789ab", findings: ["agent-1", "agent-2"] },
    { name: "fs", agents: ["grok"], shared: "true", drift: true, findings: [] },
  ]))
  assert.equal(view.servers.length, 2)
  assert.deepEqual(view.servers[0], { name: "github", agents: ["claude", "codex"], shared: true, drift: false, findings: 2 })
  assert.equal(view.servers[1].shared, false, "only a JSON true counts as shared")
  assert.equal(view.servers[1].drift, true)
  assert.equal(view.shared, 1)
  assert.equal(view.drift, 1)
})

test("mcpView never carries a server's command or arguments into the view", () => {
  const view = M.mcpView(mcpDoc([{ name: "github", command: "npx -y pkg --token=SUPERSECRET", agents: ["claude"], findings: [] }]))
  assert.equal(JSON.stringify(view).indexOf("SUPERSECRET"), -1)
  assert.equal(JSON.stringify(view).indexOf("npx"), -1)
  assert.deepEqual(Object.keys(view.servers[0]).sort(), ["agents", "drift", "findings", "name", "shared"])
})

test("mcpView clips long names, drops control characters, and caps agents and servers", () => {
  const agents = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]
  const view = M.mcpView(mcpDoc([{ name: "bad\u0000name" + "x".repeat(100), agents, findings: [] }]))
  assert.ok(view.servers[0].name.length <= 80)
  assert.equal(view.servers[0].name.indexOf("\u0000"), -1)
  assert.equal(view.servers[0].agents.length, 8)
  const many = []
  for (let i = 0; i < 100; i++) many.push({ name: "s" + i })
  assert.equal(M.mcpView(mcpDoc(many)).servers.length, 60)
})

// ---- prerequisites and the Checks switches

test("switchOn reads a boolean, the strings on and off, or the default when the scanner did not write it", () => {
  assert.equal(M.switchOn({ osv: true }, "osv"), true)
  assert.equal(M.switchOn({ osv: "on" }, "osv"), true)
  assert.equal(M.switchOn({ osv: "off" }, "osv"), false)
  assert.equal(M.switchOn({}, "osv"), false, "new checks are off by default")
  assert.equal(M.switchOn({}, "agents"), true, "agents is on by default")
  assert.equal(M.switchOn({ kernel: false }, "kernel"), false)
  assert.equal(M.switchOn(null, "host_cves"), true)
})

test("switchRows lists all fourteen switches with labels and hints, and their state", () => {
  const rows = M.switchRows({ osv: true, circl: false }, t)
  assert.deepEqual(rows.map((r) => r.key), ["host_cves", "kernel", "exposure", "agents", "docker", "runtimes", "kernel_cves", "osv", "circl", "kev_notify", "firmware", "stale_apps", "docker_updates", "docker_deep"])
  const byKey = Object.fromEntries(rows.map((r) => [r.key, r]))
  assert.equal(byKey.osv.on, true)
  assert.equal(byKey.circl.on, false)
  assert.equal(byKey.kev_notify.on, false)
  assert.equal(byKey.agents.defaultOn, true)
  assert.equal(byKey.firmware.defaultOn, false)
  for (const row of rows) {
    assert.notEqual(row.label, row.key, "every label has a catalog entry")
    assert.notEqual(row.hint, row.key, "every hint has a catalog entry")
  }
})

test("each switch that is off by default says so in its hint, and says what it contacts", () => {
  const rows = M.switchRows({}, t)
  for (const row of rows.filter((r) => !r.defaultOn)) {
    assert.ok(/off by default/i.test(row.hint), row.key + ": " + row.hint)
  }
  const contacting = ["osv", "circl"]
  for (const key of contacting) {
    const row = rows.find((r) => r.key === key)
    assert.ok(/\.org|\.lu|lvfs|osv\.dev|circl|cve/i.test(row.hint), row.key + ": " + row.hint)
  }
})

// firmware.py runs fwupdmgr get-updates against local metadata only, and
// stale.py reads launchers and AppImages; neither contacts a service.
test("the firmware and stale apps hints describe local checks and what they read", () => {
  const rows = M.switchRows({}, t)
  const byKey = Object.fromEntries(rows.map((r) => [r.key, r]))
  for (const key of ["firmware", "stale_apps", "kev_notify", "agents"]) {
    assert.match(byKey[key].hint, /local only/i, key)
    assert.doesNotMatch(byKey[key].hint, /contacts|fwupd\.org|lvfs|repository data/i, key)
  }
  assert.match(byKey.stale_apps.hint, /launchers/)
  assert.match(byKey.stale_apps.hint, /AppImages/)
  assert.match(byKey.firmware.hint, /never refreshes/i)
})

test("prereqRows shows only tools that are missing for a switch that is on", () => {
  const doc = {
    config: { osv: true, circl: false },
    prereqs: [
      { tool: "fwupdmgr", feature: "firmware", present: false, package: "fwupd", command: "sudo pacman -S fwupd" },
      { tool: "notify-send", feature: "kev_notify", present: false, package: "libnotify", command: "sudo pacman -S libnotify" },
      { tool: "curl", feature: "osv", present: true, package: "curl", command: "" },
      { tool: "jq", feature: "circl", present: false, package: "jq", command: "sudo pacman -S jq" },
    ],
  }
  const rows = M.prereqRows(doc, t)
  assert.deepEqual(rows.map((r) => r.tool), [])
  doc.config.firmware = true
  const after = M.prereqRows(doc, t)
  assert.deepEqual(after.map((r) => r.tool), ["fwupdmgr"])
  assert.equal(after[0].command, "sudo pacman -S fwupd")
  assert.equal(after[0].featureLabel, en["board.check.firmware"])
})

test("prereqRows skips an unknown feature, a command with control characters, and a document without prereqs", () => {
  assert.deepEqual(M.prereqRows({}, t), [])
  assert.deepEqual(M.prereqRows(null, t), [])
  const doc = {
    config: { agents: true },
    prereqs: [
      { tool: "x", feature: "not-a-switch", present: false },
      { tool: "y", feature: "agents", present: false, command: "rm -rf /\u0007" },
      { tool: "", feature: "agents", present: false },
      { tool: "z", feature: "agents", present: false, command: "y".repeat(400) },
    ],
  }
  const rows = M.prereqRows(doc, t)
  assert.deepEqual(rows.map((r) => r.tool), ["y", "z"])
  assert.equal(rows[0].command, "", "a command with a control character is not offered")
  assert.equal(rows[1].command, "", "an over-long command is not offered")
})

test("describe fills the catalog placeholders from the finding, so no title shows a raw %1", () => {
  const credential = M.describe(scanned({ kind: "agent-credential-perms" }), t)
  assert.equal(credential.title, "settings.json can be read by other users")
  const drift = M.describe(scanned({ kind: "agent-mcp-drift", params: { server: "github", path: "/home/alice/.cursor/mcp.json", line: 3 } }), t)
  assert.equal(drift.title, "The MCP server github changed")
  const base = M.describe(scanned({ kind: "agent-base-url", params: { host: "attacker.example.net", path: "/home/alice/.cursor/mcp.json", line: 1 } }), t)
  assert.match(base.title, /attacker\.example\.net/)
  const advisory = M.describe(intel("osv-advisory", { package: "example-npm-tool", version: "0.3.1" }, { fixed: "0.3.2" }), t)
  assert.match(advisory.why, /example-npm-tool/)
  assert.match(advisory.why, /0\.3\.1/)
  assert.match(advisory.why, /0\.3\.2/)
  for (const f of [credential, drift, base, advisory]) assert.doesNotMatch(f.title + " " + f.why, /%\d/)
})

test("a config-drift finding parses and shows its title and why in plain words", () => {
  const finding = scanned({
    id: "agent:config-drift:/home/alice/.claude/settings.json", kind: "agent-config-drift", gained: ["0".repeat(32)],
    params: { path: "/home/alice/.claude/settings.json", line: null, agent: "claude", rule: "config-drift" },
  })
  const doc = { schema: M.SCHEMA, scannedAt: 1, summary: { urgent: 0, warning: 1, quiet: 0, snoozed: 0 }, findings: [finding] }
  assert.deepEqual(M.parseDocument(JSON.stringify(doc)).findings.map((f) => f.id), [finding.id])
  const shown = M.describe(finding, t)
  assert.equal(shown.title, "settings.json gained a riskier setting")
  assert.equal(shown.why, en["agent.config-drift.why"])
  assert.match(shown.why, /pin it if you trust it/)
})

test("describe maps intel tool notices to intel.tool.* and AppImage stale apps to their own keys", () => {
  assert.equal(M.describe(intel("tool-osv-unavailable", {}), t).title, en["intel.tool.osv-unavailable.title"])
  assert.equal(M.describe(intel("tool-fwupd-missing", {}), t).title, en["intel.tool.fwupd-missing.title"])
  const appimage = M.describe(intel("stale-app", { name: "Old", kind: "appimage", age_days: 400 }), t)
  assert.equal(appimage.title, "AppImage Old has not changed in over a year")
  assert.match(appimage.why, /400 days ago/)
})

// ---- the catalog has no dead keys

// A key is live when the board or the bar names it literally, or when it is
// in a family Model.js builds a key for at run time.
test("every catalog key is read by the board, the bar widget, or a key family Model.js builds", () => {
  const sources = ["Model.js", "Panel.qml", "BarWidget.qml"].map((f) => fs.readFileSync(path.join(root, f), "utf8")).join("\n")
  // The intel keys describe and fixPlan ask for, across every intel kind and
  // each OSV advisory fix state.
  const asked = new Set()
  const recording = (key) => { asked.add(key); return t(key) }
  const advisories = [{ fixed: "" }, { fixed: null }].map((o) => Object.assign({}, INTEL_SAMPLES[1], o))
  const { MACHINE_SAMPLES, runtime, kernelFlaw } = require("./machine-samples")
  const machine = MACHINE_SAMPLES.concat([
    runtime("a", { fixed: null }, { reach: "runtime-installed", fix: "mise uninstall node@1.0.0" }),
    kernelFlaw("exposure-active", { fixed: null }),
    runtime("b", { fixed: "20.18.2", newLine: true }, { reach: "runtime-active", fix: "mise use -g node@20.18.2" }),
    runtime("c", { fixed: null }, { reach: "runtime-unsure" }),
    runtime("d", { fixed: "26.15.1" }, { reach: "runtime-unsure" }),
  ])
  for (const f of INTEL_SAMPLES.concat(advisories, DOCKER_SAMPLES, DEEP_SAMPLES, machine)) { M.describe(f, recording); M.fixPlan(f, recording); M.rowContext(f, recording) }
  const families = [
    (key) => /^reach\.[a-z]+$/.test(key) && M.reachText({ reach: key.slice("reach.".length) }, t) === en[key],
    (key) => /^woke\./.test(key) && M.wakeText({ id: "x", reason: key.slice("woke.".length) }, t).includes(en[key]),
    (key) => /^cve\.type\./.test(key) && M.typeText(key.slice("cve.type.".length), t) === en[key],
    (key) => M.AGENT_KINDS.some((kind) => key.startsWith(M.kindKeyBase(kind) + ".")),
    // The machine scan's words for each install manager, tool status and exposure state.
    (key) => /^(row|detail)\.runtime\./.test(key) && M.MANAGERS.concat(["active", "installed"]).includes(key.split(".")[2]),
    (key) => /^machine\.manager\./.test(key) && M.MACHINE_MANAGERS.includes(key.slice("machine.manager.".length)),
    (key) => /^machine\.status\./.test(key) && M.MACHINE_STATUSES.concat(["flagged"]).includes(key.slice("machine.status.".length)),
    (key) => Object.values(M.EXPOSURE).some((spec) => key === spec.label || key === spec.label + ".short"),
    (key) => asked.has(key),
  ]
  const dead = Object.keys(en).filter((key) => !sources.includes('"' + key + '"') && !families.some((live) => live(key)))
  assert.deepEqual(dead, [])
})

test("every key the board, the bar widget and Model.js name literally is in the catalog", () => {
  const missing = []
  for (const file of ["Panel.qml", "BarWidget.qml", "Model.js"]) {
    const source = fs.readFileSync(path.join(root, file), "utf8")
    const pattern = file === "Model.js" ? /\b(?:t|tr)\("([^"]+)"\)/g : /strings\.t\("([^"]+)"\)/g
    for (const match of source.matchAll(pattern)) {
      if (!Object.prototype.hasOwnProperty.call(en, match[1])) missing.push(file + ": " + match[1])
    }
  }
  assert.deepEqual(missing, [])
})
