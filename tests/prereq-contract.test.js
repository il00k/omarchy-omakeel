// The prerequisite rows cross from Python (lib/omakeel/prereq.py) to the board
// (Model.js prereqRows). This runs the real Python chooser and feeds its output
// to the real board code, so a key renamed on either side fails here.
const test = require("node:test")
const assert = require("node:assert/strict")
const { execFileSync } = require("node:child_process")
const fs = require("fs")
const path = require("path")
const { loadModel } = require("./load-model")

const root = path.join(__dirname, "..")
const M = loadModel()
const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
const t = (key) => (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key)

function pythonRows(config, present) {
  const script = [
    "import json, sys",
    "from omakeel import prereq",
    "config, present = json.loads(sys.argv[1]), json.loads(sys.argv[2])",
    "tools = {tool: present.get(tool, False) for tool, _, _, _ in prereq.TOOLS}",
    "print(json.dumps({'tools': [row[0] for row in prereq.TOOLS], 'rows': prereq.chooser(config, tools)}))",
  ].join("\n")
  const out = execFileSync("python3", ["-c", script, JSON.stringify(config), JSON.stringify(present)], {
    env: Object.assign({}, process.env, { PYTHONPATH: path.join(root, "lib") }),
    encoding: "utf8",
  })
  return JSON.parse(out)
}

const ALL_ON = { host_cves: true, kernel: true, exposure: true, agents: true, osv: true, circl: true, kev_notify: true, firmware: true, stale_apps: true, docker_deep: true }

test("every tool the Python chooser lists as missing shows on the Checks tab", () => {
  const { tools, rows } = pythonRows(ALL_ON, {})
  const shown = M.prereqRows({ config: ALL_ON, prereqs: rows }, t)
  assert.deepEqual(shown.map((r) => r.tool).sort(), tools.slice().sort())
  for (const row of shown) {
    assert.notEqual(row.featureLabel, "", row.tool + " has a feature label")
    assert.match(row.command, /^sudo pacman -Syu --needed \S+$/)
  }
})

test("one notification tool present keeps the other off the Checks tab, and labels come from the scanner", () => {
  const config = Object.assign({}, ALL_ON)
  const { rows } = pythonRows(config, { "omarchy-notification-send": true })
  const shown = M.prereqRows({ config, prereqs: rows }, t)
  const tools = shown.map((r) => r.tool)
  assert.ok(!tools.includes("notify-send"), "omarchy-notification-send already sends alerts")
  assert.ok(!tools.includes("omarchy-notification-send"))
  const byTool = Object.fromEntries(shown.map((r) => [r.tool, r]))
  assert.equal(byTool.checkupdates.featureLabel, "verified fixes")
  assert.equal(byTool.docker.featureLabel, "Docker publishing")
})

test("a row without a scanner label falls back to the switch label", () => {
  const shown = M.prereqRows({ config: ALL_ON, prereqs: [{ tool: "fwupdmgr", feature: "firmware", present: false }] }, t)
  assert.equal(shown[0].featureLabel, en["board.check.firmware"])
})

test("a tool that is present, or whose switch is off, stays off the Checks tab", () => {
  const config = Object.assign({}, ALL_ON, { exposure: false })
  const { rows } = pythonRows(config, { "arch-audit": true })
  const shown = M.prereqRows({ config, prereqs: rows }, t).map((r) => r.tool)
  assert.ok(!shown.includes("arch-audit"), "present tool is hidden")
  assert.ok(!shown.includes("ss") && !shown.includes("docker"), "exposure tools hidden when exposure is off")
  assert.ok(shown.includes("checkupdates"))
})
