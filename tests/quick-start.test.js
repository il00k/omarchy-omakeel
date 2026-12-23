// The board's in-app Quick Start: its content, its keys, and its one link,
// the fixed Help page. The live test in live-board.test.js clicks it open.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")

const M = loadModel()
const read = (file) => fs.readFileSync(path.join(root, file), "utf8")
const strings = JSON.parse(read("i18n/en.json"))
const keys = M.QUICK_START.flatMap((card) => [card.heading, ...card.lines])
const shown = keys.map((key) => strings[key])
const text = shown.join("\n")

// The Quick Start pane in Panel.qml: the item that holds id: quickStartPane,
// from its opening line to the brace that closes it.
function paneSource() {
  const lines = read("Panel.qml").split("\n")
  const at = lines.findIndex((line) => line.trim() === "id: quickStartPane")
  assert.ok(at > 0, "the Quick Start pane is in Panel.qml")
  const open = lines[at - 1]
  assert.match(open, /\{$/)
  const indent = open.match(/^ */)[0]
  const end = lines.findIndex((line, i) => i > at && line === indent + "}")
  assert.ok(end > at, "the pane's block closes")
  return lines.slice(at - 1, end + 1).join("\n")
}

// ---- the Help link

test("the Help link is the fixed HTTPS wiki page, with no query or fragment", () => {
  assert.equal(M.HELP_URL, "https://github.com/il00k/omarchy-omakeel/wiki/Help")
  const url = new URL(M.HELP_URL)
  assert.equal(url.protocol, "https:")
  assert.equal(url.host, "github.com")
  assert.equal(url.search + url.hash + url.username + url.password + url.port, "")
})

test("the Help button opens only Model.HELP_URL, through Qt, with no shell", () => {
  const panel = read("Panel.qml")
  assert.match(panel, /function openHelp\(\) \{\s+Qt\.openUrlExternally\(Model\.HELP_URL\)\s+\}/)
  assert.match(paneSource(), /onClicked: root\.openHelp\(\)/)
  // HELP_URL is passed as it is: never joined to other text or given to a process.
  for (const file of fs.readdirSync(root).filter((name) => name.endsWith(".qml"))) {
    const source = read(file)
    const code = source.split("\n").filter((line) => !line.trim().startsWith("//")).join("\n")
    for (const use of code.match(/[^\n]*HELP_URL[^\n]*/g) || [])
      assert.equal(use.trim(), "Qt.openUrlExternally(Model.HELP_URL)", file)
    assert.doesNotMatch(source, /wiki\/Help|github\.com\/il00k/, file + " has the address outside Model.js")
  }
})

test("every page the board opens is checked or fixed: no other URL reaches Qt.openUrlExternally", () => {
  const opened = read("Panel.qml").match(/Qt\.openUrlExternally\(([^)]*)\)/g)
  assert.deepEqual(opened.sort(), [
    "Qt.openUrlExternally(Model.HELP_URL)",
    "Qt.openUrlExternally(safe)",
    "Qt.openUrlExternally(target.url)",
  ])
})

// ---- content

test("every Quick Start line has an English string, once each", () => {
  assert.equal(new Set(keys).size, keys.length, "a key is used twice")
  for (const key of keys) assert.equal(typeof strings[key], "string", key)
  for (const value of shown) assert.ok(value.trim().length > 0)
})

test("every Quick Start key Panel.qml asks for is in en.json", () => {
  const asked = read("Panel.qml").match(/strings\.t\("((?:board\.)?quickstart[^"]*)"\)/g)
  assert.ok(asked.length >= 6)
  for (const call of asked) {
    const key = call.slice('strings.t("'.length, -2)
    assert.equal(typeof strings[key], "string", key)
  }
})

test("the Quick Start covers the levels, the board, the checks and the read-only promise", () => {
  const needed = {
    levels: ["Urgent", "Warning", "Quiet", "Always show icon in bar", "A ? on the bar icon", "could not run", "failed", "first scan is running"],
    board: ["grip", "Expand", "F11", "board_width", "board_height", "board_expanded", "Esc"],
    checks: ["Host CVEs", "KEV", "Kernel", "reboot", "Ports", "firewall", "MCP", "Opt-in"],
    readOnly: ["only reads", "never edits", "never starts an MCP server", "npx", "uvx", "clipboard", "only after you confirm"],
  }
  for (const [topic, words] of Object.entries(needed))
    for (const word of words) assert.ok(text.includes(word), `${topic}: "${word}" is missing`)
})

test("the intro points to the Help section on what to do with a finding, by its real heading", () => {
  const intro = strings["quickstart.intro"]
  for (const word of ["fix", "snooze", "pin", "Open full Help"]) assert.ok(intro.includes(word), `"${word}" is missing`)
  assert.ok(intro.length <= 160, `the intro is ${intro.length} characters`)
  const headings = read("docs/help.md").split("\n").filter((line) => line.startsWith("## ")).map((line) => line.slice(3))
  const named = headings.filter((heading) => intro.includes(heading))
  assert.deepEqual(named, ["What to do with each finding"])
})

test("the Quick Start stays a 30-second read, not a copy of Help", () => {
  assert.equal(M.QUICK_START.length, 4)
  const lines = M.QUICK_START.flatMap((card) => card.lines)
  assert.ok(lines.length <= 20, `${lines.length} lines`)
  for (const key of lines) assert.ok(strings[key].length <= 160, `${key} is ${strings[key].length} characters`)
  const words = lines.reduce((sum, key) => sum + strings[key].split(/\s+/).length, 0)
  // 300 words until the Docker check added its line, 330 until the kernel line named developer tools; still well under a minute.
  assert.ok(words <= 345, `${words} words`)
})

test("the Quick Start names the Docker check, when it warns, and the opt-in Docker Hub check", () => {
  const text = M.QUICK_START.flatMap((card) => card.lines).map((key) => strings[key]).join("\n")
  assert.match(text, /Docker containers and images/)
  assert.match(text, /warning after a year/)
  assert.match(text, /Newer Docker images online/)
  assert.match(text, /changes Docker/)
})

// ---- keys and state

test("list keys stay off while the Quick Start is open, and come back when it closes", () => {
  for (const key of ["j", "k", "up", "down"]) {
    assert.equal(M.listStep("findings", key, false, true), 0, key)
    assert.equal(M.listStep("findings", key, true, true), 0, key)
  }
  assert.equal(M.listStep("findings", "j", false, false), 1)
  assert.equal(M.listStep("findings", "k", false, false), -1)
  assert.equal(M.listStep("findings", "down", false), 1, "an old caller with no Quick Start flag still moves")
})

test("keys scroll a pane a line or a page, and never past either end", () => {
  const line = 54
  const page = 400
  const content = 1000
  const end = content - page
  assert.equal(M.scrollTo(0, "down", page, content, line), line)
  assert.equal(M.scrollTo(0, "j", page, content, line), line)
  assert.equal(M.scrollTo(100, "up", page, content, line), 100 - line)
  assert.equal(M.scrollTo(100, "k", page, content, line), 100 - line)
  assert.equal(M.scrollTo(0, "pagedown", page, content, line), page)
  assert.equal(M.scrollTo(500, "pageup", page, content, line), 100)
  assert.equal(M.scrollTo(end - 10, "pagedown", page, content, line), end, "stops at the end")
  assert.equal(M.scrollTo(end, "j", page, content, line), end)
  assert.equal(M.scrollTo(10, "pageup", page, content, line), 0, "stops at the top")
  assert.equal(M.scrollTo(0, "k", page, content, line), 0)
  assert.equal(M.scrollTo(0, "pagedown", page, 300, line), 0, "content that fits never scrolls")
  assert.equal(M.scrollTo(0, "shiftdown", page, content, line), line, "Shift+Down is a line too")
  assert.equal(M.scrollTo(100, "shiftup", page, content, line), 100 - line)
  assert.equal(M.scrollTo(120, "", page, content, line), 120, "other keys leave it")
})

test("Escape closes the Quick Start before the board, and every open starts with it closed", () => {
  const panel = read("Panel.qml")
  assert.match(panel, /event\.key === Qt\.Key_Escape\) \{[^}]*if \(root\.quickStart\) root\.toggleQuickStart\(\)\s+else root\.close\(\)/)
  assert.match(panel, /function open\(payloadJson\) \{[^}]*root\.quickStart = false/)
  assert.match(panel, /id: quickStartButton[^}]*selected: root\.quickStart[^}]*onClicked: root\.toggleQuickStart\(\)/)
})

test("the toggle sits in the header beside Expand and Close", () => {
  const header = read("Panel.qml").match(/id: headerButtons[\s\S]*?id: closeButton/)
  assert.ok(header, "the header buttons are in Panel.qml")
  assert.ok(header[0].indexOf("id: quickStartButton") < header[0].indexOf("id: expandButton"))
})

// ---- no regressions

test("the Quick Start never changes the board size or saves anything", () => {
  const pane = paneSource()
  const toggle = read("Panel.qml").match(/function toggleQuickStart\(\) \{[^}]*\}/)[0]
  for (const source of [pane, toggle]) {
    assert.doesNotMatch(source, /sizeEvent|boardSize|toggleExpanded|runScanner|execDetached|Process/)
  }
})

test("the pane draws only on surfaces tests/contrast.js measures", () => {
  // The popup background, Card, Label, Caption and Button, and the board's
  // scroll bar, whose colors board-nav.test.js pins. Any other color would go unchecked.
  const colors = paneSource().match(/\bcolor: [^\n]*/g) || []
  assert.deepEqual(colors, ["color: root.background"])
  assert.match(paneSource(), /Controls\.ScrollBar\.vertical: PaneBar \{ id: quickStartBar; pane: quickStartFlick \}/)
  assert.doesNotMatch(paneSource(), /Commons\.Color|#[0-9a-fA-F]{6}|Qt\.rgba/)
  assert.match(read("tests/contrast.js"), /"popup background"[\s\S]*"card \(fg 0\.04\)"/)
})

test("the Quick Start leaves the version at 1.4.2", () => {
  assert.equal(JSON.parse(read("manifest.json")).version, "1.4.2")
})
