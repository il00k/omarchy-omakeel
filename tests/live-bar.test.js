// Runs BarWidget.qml offscreen in Quickshell on a stand-in bar, with Omarchy's
// own QML and the real scanner reading a throwaway home. It needs an Omarchy
// machine, so it is skipped where Quickshell or the Omarchy shell is not
// installed. omarchy-bar is a stub that logs its argv; the real one never runs.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const os = require("os")
const path = require("path")
const { spawnSync } = require("child_process")
const { root, loadModel } = require("./load-model")

const SHELL = "/usr/share/omarchy/shell"
const QUICKSHELL = "/usr/bin/quickshell"
const missing = [SHELL, QUICKSHELL].filter((file) => !fs.existsSync(file))
const skip = missing.length > 0 ? "not installed: " + missing.join(", ") : false

function linkAll(from, to, except) {
  fs.mkdirSync(to)
  for (const name of fs.readdirSync(from))
    if (!except.includes(name)) fs.symlinkSync(path.join(from, name), path.join(to, name))
}

// One run of the bar widget in a throwaway home with this document as its last scan.
function playBar(document) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "omakeel-bar-"))
  const at = (...parts) => path.join(dir, ...parts)
  try {
    linkAll(SHELL, at("shell"), ["shell.qml"])
    fs.copyFileSync(path.join(__dirname, "fixtures", "live-bar", "shell.qml"), at("shell", "shell.qml"))
    linkAll(root, at("plugin"), [".git"])
    for (const name of ["bin", "run", "config", "state/omakeel"]) fs.mkdirSync(at(name), { recursive: true, mode: 0o700 })
    fs.writeFileSync(at("state", "omakeel", "latest.json"), JSON.stringify(document))
    // Only the scan itself fails, so nothing on this machine is scanned.
    fs.writeFileSync(at("bin", "python3"),
      '#!/bin/sh\n[ "$2" = scan ] && { echo "the test scan failed" >&2; exit 1; }\nexec /usr/bin/python3 "$@"\n', { mode: 0o755 })
    // Each set takes 1s, so the card's second click comes while the first is still written.
    fs.writeFileSync(at("bin", "omarchy-bar"),
      '#!/bin/sh\nfor a in "$@"; do printf "[%s]" "$a"; done >> "$HOME/omarchy-bar.log"; echo >> "$HOME/omarchy-bar.log"\nsleep 1\nexit 0\n', { mode: 0o755 })
    const run = spawnSync(QUICKSHELL, ["-p", at("shell"), "--no-color"], {
      encoding: "utf8",
      timeout: 30000,
      env: {
        PATH: at("bin") + ":/usr/bin",
        HOME: dir,
        XDG_RUNTIME_DIR: at("run"),
        XDG_CONFIG_HOME: at("config"),
        XDG_STATE_HOME: at("state"),
        XDG_CACHE_HOME: at("cache"),
        OMARCHY_PATH: path.dirname(SHELL),
        OMAKEEL_PLUGIN: at("plugin"),
        PYTHONDONTWRITEBYTECODE: "1",
        QT_QPA_PLATFORM: "offscreen",
        QT_QUICK_BACKEND: "software",
      },
    })
    const output = String(run.stdout) + String(run.stderr)
    if (process.env.OMAKEEL_DEBUG) console.log(output)
    const line = output.match(/RESULT (\{.*\})/)
    assert.ok(line, "the bar widget reported nothing:\n" + output.slice(-3000))
    let log = []
    try { log = fs.readFileSync(at("omarchy-bar.log"), "utf8").split("\n").filter((l) => l !== "") } catch {}
    return { result: JSON.parse(line[1]), log }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

const lastScan = () => JSON.parse(fs.readFileSync(path.join(root, "tools", "fixtures", "preview-document.json"), "utf8"))
const SHIELD = "\u{F0ECC}"

test("with Colorblind-safe the bar shows the state's shape, colors warning too, and alwaysShow takes only a real true", { skip }, () => {
  const M = loadModel()
  const document = lastScan()
  document.config = { ...document.config, palette: "colorblind" }
  const { result: r, log } = playBar(document)
  assert.ok(!r.stuck, JSON.stringify(r))
  assert.equal(r.palette, "colorblind")
  // The stand-in bar has light text, so the bar is dark.
  const dark = M.statusPalette("colorblind", false)
  assert.match(r.urgent.text, new RegExp(`^${SHIELD} \u25B2 \\d+$`, "u"))
  assert.deepEqual([r.urgent.active, r.urgent.color, r.urgent.shown], [true, dark.urgent, true])
  assert.match(r.warning.text, new RegExp(`^${SHIELD} \u25C6 \\d+$`, "u"))
  assert.deepEqual([r.warning.active, r.warning.color, r.warning.shown], [true, dark.warning, true], "warning is colored in an accessible palette")
  // Only the shape takes the status color; the shield and the count keep the bar's text color,
  // on a horizontal bar and on a vertical one.
  for (const [state, color] of [["urgent", dark.urgent], ["warning", dark.warning], ["verticalUrgent", dark.urgent], ["verticalWarning", dark.warning]]) {
    const l = r[state]
    assert.equal(l.labelVisible, false, `${state}: the kit's one-color label gives way to the parts`)
    assert.ok(l.split, `${state}: the label is drawn in parts`)
    assert.deepEqual(l.split.map((p) => p.text).join(""), l.text, `${state}: the parts read as the label`)
    assert.deepEqual(l.split.map((p) => p.color), [l.foreground, color, l.foreground], `${state}: only the shape is in the status color`)
    assert.match(l.split[2].text, /^ \d+$/u)
  }
  assert.deepEqual([r.clear.text, r.clear.active, r.clear.shown], [`${SHIELD} \u2713`, false, false], "a clean scan hides the icon")
  assert.equal(r.yes.shown, false, 'alwaysShow "yes" is not a true')
  assert.equal(r.alwaysTrue.shown, true, "alwaysShow true shows the icon while clean")
  assert.equal(r.alwaysTrue.text, `${SHIELD} \u2713`, "with a check mark")
  assert.equal(r.alwaysString.shown, true, 'the string "true" that omarchy bar set writes without --json counts')
  assert.equal(r.unknown.text, `${SHIELD} ?`)
  assert.equal(r.scanning.text, `${SHIELD} \u2026`)
  // Theme default keeps the bar's colors, only urgent in its red, and still shows each state's shape.
  assert.match(r.themeUrgent.text, new RegExp(`^${SHIELD} \u25B2 \\d+$`, "u"))
  assert.deepEqual([r.themeUrgent.active, r.themeUrgent.color], [true, "#f38ba8"])
  assert.deepEqual([r.themeUrgent.labelVisible, r.themeUrgent.split], [true, null], "Theme default keeps the kit's own label")
  assert.match(r.themeWarning.text, new RegExp(`^${SHIELD} \u25C6 \\d+$`, "u"), "warnings-only differs from urgent by its shape, not only its color")
  assert.equal(r.themeWarning.active, false)
  assert.equal(r.themeClear.text, `${SHIELD} \u2713`)
  assert.equal(r.clearHeadline.glyph, true, "the all-clear headline on the card leads with \u2713")
  assert.notEqual(r.clearHeadline.text, "", "beside its words")
  assert.ok(r.themePreviewGlyphs.length > 0 && r.themePreviewGlyphs.every((g) => g === "\u25B2" || g === "\u25C6"), "the card's rows show their shapes in Theme default")
  assert.equal(r.cardFound, true)
  assert.ok(r.previewGlyphs.length > 0 && r.previewGlyphs.every((g) => g === "\u25B2" || g === "\u25C6"), JSON.stringify(r.previewGlyphs))
  assert.equal(r.previewGlyphs[0], "\u25B2", "the card lists urgent first, with its shape")
  assert.equal(r.toggleLabel, true)
  assert.deepEqual(r.toggle, { text: "Off", selected: false }, "the card's toggle says its state in words")
  assert.deepEqual(r.afterFirst, { text: "On", selected: true, enabled: true }, "the first click shows On at once, and the button stays usable while it is saved")
  assert.deepEqual(r.afterSecond, { text: "Off", selected: false }, "a second click while the first is saved shows Off")
  assert.equal(r.failed, false)
  assert.deepEqual(log, [
    "[set][io.github.il00k.omakeel][alwaysShow][true][--json]",
    "[set][io.github.il00k.omakeel][alwaysShow][false][--json]",
  ], "both clicks run omarchy-bar set with the exact argv, in order, so none is dropped")
  assert.deepEqual(r.settled, { text: "Off", pending: false }, "once both are written the card follows the bar's own setting again")
})
