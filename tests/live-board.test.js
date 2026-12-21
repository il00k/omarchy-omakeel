// Runs Panel.qml offscreen in Quickshell, with Omarchy's own QML and the real
// scanner reading a throwaway home. It needs an Omarchy machine, so
// it is skipped where Quickshell or the Omarchy shell is not installed.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const os = require("os")
const path = require("path")
const { spawnSync } = require("child_process")
const { root } = require("./load-model")

const SHELL = "/usr/share/omarchy/shell"
const QUICKSHELL = "/usr/bin/quickshell"
const FIXTURES = path.join(__dirname, "fixtures", "live-board")
const missing = [SHELL, QUICKSHELL].filter((file) => !fs.existsSync(file))
const skip = missing.length > 0 ? "not installed: " + missing.join(", ") : false

function linkAll(from, to, except) {
  fs.mkdirSync(to)
  for (const name of fs.readdirSync(from))
    if (!except.includes(name)) fs.symlinkSync(path.join(from, name), path.join(to, name))
}

function runBoard(document) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "omakeel-board-"))
  const at = (...parts) => path.join(dir, ...parts)
  try {
    linkAll(SHELL, at("shell"), ["shell.qml", "Ui"])
    linkAll(path.join(SHELL, "Ui"), at("shell", "Ui"), ["OverlayWindow.qml"])
    fs.copyFileSync(path.join(FIXTURES, "shell.qml"), at("shell", "shell.qml"))
    fs.copyFileSync(path.join(FIXTURES, "OverlayWindow.qml"), at("shell", "Ui", "OverlayWindow.qml"))
    // The one line of the board that needs a layer-shell compositor.
    linkAll(root, at("plugin"), ["Panel.qml", ".git"])
    const panel = fs.readFileSync(path.join(root, "Panel.qml"), "utf8")
    const offscreen = panel.replace(/^ *WlrLayershell\.namespace: .*\n/m, "")
    assert.notEqual(offscreen, panel)
    fs.writeFileSync(at("plugin", "Panel.qml"), offscreen)
    for (const name of ["bin", "run", "config", "state/omakeel"]) fs.mkdirSync(at(name), { recursive: true, mode: 0o700 })
    fs.writeFileSync(at("state", "omakeel", "latest.json"), JSON.stringify(document))
    // Only the scan itself fails, so nothing on this machine is scanned.
    fs.writeFileSync(at("bin", "python3"),
      '#!/bin/sh\n[ "$2" = scan ] && { echo "the test scan failed" >&2; exit 1; }\nexec /usr/bin/python3 "$@"\n', { mode: 0o755 })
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
    const line = output.match(/RESULT (\{.*\})/)
    assert.ok(line, "the board reported nothing:\n" + output.slice(-3000))
    return JSON.parse(line[1])
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

test("a scan that fails is shown even when the notices were scrolled down", { skip }, () => {
  const document = JSON.parse(fs.readFileSync(path.join(root, "tools", "fixtures", "preview-document.json"), "utf8"))
  document.summary.woke = ["pkg:first", "pkg:a", "pkg:b", "pkg:last"].map((id) => ({ id, reason: "expired" }))
  // The smallest board, where the notices have to scroll.
  document.config = { ...document.config, board_width: 1, board_height: 1 }
  assert.deepEqual(runBoard(document), { scrolledAway: true, messageInView: true })
})
