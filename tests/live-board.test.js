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

// Sets up a throwaway home with this document as its last scan. play(scenario)
// runs one fresh shell in it, and config() reads what the scanner has saved.
function withBoard(document, use) {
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
      // With scan-slow, the scan takes 3s before it fails, so a choice can be made while it runs.
      '#!/bin/sh\n[ "$2" = scan ] && [ -f "$HOME/scan-slow" ] && sleep 3\n'
      + '[ "$2" = scan ] && { echo "the test scan failed" >&2; exit 1; }\n'
      // A pin rescans the whole machine, so here it answers as a drift that moved since the board showed it.
      // It answers that only when the board named the card's token, so the test also proves the board passes it.
      + '[ "$2" = agents-pin ] && [ "$5" = --expect ] && [ "$6" = card-token ] && { echo "the test drift moved" >&2; exit 5; }\n'
      + '[ "$2" = agents-pin ] && { echo "no token" >&2; exit 9; }\n'
      // A dismiss also rescans the whole machine, so here a fixture judges and applies it with the scanner's own code.
      + `[ "$2" = dismiss ] && exec /usr/bin/python3 ${JSON.stringify(path.join(__dirname, "fixtures", "live-board", "fake-dismiss.py"))} "$1" "$3" "$4" "$5"\n`
      + 'exec /usr/bin/python3 "$@"\n', { mode: 0o755 })
    // Omarchy's own omarchy-bar is never run here. This one logs each argv, one
    // [arg] per argument, answers get from bar-always, and saves set there,
    // unless bar-fail exists, when it fails the way the real one does. With
    // bar-slow-get, the next get reads the value first and answers 2s later,
    // as a read overtaken by a change would; with bar-slow-set, each set
    // takes 1s, so a second choice comes while the first is still written.
    fs.writeFileSync(at("bin", "omarchy-bar"),
      '#!/bin/sh\nfor a in "$@"; do printf "[%s]" "$a"; done >> "$HOME/omarchy-bar.log"; echo >> "$HOME/omarchy-bar.log"\n'
      + '[ "$1" = get ] && [ -f "$HOME/bar-slow-get" ] && { rm -f "$HOME/bar-slow-get"; v=$(cat "$HOME/bar-always" 2>/dev/null); sleep 2; echo "[slow-get-answered]" >> "$HOME/omarchy-bar.log"; [ -n "$v" ] && { echo "$v"; exit 0; }; exit 1; }\n'
      + '[ "$1" = get ] && { [ -f "$HOME/bar-always" ] && exec cat "$HOME/bar-always"; exit 1; }\n'
      + '[ "$1" = set ] && [ -f "$HOME/bar-slow-set" ] && sleep 1\n'
      // With bar-slow-orphan, the next set hands its value to a child that lands it 1.5s later, and
      // waits for it, as omarchy-bar waits for omarchy-shell: killing the parent leaves the child
      // running. Later sets are quick, so only an older write can be slow.
      + '[ "$1" = set ] && [ -f "$HOME/bar-slow-orphan" ] && { rm -f "$HOME/bar-slow-orphan"; ( sleep 1.5; printf "%s\\n" "$4" > "$HOME/bar-always"; echo "[landed][$4]" >> "$HOME/omarchy-bar.log" ) & wait; exit 0; }\n'
      + '[ "$1" = set ] && [ -f "$HOME/bar-fail" ] && { echo "<b>Error:</b> widget not on the bar" >&2; exit 1; }\n'
      + '[ "$1" = set ] && { printf "%s\\n" "$4" > "$HOME/bar-always"; echo "[landed][$4]" >> "$HOME/omarchy-bar.log"; echo "Set $3 on $2"; exit 0; }\n'
      + 'exit 2\n', { mode: 0o755 })
    const play = (scenario) => {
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
          OMAKEEL_SCENARIO: scenario,
          // Set OMAKEEL_GRAB to a folder to keep PNGs of the Quick Start scenarios.
          ...(process.env.OMAKEEL_GRAB ? { OMAKEEL_GRAB: process.env.OMAKEEL_GRAB } : {}),
          PYTHONDONTWRITEBYTECODE: "1",
          QT_QPA_PLATFORM: "offscreen",
          QT_QUICK_BACKEND: "software",
        },
      })
      const output = String(run.stdout) + String(run.stderr)
      // Set OMAKEEL_DEBUG to see everything the shell logged.
      if (process.env.OMAKEEL_DEBUG) console.log(output)
      const line = output.match(/RESULT (\{.*\})/)
      assert.ok(line, "the board reported nothing:\n" + output.slice(-3000))
      return JSON.parse(line[1])
    }
    const config = () => {
      try { return JSON.parse(fs.readFileSync(at("config", "omakeel", "config.json"), "utf8")) } catch { return null }
    }
    const barLog = () => {
      try { return fs.readFileSync(at("omarchy-bar.log"), "utf8").split("\n").filter((line) => line !== "") } catch { return [] }
    }
    const barFails = () => fs.writeFileSync(at("bar-fail"), "")
    const barSlow = (what) => fs.writeFileSync(at("bar-slow-" + what), "")
    const barSaved = () => { try { return fs.readFileSync(at("bar-always"), "utf8").trim() } catch { return null } }
    const scanSlow = () => fs.writeFileSync(at("scan-slow"), "")
    // The shell reads the current theme's colors.toml from the home it runs in.
    const theme = (name) => {
      fs.mkdirSync(at(".local", "state", "omarchy", "current", "theme"), { recursive: true })
      fs.copyFileSync(path.join("/usr/share/omarchy/themes", name, "colors.toml"), at(".local", "state", "omarchy", "current", "theme", "colors.toml"))
    }
    use({ play, config, barLog, barFails, barSlow, barSaved, scanSlow, theme })
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

const lastScan = () => JSON.parse(fs.readFileSync(path.join(root, "tools", "fixtures", "preview-document.json"), "utf8"))

// The save outlives the board and the shell that started it, so wait for it.
function waitFor(config, ready) {
  for (let tries = 0; tries < 100; tries++) {
    const now = config()
    if (now && ready(now)) return now
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100)
  }
  return config()
}

test("closing the board in the middle of a drag saves the size, and the next shell opens at it", { skip }, () => {
  withBoard(lastScan(), ({ play, config }) => {
    const before = play("show")
    assert.equal(config(), null, "opening the board saves nothing")
    const closed = play("drag-close")
    assert.equal(closed.width, before.width - 120)
    assert.equal(closed.height, before.height - 60)
    const saved = waitFor(config, (now) => "board_width" in now)
    assert.deepEqual(saved, { board_width: closed.width, board_height: closed.height })
    const { width, height, expanded } = play("show")
    assert.deepEqual([width, height, expanded], [closed.width, closed.height, false])
  })
})

test("an expanded board opens expanded in the next shell, and a drag leaves it", { skip }, () => {
  withBoard(lastScan(), ({ play, config }) => {
    const expanded = play("expand-close")
    assert.deepEqual(waitFor(config, (now) => now.board_expanded), { board_expanded: true })
    const reopened = play("show")
    assert.deepEqual([reopened.expanded, reopened.width], [true, expanded.width])
    const dragged = play("drag-expanded")
    assert.equal(dragged.expanded, false)
    const saved = waitFor(config, (now) => "board_width" in now)
    assert.deepEqual(saved, { board_width: dragged.width, board_height: dragged.height })
    const last = play("show")
    assert.deepEqual([last.expanded, last.width], [false, dragged.width])
  })
})

test("a scan that fails is shown even when the notices were scrolled down", { skip }, () => {
  const document = lastScan()
  document.summary.woke = ["pkg:first", "pkg:a", "pkg:b", "pkg:last"].map((id) => ({ id, reason: "expired" }))
  // The smallest board, where the notices have to scroll.
  document.config = { ...document.config, board_width: 1, board_height: 1 }
  withBoard(document, ({ play }) =>
    assert.deepEqual(play("failed-scan"), { scrolledAway: true, messageInView: true }))
})

test("? opens the Quick Start over the board, Escape closes it before the board, and the size stays", { skip }, () => {
  withBoard(lastScan(), ({ play, config }) => {
    const quick = play("quick-start")
    assert.equal(quick.opened, true, "clicking ? opens the Quick Start")
    assert.equal(quick.helpShown, true, "the Help button is shown")
    assert.equal(quick.cards, 4, "every topic card is shown")
    assert.equal(quick.paneInCard, true, "the Quick Start stays inside the card")
    assert.equal(quick.scrolls, true, "the default board scrolls the Quick Start rather than cutting it off")
    assert.deepEqual(quick.boardAfterKeys, quick.board, "Tab and j never reach the search box or the list under the Quick Start")
    assert.equal(quick.board.searchFocused, false)
    assert.equal(quick.coveredHovered, false, "the pointer over the Quick Start does not hover Rescan under it")
    assert.ok(quick.lineY > 0, "Down scrolls the Quick Start")
    assert.ok(quick.pageY > quick.lineY, "Page Down scrolls it further")
    assert.ok(quick.maxY > 0)
    assert.equal(quick.endY, quick.maxY, "scrolling stops at the end")
    assert.equal(quick.topY, 0, "Page Up and k scroll back to the top and stop there")
    assert.deepEqual(quick.boardAfterScroll, quick.board, "scrolling the Quick Start leaves the list under it alone")
    assert.equal(quick.closedByEscape, true, "the first Escape closes the Quick Start")
    assert.equal(quick.boardStillOpen, true, "the first Escape leaves the board open")
    assert.equal(quick.unloaded, true, "the second Escape closes the board")
    assert.deepEqual(quick.during, quick.before, "opening the Quick Start does not resize the board")
    assert.deepEqual(quick.after, quick.before, "closing it does not resize the board")
    assert.equal(config(), null, "the Quick Start saves nothing")
  })
})

// The short board a 1366x768 laptop leaves for the Quick Start.
function shortBoard() {
  const document = lastScan()
  document.config = { ...document.config, board_width: 1000, board_height: 460 }
  return document
}

// The scroll bar keeps a gutter of at least this many pixels from the text.
const GUTTER = 8

test("on a short laptop board the Quick Start scrolls with the wheel and a scroll bar, and the board under it stays shut", { skip }, () => {
  withBoard(shortBoard(), ({ play }) => {
    const quick = play("quick-start-small")
    assert.equal(quick.card.height, 460)
    assert.ok(quick.contentHeight > quick.height, `the Quick Start overflows: ${quick.contentHeight} in ${quick.height}`)
    const { rest, hover, dragging, left, afterWheel, afterKeys } = quick
    assert.equal(rest.shown, true, "a scroll bar shows while it overflows")
    assert.ok(rest.barLeft - rest.textRight >= GUTTER, `a gutter keeps the bar off the text: ${JSON.stringify(rest)}`)
    assert.ok(rest.barRight <= rest.width && rest.textLeft >= 0)
    for (const side of ["left", "right", "bottom"]) assert.ok(quick.cover[side] >= 1, `the Quick Start covers the board's ${side} edge: ${JSON.stringify(quick.cover)}`)
    assert.ok(hover.handleWidth > rest.handleWidth, "the handle widens under the pointer")
    assert.notEqual(hover.handleColor, rest.handleColor, "the handle brightens under the pointer")
    assert.ok(dragging.handleWidth > rest.handleWidth, "the handle stays wide in a drag")
    assert.notEqual(dragging.handleColor, rest.handleColor, "the handle stays bright in a drag")
    assert.equal(left.handleColor, rest.handleColor, "the highlight goes once the pointer leaves")
    assert.deepEqual([hover.barLeft, hover.textRight], [rest.barLeft, rest.textRight], "the highlight moves neither the bar nor the text")
    assert.ok(quick.wheelDownY > 0, "a wheel notch down scrolls the Quick Start")
    assert.equal(quick.wheelUpY, 0, "a wheel notch up scrolls it back to where it was")
    for (const [how, state] of [["the wheel", afterWheel], ["the keys", afterKeys]]) {
      assert.ok(state.position > 0, `the handle moves with ${how}`)
      assert.ok(Math.abs(state.position - state.shownShare) < 0.001, `the handle tracks ${how}: ${state.position} for ${state.shownShare}`)
    }
    assert.ok(quick.dragY > 0, "dragging the scroll bar scrolls it")
    assert.equal(quick.coveredHovered, false, "the pointer does not hover Rescan under it")
    assert.equal(quick.scanStarted, false, "a click over Rescan does not start a scan")
    assert.deepEqual(quick.boardAfter, quick.board, "Tab and j do not reach the search box or the list")
    assert.equal(quick.listYAfter, quick.listY, "the wheel does not scroll the findings list under it")
    assert.deepEqual(quick.cardAfter, quick.card, "nothing resizes the board")
  })
})

test("in a right-to-left layout the Quick Start's scroll bar and gutter move to the left", { skip }, () => {
  withBoard(shortBoard(), ({ play }) => {
    const { mirrored, rest, cover } = play("quick-start-rtl")
    assert.equal(mirrored, true)
    assert.equal(rest.shown, true)
    assert.ok(rest.textLeft - rest.barRight >= GUTTER, `a gutter keeps the bar off the text: ${JSON.stringify(rest)}`)
    assert.ok(rest.barLeft >= 0 && rest.textRight <= rest.width)
    for (const side of ["left", "right", "bottom"]) assert.ok(cover[side] >= 1, `the Quick Start covers the board's ${side} edge: ${JSON.stringify(cover)}`)
  })
})

// The scroll bar's own width, its gutter, and the bar beside the content: the
// content stops short of the bar on its trailing side, by the gutter at least.
function assertGutter(state, name, mirrored) {
  if (mirrored) {
    assert.ok(state.textLeft - state.barRight >= GUTTER, `${name}: a gutter keeps the bar off the content: ${JSON.stringify(state)}`)
    assert.ok(state.barLeft >= 0 && state.textRight <= state.width, name)
  } else {
    assert.ok(state.barLeft - state.textRight >= GUTTER, `${name}: a gutter keeps the bar off the content: ${JSON.stringify(state)}`)
    assert.ok(state.barRight <= state.width && state.textLeft >= 0, name)
  }
}

test("on a short laptop board the findings list and the detail show scroll bars, and the detail scrolls by wheel, keys and bar to its buttons", { skip }, () => {
  withBoard(shortBoard(), ({ play }) => {
    const p = play("panes-small")
    assert.equal(p.card.height, 460)
    for (const name of ["list", "detail"]) {
      assert.equal(p[name].overflows, true, `${name} overflows on the short board`)
      assert.equal(p[name].shown, true, `${name} shows its scroll bar`)
      assertGutter(p[name], name, false)
    }
    assert.ok(p.detailWheelY > 0, "a wheel notch scrolls the detail")
    assert.equal(p.listYAfterDetailWheel, 0, "the wheel over the detail leaves the list")
    assert.equal(p.detailPageY, p.detail.height, "Page Down scrolls the detail a page")
    assert.ok(p.detailShiftY > p.detailPageY, "Shift+Down scrolls the detail a line")
    assert.equal(p.detailShiftUpY, p.detailPageY, "Shift+Up scrolls it back")
    assert.equal(p.selectedAfterScrollKeys, p.selected, "the detail keys leave the list's selection")
    assert.equal(p.detailEnd.contentY, p.detailEnd.maxY, "Page Down stops at the end")
    assert.equal(p.last.buttons, true, "the detail ends with its action buttons")
    assert.ok(p.last.top >= 0 && p.last.bottom <= p.last.height, `the buttons are in view at the end: ${JSON.stringify(p.last)}`)
    assertGutter(p.detailEnd, "detail at the end", false)
    assert.ok(p.detailDragY > 0, "dragging the detail's scroll bar scrolls it")
    assert.equal(p.selectedAfterJ, p.selected + 1, "j still moves the list")
    assert.equal(p.detailYAfterJ, 0, "a new finding's detail starts at its top")
    assert.ok(p.listWheelY > 0, "a wheel notch scrolls the findings list")
    assert.equal(p.searchFocused, true)
    assert.equal(p.detailPageFromSearchY, p.detail.height, "Page Down scrolls the detail from the search box")
    assert.equal(p.selectedAfterSearchPage, p.selectedAfterJ)
    assert.ok(p.detailShiftFromSearchY > p.detailPageFromSearchY, "Shift+Down scrolls the detail from the search box")
    assert.equal(p.selectedAfterSearchShift, p.selectedAfterJ, "Shift+Down from the search box leaves the list")
    assert.equal(p.searchText, "j", "j still types in the search box")
    assert.equal(p.filteredRows, 1)
    assert.deepEqual([p.listFiltered.overflows, p.listFiltered.shown], [false, false], "the bar hides once the list fits")
    assert.deepEqual([p.listFiltered.textRight, p.listFiltered.barLeft], [p.list.textRight, p.list.barLeft], "the rows keep their width when the bar hides")
  })
})

test("on a short laptop board the Checks and MCP tabs show a scroll bar and scroll by keys and wheel, after the search box had the keys", { skip }, () => {
  withBoard(shortBoard(), ({ play }) => {
    const p = play("panes-small")
    assert.equal(p.searchFocusedBeforeTab, true, "the search box had the keys when Checks was clicked")
    const line = 54
    for (const view of ["checks", "mcp"]) {
      const tab = p[view]
      assert.equal(tab.view, view)
      assert.equal(tab.rest.contentY, 0, `${view} opens at its top`)
      assert.equal(tab.rest.shown, true, `${view} shows its scroll bar: ${JSON.stringify(tab)}`)
      assertGutter(tab.rest, view, false)
      assert.equal(tab.jY, Math.min(line, tab.rest.maxY), `j scrolls ${view} a line`)
      assert.equal(tab.pageY, Math.min(tab.jY + tab.rest.height, tab.rest.maxY), `Page Down scrolls ${view} a page, never past the end`)
      assert.equal(tab.kY, Math.max(0, tab.pageY - line), `k scrolls ${view} back a line`)
      assert.ok(tab.wheelY > 0, `a wheel notch scrolls ${view}`)
      assert.equal(tab.selectedAfterJ, p.selectedBeforeTabs, `j on ${view} leaves the findings list`)
      assert.equal(tab.selected, p.selectedBeforeTabs, `the keys on ${view} leave the findings list`)
    }
  })
})

test("in a right-to-left layout the board's scroll bars and gutters move to the left", { skip }, () => {
  withBoard(shortBoard(), ({ play }) => {
    const p = play("panes-rtl")
    assert.ok(p.list.pieces > 1, "every row the list has made is measured")
    for (const name of ["list", "detail", "checks"]) {
      assert.equal(p[name].shown, true, name)
      assertGutter(p[name], name, true)
    }
  })
})

test("on a tall board a pane whose content fits hides its scroll bar and keeps its gutter", { skip }, () => {
  const document = lastScan()
  document.config = { ...document.config, board_width: 1000, board_height: 2000 }
  withBoard(document, ({ play }) => {
    const p = play("panes-fit")
    assert.equal(p.selected, "stale-app-1")
    for (const name of ["detail", "mcp"]) {
      assert.deepEqual([p[name].overflows, p[name].shown], [false, false], `${name} fits and hides its bar: ${JSON.stringify(p[name])}`)
      assertGutter(p[name], name, false)
    }
  })
})

test("on the smallest board every button and link in the detail stays clear of its scroll bar", { skip }, () => {
  const document = lastScan()
  document.config = { ...document.config, board_width: 1, board_height: 1 }
  withBoard(document, ({ play }) => {
    const p = play("panes-narrow")
    assert.deepEqual([p.card.width, p.card.height], [640, 420])
    assert.equal(p.sendState, "confirm", "the Send to agent confirmation is measured")
    assert.deepEqual(p.lengthened, ["Copy proof", "Acknowledge 7d"], "the proof and snooze rows get a longer label")
    assert.equal(p.lengthenedSend, true, "the Launch button gets a longer label")
    assert.equal(p.worst.length, 12)
    for (const w of p.worst) {
      assert.ok(w.clickable > 0, `${w.name}: something to click`)
      assert.ok(w.right <= w.textRight, `${w.name}: a button or link runs into the gutter: ${JSON.stringify(w)}`)
    }
  })
})

// The preview scan, with the fields a scan of this version adds: a drift that
// can be pinned, a port that can be dismissed, a key that cannot, and a
// finding already dismissed. The board is as narrow as it goes, and just tall
// enough to show the header tiles, which a short board hides.
function actionsScan() {
  const document = lastScan()
  document.config = { ...document.config, board_width: 1, board_height: 700 }
  // The scanner rewrites the document on a dismiss; the preview's drift is only a sketch of one.
  document.drift = null
  document.summary = { ...document.summary, quiet: 1, dismissed: 1, drift: null }
  for (const f of document.findings) {
    const block = { "agent-plaintext-secret": "secret", "agent-mcp-drift": "drift" }[f.kind] || (f.level === "urgent" ? "urgent" : null)
    // A real scan writes every field a snooze record copies; the preview leaves some out.
    f.severity = f.severity === undefined ? null : f.severity
    f.fixed = f.fixed === undefined ? null : f.fixed
    Object.assign(f, { dismissed: false, dismissedAt: null, canDismiss: block === null && !f.snoozed, dismissBlock: block, canPin: f.kind === "agent-mcp-drift" })
    if (f.kind === "agent-mcp-drift") f.pinToken = "card-token"
  }
  Object.assign(document.findings.find((f) => f.id === "stale-app-1"), { dismissed: true, dismissedAt: 1700000000 })
  return document
}

test("on the narrowest board the Dismissed tile and tab fit, and Pin, Dismiss and Restore work from the card", { skip }, () => {
  withBoard(actionsScan(), ({ play }) => {
    const p = play("actions")
    assert.deepEqual([p.card.width, p.card.height], [640, 700])
    assert.deepEqual(p.tiles.map((tile) => tile.label), ["Urgent", "Warning", "Quiet", "Snoozed", "Dismissed"])
    assert.equal(p.tiles[4].tally, 1)
    assert.equal(new Set(p.tiles.map((tile) => tile.width)).size, 1, "the five tiles share the row evenly")
    assert.ok(p.tiles[4].width >= 80, `the tiles stay readable: ${JSON.stringify(p.tiles)}`)
    assert.ok(p.tilesRight <= p.tilesRow, `the tiles fit the header: ${p.tilesRight} in ${p.tilesRow}`)
    assert.equal(p.tab, true, "the Dismissed tab shows its count")
    assert.deepEqual(p.ring, { text: "\u25CB", visible: true }, "a dismissed row shows the hollow \u25CB")
    assert.ok(["\u25B2", "\u25C6", "\u25CF", "\u25D4"].includes(p.dot), `other rows show their level's filled shape: ${p.dot}`)

    assert.deepEqual([p.drift.pin, p.drift.pinHint, p.drift.dismiss, p.drift.acknowledge], [true, true, false, true], "a drift offers Pin, not Dismiss")
    assert.deepEqual([p.secret.dismiss, p.secret.secretNote, p.secret.acknowledge, p.secret.pin], [false, true, true, false], "a key in a file says why it cannot be dismissed")
    assert.deepEqual([p.dismissed.restore, p.dismissed.dismissedNote, p.dismissed.acknowledge, p.dismissed.dismiss], [true, true, false, false])
    assert.match(p.dismissedSubtitle, /^Dismissed/)
    assert.deepEqual([p.open.dismiss, p.open.dismissHint, p.open.pin], [true, true, false])

    assert.equal(p.whileDismissing, "Dismissing…")
    assert.equal(p.selectedAfterDismiss, "exposure-listener-1", "the card stays selected")
    assert.deepEqual([p.afterDismiss.status, p.afterDismiss.restore, p.afterDismiss.dismissedNote, p.afterDismissCount],
      ["Dismissed as expected.", true, true, 1])
    assert.deepEqual([p.afterRestore.status, p.afterRestore.dismiss, p.afterRestoreCount], ["Restored.", true, 0])

    assert.equal(p.whilePinning, "Pinning…")
    assert.deepEqual(p.buttonsWhilePinning, { pin: false, ack: false }, "nothing else can queue behind a running pin")
    assert.equal(p.afterPin.status, "It changed again since the board showed it. Look at the new change, then pin again.")
    assert.equal(p.scanFailed, false, "a refused pin is not shown as a failed scan")
    assert.equal(p.otherCard, "", "the result stays on its own card")
  })
})

// ---- the Display settings, keyboard focus and the bar icon

test("with the default look the board draws every status's shape in the theme's own colors, with thin borders", { skip }, () => {
  withBoard(lastScan(), ({ play, barLog }) => {
    const { look } = play("display-look")
    assert.ok(look.rows.length > 0 && look.rows.every((g) => ["\u25B2", "\u25C6", "\u25CF", "\u25D4", "\u25CB"].includes(g)), JSON.stringify(look.rows))
    assert.ok(look.rows.includes("\u25B2"), "an urgent row shows \u25B2 in Theme default too")
    assert.deepEqual(look.tiles, ["\u25B2", "\u25C6", "\u25CF", "\u25D4", "\u25CB"], "each count tile leads with its level's shape")
    assert.equal(look.posture.length, 4, "each posture item shows its shape")
    // The theme's own urgent where it clears 3:1 for a shape, else the text color.
    const M = require("./load-model").loadModel()
    const rgb = (hex) => ({ r: parseInt(hex.slice(1, 3), 16) / 255, g: parseInt(hex.slice(3, 5), 16) / 255, b: parseInt(hex.slice(5, 7), 16) / 255 })
    const readable = M.shapeReadable(rgb(look.theme.urgent), rgb(look.background), rgb(look.foreground))
    assert.equal(look.urgentGlyphColor, readable ? look.theme.urgent : look.foreground, `the urgent shape: ${JSON.stringify(look.theme)} on ${look.background}`)
    assert.deepEqual(look.tints.slice(0, 3), [look.theme.urgent, look.theme.warning, look.theme.quiet], "the tiles keep the theme's colors")
    assert.equal(look.foreground, look.themeForeground)
    for (const width of look.tileBorders.concat(look.cardBorders)) assert.equal(width, 1)
    assert.deepEqual(barLog(), ["[get][io.github.il00k.omakeel][alwaysShow]"], "the board reads the bar icon setting, and only through omarchy-bar")
  })
})

// The tile shapes the board drew on an installed theme, by status, with what the theme gives them.
function themedShapes(name) {
  let out = null
  withBoard(lastScan(), ({ play, theme }) => {
    theme(name)
    const { look } = play("display-look")
    out = { look, byStatus: Object.fromEntries(look.tileShapes.map((s) => [s.status, s.color])) }
  })
  return out
}

const hasThemes = ["rose-pine", "catppuccin"].every((name) => fs.existsSync(`/usr/share/omarchy/themes/${name}/colors.toml`))

test("on a real theme, Theme default draws faint status shapes in the text color and keeps the readable ones in the theme's", { skip: skip || (!hasThemes && "the stock themes are not installed") }, () => {
  const M = require("./load-model").loadModel()
  const rgb = (hex) => ({ r: parseInt(hex.slice(1, 3), 16) / 255, g: parseInt(hex.slice(3, 5), 16) / 255, b: parseInt(hex.slice(5, 7), 16) / 255 })
  // Rosé Pine Dawn's warning #ea9d34 and muted #cecacd are faint on #faf4ed.
  // Catppuccin Mocha's urgent #f38ba8 is readable on #1e1e2e.
  const dawn = themedShapes("rose-pine")
  const mocha = themedShapes("catppuccin")
  assert.equal(dawn.look.background, "#faf4ed", "the board ran on Rosé Pine Dawn")
  assert.equal(mocha.look.background, "#1e1e2e", "the board ran on Catppuccin Mocha")
  for (const { look, byStatus } of [dawn, mocha]) {
    const token = { urgent: look.theme.urgent, warning: look.theme.warning, quiet: look.theme.quiet, snoozed: look.theme.quiet, dismissed: look.theme.quiet }
    assert.deepEqual(Object.keys(byStatus).sort(), ["dismissed", "quiet", "snoozed", "urgent", "warning"])
    for (const [status, color] of Object.entries(byStatus)) {
      const readable = M.shapeReadable(rgb(token[status]), rgb(look.background), rgb(look.foreground))
      assert.equal(color, readable ? token[status] : look.foreground, `${look.background} ${status}: drawn ${color}, theme ${token[status]}`)
    }
  }
  // Both ways happen on screen: the fallback, and the theme's own color.
  assert.equal(dawn.byStatus.warning, dawn.look.foreground, "Dawn's faint amber gives way to the text color")
  assert.equal(dawn.byStatus.quiet, dawn.look.foreground, "Dawn's faint gray gives way to the text color")
  assert.equal(mocha.byStatus.urgent, mocha.look.theme.urgent, "Mocha's readable red keeps the theme's color")
})

test("Colorblind-safe, Large text and Strong borders draw shapes on rows, tiles and posture, larger text and 2px borders", { skip }, () => {
  const M = require("./load-model").loadModel()
  const plain = withLook(null)
  const document = lastScan()
  document.config = { ...document.config, palette: "colorblind", text_size: "large", borders: "strong" }
  const look = withLook(document)
  assert.ok(look.rows.length > 0)
  for (const glyph of look.rows) assert.ok(["\u25B2", "\u25C6", "\u25CF", "\u25D4", "\u25CB"].includes(glyph), glyph)
  assert.ok(look.rows.includes("\u25B2"), "an urgent row shows ▲")
  assert.deepEqual(look.tiles, ["\u25B2", "\u25C6", "\u25CF", "\u25D4", "\u25CB"], "each count tile leads with its level's shape")
  assert.equal(look.posture.length, 4, "each posture item shows its shape")
  assert.equal(look.titlePx, Math.round(plain.titlePx * 1.25))
  assert.equal(look.captionPx, Math.round(plain.captionPx * 1.25))
  for (const width of look.tileBorders.concat(look.cardBorders)) assert.ok(width >= 2, `a strong border is 2px: ${width}`)
  const row = M.statusPalette("colorblind", look.light)
  assert.deepEqual(look.tints.slice(0, 3).map((c) => c.toLowerCase()), [row.urgent, row.warning, row.quiet])
})

function withLook(document) {
  let look = null
  withBoard(document || lastScan(), ({ play }) => { look = play("display-look").look })
  return look
}

test("Checks > Display > High contrast saves palette contrast through the real scanner, with no rescan", { skip }, () => {
  withBoard(lastScan(), ({ play, config }) => {
    const p = play("display-click")
    assert.equal(p.found, true)
    assert.deepEqual([p.before, p.after], ["theme", "contrast"])
    assert.deepEqual([p.selected, p.themeSelected], [true, false], "the chosen button is selected")
    assert.deepEqual(p.labels, ["\u2713 High contrast", "Theme default"], "the chosen button also says so in text, with a check mark")
    assert.equal(p.foreground, p.light ? "#000000" : "#ffffff", "High contrast draws text in pure black or white")
    assert.equal(p.scanFailed, false, "no scan ran: the fake scanner fails every scan")
    assert.deepEqual(config(), { palette: "contrast" })
  })
})

test("Tab reaches a button and draws a 2px ring outside it, Enter presses it, a click hides the ring, and Tab never reaches under the Quick Start", { skip }, () => {
  withBoard(lastScan(), ({ play }) => {
    const p = play("focus")
    assert.equal(p.ringsBefore, 0, "no ring before Tab")
    assert.equal(p.first.button, true, `Tab reaches a button: ${JSON.stringify(p.first)}`)
    assert.equal(p.first.ring, true, "its ring shows")
    assert.ok(p.first.ringWidth >= 2, `the ring is at least 2px: ${p.first.ringWidth}`)
    assert.equal(p.first.outside, true, "the ring sits outside the button")
    assert.equal(p.first.ringColor, p.first.foreground, "the ring is in the text color")
    assert.equal(p.ringsAfterTab, 1, "one ring, on the focused button")
    assert.deepEqual([p.second.text, p.second.ring], ["Expand", true], "Tab moves on to the next button")
    assert.deepEqual([p.expandedByEnter, p.restoredByEnter], [true, true], "Enter and Space press the focused button")
    assert.deepEqual([p.hotAtEnter, p.hotAtSpace], [true, true], "the pointer rested on the button at each key press")
    assert.deepEqual(p.afterHoveredEnter, { keyboard: true, ring: true }, "Enter with the pointer over the button keeps the ring")
    assert.deepEqual(p.afterHoveredSpace, { keyboard: true, ring: true }, "so does Space")
    assert.equal(p.view, "checks", "a click still works")
    assert.deepEqual([p.ringsAfterClick, p.afterClick], [0, false], "a click with the pointer hides the ring")
    assert.equal(p.quickStart, true)
    assert.equal(p.under.length, 8)
    for (const f of p.under) {
      assert.equal(f.covered, false, `Tab under the Quick Start reaches nothing it covers: ${JSON.stringify(f)}`)
      assert.equal(f.clear, true, `Tab stays in the Quick Start and the header: ${JSON.stringify(f)}`)
    }
    assert.ok(p.under.some((f) => f.text === "Open full Help"), "Tab reaches the Quick Start's own buttons")
    assert.deepEqual(p.boardAfter, p.board, "the board under the Quick Start is unchanged")
  })
})

test("Bar icon > Always show runs omarchy-bar set with the exact argv, and Hide when clear turns it off", { skip }, () => {
  withBoard(lastScan(), ({ play, barLog }) => {
    const p = play("bar-icon")
    assert.equal(p.before, false, "an unset alwaysShow reads as off")
    assert.deepEqual(p.always, { on: true, alwaysSelected: true, hideSelected: false })
    assert.deepEqual(p.hide, { on: false, alwaysSelected: false, hideSelected: true })
    assert.equal(p.failed, false)
    const sets = barLog().filter((line) => line.startsWith("[set]"))
    assert.deepEqual(sets, [
      "[set][io.github.il00k.omakeel][alwaysShow][true][--json]",
      "[set][io.github.il00k.omakeel][alwaysShow][false][--json]",
    ])
    assert.ok(barLog().filter((line) => line === "[get][io.github.il00k.omakeel][alwaysShow]").length >= 3, "it reads the setting back after each set")
  })
})

test("the smallest board grows with Large text, so both text sizes leave room for at least one whole finding row", { skip }, () => {
  for (const [text_size, size] of [["normal", [640, 420]], ["large", [800, 525]]]) {
    const document = lastScan()
    document.config = { ...document.config, board_width: 1, board_height: 1, text_size }
    withBoard(document, ({ play }) => {
      const p = play("list-room")
      assert.deepEqual([p.card.width, p.card.height], size, `the smallest board for ${text_size} text`)
      assert.equal(p.textScale, text_size === "large" ? 1.25 : 1)
      assert.ok(p.listHeight >= p.rowHeight, `${text_size}: the list shows ${p.listHeight}px for a ${p.rowHeight}px row`)
    })
  }
})

test("Tab through Checks scrolls each control into view, and Enter on a Display choice keeps the keys on it", { skip }, () => {
  withBoard(lastScan(), ({ play, config }) => {
    const p = play("checks-keys")
    assert.equal(p.reached, true, `Tab reaches Display > High contrast: ${JSON.stringify(p.stops.slice(-3))}`)
    const inPanes = p.stops.filter((s) => s.inPane !== null)
    assert.ok(inPanes.length > 5, "several of the stops are in the Checks pane")
    for (const stop of inPanes) assert.equal(stop.inPane, true, `the focused control and its ring show in the pane: ${JSON.stringify(stop)}`)
    assert.ok(p.paneYBefore > 0, "the pane scrolled down to reach the Display card")
    assert.deepEqual(p.afterEnter, { text: "\u2713 High contrast", inPane: true, keyboard: true, ring: true },
      "after Enter the keys and the ring stay on the chosen button")
    assert.deepEqual(config(), { palette: "contrast" })
    assert.match(p.afterTab.text, /Normal$/, `the next Tab goes on to the Text size row: ${p.afterTab.text}`)
    assert.equal(p.closedByEscape, true, "Escape still closes the board")
  })
})

test("the pointer on a board button shows its hover fill and its tooltip, and both go when it leaves", { skip }, () => {
  withBoard(lastScan(), ({ play }) => {
    const p = play("hover")
    for (const name of ["?", "Expand", "Open full Help"]) {
      const b = p[name]
      assert.ok(b, `${name} was hovered: ${JSON.stringify(p)}`)
      assert.notEqual(b.tooltipText, "", `${name} has a tooltip`)
      assert.equal(b.hot, true, `${name} sees the pointer`)
      assert.notEqual(b.hoverColor, b.restColor, `${name} shows its hover fill`)
      assert.equal(b.tooltip, true, `${name} shows its tooltip`)
      assert.equal(b.keyboard, false, "hovering never puts the board in keyboard mode")
      assert.deepEqual(b.left, { hot: false, color: b.restColor, tooltip: false }, `${name} drops the hover and the tooltip once the pointer leaves`)
    }
  })
})

test("a read of the bar icon that a change overtook does not undo the change", { skip }, () => {
  withBoard(lastScan(), ({ play, barLog, barSlow, barSaved }) => {
    // The board's first read answers "off" two seconds late, after Always show was pressed and saved.
    barSlow("get")
    const p = play("bar-icon-stale")
    const log = barLog()
    const set = log.indexOf("[set][io.github.il00k.omakeel][alwaysShow][true][--json]")
    assert.ok(set >= 0 && set < log.indexOf("[slow-get-answered]"), `Always show was saved while the first read still ran: ${JSON.stringify(log)}`)
    assert.equal(barSaved(), "true")
    assert.deepEqual(p.settled, { on: true, alwaysSelected: true, hideSelected: false, failed: false },
      "the switch still says Always show once the old read has answered")
    assert.ok(barLog().filter((line) => line.startsWith("[get]")).length >= 2, "it reads the setting again after the old read")
  })
})

test("a second Bar icon choice made while the first is still saved is saved after it, not dropped", { skip }, () => {
  withBoard(lastScan(), ({ play, barLog, barSlow, barSaved }) => {
    barSlow("set")
    const p = play("bar-icon-queue")
    assert.deepEqual(p.during, { on: false, alwaysSelected: false, hideSelected: true }, "the second choice shows at once")
    assert.deepEqual(barLog().filter((line) => line.startsWith("[set]")), [
      "[set][io.github.il00k.omakeel][alwaysShow][true][--json]",
      "[set][io.github.il00k.omakeel][alwaysShow][false][--json]",
    ], "both choices are written, in order")
    assert.equal(barSaved(), "false")
    assert.deepEqual(p.settled, { on: false, alwaysSelected: false, hideSelected: true, failed: false })
  })
})

// Polls until ready() holds: a run handed off at close outlives the board.
function eventually(ready, tries = 80) {
  for (let i = 0; i < tries && !ready(); i++) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100)
  return ready()
}

test("closing the board while a Bar icon choice is still written saves the latest choice", { skip }, () => {
  withBoard(lastScan(), ({ play, barLog, barSlow, barSaved }) => {
    barSlow("set")
    const p = play("close-bar")
    assert.deepEqual(p.atClose, { writing: false, queued: null, shown: false }, "the board closed while Hide when clear was written")
    assert.equal(p.closed, true)
    assert.ok(eventually(() => barSaved() === "false"), `the latest choice, Hide when clear, is saved: ${barSaved()} ${JSON.stringify(barLog())}`)
    assert.equal(barLog().filter((line) => line.startsWith("[set]")).pop(), "[set][io.github.il00k.omakeel][alwaysShow][false][--json]")
  })
})

test("closing the board while an older Bar icon write is still landing never lets it land after the latest choice", { skip }, () => {
  withBoard(lastScan(), ({ play, barLog, barSlow, barSaved }) => {
    barSlow("orphan")
    const p = play("close-bar-old")
    assert.deepEqual(p.atClose, { writing: true, queued: false, shown: false }, "the board closed while Always show was still written and Hide when clear waited")
    assert.equal(p.closed, true)
    // Both values land; the latest, Hide when clear, must land last.
    assert.ok(eventually(() => barLog().filter((line) => line.startsWith("[landed]")).length >= 2, 60), `both writes landed: ${JSON.stringify(barLog())}`)
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000)
    const landed = barLog().filter((line) => line.startsWith("[landed]"))
    assert.equal(landed[landed.length - 1], "[landed][false]", `the latest choice lands last: ${JSON.stringify(barLog())}`)
    assert.equal(barSaved(), "false")
  })
})

test("closing the board during a scan still saves a Display choice made in it", { skip }, () => {
  withBoard(lastScan(), ({ play, config, scanSlow }) => {
    scanSlow()
    const p = play("close-display")
    assert.equal(p.scanning, true, "a scan was running when High contrast was chosen")
    assert.equal(p.closed, true, "Escape closed the board")
    assert.ok(eventually(() => (config() || {}).palette === "contrast"), `High contrast is saved: ${JSON.stringify(config())}`)
  })
})

test("a failed omarchy-bar set shows a short plain note and leaves the setting off", { skip }, () => {
  withBoard(lastScan(), ({ play, barFails }) => {
    barFails()
    const p = play("bar-icon-fail")
    assert.equal(p.failed, true)
    assert.equal(p.always.on, false)
    assert.ok(p.note, "the note shows")
    assert.equal(p.note.plain, true, "as plain text")
    assert.doesNotMatch(p.note.text, /<|Error:/, "never the raw error output")
  })
})

// A scan with every Docker finding the scanner writes, on top of the preview scan.
function dockerScan(look) {
  const { DOCKER_SAMPLES } = require("./docker-samples")
  const document = lastScan()
  const findings = DOCKER_SAMPLES.filter((f) => f.kind !== "tool-docker-failed")
  document.findings = findings.concat(document.findings)
  document.config = { ...document.config, docker: true, docker_updates: true, ...look }
  return document
}

// ---- Deep Docker security scan: every card it writes, and its Checks card, in each look.
function deepScan(look) {
  const { DEEP_SAMPLES, DEEP_VIEW } = require("./docker-deep-samples")
  const { DOCKER_SAMPLES } = require("./docker-samples")
  const document = lastScan()
  // One card per kind, plus the known-exploited one for its Urgent shape: the scenario must finish
  // inside the harness's 20 second watchdog, and docker-deep-board.test.js checks every card's words.
  // The scanner never writes both database notes at once, and they share an id. The year-old
  // image is the card the scenario tabs to Dismiss as expected on.
  const ancient = DOCKER_SAMPLES.filter((f) => f.params.container === "db-ancient")
  const picked = DEEP_SAMPLES.filter((f, i, all) => f.kind !== "tool-trivy-db-failed"
    && (all.findIndex((g) => g.kind === f.kind) === i || f.id === "docker:vuln:api200000000"))
  document.findings = picked.concat(ancient, document.findings)
  document.config = { ...document.config, docker: true, docker_deep: true, ...look }
  document.dockerDeep = DEEP_VIEW
  return document
}

const LOOKS = [["Theme default", {}], ["Colorblind-safe", { palette: "colorblind" }],
  ["High contrast with Large text and Strong borders", { palette: "contrast", text_size: "large", borders: "strong" }]]

for (const [name, look] of LOOKS) {
  test(`${name}: every deep Docker scan card shows its words and shape, and the Checks card reads by shape and text`, { skip }, () => {
    const M = require("./load-model").loadModel()
    const document = deepScan(look)
    const expected = document.findings.filter((f) => f.category === "docker")
    withBoard(document, ({ play }) => {
      const p = play("docker-card")
      assert.deepEqual(p.cards.map((c) => c.id), expected.map((f) => f.id), "every deep scan finding is listed and picked")
      for (const card of p.cards) {
        const finding = expected.find((f) => f.id === card.id)
        for (const part of ["title", "why", "guidance", "command", "proof"]) assert.equal(card[part], true, `${card.id} shows its ${part}`)
        assert.equal(card.commandText, M.fixPlan(finding, (k) => k).command, `${card.id} offers the scanner's command to copy`)
        assert.ok(card.row && card.row.visible, `${card.id}: its row draws a shape`)
        assert.equal(card.row.text, M.STATUS[M.rowStatus(finding)].glyph, `${card.id}: its row's shape is its level's`)
        if (finding.kind.indexOf("tool-") === 0) assert.deepEqual([card.dismiss, card.coverageNote], [false, true], card.id)
        else if (finding.level !== "urgent") assert.equal(card.dismiss, true, `${card.id} offers Dismiss as expected`)
      }
      assert.ok(p.cards.some((c) => c.row.text === "\u25B2"), "known-exploited is Urgent, drawn as \u25B2")
      assert.ok(p.focus && p.focus.ring, `Tab reaches Dismiss as expected and draws its ring: ${p.tabs.length} stops, at the start ${JSON.stringify(p.atTab)}, ${JSON.stringify(p.tabs.slice(0, 12))} … ${JSON.stringify(p.tabs.slice(-8))}`)
      const deep = p.deep
      assert.ok(deep, "the Checks tab shows the Deep Docker security scan card")
      assert.equal(deep.toggle, true, "its switch is listed")
      const view = M.deepScanView(document, false, (k) => k)
      assert.deepEqual(deep.lines.map((l) => l.glyph), view.lines.map((l) => M.statusGlyph(l.status)), "each line leads with its state's shape")
      for (const line of deep.lines) assert.notEqual(line.text, "", "each shape has words beside it")
      assert.deepEqual([deep.last, deep.protectedHeading, deep.covers], [true, true, true])
      if (look.palette) {
        const colors = M.statusPalette(look.palette, p.look.light)
        const warning = deep.lines.find((l) => l.status === "warning")
        assert.equal(warning.color.toLowerCase(), colors.warning, "a warning line's shape is the palette's warning color")
      }
    })
  })
}

for (const [name, look] of LOOKS) {
  test(`${name}: every Docker card shows its title, reason, proof and fix, its row shows its shape, and Tab reaches Dismiss`, { skip }, () => {
    const M = require("./load-model").loadModel()
    const document = dockerScan(look)
    const expected = document.findings.filter((f) => f.category === "docker")
    withBoard(document, ({ play }) => {
      const p = play("docker-card")
      assert.deepEqual(p.cards.map((c) => c.id), expected.map((f) => f.id), "every Docker finding is listed and picked")
      for (const card of p.cards) {
        const finding = expected.find((f) => f.id === card.id)
        for (const part of ["title", "why", "guidance", "command", "proof"]) assert.equal(card[part], true, `${card.id} shows its ${part}`)
        assert.equal(card.commandText, M.fixPlan(finding, (k) => k).command, `${card.id} offers the scanner's command to copy`)
        assert.ok(card.row && card.row.visible, `${card.id}: its row draws a shape`)
        assert.equal(card.row.text, M.STATUS[M.rowStatus(finding)].glyph, `${card.id}: its row's shape is its level's`)
        assert.equal(card.acknowledge, true, `${card.id} can be acknowledged`)
        if (finding.kind.indexOf("tool-") === 0) {
          assert.deepEqual([card.dismiss, card.coverageNote], [false, true], `${card.id}: a check that cannot run says why it cannot be dismissed`)
        } else {
          assert.equal(card.dismiss, true, `${card.id} offers Dismiss as expected`)
        }
      }
      assert.ok(p.cards.some((c) => c.row.text === "\u25C6"), "a year-old image is a Warning, drawn as \u25C6")
      assert.ok(p.cards.some((c) => c.row.text === "\u25CF"), "an old image is Quiet, drawn as \u25CF")
      assert.ok(p.focus, `Tab reaches Dismiss as expected: ${JSON.stringify(p.tabs)}`)
      assert.equal(p.focus.ring, true, "its focus ring shows")
      assert.ok(p.focus.ringWidth >= 2, `the ring is at least 2px: ${p.focus.ringWidth}`)
      assert.deepEqual(p.checks, [true, true], "the Checks tab lists both Docker switches")
      if (look.text_size === "large") {
        const plain = withLook(null)
        assert.equal(p.look.titlePx, Math.round(plain.titlePx * 1.25), "Large text is larger")
        for (const width of p.look.cardBorders) assert.ok(width >= 2, `a strong border is 2px: ${width}`)
      }
      if (look.palette) {
        const colors = M.statusPalette(look.palette, p.look.light)
        assert.deepEqual(p.look.tints.slice(0, 3).map((c) => c.toLowerCase()), [colors.urgent, colors.warning, colors.quiet])
      }
    })
  })
}

// A scan with every machine scan finding the scanner writes, on top of the preview scan.
function machineScan(look) {
  const { MACHINE_SAMPLES, MACHINE_SUMMARY } = require("./machine-samples")
  const document = lastScan()
  document.findings = MACHINE_SAMPLES.concat(document.findings)
  document.machine = MACHINE_SUMMARY
  document.config = { ...document.config, runtimes: true, kernel_cves: true, ...look }
  return document
}

for (const [name, look] of [["Theme default", {}], ["Colorblind-safe", { palette: "colorblind" }],
  ["High contrast with Large text and Strong borders", { palette: "contrast", text_size: "large", borders: "strong" }]]) {
  test(`${name}: every developer tool and kernel card shows its title, reason, exposure, proof and fix, and Tab reaches Dismiss`, { skip }, () => {
    const M = require("./load-model").loadModel()
    const document = machineScan(look)
    const expected = document.findings.filter((f) => f.category === "runtimes" || f.category === "kernel")
    withBoard(document, ({ play }) => {
      const p = play("machine-card")
      assert.deepEqual(p.cards.map((c) => c.id), expected.map((f) => f.id), "every machine finding is listed and picked")
      for (const card of p.cards) {
        const finding = expected.find((f) => f.id === card.id)
        for (const part of ["title", "why", "guidance", "command", "proof", "reach"]) assert.equal(card[part], true, `${card.id} shows its ${part}`)
        assert.equal(card.commandText, M.fixPlan(finding, (k) => k).command, `${card.id} offers the scanner's command to copy`)
        assert.ok(card.row && card.row.visible, `${card.id}: its row draws a shape`)
        assert.equal(card.row.text, M.STATUS[M.rowStatus(finding)].glyph, `${card.id}: its row's shape is its level's`)
        assert.equal(card.acknowledge, true, `${card.id} can be acknowledged`)
        if (finding.kind.indexOf("tool-") === 0) assert.deepEqual([card.dismiss, card.coverageNote], [false, true], `${card.id}: says why it cannot be dismissed`)
        else if (finding.level === "urgent") assert.deepEqual([card.dismiss, card.urgentNote], [false, true], `${card.id}: an urgent card says why it cannot be dismissed`)
        else assert.equal(card.dismiss, true, `${card.id} offers Dismiss as expected`)
        if (finding.kind === "kernel-cve") {
          assert.ok(card.reachText.startsWith(M.EXPOSURE[finding.reach] ? M.EXPOSURE[finding.reach].glyph : "?"), `${card.id}: the exposure leads with its shape: ${card.reachText}`)
        }
        if (finding.cves.length > 0) assert.equal(card.nvdOnly, true, `${card.id}: an upstream CVE links to NVD, not the Arch tracker`)
      }
      assert.ok(p.cards.some((c) => c.row.text === "\u25B2"), "an active exposure is Urgent, drawn as \u25B2")
      assert.ok(p.cards.some((c) => c.row.text === "\u25CF"), "a module not loaded is Quiet, drawn as \u25CF")
      assert.ok(p.focus, `Tab reaches Dismiss as expected: ${JSON.stringify(p.tabs)}`)
      assert.equal(p.focus.ring, true, "its focus ring shows")
      assert.ok(p.focus.ringWidth >= 2, `the ring is at least 2px: ${p.focus.ringWidth}`)
      assert.equal(p.tile, true, "the Machine scan tile shows what was checked")
      assert.equal(p.look.posture.length, 4, "each posture tile, Machine scan included, shows its shape")
      assert.deepEqual(p.checks, [true, true], "the Checks tab lists both machine scan switches")
      assert.ok(p.machine.length > 2 && p.machine.every(Boolean), `the Machine scan card shows every line: ${JSON.stringify(p.machine)}`)
      if (look.text_size === "large") {
        const plain = withLook(null)
        assert.equal(p.look.titlePx, Math.round(plain.titlePx * 1.25), "Large text is larger")
        for (const width of p.look.cardBorders) assert.ok(width >= 2, `a strong border is 2px: ${width}`)
      }
      if (look.palette) {
        const colors = M.statusPalette(look.palette, p.look.light)
        assert.deepEqual(p.look.tints.slice(0, 3).map((c) => c.toLowerCase()), [colors.urgent, colors.warning, colors.quiet])
      }
    })
  })
}
