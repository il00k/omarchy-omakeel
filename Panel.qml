import QtQuick
import QtQuick.Controls as Controls
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// OmaKeel review board. The shell summons this panel for
// io.github.il00k.omakeel once the manifest declares the panel kind. It
// follows the panel lifecycle: opened, open(payloadJson), close().
//
// The board reads latest.json and never writes the system. It opens only
// allowlisted CVE tracker URLs, and only the folder or text file the scanner
// recorded, after open-check confirms it on disk at click time and
// Model.openTarget accepts the answer. Fixes and proof are copied
// with wl-copy; OmaKeel never runs a command.
Item {
  id: root

  property var shell: null
  property var manifest: null
  property bool opened: false
  property bool hiding: false

  readonly property string pluginId: (root.manifest && root.manifest.id)
    ? String(root.manifest.id) : "io.github.il00k.omakeel"
  readonly property string stateDir: (Quickshell.env("XDG_STATE_HOME") || (Quickshell.env("HOME") + "/.local/state")) + "/omakeel"
  readonly property string barLock: Model.barIconLock(Quickshell.env("XDG_RUNTIME_DIR"), root.stateDir)
  readonly property string scannerPath: String(Qt.resolvedUrl("bin/omakeel-scan")).replace(/^file:\/\//, "")
  readonly property var formatLocale: Qt.locale(Commons.I18n.formatLocale)
  readonly property var defaultConfig: ({ host_cves: true, kernel: true, exposure: true })

  property var doc: null
  // ok | none | error, from the last read-latest run (Model.readLatestResult).
  property string load: "none"
  readonly property string surface: Model.surfaceState(load, busy, scanFailed, summary, doc ? doc.findings : [])
  property var queue: []
  property bool busy: false
  property bool scanFailed: false
  property string lastError: ""
  property bool scanAttempted: false
  property bool latestReread: false
  property string copiedKey: ""
  property string filter: "all"
  property string query: ""
  property int selectedIndex: 0
  property string selectedId: ""
  property var rows: []
  // findings | mcp | checks: the tab the left and right panes show.
  property string view: "findings"
  // The Quick Start covers the board under the header while open. The tab
  // under it stays as it was, so closing it returns to the same place.
  property bool quickStart: false
  property string promptTarget: Model.TARGETS[0].id
  // Send to agent, as the Model.sendReduce state machine. The finding is
  // captured at the click, so a reply never lands on another card, and the
  // launch waits in send.argv until the user confirms it.
  property var send: Model.SEND_IDLE
  readonly property string sendState: send.state
  readonly property string sendAgent: send.agent
  // Pin, Dismiss and Restore, as the Model.actionReduce state machine. The
  // runner tags each run with the serial of the action that queued it, 0 for
  // any other command, so only that action's run can settle it.
  property var action: Model.ACTION_IDLE
  property int runningAction: 0
  readonly property string actionStatus: Model.actionText(action, selectedId, strings.t)
  readonly property var selectedActions: Model.findingActions(selected)

  readonly property var summary: doc ? doc.summary : null
  readonly property var config: doc && doc.config ? doc.config : defaultConfig
  readonly property var counts: Model.filterCounts(doc ? doc.findings : [])
  readonly property var posture: Model.postureRows(doc, strings.t)
  readonly property var selected: rows.length > 0 && selectedIndex >= 0 && selectedIndex < rows.length
    ? rows[selectedIndex] : null
  readonly property string selectedLevel: Model.shownLevel(selected)
  readonly property var selectedDescribed: selected ? Model.describe(selected, strings.t) : null
  readonly property var selectedCves: selected ? Model.cveLinks(selected, strings.t) : []
  readonly property var selectedReach: selected ? Model.reachDetail(selected, strings.t) : []
  readonly property var selectedFix: selected ? Model.fixPlan(selected, strings.t) : null
  readonly property var selectedTarget: selected ? Model.openTarget(selected.evidence) : null
  readonly property string selectedCopyPath: selected ? Model.copyablePath(selected.evidence) : ""
  readonly property var selectedPaths: selected ? Model.evidencePaths(selected.evidence) : []
  readonly property var selectedProof: selected ? Model.proofLines(selected.evidence) : []
  readonly property var selectedChips: selected ? Model.owaspChips(selected) : []
  readonly property var selectedDocs: selected ? Model.docLinks(selected) : []
  readonly property string selectedRule: selected && selected.params && typeof selected.params.rule === "string" && selected.params.rule !== ""
    ? strings.t("board.detail.rule").arg(selected.params.rule) : ""
  readonly property string selectedLine: selected && selected.params && typeof selected.params.line === "number"
    && selected.params.line >= 1 && Math.floor(selected.params.line) === selected.params.line
    ? strings.t("board.detail.line").arg(selected.params.line) : ""
  readonly property var mcp: Model.mcpView(doc)
  readonly property var switches: Model.switchRows(root.config, strings.t)
  readonly property var displayRows: Model.displayRows(root.look, root.barAlwaysShow, strings.t)
  readonly property var prereqs: Model.prereqRows(doc, strings.t)
  readonly property var machine: Model.machineCard(doc, strings.t, doc ? root.scannedText(doc.scannedAt) : "")
  // The Deep Docker security scan card on the Checks tab: its state, line by line, while a scan runs too.
  readonly property var deepScan: Model.deepScanView(doc, root.busy, strings.t)
  readonly property string sendStatus: {
    if (root.sendState === "reading") return strings.t("send.reading")
    if (root.sendState === "cancelled") return strings.t("send.cancelled")
    if (root.sendState === "none") return strings.t("send.none")
    if (root.sendState === "unsupported") return root.sendAgent !== ""
      ? strings.t("send.unsupported").arg(root.sendAgent) : strings.t("send.unsupported.bare")
    if (root.sendState === "failed") return strings.t("send.failed")
    if (root.sendState === "sent") return strings.t("send.sent").arg(root.sendAgent)
    return ""
  }

  // The look picked under Checks > Display, parsed once from the document.
  // The default is the theme's own colors with normal text and borders; every
  // status shows its shape in every palette.
  readonly property var look: Model.displaySettings(root.config)
  readonly property real textScale: root.look.textScale
  // Light or dark, from the popup background, picks each palette's colors.
  readonly property bool lightSurface: Model.isLight(Commons.Color.popups.background.r,
    Commons.Color.popups.background.g, Commons.Color.popups.background.b)
  // null for Theme default, which keeps the theme's own tokens below.
  readonly property var statusColors: Model.statusPalette(root.look.palette, root.lightSurface)
  readonly property var themeStatus: ({ urgent: Commons.Color.urgent, warning: Commons.Color.warning, ok: Commons.Color.accent, quiet: Commons.Color.muted })
  readonly property bool contrastText: root.statusColors !== null && root.statusColors.text !== ""
  readonly property var borderLook: Model.borderStyle(root.look.strongBorders, root.look.palette)
  readonly property int edgeWidth: Math.max(root.borderLook.width, Style.space(root.borderLook.width))
  // Tab puts the board in keyboard mode: buttons, links and chips then take
  // the focus and draw a ring. A click with the pointer leaves it, so the board
  // looks as it always did until someone presses Tab.
  property bool keyboardFocus: false
  // The bar icon's alwaysShow, as the Model.barIconReduce state machine: what
  // the switch shows, the write running and the one queued behind it, and
  // whether the last write failed. barReadGen is the gen the running read
  // started at, so a read that a later choice or write overtook is dropped.
  property var barIcon: Model.BAR_ICON_IDLE
  property int barReadGen: 0
  readonly property bool barAlwaysShow: root.barIcon.shown
  readonly property bool barIconFailed: root.barIcon.failed

  property color background: Commons.Color.popups.background
  property color foreground: root.contrastText ? root.statusColors.text : Commons.Color.popups.text
  property color border: Commons.Color.popups.border
  property color scrim: Commons.Color.menu.scrim
  // Buttons draw their label in the theme's foreground, or the High contrast text.
  readonly property color buttonText: root.contrastText ? root.foreground : Commons.Color.foreground
  // Secondary text: the foreground at SECONDARY_ALPHA, readable on every
  // theme, or at full strength with High contrast.
  readonly property color secondaryText: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, Model.secondaryAlpha(root.look.palette))
  readonly property int cornerRadius: Style.cornerRadius
  // Board size. The board draws its own fullscreen overlay, so it sizes its
  // own card: the default compact card, an expanded card that fills the
  // screen with a comfortable margin, or a size the user dragged out with the
  // bottom-right grip. The scanner keeps the dragged size in its config, since
  // the shell unloads this item on every close, and the board reads it back
  // from latest.json. Every size is clamped to the screen, less the outer
  // gaps, so the card never runs off an edge.
  readonly property int sizeMargin: Math.max(Style.space(24), Style.gapsOut * 2)
  readonly property int maxCardWidth: Math.max(1, overlay.width - Style.gapsOut * 2)
  readonly property int maxCardHeight: Math.max(1, overlay.height - Style.gapsOut * 2)
  // The smallest board grows with the text size, so Large text still leaves
  // the findings list room for a whole row: the filter tabs and the header
  // grow with the text, and at the normal minimum they would take it all.
  readonly property int minCardWidth: Math.min(Math.round(Style.space(640) * root.textScale), maxCardWidth)
  readonly property int minCardHeight: Math.min(Math.round(Style.space(420) * root.textScale), maxCardHeight)
  readonly property int compactWidth: Math.min(Style.space(980), maxCardWidth)
  readonly property int compactHeight: Math.min(Style.space(680), maxCardHeight)
  readonly property bool expanded: boardSize.expanded
  // The dragged size, whether the board is expanded, and their save, as the
  // Model.sizeReduce state machine. A width or height of 0 is the default
  // compact size.
  property var boardSize: Model.SIZE_START
  // The first read of latest.json brings the saved size. The card waits for it
  // before it shows, or every open would jump from the default size.
  property bool sizeReady: false

  function clampWidth(value) {
    return Math.round(Math.max(minCardWidth, Math.min(value, maxCardWidth)))
  }

  function clampHeight(value) {
    return Math.round(Math.max(minCardHeight, Math.min(value, maxCardHeight)))
  }

  // Expand fills the screen. Restore goes back to the dragged size, or to the
  // default when the board was never dragged.
  function toggleExpanded() {
    // Before the saved size is known, a toggle would start from the wrong one.
    if (root.sizeReady) root.sizeEvent({ type: "toggle" })
  }

  readonly property int cardWidth: expanded
    ? Math.max(compactWidth, overlay.width - sizeMargin * 2)
    : clampWidth(boardSize.width > 0 ? boardSize.width : compactWidth)
  readonly property int cardHeight: expanded
    ? Math.max(compactHeight, overlay.height - sizeMargin * 2)
    : clampHeight(boardSize.height > 0 ? boardSize.height : compactHeight)

  // On a short card the drift line, the count tiles and the posture strip
  // would leave the findings list no height at all, so they give way to it.
  // The filter tabs still show the counts, and a bad posture is a finding in
  // the list.
  readonly property bool shortCard: cardHeight < Style.space(640)

  // A row holds a title and a subtitle, so it grows with the text.
  readonly property int findingRowHeight: Math.round(Style.space(54) * root.textScale)

  // The reader's exit normally shows the card. This is for a reader that never
  // exits, so it waits longer than a read takes on a busy machine.
  Timer {
    interval: 2000
    running: root.opened && !root.sizeReady
    onTriggered: root.sizeReady = true
  }

  // Each save is one scanner run that only writes the config and copies the
  // size into latest.json. It stays out of the scan queue, so it never waits
  // behind a scan, shows the board as busy, or starts a scan.
  function sizeEvent(event) {
    var running = root.boardSize.saving
    root.boardSize = Model.sizeReduce(root.boardSize, event)
    var next = root.boardSize.saving
    if (!next || next === running) return
    sizeSaver.command = ["python3", root.scannerPath].concat(Model.sizeArgs(next))
    sizeSaver.running = true
  }

  Process {
    id: sizeSaver
    stderr: StdioCollector { id: sizeSaverError; waitForEnd: true }
    onExited: function(exitCode) {
      // A save that close() stopped has nothing pending and is no failure.
      if (exitCode !== 0 && Model.sizeUnsaved(root.boardSize)) console.warn("omakeel: the board size was not saved:", Model.errorLine(sizeSaverError.text))
      root.sizeEvent({ type: "saved", exitCode: exitCode })
    }
  }

  // Closing the board unloads this item, which kills a save still running.
  // Hand what is not saved to a detached run so it is not lost, and stop the
  // running one first so an older size cannot land after it. A drag still held
  // counts as let go. close() does this while the board is whole.
  function handOffSize() {
    var values = Model.sizeUnsaved(root.boardSize)
    if (!values) return
    if (sizeSaver.running) sizeSaver.signal(9)
    Quickshell.execDetached(["python3", root.scannerPath].concat(Model.sizeArgs(values)))
    root.sizeEvent({ type: "handoff" })
  }

  // For an unload that did not go through close().
  Component.onDestruction: { root.handOffSize(); root.handOffSaves() }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function open(payloadJson) {
    root.opened = true
    root.filter = "all"
    root.query = ""
    root.view = "findings"
    root.quickStart = false
    root.sendEvent({ type: "reset" })
    searchField.text = ""
    root.selectedIndex = 0
    root.selectedId = ""
    root.keyboardFocus = false
    root.readLatest()
    root.readBarIcon()
    root.rebuildRows()
    Qt.callLater(function() { keyCatcher.forceActiveFocus() })
  }

  function close() {
    root.handOffSize()
    root.handOffSaves()
    root.opened = false
    root.sendEvent({ type: "reset" })
    if (root.hiding) return
    root.hiding = true
    if (root.shell && typeof root.shell.hide === "function")
      root.shell.hide(root.pluginId)
    root.hiding = false
  }

  function rememberSelection() {
    root.selectedId = root.selected && root.selected.id ? String(root.selected.id) : ""
  }

  function rebuildRows() {
    // Keep the finding the user chose. An empty selectedId means a fresh
    // open, so the reset list starts at its first row instead of the
    // leftover first row of the previous filter.
    var keepId = root.selectedId
    root.rows = Model.boardFindings(root.doc ? root.doc.findings : [], root.filter, root.query)
    var found = Model.indexOfFinding(root.rows, keepId)
    if (root.rows.length === 0) root.selectedIndex = 0
    else if (found >= 0) root.selectedIndex = found
    else root.selectedIndex = 0
    root.rememberSelection()
    root.sendEvent({ type: "rows", finding: root.selected, t: strings.t })
    if (root.selectedId !== keepId) detailFlick.contentY = 0
    Qt.callLater(function() {
      if (root.rows.length > 0) findingList.positionViewAtIndex(root.selectedIndex, ListView.Contain)
    })
  }

  function selectIndex(index) {
    if (root.rows.length === 0) return
    root.selectedIndex = Math.max(0, Math.min(index, root.rows.length - 1))
    root.rememberSelection()
    // A send status belongs to the card it was sent from; moving on clears it.
    root.sendEvent({ type: "reset" })
    root.actionEvent({ type: "select", finding: root.selectedId })
    findingList.positionViewAtIndex(root.selectedIndex, ListView.Contain)
    detailFlick.contentY = 0
  }

  // Switches between the findings, MCP and Checks tabs. MCP needs servers in
  // the document, so the tab cannot open without them, and a rescan that
  // removes them moves the board back to findings.
  function setView(next) {
    var target = Model.boardView(next, root.mcp)
    if (target === root.view) return
    root.view = target
    // The search box hides with the findings tab and takes the keys with it.
    keyCatcher.forceActiveFocus()
  }

  onMcpChanged: root.view = Model.boardView(root.view, root.mcp)
  // MCP and Checks share one pane, so each tab starts at its top.
  onViewChanged: otherFlick.contentY = 0

  function keyName(key, modifiers) {
    var shift = (modifiers & Qt.ShiftModifier) !== 0
    if (key === Qt.Key_J) return "j"
    if (key === Qt.Key_K) return "k"
    if (key === Qt.Key_Down) return shift ? "shiftdown" : "down"
    if (key === Qt.Key_Up) return shift ? "shiftup" : "up"
    if (key === Qt.Key_PageDown) return "pagedown"
    if (key === Qt.Key_PageUp) return "pageup"
    return ""
  }

  readonly property var scrollPanes: ({ quickstart: quickStartFlick, detail: detailFlick, other: otherFlick })

  // The item with the keys. Tab can move it below a pane's fold, so in
  // keyboard mode the pane scrolls it, ring and all, into view. If the item
  // with the keys goes away, as a button the list rebuilds or disables, the
  // keys would fall to the window and Escape would no longer close the board,
  // so they go back to the board.
  readonly property Item focusedItem: card.Window.activeFocusItem
  onFocusedItemChanged: {
    if (!root.opened) return
    var item = root.focusedItem
    if (item === null || item === card.Window.contentItem) Qt.callLater(root.reclaimKeys)
    else if (root.keyboardFocus) root.revealInPane(item)
  }

  function reclaimKeys() {
    var item = root.focusedItem
    if (root.opened && (item === null || item === card.Window.contentItem)) keyCatcher.forceActiveFocus()
  }

  // Scrolls the nearest pane around item so all of it shows, with room for
  // the focus ring outside it.
  function revealInPane(item) {
    var pane = item.parent
    while (pane && (pane.contentY === undefined || pane.contentItem === undefined)) pane = pane.parent
    if (!pane) return
    var room = Style.space(8)
    var top = item.mapToItem(pane.contentItem, 0, 0).y - room
    var bottom = top + item.height + room * 2
    var maxY = Math.max(0, pane.contentHeight - pane.height)
    if (top < pane.contentY) pane.contentY = Math.max(0, top)
    else if (bottom > pane.contentY + pane.height) pane.contentY = Math.min(maxY, bottom - pane.height)
  }

  function selectDelta(delta) {
    if (root.rows.length === 0) return
    root.selectIndex((root.selectedIndex + delta + root.rows.length) % root.rows.length)
  }

  function setFilter(next) {
    root.filter = next
    root.rebuildRows()
  }

  function setQuery(next) {
    root.query = next
    root.rebuildRows()
  }

  // latest.json is watched, never loaded, by this FileView: preload and every
  // read are off, so an oversized file is never pulled into shell memory here.
  // A change only triggers the bounded reader below.
  FileView {
    id: latestFile
    path: root.stateDir + "/latest.json"
    watchChanges: true
    preload: false
    blockAllReads: true
    printErrors: false
    onFileChanged: root.readLatest()
    Component.onCompleted: root.readLatest()
  }

  // Reads latest.json through `omakeel-scan read-latest`, which refuses a file
  // over 4 MiB (or anything that is not a regular file) before reading it and
  // otherwise prints at most 4 MiB. Exit 3 means there is no scan yet.
  Process {
    id: latestReader
    command: ["python3", root.scannerPath, "read-latest"]
    stdout: StdioCollector {
      id: latestText
      waitForEnd: true
    }
    // The exit comes after stdout has ended, so the collected text is complete.
    onExited: function(code) {
      root.applyLatest(code, latestText.text)
    }
  }

  function readLatest() {
    if (latestReader.running) {
      root.latestReread = true
      return
    }
    latestReader.running = true
  }

  function applyLatest(exitCode, text) {
    var result = Model.readLatestResult(exitCode, text)
    root.load = result.load
    root.doc = result.doc
    if (result.doc) root.sizeEvent({ type: "document", config: result.doc.config })
    root.sizeReady = true
    // The bar widget may start the same first scan; --if-missing makes the
    // second one wait for the scan lock, find latest.json, and stop.
    if (result.load === "none" && !root.scanAttempted) {
      root.scanAttempted = true
      root.runScanner(["scan", "--if-missing"])
    }
    root.rebuildRows()
    if (root.latestReread) {
      root.latestReread = false
      root.readLatest()
    } else {
      root.actionEvent({ type: "read" })
    }
  }

  Process {
    id: runner
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.lastError = Model.errorLine(text)
    }
    // The exit comes after stderr has ended, so lastError is this run's.
    onExited: function(exitCode) {
      root.busy = false
      root.actionEvent({ type: "exited", serial: root.runningAction, exitCode: exitCode, error: root.lastError })
      // A refused pin, dismiss or restore says why in the detail pane; only a scan that fails is a scan failure.
      root.scanFailed = exitCode !== 0 && root.runningAction === 0
      root.runningAction = 0
      root.readLatest()
      root.pumpQueue()
    }
  }

  // Each run is an argv array for the scanner, never a shell line.
  function runScanner(args, actionSerial) {
    root.queue = root.queue.concat([{ argv: args, action: actionSerial || 0 }])
    root.pumpQueue()
  }

  function pumpQueue() {
    if (runner.running || root.queue.length === 0) return
    var next = root.queue[0]
    root.queue = root.queue.slice(1)
    root.busy = true
    root.scanFailed = false
    root.lastError = ""
    root.runningAction = next.action
    runner.command = ["python3", root.scannerPath].concat(next.argv)
    runner.running = true
  }

  function rescan() { runScanner(["scan"]) }

  function snooze(findingId, days) {
    runScanner(["snooze", findingId, "--days", String(days)])
  }

  function unsnooze(findingId) {
    runScanner(["unsnooze", findingId])
  }

  function actionEvent(event) {
    root.action = Model.actionReduce(root.action, event)
  }

  // Pin this change, Dismiss as expected, or Restore, for one finding id.
  // A pin also passes the card's pinToken (expect), so it accepts only that change.
  function startAction(kind, findingId, expect) {
    var before = root.action.serial
    root.actionEvent({ type: "start", kind: kind, finding: findingId, expect: expect })
    if (root.action.serial !== before) root.runScanner(Model.actionArgs(kind, findingId, expect), root.action.serial)
  }

  function setSwitch(key, on) {
    runScanner(["config", "--set", key + "=" + (on ? "on" : "off")])
    runScanner(["scan"])
  }

  // A Display choice. The look is the scanner's config and saves without a
  // rescan; the bar icon is the bar's own setting.
  function chooseDisplay(key, value) {
    if (key === "bar_icon") root.setBarIcon(value === "always")
    else root.displaySaveEvent({ type: "choose", key: key, value: value })
  }

  // Display saves, as the Model.displaySaveReduce state machine, in a process
  // of their own: like the board size they only write the config and copy it
  // into latest.json, so they never wait behind a scan or start one.
  property var displaySave: Model.DISPLAY_SAVE_IDLE

  function displaySaveEvent(event) {
    root.displaySave = Model.displaySaveReduce(root.displaySave, event)
    if (displaySaver.running) return
    root.displaySave = Model.displaySaveReduce(root.displaySave, { type: "start" })
    if (root.displaySave.saving === null) return
    displaySaver.command = ["python3", root.scannerPath].concat(Model.displaySaveArgs(root.displaySave.saving))
    displaySaver.running = true
  }

  Process {
    id: displaySaver
    stderr: StdioCollector { id: displaySaverError; waitForEnd: true }
    onExited: function(exitCode) {
      if (exitCode !== 0 && root.displaySave.saving !== null) console.warn("omakeel: the display choice was not saved:", Model.errorLine(displaySaverError.text))
      root.displaySaveEvent({ type: "saved" })
    }
  }

  // Closing the board unloads it, which kills a run still saving. What is not
  // saved, a Display choice or the latest Bar icon choice, goes to a detached
  // run instead. A running Display save is stopped first: it is one process,
  // so a killed one writes nothing. A Bar icon write may live on in a child
  // process, so the hand-off waits for the write lock instead.
  function handOffSaves() {
    var look = Model.displayUnsaved(root.displaySave)
    if (look) {
      if (displaySaver.running) displaySaver.signal(9)
      Quickshell.execDetached(["python3", root.scannerPath].concat(Model.displaySaveArgs(look)))
      root.displaySave = Model.displaySaveReduce(root.displaySave, { type: "handoff" })
    }
    if (root.barIcon.writing !== null || root.barIcon.queued !== null) {
      // The running write is left to finish, or to the unload; the hand-off
      // waits for its lock, so the latest choice always lands last.
      Quickshell.execDetached(Model.barIconArgs(root.pluginId, root.barIcon.shown, root.barLock))
      root.barIcon = Model.BAR_ICON_IDLE
    }
  }

  // The bar icon's alwaysShow lives in the shell's settings, so the board reads
  // and writes it only through Omarchy's own CLI, which goes through the
  // shell's IPC and its config writer. Both are argv runs, never a shell line.
  Process {
    id: barReader
    command: Model.barIconReadArgs(root.pluginId)
    stdout: StdioCollector { id: barReaderText; waitForEnd: true }
    // The exit comes after stdout has ended, so the text is complete.
    // A read that a choice or a write overtook is dropped and read again.
    onExited: function(exitCode) {
      var started = root.barReadGen
      root.barIconEvent({ type: "read", gen: started, on: Model.barSettingOn(exitCode, barReaderText.text) })
      if (started !== root.barIcon.gen && root.barIcon.writing === null) root.readBarIcon()
    }
  }

  Process {
    id: barSetter
    // A failure, such as an icon that is not on the bar, gets a short note of
    // its own. The next queued choice is written, else the result is read back.
    onExited: function(exitCode) {
      // A write that close() stopped and handed off has nothing left to settle.
      if (root.barIcon.writing === null) return
      root.barIconEvent({ type: "written", ok: exitCode === 0 })
      if (root.barIcon.writing === null) root.readBarIcon()
    }
  }

  function barIconEvent(event) {
    root.barIcon = Model.barIconReduce(root.barIcon, event)
    if (root.barIcon.writing !== null && !barSetter.running) {
      barSetter.command = Model.barIconArgs(root.pluginId, root.barIcon.writing, root.barLock)
      barSetter.running = true
    }
  }

  // A read already running started before now, so it will be dropped and
  // this one runs once it ends.
  function readBarIcon() {
    if (barReader.running) return
    root.barReadGen = root.barIcon.gen
    barReader.running = true
  }

  function setBarIcon(on) {
    root.barIconEvent({ type: "choose", on: on })
  }

  Timer {
    id: copiedTimer
    interval: 1600
    onTriggered: root.copiedKey = ""
  }

  // Copies text with wl-copy. The key tells the card which "Copied" note to
  // show. Each copy is its own detached run: a shared Process ignores a new
  // command while the last copy is still running, so a quick second click
  // would copy nothing.
  function copyText(key, text) {
    if (!text) return
    root.copiedKey = key
    copiedTimer.restart()
    Quickshell.execDetached(["wl-copy", "--", text])
  }

  // The keys go back to the board, so j and k never type into the search box
  // hidden under the Quick Start, and Escape reaches the Quick Start first.
  function toggleQuickStart() {
    root.quickStart = !root.quickStart
    keyCatcher.forceActiveFocus()
  }

  function openHelp() {
    Qt.openUrlExternally(Model.HELP_URL)
  }

  function openCve(url) {
    var safe = Model.safeUrl(url)
    if (safe === "") return
    Qt.openUrlExternally(safe)
  }

  // Send to agent, on an explicit click only: read the default agent id, then
  // show the confirmation with the mapped harness. Only confirmSend launches
  // it. Both steps are argv arrays. Nothing launches for "" (no default) or
  // an unknown id.
  function sendEvent(event) {
    root.send = Model.sendReduce(root.send, event)
  }

  function startSend() {
    if (!root.selected) return
    root.sendEvent({ type: "start", finding: root.selected })
    if (root.sendState !== "reading") return
    var serial = root.send.serial
    var lookup = agentLookupComponent.createObject(root, { serial: serial })
    if (lookup === null) {
      root.sendEvent({ type: "agent", serial: serial, exitCode: -1, output: "", t: strings.t })
      return
    }
    lookup.running = true
  }

  function confirmSend() {
    var argv = root.send.argv
    root.sendEvent({ type: "confirm" })
    if (root.sendState === "sent") root.launchAgent(argv, root.send.serial)
  }

  function cancelSend() {
    root.sendEvent({ type: "cancel" })
  }

  // A terminal lives as long as its window, so each launch gets a Process of
  // its own; a shared one would refuse the next send until the window closed.
  // Its exit carries the send's serial, so a window closed after the user
  // moved on cannot mark a later send failed, and the Process is destroyed
  // once it ends.
  Component {
    id: launchComponent
    Process {
      property int serial: 0
      onExited: function(exitCode) {
        root.sendEvent({ type: "launched", serial: serial, exitCode: exitCode })
        destroy()
      }
    }
  }

  function launchAgent(argv, serial) {
    var launch = launchComponent.createObject(root, { command: argv, serial: serial })
    if (launch === null) {
      root.sendEvent({ type: "launched", serial: serial, exitCode: -1 })
      return
    }
    launch.running = true
  }

  // Each default-agent lookup gets a Process of its own, like a launch: a
  // shared one still exiting after a reset would swallow the next click. The
  // exit carries the send's serial, so a late reply from a reset send is
  // ignored. The exit comes after stdout has ended, so the read resolves here
  // once, with the full output: a failed read with empty output is a failure,
  // not "no default agent".
  Component {
    id: agentLookupComponent
    Process {
      property int serial: 0
      command: ["omarchy-default-agent"]
      stdout: StdioCollector {
        id: agentText
        waitForEnd: true
      }
      onExited: function(exitCode) {
        root.sendEvent({ type: "agent", serial: serial, exitCode: exitCode, output: agentText.text, t: strings.t })
        destroy()
      }
    }
  }

  // Opens the folder or text file the scanner recorded. latest.json is only a
  // file, so its openKind is not trusted: open-check resolves symlinks and
  // stats the path now, and prints it only for a real folder or a regular,
  // non-executable text file. Model.openTarget then checks that answer too.
  function openSelectedTarget() {
    var target = root.selectedTarget
    if (!target || openCheck.running) return
    openCheck.command = ["python3", root.scannerPath, "open-check", "--", target.path]
    openCheck.running = true
  }

  Process {
    id: openCheck
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var checked = null
        try { checked = JSON.parse(text) } catch (e) { return }
        var target = Model.openTarget(checked)
        if (target) Qt.openUrlExternally(target.url)
      }
    }
  }

  // The color at a given opacity, for tints behind text.
  function tinted(color, alpha) {
    return Qt.rgba(color.r, color.g, color.b, alpha)
  }

  // The status colors as Qt colors: the palette's, or the theme's tokens.
  QtObject {
    id: statusPaint
    readonly property color urgent: root.statusColors ? root.statusColors.urgent : root.themeStatus.urgent
    readonly property color warning: root.statusColors ? root.statusColors.warning : root.themeStatus.warning
    readonly property color ok: root.statusColors ? root.statusColors.ok : root.themeStatus.ok
    readonly property color quiet: root.statusColors ? root.statusColors.quiet : root.themeStatus.quiet
  }

  // A state's color. Dismissed, unknown and the rest draw as quiet.
  function statusColor(state) {
    if (state === "urgent") return statusPaint.urgent
    if (state === "warning") return statusPaint.warning
    if (state === "ok") return statusPaint.ok
    return statusPaint.quiet
  }

  function levelColor(level) {
    return root.statusColor(level === "urgent" || level === "warning" ? level : "quiet")
  }

  // A state's shape color: the palette's, measured to clear 3:1, or the
  // theme's where it clears 3:1 here, else the text color.
  function shapeColor(state) {
    var color = root.statusColor(state)
    return root.statusColors !== null || Model.shapeReadable(color, root.background, root.foreground) ? color : root.foreground
  }

  function toneColor(tone) {
    return root.statusColor(Model.toneStatus(tone))
  }

  // A pixel size at the picked text size.
  function px(size) {
    return Math.round(size * root.textScale)
  }

  // A border color. Normal keeps each item's own alpha; Strong is opaque, in
  // the status color where the palette measured it, else in the text color.
  function edge(tint, alpha) {
    if (!root.look.strongBorders) return root.tinted(tint, alpha)
    return root.borderLook.tint ? root.tinted(tint, 1) : root.foreground
  }

  // A click with the pointer ends keyboard mode and gives the keys back to
  // the board, so no ring or focus fill stays behind.
  function pointerUsed() {
    if (!root.keyboardFocus) return
    root.keyboardFocus = false
    keyCatcher.forceActiveFocus()
  }

  function scannedText(stamp) {
    return stamp > 0 ? new Date(stamp * 1000).toLocaleString(root.formatLocale, Locale.ShortFormat) : ""
  }

  onDocChanged: root.rebuildRows()

  component Label: Text {
    textFormat: Text.PlainText
    color: root.foreground
    font.family: Style.font.family
    font.pixelSize: root.px(Style.font.body)
    wrapMode: Text.Wrap
  }

  // Secondary text: 11px, at SECONDARY_ALPHA contrast.
  component Caption: Label {
    color: root.secondaryText
    font.pixelSize: root.px(Style.font.bodySmall)
  }

  // A state's shape, in its status color, in every palette. The words beside
  // it stay in the text color.
  component StatusGlyph: Text {
    property string status: ""
    visible: text !== ""
    textFormat: Text.PlainText
    text: Model.statusGlyph(status)
    color: root.shapeColor(status)
    font.family: Style.font.family
    font.pixelSize: root.px(Style.font.body)
    font.bold: true
  }

  // The keyboard focus ring: a 2px outline just outside its item, in the text
  // color, shown only while Tab has put the focus there.
  component FocusRing: Rectangle {
    required property Item target
    anchors.fill: parent
    anchors.margins: -Style.space(3)
    radius: root.cornerRadius + Style.space(3)
    color: "transparent"
    border.color: root.foreground
    border.width: Math.max(2, Style.space(2))
    visible: root.keyboardFocus && target.activeFocus
    z: 10
  }

  // Every board button. In keyboard mode Tab reaches it, Enter or Space
  // presses it, and it draws the ring; until then it is the plain Omarchy
  // button, which a click never focuses. Only a tap with the pointer ends
  // keyboard mode: the button's hover says where the pointer rests, not what
  // pressed it, so Enter with the pointer over the button keeps the ring. The
  // press is seen above the button's own mouse area and passed on to it
  // unaccepted, so the button's click is untouched. It takes no hover and sets
  // no cursor, so the button's hover fill, tooltip and cursor stay its own.
  component KeyButton: Button {
    id: keyButton
    focusable: root.keyboardFocus
    fontSize: root.px(Style.font.body)
    foreground: root.buttonText

    MouseArea {
      anchors.fill: parent
      z: 20
      acceptedButtons: Qt.AllButtons
      onPressed: function(mouse) {
        root.pointerUsed()
        mouse.accepted = false
      }
    }
    FocusRing { target: keyButton }
  }

  // An underlined link: click it, or Tab to it and press Enter or Space.
  component LinkLabel: Label {
    id: link
    signal activated()
    font.underline: true
    activeFocusOnTab: root.keyboardFocus
    Keys.onReturnPressed: link.activated()
    Keys.onEnterPressed: link.activated()
    Keys.onSpacePressed: link.activated()

    MouseArea {
      anchors.fill: parent
      cursorShape: Qt.PointingHandCursor
      onClicked: { root.pointerUsed(); link.activated() }
    }
    FocusRing { target: link }
  }

  // The scroll bar on every pane that scrolls. It is always on while there is
  // more below, so a short board shows at a glance what scrolls, and it can be
  // dragged. It keeps one width, and its pane keeps room clear beside the
  // content whether it shows or not, so the text never moves or rewraps. The
  // handle inside widens and brightens under the pointer and in a drag.
  component PaneBar: Controls.ScrollBar {
    id: paneBar
    required property Flickable pane
    readonly property bool overflows: paneBar.pane.contentHeight > paneBar.pane.height + 1
    readonly property bool hot: paneBar.pressed || paneBar.hovered
    // The bar and a gutter beside it, on the right, or the left in a right-to-left language.
    readonly property real room: paneBar.width + Style.space(12)
    policy: paneBar.overflows ? Controls.ScrollBar.AlwaysOn : Controls.ScrollBar.AlwaysOff
    padding: 0
    hoverEnabled: true
    contentItem: Item {
      implicitWidth: Style.space(10)

      Rectangle {
        anchors.horizontalCenter: parent.horizontalCenter
        width: paneBar.hot ? parent.width : Style.space(6)
        height: parent.height
        radius: width / 2
        color: paneBar.hot ? root.foreground : root.tinted(root.foreground, Model.SCROLL_HANDLE_ALPHA)
        Behavior on width { NumberAnimation { duration: Style.duration(120); easing.type: Easing.OutCubic } }
      }
    }
    background: Item {
      Rectangle {
        anchors.horizontalCenter: parent.horizontalCenter
        width: Style.space(6)
        height: parent.height
        radius: width / 2
        color: root.tinted(root.foreground, Model.SCROLL_TRACK_ALPHA)
      }
    }
  }

  // A count tile for the header: a bold number over its label, tinted by level,
  // and led by the level's shape.
  component CountTile: BorderSurface {
    id: tile
    property string label: ""
    property int tally: 0
    property string status: "quiet"
    readonly property color tint: root.statusColor(tile.status)

    color: root.tinted(tile.tint, 0.12)
    borderSpec: Border.flat(root.edge(tile.tint, 0.45), root.edgeWidth)
    radius: root.cornerRadius
    padding: Style.space(8)
    height: tileColumn.implicitHeight + tile.contentTopInset + tile.contentBottomInset

    Column {
      id: tileColumn
      x: tile.contentLeftInset
      y: tile.contentTopInset
      width: tile.width - tile.contentLeftInset - tile.contentRightInset
      spacing: Style.space(2)

      Row {
        width: parent.width
        spacing: Style.space(6)

        StatusGlyph {
          id: tileGlyph
          status: tile.status
          anchors.verticalCenter: parent.verticalCenter
          font.pixelSize: root.px(Style.font.heading)
        }
        Label {
          width: parent.width - (tileGlyph.visible ? tileGlyph.width + parent.spacing : 0)
          text: Commons.I18n.formatNumber(tile.tally)
          font.pixelSize: root.px(Style.font.heading)
          font.bold: true
        }
      }
      Caption {
        width: parent.width
        text: tile.label
        elide: Text.ElideRight
      }
    }
  }

  // A titled card for one part of the detail pane. Its children stack inside.
  component Card: BorderSurface {
    id: card
    default property alias content: cardColumn.data
    property string heading: ""

    width: parent ? parent.width : 0
    radius: root.cornerRadius
    color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)
    borderSpec: Border.flat(root.edge(root.foreground, 0.14), root.edgeWidth)
    padding: Style.space(10)
    height: cardColumn.implicitHeight + card.contentTopInset + card.contentBottomInset

    Column {
      id: cardColumn
      x: card.contentLeftInset
      y: card.contentTopInset
      width: card.width - card.contentLeftInset - card.contentRightInset
      spacing: Style.space(6)

      Caption {
        width: parent.width
        visible: card.heading !== ""
        text: card.heading.toUpperCase()
        font.bold: true
        font.letterSpacing: 0.6
      }
    }
  }

  // A small tag: foreground text on a tint of its color, never colored text.
  // A badge for a state leads with its shape.
  component Badge: Rectangle {
    id: badge
    property string text: ""
    property color tint: statusPaint.quiet
    property string status: ""

    width: badgeRow.implicitWidth + Style.space(12)
    height: badgeRow.implicitHeight + Style.space(6)
    radius: root.cornerRadius
    color: root.tinted(badge.tint, 0.18)
    border.color: root.edge(badge.tint, 0.6)
    border.width: root.edgeWidth

    Row {
      id: badgeRow
      anchors.centerIn: parent
      spacing: Style.space(4)

      StatusGlyph {
        status: badge.status
        font.pixelSize: root.px(Style.font.bodySmall)
        anchors.verticalCenter: parent.verticalCenter
      }
      Label {
        text: badge.text
        font.pixelSize: root.px(Style.font.bodySmall)
        font.bold: true
        anchors.verticalCenter: parent.verticalCenter
      }
    }
  }

  // An OWASP tag. With a safe reference page it is underlined and opens that
  // page; without one it is plain text.
  component OwaspChip: Rectangle {
    id: chip
    property string tag: ""
    property string url: ""

    width: chipText.implicitWidth + Style.space(14)
    height: chipText.implicitHeight + Style.space(6)
    radius: root.cornerRadius
    color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.07)
    border.color: root.edge(root.foreground, 0.3)
    border.width: root.edgeWidth
    // A chip with a page is a link, so the keyboard reaches it too.
    activeFocusOnTab: root.keyboardFocus && chip.url !== ""
    Keys.onReturnPressed: root.openCve(chip.url)
    Keys.onEnterPressed: root.openCve(chip.url)
    Keys.onSpacePressed: root.openCve(chip.url)

    Label {
      id: chipText
      anchors.centerIn: parent
      text: chip.tag
      font.bold: true
      font.underline: chip.url !== ""
      font.pixelSize: root.px(Style.font.bodySmall)
    }
    MouseArea {
      anchors.fill: parent
      enabled: chip.url !== ""
      cursorShape: chip.url !== "" ? Qt.PointingHandCursor : Qt.ArrowCursor
      onClicked: { root.pointerUsed(); root.openCve(chip.url) }
    }
    FocusRing { target: chip }
  }

  // A tinted block for proof text and copyable commands.
  component Snippet: Rectangle {
    default property alias content: snippetColumn.data
    width: parent ? parent.width : 0
    height: snippetColumn.implicitHeight + Style.space(12)
    radius: root.cornerRadius
    color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.07)

    Column {
      id: snippetColumn
      x: Style.space(8)
      y: Style.space(6)
      width: parent.width - Style.space(16)
      spacing: Style.space(3)
    }
  }

  OverlayWindow {
    id: overlay
    shown: root.opened
    WlrLayershell.namespace: "omakeel-board"

    Rectangle {
      anchors.fill: parent
      color: root.scrim
    }

    MouseArea {
      anchors.fill: parent
      onClicked: root.close()
    }

    BorderSurface {
      id: card
      width: root.cardWidth
      height: root.cardHeight
      radius: root.cornerRadius
      anchors.centerIn: parent
      color: root.background
      borderSpec: Border.surfaceSpec("popups", "border", root.border, Math.max(1, Style.space(2)))
      padding: Style.spacing.panelPadding
      readonly property bool revealed: overlay.contentRevealed && root.sizeReady
      opacity: card.revealed ? 1 : 0
      scale: card.revealed ? 1 : 0.97

      Behavior on opacity {
        NumberAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic }
      }
      Behavior on scale {
        NumberAnimation {
          duration: Style.duration(180)
          easing.type: Easing.Bezier
          easing.bezierCurve: Style.easeOut
        }
      }

      MouseArea { anchors.fill: parent; onClicked: {} }

      // Until the card shows, it takes every click and does nothing with it, so
      // a click on what looks like an empty screen cannot turn a check off. It
      // blocks the pointer only: a disabled card would drop Escape too.
      MouseArea {
        anchors.fill: parent
        z: 3
        visible: !card.revealed
        hoverEnabled: true
        acceptedButtons: Qt.AllButtons
        onWheel: function(wheel) { wheel.accepted = true }
      }

      Item {
        id: keyCatcher
        anchors.fill: parent
        focus: true
        Keys.priority: Keys.BeforeItem
        Keys.onPressed: function(event) {
          // Tab and Shift+Tab put the board in keyboard mode before Qt moves
          // the focus, so the first press already reaches a button.
          if (event.key === Qt.Key_Tab || event.key === Qt.Key_Backtab) root.keyboardFocus = true
          // List keys move the findings list only, so the search box keeps j
          // and k. Scroll keys scroll the pane scrollPane names.
          var key = root.keyName(event.key, event.modifiers)
          var step = Model.listStep(root.view, key, searchField.activeFocus, root.quickStart)
          var pane = root.scrollPanes[Model.scrollPane(root.view, key, root.quickStart)]
          if (event.key === Qt.Key_Escape) {
            // Escape closes the Quick Start first, so it never closes the board under it.
            if (root.quickStart) root.toggleQuickStart()
            else root.close()
            event.accepted = true
          } else if (event.key === Qt.Key_F11) {
            // F11 expands or restores the board, as in most desktop apps.
            root.toggleExpanded()
            event.accepted = true
          } else if (pane) {
            pane.contentY = Model.scrollTo(pane.contentY, key, pane.height, pane.contentHeight, root.findingRowHeight)
            event.accepted = true
          } else if (step !== 0) {
            root.selectDelta(step)
            event.accepted = true
          }
        }

        Column {
          id: boardColumn
          anchors.fill: parent
          anchors.topMargin: card.contentTopInset
          anchors.rightMargin: card.contentRightInset
          anchors.bottomMargin: card.contentBottomInset
          anchors.leftMargin: card.contentLeftInset
          spacing: Style.space(10)

          // Header: title, scan time, and the count tiles
          Row {
            id: boardHeader
            width: parent.width
            spacing: Style.space(10)

            Column {
              width: parent.width - headerButtons.width - parent.spacing
              spacing: Style.space(4)

              Label {
                width: parent.width
                text: strings.t("title")
                font.pixelSize: root.px(Style.font.heading)
                font.bold: true
              }
              Caption {
                width: parent.width
                visible: root.doc !== null
                text: root.doc ? strings.t("scanned").arg(root.scannedText(root.doc.scannedAt)) : ""
              }
              Caption {
                width: parent.width
                visible: text !== "" && !root.shortCard
                text: root.summary && root.summary.drift ? Model.driftLine(root.summary.drift, strings.t) : ""
              }
            }

            Row {
              id: headerButtons
              spacing: Style.space(6)
              anchors.verticalCenter: parent.verticalCenter

              KeyButton {
                id: quickStartButton
                text: strings.t("board.quickstart")
                tooltipText: strings.t("board.quickstart.tip")
                bordered: true
                selected: root.quickStart
                anchors.verticalCenter: parent.verticalCenter
                Accessible.name: strings.t("board.quickstart.name")
                onClicked: root.toggleQuickStart()
              }

              KeyButton {
                id: expandButton
                text: root.expanded ? strings.t("board.restore") : strings.t("board.expand")
                tooltipText: (root.expanded ? strings.t("board.restore.tip") : strings.t("board.expand.tip"))
                bordered: true
                anchors.verticalCenter: parent.verticalCenter
                Accessible.name: text
                onClicked: root.toggleExpanded()
              }

              KeyButton {
                id: closeButton
                text: strings.t("board.close")
                bordered: true
                anchors.verticalCenter: parent.verticalCenter
                onClicked: root.close()
              }
            }
          }

          Row {
            id: headerTiles
            width: parent.width
            spacing: Style.space(8)
            visible: root.summary !== null && !root.shortCard

            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 4) / 5
              label: strings.t("section.urgent")
              tally: root.summary ? root.summary.urgent : 0
              status: "urgent"
            }
            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 4) / 5
              label: strings.t("section.warning")
              tally: root.summary ? root.summary.warning : 0
              status: "warning"
            }
            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 4) / 5
              label: strings.t("section.quiet")
              tally: root.summary ? root.summary.quiet : 0
              status: "quiet"
            }
            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 4) / 5
              label: strings.t("section.snoozed")
              tally: root.summary ? root.summary.snoozed : 0
              status: "snoozed"
            }
            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 4) / 5
              label: strings.t("section.dismissed")
              tally: root.summary ? root.summary.dismissed : 0
              status: "dismissed"
            }
          }

          // System posture: kernel, reboot, firewall and the machine scan, shown even when healthy
          Column {
            width: parent.width
            spacing: Style.space(4)
            visible: root.doc !== null && !root.shortCard

            Caption {
              width: parent.width
              text: strings.t("posture.title").toUpperCase()
              font.bold: true
              font.letterSpacing: 0.6
            }

            Row {
              id: postureRow
              width: parent.width
              spacing: Style.space(8)

              Repeater {
                model: root.posture
                delegate: BorderSurface {
                  id: postureItem
                  required property var modelData
                  width: (postureRow.width - postureRow.spacing * (root.posture.length - 1)) / root.posture.length
                  height: postureColumn.implicitHeight + postureItem.contentTopInset + postureItem.contentBottomInset
                  radius: root.cornerRadius
                  padding: Style.space(8)
                  color: root.tinted(root.toneColor(postureItem.modelData.tone), 0.10)
                  borderSpec: Border.flat(root.edge(root.toneColor(postureItem.modelData.tone), 0.40), root.edgeWidth)

                  Column {
                    id: postureColumn
                    x: postureItem.contentLeftInset
                    y: postureItem.contentTopInset
                    width: postureItem.width - postureItem.contentLeftInset - postureItem.contentRightInset
                    spacing: Style.space(2)

                    Row {
                      width: parent.width
                      spacing: Style.space(4)

                      StatusGlyph {
                        id: postureGlyph
                        status: Model.toneStatus(postureItem.modelData.tone)
                        font.pixelSize: root.px(Style.font.bodySmall)
                      }
                      Caption {
                        width: parent.width - (postureGlyph.visible ? postureGlyph.width + parent.spacing : 0)
                        text: postureItem.modelData.label
                        font.bold: true
                      }
                    }
                    Label {
                      width: parent.width
                      text: postureItem.modelData.value
                      wrapMode: Text.Wrap
                      maximumLineCount: 2
                      elide: Text.ElideRight
                    }
                  }
                }
              }
            }
          }

          Row {
            enabled: !root.quickStart
            width: parent.width
            spacing: Style.space(8)

            KeyButton {
              text: root.busy ? strings.t("scanning") : strings.t("rescan")
              bordered: true
              enabled: !root.busy
              onClicked: root.rescan()
            }
            KeyButton {
              text: strings.t("check.host-cves")
              bordered: true
              selected: root.config.host_cves !== false
              enabled: !root.busy
              onClicked: root.setSwitch("host_cves", root.config.host_cves === false)
            }
            KeyButton {
              text: strings.t("check.kernel")
              bordered: true
              selected: root.config.kernel !== false
              enabled: !root.busy
              onClicked: root.setSwitch("kernel", root.config.kernel === false)
            }
            KeyButton {
              text: strings.t("check.exposure")
              bordered: true
              selected: root.config.exposure !== false
              enabled: !root.busy
              onClicked: root.setSwitch("exposure", root.config.exposure === false)
            }
          }

          // Urgent red as text fails 4.5:1 on light themes, so the notice keeps
          // red in its tint and draws its words in the foreground.
          Rectangle {
            width: parent.width
            visible: Model.loadNotice(root.load) !== ""
            height: loadFailedText.implicitHeight + Style.space(12)
            radius: root.cornerRadius
            color: root.tinted(statusPaint.urgent, Model.BADGE_TINT)
            border.color: root.edge(statusPaint.urgent, 1)
            border.width: root.edgeWidth

            Label {
              id: loadFailedText
              x: Style.space(8)
              y: Style.space(6)
              width: parent.width - Style.space(16)
              text: Model.loadNotice(root.load) !== "" ? strings.t(Model.loadNotice(root.load)) : ""
            }
          }
          // Notices: a failed scan, no scan yet, and snoozes that ended. They
          // take the room that is left once the tab below keeps enough for one
          // finding, and scroll past that.
          Flickable {
            id: notices
            enabled: !root.quickStart
            readonly property real tabRoom: root.view === "findings" ? findingList.y + root.findingRowHeight : Style.space(160)
            readonly property real room: boardColumn.height - notices.y - tabsRule.height - viewTabs.height
              - boardColumn.spacing * 3 - notices.tabRoom
            width: parent.width
            // At least 1: a Column does not place an item with no height, and then
            // y, which room is measured from, would stay wrong.
            height: Math.max(1, Math.min(noticeColumn.implicitHeight, notices.room))
            visible: noticeColumn.implicitHeight > 0
            clip: true
            contentWidth: width
            contentHeight: noticeColumn.implicitHeight
            boundsBehavior: Flickable.StopAtBounds
            interactive: noticesBar.overflows

            Controls.ScrollBar.vertical: PaneBar { id: noticesBar; pane: notices }
            WheelScroll { flickable: notices }

            // A failed scan is the first notice. Show it even if the user had
            // scrolled down, or the old findings would look like a fresh scan.
            Connections {
              target: root
              function onScanFailedChanged() { if (root.scanFailed) notices.contentY = 0 }
            }

            Column {
              id: noticeColumn
              x: noticeColumn.LayoutMirroring.enabled ? noticesBar.room : 0
              width: notices.width - noticesBar.room
              spacing: boardColumn.spacing

              Rectangle {
                width: parent.width
                visible: root.scanFailed
                height: scanFailedText.implicitHeight + Style.space(12)
                radius: root.cornerRadius
                color: root.tinted(statusPaint.urgent, Model.BADGE_TINT)
                border.color: root.edge(statusPaint.urgent, 1)
                border.width: root.edgeWidth

                Label {
                  id: scanFailedText
                  x: Style.space(8)
                  y: Style.space(6)
                  width: parent.width - Style.space(16)
                  text: strings.t("scan.failed").arg(root.lastError !== "" ? root.lastError : "exit status")
                }
              }
              Caption {
                width: parent.width
                visible: root.surface === "none"
                text: strings.t("never")
              }

              Repeater {
                model: root.summary ? root.summary.woke : []
                delegate: Caption {
                  required property var modelData
                  width: parent.width
                  text: Model.wakeText(modelData, strings.t)
                }
              }
            }
          }

          Rectangle {
            id: tabsRule
            width: parent.width
            height: 1
            color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)
          }

          // Tabs: the findings board, the shared MCP servers (only when the
          // document has some), and the Checks switches.
          Row {
            id: viewTabs
            enabled: !root.quickStart
            width: parent.width
            spacing: Style.space(6)

            KeyButton {
              text: strings.t("board.view.findings")
              bordered: true
              selected: root.view === "findings"
              onClicked: root.setView("findings")
            }
            KeyButton {
              visible: root.mcp !== null
              text: strings.t("board.view.mcp")
              bordered: true
              selected: root.view === "mcp"
              onClicked: root.setView("mcp")
            }
            KeyButton {
              text: strings.t("board.view.checks")
              bordered: true
              selected: root.view === "checks"
              onClicked: root.setView("checks")
            }
          }

          // Master-detail. This and every other control under the header is
          // disabled while the Quick Start covers it, so neither Tab nor the
          // pointer can reach the search box, the list or a button behind it.
          Row {
            enabled: !root.quickStart
            width: parent.width
            height: parent.height - y
            spacing: Style.space(12)
            visible: root.view === "findings"

            Column {
              width: Math.floor(parent.width * 0.42)
              height: parent.height
              spacing: Style.space(8)

              Flow {
                width: parent.width
                spacing: Style.space(6)

                Repeater {
                  model: [
                    { key: "all", label: "filter.all" },
                    { key: "urgent", label: "section.urgent" },
                    { key: "warning", label: "section.warning" },
                    { key: "quiet", label: "section.quiet" },
                    { key: "snoozed", label: "section.snoozed" },
                    { key: "dismissed", label: "section.dismissed" }
                  ]
                  delegate: KeyButton {
                    required property var modelData
                    text: strings.t("filter.tab")
                      .arg(strings.t(modelData.label))
                      .arg(Commons.I18n.formatNumber(root.counts[modelData.key] || 0))
                    bordered: true
                    selected: root.filter === modelData.key
                    onClicked: root.setFilter(modelData.key)
                  }
                }
              }

              TextField {
                id: searchField
                width: parent.width
                placeholderText: strings.t("board.search")
                foreground: root.foreground
                font.pixelSize: root.px(Style.font.body)
                onTextChanged: if (text !== root.query) root.setQuery(text)
                // Tab from the search box moves on to the buttons, in keyboard mode.
                Keys.onPressed: function(event) {
                  if (event.key === Qt.Key_Tab || event.key === Qt.Key_Backtab) root.keyboardFocus = true
                }
              }

              ListView {
                id: findingList
                width: parent.width
                height: parent.height - y
                clip: true
                model: root.rows
                spacing: Style.space(4)
                boundsBehavior: Flickable.StopAtBounds

                Controls.ScrollBar.vertical: PaneBar { id: findingBar; pane: findingList }
                WheelScroll { flickable: findingList }

                // The list sets each row's x itself, so the row fills the
                // width and its card leaves the bar's room. Anchors mirror it.
                delegate: Item {
                  id: row
                  required property int index
                  required property var modelData
                  readonly property var described: Model.describe(row.modelData, strings.t)
                  readonly property string subtitle: Model.rowSubtitle(row.modelData, strings.t)
                  readonly property bool current: index === root.selectedIndex
                  width: ListView.view.width
                  height: root.findingRowHeight

                  Rectangle {
                    anchors.fill: parent
                    anchors.rightMargin: findingBar.room
                    radius: root.cornerRadius
                    color: row.current
                      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)
                      : "transparent"

                    // The row's state as its shape, in its level's color: a dismissed
                    // row is the hollow ○, so its state is a shape and not only a color.
                    StatusGlyph {
                      id: rowGlyph
                      status: Model.rowStatus(row.modelData)
                      anchors.left: parent.left
                      anchors.leftMargin: Style.space(8)
                      anchors.top: parent.top
                      anchors.topMargin: Style.space(6)
                      width: Math.max(implicitWidth, Style.space(12))
                      horizontalAlignment: Text.AlignHCenter
                    }
                    Column {
                      anchors.left: rowGlyph.right
                      anchors.leftMargin: Style.space(8)
                      anchors.right: parent.right
                      anchors.rightMargin: Style.space(8)
                      anchors.verticalCenter: parent.verticalCenter
                      spacing: Style.space(2)

                      Label {
                        width: parent.width
                        text: row.described.title
                        maximumLineCount: 1
                        elide: Text.ElideRight
                        wrapMode: Text.NoWrap
                        font.bold: row.current
                      }
                      Caption {
                        width: parent.width
                        visible: text !== ""
                        text: row.subtitle
                        elide: Text.ElideRight
                      }
                    }

                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: {
                        root.pointerUsed()
                        root.selectIndex(row.index)
                        keyCatcher.forceActiveFocus()
                      }
                    }
                  }
                }
              }
            }

            Flickable {
              id: detailFlick
              width: parent.width - Math.floor(parent.width * 0.42) - parent.spacing
              height: parent.height
              clip: true
              contentWidth: width
              contentHeight: detailColumn.implicitHeight
              boundsBehavior: Flickable.StopAtBounds
              interactive: detailBar.overflows
              onVisibleChanged: if (visible) contentY = 0

              Controls.ScrollBar.vertical: PaneBar { id: detailBar; pane: detailFlick }
              WheelScroll { flickable: detailFlick }

              Column {
                id: detailColumn
                x: detailColumn.LayoutMirroring.enabled ? detailBar.room : 0
                width: detailFlick.width - detailBar.room
                spacing: Style.space(10)

                Label {
                  width: parent.width
                  visible: root.selected === null
                  text: root.rows.length === 0 ? strings.t("board.empty") : strings.t("board.select")
                  color: root.secondaryText
                }

                Label {
                  width: parent.width
                  visible: root.selected !== null
                  text: root.selectedDescribed ? root.selectedDescribed.title : ""
                  font.pixelSize: root.px(Style.font.subtitle)
                  font.bold: true
                }

                Row {
                  visible: root.selected !== null
                  spacing: Style.space(8)
                  Rectangle {
                    width: levelBadge.implicitWidth + Style.space(12)
                    height: levelBadge.implicitHeight + Style.space(6)
                    radius: root.cornerRadius
                    color: root.tinted(root.levelColor(root.selectedLevel), 0.18)
                    // Strong borders outline the level too; it has none otherwise.
                    border.color: root.edge(root.levelColor(root.selectedLevel), 1)
                    border.width: root.look.strongBorders ? root.edgeWidth : 0
                    Row {
                      id: levelBadge
                      anchors.centerIn: parent
                      spacing: Style.space(4)

                      StatusGlyph {
                        status: Model.rowStatus(root.selected)
                        anchors.verticalCenter: parent.verticalCenter
                      }
                      Label {
                        text: root.selected ? strings.t("section." + Model.findingStatus(root.selected)) : ""
                        anchors.verticalCenter: parent.verticalCenter
                      }
                    }
                  }
                }

                // Overview and description
                Card {
                  visible: root.selected !== null
                  heading: strings.t("card.overview")

                  Label {
                    width: parent.width
                    visible: root.selectedDescribed !== null
                    text: root.selectedDescribed ? root.selectedDescribed.why : ""
                  }
                  Repeater {
                    model: root.selectedReach
                    delegate: Caption {
                      required property var modelData
                      width: parent.width
                      text: modelData
                    }
                  }
                  Caption {
                    width: parent.width
                    visible: text !== ""
                    text: root.selected && root.selected.severity
                      ? strings.t("detail.severity").arg(root.selected.severity) : ""
                  }
                  Caption {
                    width: parent.width
                    visible: text !== ""
                    text: Model.versionLine(root.selected, strings.t)
                  }
                  Caption {
                    width: parent.width
                    visible: text !== ""
                    text: Model.mirrorLine(root.selected, strings.t)
                  }
                  Caption {
                    width: parent.width
                    visible: text !== ""
                    text: root.selectedRule
                  }
                }

                // OWASP tags, each to its reference page, and the reference list
                Card {
                  visible: root.selectedChips.length > 0 || root.selectedDocs.length > 0
                  heading: strings.t("board.owasp.title")

                  Flow {
                    width: parent.width
                    spacing: Style.space(6)
                    visible: root.selectedChips.length > 0

                    Repeater {
                      model: root.selectedChips
                      delegate: OwaspChip {
                        required property var modelData
                        tag: modelData.tag
                        url: modelData.url
                      }
                    }
                  }
                  Repeater {
                    model: root.selectedDocs
                    delegate: LinkLabel {
                      required property var modelData
                      width: parent.width
                      text: modelData
                      font.pixelSize: root.px(Style.font.bodySmall)
                      wrapMode: Text.WrapAnywhere
                      onActivated: root.openCve(modelData)
                    }
                  }
                }

                // Local location and proof, with the verified snippet
                Card {
                  visible: root.selected !== null
                  heading: strings.t("card.proof")

                  Caption {
                    width: parent.width
                    visible: text !== ""
                    text: root.selectedLine
                  }
                  Caption {
                    width: parent.width
                    visible: root.selectedPaths.length > 0
                    text: strings.t("card.paths")
                    font.bold: true
                  }
                  Repeater {
                    model: root.selectedPaths
                    delegate: Label {
                      required property var modelData
                      width: parent.width
                      text: modelData
                      font.pixelSize: root.px(Style.font.bodySmall)
                      wrapMode: Text.WrapAnywhere
                    }
                  }

                  Snippet {
                    visible: root.selectedProof.length > 0
                    Repeater {
                      model: root.selectedProof
                      delegate: Label {
                        required property var modelData
                        width: parent.width
                        text: modelData
                        font.pixelSize: root.px(Style.font.bodySmall)
                        wrapMode: Text.WrapAnywhere
                      }
                    }
                  }
                  Caption {
                    width: parent.width
                    visible: root.selectedProof.length === 0
                    text: strings.t("proof.none")
                  }

                  // Flow, so a longer label wraps rather than running under the scroll bar.
                  Flow {
                    width: parent.width
                    spacing: Style.space(8)

                    KeyButton {
                      visible: root.selectedProof.length > 0
                      text: root.copiedKey === "proof:" + (root.selected ? root.selected.id : "") ? strings.t("path.copied") : strings.t("card.proof.copy")
                      bordered: true
                      onClicked: root.copyText("proof:" + root.selected.id, root.selectedProof.join("\n"))
                    }
                    KeyButton {
                      visible: root.selectedTarget !== null
                      text: root.selectedTarget && root.selectedTarget.kind === "folder"
                        ? strings.t("path.open-folder") : strings.t("path.open-file")
                      bordered: true
                      onClicked: root.openSelectedTarget()
                    }
                    KeyButton {
                      visible: root.selectedCopyPath !== ""
                      text: root.copiedKey === "path:" + (root.selected ? root.selected.id : "") ? strings.t("path.copied") : strings.t("path.copy")
                      bordered: true
                      onClicked: root.copyText("path:" + root.selected.id, root.selectedCopyPath)
                    }
                  }
                  Caption {
                    width: parent.width
                    visible: root.selectedTarget === null && root.selectedCopyPath === ""
                    text: strings.t("path.none")
                  }
                }

                // CVEs: each id opens its tracker, with a brief description beside it
                Card {
                  visible: root.selectedCves.length > 0
                  heading: strings.t("card.cves")

                  Repeater {
                    model: root.selectedCves
                    delegate: Column {
                      id: cveRow
                      required property var modelData
                      width: parent.width
                      spacing: Style.space(3)

                      Item {
                        width: parent.width
                        height: Math.max(cveId.implicitHeight, cveDesc.implicitHeight)

                        LinkLabel {
                          id: cveId
                          anchors.left: parent.left
                          anchors.top: parent.top
                          text: cveRow.modelData.id
                          font.bold: true
                          onActivated: root.openCve(cveRow.modelData.primary)
                        }
                        Rectangle {
                          id: kevBadge
                          visible: cveRow.modelData.kev
                          anchors.left: cveId.right
                          anchors.leftMargin: Style.space(6)
                          anchors.verticalCenter: cveId.verticalCenter
                          width: kevText.implicitWidth + Style.space(10)
                          height: kevText.implicitHeight + Style.space(4)
                          radius: root.cornerRadius
                          // Red text on a red tint fails 4.5:1 on most themes, so the
                          // badge keeps red in its fill and outline and the text stays foreground.
                          color: root.tinted(statusPaint.urgent, Model.BADGE_TINT)
                          border.color: root.edge(statusPaint.urgent, 1)
                          border.width: root.edgeWidth
                          Label {
                            id: kevText
                            anchors.centerIn: parent
                            text: strings.t("detail.kev")
                            font.bold: true
                            font.pixelSize: root.px(Style.font.bodySmall)
                          }
                        }
                        Caption {
                          id: cveDesc
                          anchors.left: kevBadge.visible ? kevBadge.right : cveId.right
                          anchors.leftMargin: Style.space(8)
                          anchors.right: parent.right
                          anchors.top: parent.top
                          text: cveRow.modelData.description
                          wrapMode: Text.Wrap
                        }
                      }

                      Caption {
                        width: parent.width
                        text: [
                          cveRow.modelData.advisory,
                          cveRow.modelData.fixed ? strings.t("detail.fixed-in").arg(cveRow.modelData.fixed) : "",
                          cveRow.modelData.status,
                          cveRow.modelData.cvss !== null ? strings.t("board.detail.cvss").arg(cveRow.modelData.cvss) : "",
                          cveRow.modelData.published !== "" ? strings.t("board.detail.published").arg(cveRow.modelData.published) : ""
                        ].filter(function(part) { return part !== "" }).join(" · ")
                        visible: text !== ""
                      }
                      Caption {
                        width: parent.width
                        visible: cveRow.modelData.circlSummary !== ""
                        text: cveRow.modelData.circlSummary
                      }

                      Flow {
                        width: parent.width
                        spacing: Style.space(12)
                        LinkLabel {
                          visible: cveRow.modelData.showArch
                          text: strings.t("detail.arch")
                          onActivated: root.openCve(cveRow.modelData.arch)
                        }
                        LinkLabel {
                          text: strings.t("detail.nvd")
                          onActivated: root.openCve(cveRow.modelData.nvd)
                        }
                      }
                    }
                  }
                }

                // Recommended fix: the command when there is one, and the verified guidance always
                Card {
                  visible: root.selected !== null
                  heading: strings.t("card.fix")

                  // The command, copied on click. Verified fixes never run here.
                  Rectangle {
                    id: fixBox
                    width: parent.width
                    visible: root.selectedFix !== null && root.selectedFix.command !== ""
                    height: fixColumn.implicitHeight + Style.space(12)
                    radius: root.cornerRadius
                    color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.07)
                    // The box copies on a click, so the keyboard reaches it too.
                    activeFocusOnTab: root.keyboardFocus && fixBox.visible
                    Keys.onReturnPressed: fixBox.copy()
                    Keys.onEnterPressed: fixBox.copy()
                    Keys.onSpacePressed: fixBox.copy()

                    function copy() {
                      if (root.selected && root.selectedFix) root.copyText("fix:" + root.selected.id, root.selectedFix.command)
                    }

                    Column {
                      id: fixColumn
                      x: Style.space(8)
                      y: Style.space(6)
                      width: fixBox.width - Style.space(16)
                      spacing: Style.space(3)

                      Label {
                        width: parent.width
                        text: root.selectedFix ? root.selectedFix.command : ""
                        font.family: Style.font.family
                        font.pixelSize: root.px(Style.font.bodySmall)
                        wrapMode: Text.WrapAnywhere
                      }
                      Caption {
                        width: parent.width
                        text: root.selected !== null && root.copiedKey === "fix:" + root.selected.id
                          ? strings.t("fix.copied") : strings.t("fix.copy")
                      }
                    }
                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: { root.pointerUsed(); fixBox.copy() }
                    }
                    FocusRing { target: fixBox }
                  }

                  Label {
                    width: parent.width
                    visible: root.selectedFix !== null
                    text: root.selectedFix ? root.selectedFix.guidance : ""
                  }
                  KeyButton {
                    visible: root.selectedFix !== null && root.selectedFix.command !== ""
                    text: root.selected !== null && root.copiedKey === "fix:" + root.selected.id ? strings.t("copy.done") : strings.t("copy.fix")
                    bordered: true
                    onClicked: if (root.selected && root.selectedFix) root.copyText("fix:" + root.selected.id, root.selectedFix.command)
                  }

                  // Copy fix prompt: a Markdown prompt for the chosen harness,
                  // built from the finding fields only. Copying never runs anything.
                  Caption {
                    width: parent.width
                    visible: root.selected !== null
                    text: strings.t("copy.prompt.target")
                    font.bold: true
                  }
                  Flow {
                    width: parent.width
                    spacing: Style.space(6)
                    visible: root.selected !== null

                    Repeater {
                      model: Model.TARGETS
                      delegate: KeyButton {
                        required property var modelData
                        text: modelData.label
                        bordered: true
                        selected: root.promptTarget === modelData.id
                        onClicked: root.promptTarget = modelData.id
                      }
                    }
                  }
                  KeyButton {
                    visible: root.selected !== null
                    text: root.selected !== null && root.copiedKey === "prompt:" + root.selected.id
                      ? strings.t("copy.prompt.done") : strings.t("copy.prompt")
                    bordered: true
                    onClicked: if (root.selected) root.copyText("prompt:" + root.selected.id,
                      Model.fixPrompt(root.selected, Model.targetLabel(root.promptTarget), strings.t))
                  }

                  // Send to agent: asks for a confirmation first, and never claims a fix. Verify with Rescan.
                  Caption {
                    width: parent.width
                    visible: root.selected !== null
                    text: strings.t("send.hint")
                  }
                  KeyButton {
                    visible: root.selected !== null && root.sendState !== "confirm"
                    text: strings.t("send.button")
                    bordered: true
                    enabled: root.sendState !== "reading"
                    onClicked: root.startSend()
                  }
                  Caption {
                    width: parent.width
                    visible: root.selected !== null && root.sendState === "confirm"
                    wrapMode: Text.Wrap
                    text: strings.t("send.confirm").arg(root.sendAgent)
                  }
                  Flow {
                    width: parent.width
                    visible: root.selected !== null && root.sendState === "confirm"
                    spacing: Style.space(8)
                    KeyButton {
                      text: strings.t("send.confirm.launch").arg(root.sendAgent)
                      bordered: true
                      onClicked: root.confirmSend()
                    }
                    KeyButton {
                      text: strings.t("send.cancel")
                      bordered: true
                      onClicked: root.cancelSend()
                    }
                  }
                  Caption {
                    width: parent.width
                    visible: text !== ""
                    text: root.sendStatus
                  }
                }

                // Clearing an expected finding: Pin a reviewed drift, Dismiss
                // an expected warning, or acknowledge it for 7 or 30 days.
                // The scanner decides which apply (canPin, canDismiss).
                Column {
                  visible: root.selectedActions.pin
                  width: parent.width
                  spacing: Style.space(6)
                  Caption {
                    width: parent.width
                    wrapMode: Text.Wrap
                    text: strings.t("pin.hint")
                  }
                  KeyButton {
                    text: strings.t("pin.button")
                    bordered: true
                    // Off while the scanner runs, so no click queues behind another run.
                    enabled: !root.busy && root.action.phase !== "running"
                    onClicked: if (root.selected) root.startAction("pin", root.selected.id, root.selected.pinToken)
                  }
                }

                Column {
                  visible: root.selectedActions.dismiss
                  width: parent.width
                  spacing: Style.space(6)
                  Caption {
                    width: parent.width
                    wrapMode: Text.Wrap
                    text: strings.t("dismiss.hint")
                  }
                  KeyButton {
                    text: strings.t("dismiss.button")
                    bordered: true
                    enabled: !root.busy && root.action.phase !== "running"
                    onClicked: if (root.selected) root.startAction("dismiss", root.selected.id, root.selected.fingerprint)
                  }
                }

                Caption {
                  width: parent.width
                  visible: root.selectedActions.blocked !== ""
                  wrapMode: Text.Wrap
                  text: root.selectedActions.blocked !== "" ? strings.t(root.selectedActions.blocked) : ""
                }

                Flow {
                  width: parent.width
                  visible: root.selectedActions.acknowledge
                  spacing: Style.space(8)
                  KeyButton {
                    text: strings.t("ack.7")
                    bordered: true
                    enabled: !root.busy
                    onClicked: if (root.selected) root.snooze(root.selected.id, 7)
                  }
                  KeyButton {
                    text: strings.t("ack.30")
                    bordered: true
                    enabled: !root.busy
                    onClicked: if (root.selected) root.snooze(root.selected.id, 30)
                  }
                }

                Column {
                  visible: root.selectedActions.unsnooze
                  width: parent.width
                  spacing: Style.space(6)
                  Caption {
                    width: parent.width
                    text: root.selected ? strings.t("snoozed.until").arg(root.scannedText(root.selected.snoozeUntil)) : ""
                  }
                  KeyButton {
                    text: strings.t("unsnooze")
                    bordered: true
                    enabled: !root.busy
                    onClicked: if (root.selected) root.unsnooze(root.selected.id)
                  }
                }

                Column {
                  visible: root.selectedActions.restore
                  width: parent.width
                  spacing: Style.space(6)
                  Caption {
                    width: parent.width
                    wrapMode: Text.Wrap
                    text: root.selected && root.selected.dismissed === true
                      ? strings.t("dismissed.on").arg(root.scannedText(root.selected.dismissedAt)) : ""
                  }
                  KeyButton {
                    text: strings.t("restore")
                    bordered: true
                    enabled: !root.busy && root.action.phase !== "running"
                    onClicked: if (root.selected) root.startAction("restore", root.selected.id)
                  }
                }

                // What the last Pin, Dismiss or Restore did, in words.
                Label {
                  width: parent.width
                  visible: root.actionStatus !== ""
                  wrapMode: Text.Wrap
                  text: root.actionStatus
                }
              }
            }
          }

          // The MCP and Checks tabs. Read-only except for the switches, which
          // run the scanner's config command exactly as the header buttons do.
          Flickable {
            id: otherFlick
            enabled: !root.quickStart
            visible: root.view !== "findings"
            width: parent.width
            height: parent.height - y
            clip: true
            contentWidth: width
            contentHeight: otherColumn.implicitHeight
            boundsBehavior: Flickable.StopAtBounds
            interactive: otherBar.overflows
            onVisibleChanged: if (visible) contentY = 0

            Controls.ScrollBar.vertical: PaneBar { id: otherBar; pane: otherFlick }
            WheelScroll { flickable: otherFlick }

            Column {
              id: otherColumn
              x: otherColumn.LayoutMirroring.enabled ? otherBar.room : 0
              width: otherFlick.width - otherBar.room
              spacing: Style.space(10)

              Card {
                visible: root.view === "mcp" && root.mcp !== null
                heading: strings.t("board.mcp.title")

                Caption {
                  width: parent.width
                  text: strings.t("board.mcp.intro")
                }
              }

              Repeater {
                model: root.view === "mcp" && root.mcp !== null ? root.mcp.servers : []
                delegate: Card {
                  id: serverCard
                  required property var modelData

                  Label {
                    width: parent.width
                    text: serverCard.modelData.name
                    font.bold: true
                    wrapMode: Text.WrapAnywhere
                  }
                  Caption {
                    width: parent.width
                    visible: serverCard.modelData.agents.length > 0
                    text: strings.t("board.mcp.agents").arg(serverCard.modelData.agents.join(", "))
                  }
                  Row {
                    spacing: Style.space(6)
                    visible: serverCard.modelData.shared || serverCard.modelData.drift

                    Badge {
                      visible: serverCard.modelData.shared
                      text: strings.t("board.mcp.shared")
                      tint: statusPaint.ok
                    }
                    Badge {
                      visible: serverCard.modelData.drift
                      text: strings.t("board.mcp.drift")
                      tint: statusPaint.warning
                      status: "warning"
                    }
                  }
                  Caption {
                    width: parent.width
                    text: strings.t("board.mcp.linked").arg(serverCard.modelData.findings)
                  }
                }
              }

              Card {
                visible: root.view === "checks"
                heading: strings.t("checks")

                Caption {
                  width: parent.width
                  text: strings.t("board.checks.intro")
                }
                Repeater {
                  // A count, not the rows: a scan replaces root.switches, and a
                  // new model would rebuild the buttons and drop the keys.
                  model: root.view === "checks" ? root.switches.length : 0
                  delegate: Row {
                    id: switchRow
                    required property int index
                    readonly property var modelData: root.switches[switchRow.index]
                    width: parent.width
                    spacing: Style.space(10)

                    Column {
                      width: parent.width - switchToggle.width - switchRow.spacing
                      spacing: Style.space(2)

                      Label {
                        width: parent.width
                        text: switchRow.modelData.label
                        font.bold: true
                      }
                      Caption {
                        width: parent.width
                        text: switchRow.modelData.hint
                      }
                    }
                    KeyButton {
                      id: switchToggle
                      text: switchRow.modelData.on ? strings.t("board.check.on") : strings.t("board.check.off")
                      bordered: true
                      selected: switchRow.modelData.on
                      enabled: !root.busy
                      onClicked: root.setSwitch(switchRow.modelData.key, !switchRow.modelData.on)
                    }
                  }
                }
              }

              // What the machine scan checked: each developer tool and the running
              // kernel, so a clean scan still shows it looked. Words only.
              Card {
                visible: root.view === "checks"
                heading: strings.t("board.machine")

                Caption {
                  width: parent.width
                  text: root.machine.summary
                }
                Repeater {
                  model: root.view === "checks" ? root.machine.lines : []
                  delegate: Label {
                    required property var modelData
                    width: parent.width
                    text: modelData
                    wrapMode: Text.Wrap
                  }
                }
              }

              // ---- Deep Docker security scan: what it found, when images were
              // last read, and what it does and does not cover. Each line leads
              // with its state's shape, so it never reads by color alone. The
              // switch itself is in the list above, a button like the others.
              Card {
                visible: root.view === "checks"
                heading: strings.t("deep.card.title")

                Repeater {
                  model: root.view === "checks" ? root.deepScan.lines : []
                  delegate: Row {
                    id: deepLine
                    required property var modelData
                    width: parent.width
                    spacing: Style.space(8)

                    StatusGlyph {
                      id: deepGlyph
                      status: deepLine.modelData.status
                    }
                    Label {
                      width: parent.width - deepGlyph.width - deepLine.spacing
                      text: deepLine.modelData.text
                    }
                  }
                }
                Caption {
                  width: parent.width
                  visible: root.deepScan.lastRead > 0
                  text: strings.t("deep.card.last").arg(root.scannedText(root.deepScan.lastRead))
                }
                Label {
                  width: parent.width
                  text: strings.t("deep.card.covers.heading")
                  font.bold: true
                }
                Caption {
                  width: parent.width
                  text: root.deepScan.covers
                }
              }
              // ---- end of the deep Docker scan card

              // How the board and the bar card are drawn, for colorblind and
              // low-vision use. Each choice is a button that says what it is,
              // with the current one selected, so the state reads as words.
              Card {
                visible: root.view === "checks"
                heading: strings.t("board.display")

                Caption {
                  width: parent.width
                  text: strings.t("board.display.intro")
                }
                Repeater {
                  // Counts, not the rows: a choice replaces root.displayRows, and a
                  // new model would rebuild the buttons and drop the keys from the
                  // one just pressed.
                  model: root.view === "checks" ? root.displayRows.length : 0
                  delegate: Column {
                    id: displayRow
                    required property int index
                    readonly property var modelData: root.displayRows[displayRow.index]
                    width: parent.width
                    spacing: Style.space(4)

                    Label {
                      width: parent.width
                      text: displayRow.modelData.label
                      font.bold: true
                    }
                    Caption {
                      width: parent.width
                      text: displayRow.modelData.hint
                    }
                    Flow {
                      width: parent.width
                      spacing: Style.space(6)

                      Repeater {
                        model: displayRow.modelData.choices.length
                        delegate: KeyButton {
                          id: choiceButton
                          required property int index
                          readonly property var modelData: displayRow.modelData.choices[choiceButton.index]
                          // The chosen one also leads with a check mark, so it reads as text, not only as a fill.
                          text: (modelData.selected ? Model.statusGlyph("ok") + " " : "") + modelData.label
                          bordered: true
                          selected: modelData.selected
                          Accessible.name: displayRow.modelData.label + ": " + modelData.label
                          onClicked: root.chooseDisplay(displayRow.modelData.key, modelData.value)
                        }
                      }
                    }
                  }
                }
                Label {
                  width: parent.width
                  visible: root.barIconFailed
                  text: strings.t("board.display.bar.failed")
                }
              }

              Card {
                visible: root.view === "checks" && root.prereqs.length > 0
                heading: strings.t("board.prereq.title")

                Repeater {
                  model: root.view === "checks" ? root.prereqs : []
                  delegate: Column {
                    id: prereqItem
                    required property var modelData
                    width: parent.width
                    spacing: Style.space(4)

                    Label {
                      width: parent.width
                      text: prereqItem.modelData.package !== ""
                        ? prereqItem.modelData.tool + " (" + prereqItem.modelData.package + ")"
                        : prereqItem.modelData.tool
                      font.bold: true
                      wrapMode: Text.WrapAnywhere
                    }
                    Caption {
                      width: parent.width
                      text: strings.t("board.prereq.needed").arg(prereqItem.modelData.featureLabel)
                    }
                    Snippet {
                      visible: prereqItem.modelData.command !== ""
                      Label {
                        width: parent.width
                        text: prereqItem.modelData.command
                        font.family: Style.font.family
                        font.pixelSize: root.px(Style.font.bodySmall)
                        wrapMode: Text.WrapAnywhere
                      }
                    }
                    KeyButton {
                      visible: prereqItem.modelData.command !== ""
                      text: root.copiedKey === "command:" + prereqItem.modelData.tool ? strings.t("copy.done") : strings.t("copy.command")
                      bordered: true
                      onClicked: root.copyText("command:" + prereqItem.modelData.tool, prereqItem.modelData.command)
                    }
                    Caption {
                      width: parent.width
                      text: strings.t("board.prereq.never")
                    }
                  }
                }
              }
            }
          }
        }

        // The Quick Start: a short tour of the board under the header, with a
        // link to the full Help. It is drawn over the tabs rather than in
        // place of them, so the header, the grip and the board's size stay as
        // they are, and nothing under it takes a click, a hover or the wheel.
        Rectangle {
          id: quickStartPane
          // The card can sit at a fractional position, where a covered
          // button's border, flush with the pane's edge, would show through as
          // an antialiased line. The pane reaches this far past what it covers.
          readonly property real overlap: Style.space(2)
          visible: root.quickStart
          x: boardColumn.x - quickStartPane.overlap
          y: boardColumn.y + boardHeader.height + boardColumn.spacing
          width: boardColumn.width + quickStartPane.overlap * 2
          height: Math.max(0, boardColumn.height - boardHeader.height - boardColumn.spacing) + quickStartPane.overlap
          color: root.background

          MouseArea {
            anchors.fill: parent
            hoverEnabled: true
            acceptedButtons: Qt.AllButtons
            onWheel: function(wheel) { wheel.accepted = true }
          }

          Flickable {
            id: quickStartFlick
            anchors.fill: parent
            anchors.leftMargin: quickStartPane.overlap
            anchors.rightMargin: quickStartPane.overlap
            anchors.bottomMargin: quickStartPane.overlap
            clip: true
            contentWidth: width
            contentHeight: quickStartColumn.implicitHeight
            boundsBehavior: Flickable.StopAtBounds
            flickableDirection: Flickable.VerticalFlick
            interactive: quickStartBar.overflows
            onVisibleChanged: if (visible) contentY = 0

            Controls.ScrollBar.vertical: PaneBar { id: quickStartBar; pane: quickStartFlick }
            // Omarchy's wheel handler: steady steps for a mouse wheel and the
            // touchpad's own distance for two-finger scrolling.
            WheelScroll { flickable: quickStartFlick }

            Column {
              id: quickStartColumn
              x: quickStartColumn.LayoutMirroring.enabled ? quickStartBar.room : 0
              width: quickStartFlick.width - quickStartBar.room
              spacing: Style.space(10)

              Label {
                width: parent.width
                text: strings.t("quickstart.title")
                font.pixelSize: root.px(Style.font.subtitle)
                font.bold: true
              }
              Caption {
                width: parent.width
                text: strings.t("quickstart.intro")
              }
              Row {
                spacing: Style.space(8)

                KeyButton {
                  id: helpButton
                  text: strings.t("quickstart.help")
                  tooltipText: strings.t("quickstart.help.tip")
                  bordered: true
                  Accessible.name: text
                  onClicked: root.openHelp()
                }
                KeyButton {
                  text: strings.t("quickstart.close")
                  bordered: true
                  Accessible.name: text
                  onClicked: root.toggleQuickStart()
                }
              }

              Repeater {
                model: Model.QUICK_START
                delegate: Card {
                  id: quickStartCard
                  required property var modelData
                  heading: strings.t(quickStartCard.modelData.heading)

                  Repeater {
                    model: quickStartCard.modelData.lines
                    delegate: Label {
                      required property var modelData
                      width: parent.width
                      text: strings.t(modelData)
                    }
                  }
                }
              }
            }
          }
        }
      }

      // Bottom-right grip, or bottom-left in a right-to-left language: drag to draw the board out to any size that fits
      // the screen. The card is centered, so each pixel dragged moves the
      // edge by one pixel when the size grows by two.
      Item {
        id: resizeGrip
        width: Style.space(22)
        height: Style.space(22)
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.rightMargin: Style.space(4)
        anchors.bottomMargin: Style.space(4)
        z: 2
        readonly property bool hovered: gripMouse.containsMouse
        readonly property bool held: gripMouse.pressed
        // The anchors mirror by themselves; the strokes are placed by x.
        readonly property bool mirrored: resizeGrip.LayoutMirroring.enabled
        transform: Scale { origin.x: resizeGrip.width / 2; xScale: resizeGrip.mirrored ? -1 : 1 }

        // Three short diagonal strokes, drawn as rotated thin rectangles in
        // the popup foreground so the grip follows every theme.
        Rectangle {
          id: gripStroke0
          readonly property real len: Style.space(6)
          width: gripStroke0.len
          height: Math.max(1, Style.space(1))
          radius: height / 2
          color: root.foreground
          opacity: resizeGrip.hovered || resizeGrip.held ? 0.9 : 0.5
          rotation: -45
          x: parent.width - Style.space(4) - gripStroke0.len * 0.85
          y: parent.height - Style.space(4) - gripStroke0.len * 0.15 - 0 * Style.space(4)
        }

        Rectangle {
          id: gripStroke1
          readonly property real len: Style.space(11)
          width: gripStroke1.len
          height: Math.max(1, Style.space(1))
          radius: height / 2
          color: root.foreground
          opacity: resizeGrip.hovered || resizeGrip.held ? 0.9 : 0.5
          rotation: -45
          x: parent.width - Style.space(4) - gripStroke1.len * 0.85
          y: parent.height - Style.space(4) - gripStroke1.len * 0.15 - 1 * Style.space(4)
        }

        Rectangle {
          id: gripStroke2
          readonly property real len: Style.space(16)
          width: gripStroke2.len
          height: Math.max(1, Style.space(1))
          radius: height / 2
          color: root.foreground
          opacity: resizeGrip.hovered || resizeGrip.held ? 0.9 : 0.5
          rotation: -45
          x: parent.width - Style.space(4) - gripStroke2.len * 0.85
          y: parent.height - Style.space(4) - gripStroke2.len * 0.15 - 2 * Style.space(4)
        }

        MouseArea {
          id: gripMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: resizeGrip.mirrored ? Qt.SizeBDiagCursor : Qt.SizeFDiagCursor
          preventStealing: true
          property real startX: 0
          property real startY: 0
          property real startWidth: 0
          property real startHeight: 0
          // Map to the overlay's content item: the overlay is a window, which
          // mapToItem rejects, and the grip itself moves as the card grows.
          onPressed: function(mouse) {
            root.pointerUsed()
            var p = gripMouse.mapToItem(overlay.contentItem, mouse.x, mouse.y)
            startX = p.x
            startY = p.y
            startWidth = card.width
            startHeight = card.height
            root.sizeEvent({ type: "press", width: card.width, height: card.height })
          }
          onPositionChanged: function(mouse) {
            if (!pressed || !root.boardSize.pressed) return
            var p = gripMouse.mapToItem(overlay.contentItem, mouse.x, mouse.y)
            var outward = resizeGrip.mirrored ? startX - p.x : p.x - startX
            var nextWidth = root.clampWidth(startWidth + 2 * outward)
            var nextHeight = root.clampHeight(startHeight + 2 * (p.y - startY))
            // A press that never moves must not pin the default or expanded size.
            if (nextWidth === card.width && nextHeight === card.height) return
            root.sizeEvent({ type: "move", width: nextWidth, height: nextHeight })
          }
          // Any of these ends the drag, whichever comes first. The rest find it
          // ended and do nothing, so a drag is saved once.
          onReleased: root.sizeEvent({ type: "release" })
          onCanceled: root.sizeEvent({ type: "release" })
          onPressedChanged: if (!pressed) root.sizeEvent({ type: "release" })
          onDoubleClicked: {
            // Double-click the grip to go back to the default size.
            root.sizeEvent({ type: "reset" })
          }
        }

        // In keyboard mode Tab reaches the grip too, and Enter or Space does
        // what a double-click does. Every other key still goes to the board.
        activeFocusOnTab: root.keyboardFocus
        Keys.forwardTo: [keyCatcher]
        Keys.onReturnPressed: root.sizeEvent({ type: "reset" })
        Keys.onEnterPressed: root.sizeEvent({ type: "reset" })
        Keys.onSpacePressed: root.sizeEvent({ type: "reset" })

        FocusRing { target: resizeGrip }
      }
    }
  }
}
