import QtQuick
import QtQuick.Controls
import QtTest
import Quickshell

// Opens the real Panel.qml, plays the scenario named in OMAKEEL_SCENARIO, and
// prints one RESULT line. Closing the board unloads it, as Omarchy does.
//   failed-scan    scroll the notices down, then rescan with a scanner that fails
//   show           print how the board opened
//   drag-close     drag the grip and close with the button still down
//   expand-close   press Expand and close at once
//   drag-expanded  drag the expanded board and let go, then close
//   quick-start    click ?, hover, Tab and type under the Quick Start, scroll
//                  it with keys, then press Escape twice
//   quick-start-small  on a short board, scroll the Quick Start with the wheel
//                  and its scroll bar, and try to reach the board under it
ShellRoot {
  id: harness
  readonly property string scenario: Quickshell.env("OMAKEEL_SCENARIO")
  property var notices: null
  property var stage: scenario === "failed-scan" ? waitForNotices : waitForCard

  function find(item, test) {
    if (test(item)) return item
    for (var i = 0; i < item.children.length; i++) {
      var hit = find(item.children[i], test)
      if (hit) return hit
    }
    return null
  }

  function textItem(part) {
    for (var i = 0; i < board.item.data.length; i++) {
      var content = board.item.data[i].contentItem
      var hit = content ? find(content, function(o) { return typeof o.text === "string" && o.text.indexOf(part) >= 0 }) : null
      if (hit) return hit
    }
    return null
  }

  // The Flickable around an item: the nearest parent that scrolls.
  function scroller(item) {
    while (item && item.contentY === undefined) item = item.parent
    return item
  }

  function inView(item) {
    var top = item.mapToItem(harness.notices, 0, 0).y
    return item.visible && top >= 0 && top < harness.notices.height
  }

  function report(result) {
    console.log("RESULT " + JSON.stringify(result))
    Qt.quit()
  }

  function waitForNotices() {
    var first = textItem("pkg:first")
    var last = textItem("pkg:last")
    if (!first || !last || first.height === 0) return
    harness.notices = scroller(first)
    if (harness.notices.contentHeight <= harness.notices.height) return
    harness.notices.contentY = harness.notices.contentHeight - harness.notices.height
    harness.scrolledAway = !inView(first)
    board.item.rescan()
    harness.stage = waitForFailure
  }

  property bool scrolledAway: false

  function waitForFailure() {
    var message = textItem("the test scan failed")
    if (board.item.busy || !message || message.height === 0) return
    // One more turn, so the board has also read latest.json again.
    if (!harness.settled) { harness.settled = true; return }
    report({ scrolledAway: harness.scrolledAway, messageInView: inView(message) })
  }

  property bool settled: false

  function content() {
    for (var i = 0; i < board.item.data.length; i++)
      if (board.item.data[i].contentItem) return board.item.data[i].contentItem
    return null
  }

  function shown() {
    return { expanded: board.item.expanded, width: board.item.cardWidth, height: board.item.cardHeight,
      compactWidth: board.item.compactWidth }
  }

  function drag(dx, dy) {
    var grip = find(content(), function(o) { return o.startWidth !== undefined })
    mouse.mousePress(grip, 8, 8, Qt.LeftButton, Qt.NoModifier, 0)
    var from = grip.mapToItem(content(), 8, 8)
    for (var i = 1; i <= 4; i++) {
      var to = grip.mapFromItem(content(), from.x + dx * i / 4, from.y + dy * i / 4)
      mouse.mouseMove(grip, to.x, to.y, 0, Qt.LeftButton, Qt.NoModifier)
    }
    return grip
  }

  function waitForCard() {
    if (board.item.load !== "ok" || !board.item.sizeReady) return
    if (harness.scenario.indexOf("quick-start") === 0) { openQuickStart(); return }
    if (harness.scenario === "drag-close") drag(-60, -30)
    if (harness.scenario === "expand-close") board.item.toggleExpanded()
    if (harness.scenario === "drag-expanded") mouse.mouseRelease(drag(-60, -30), 8, 8, Qt.LeftButton, Qt.NoModifier, 0)
    var result = shown()
    if (harness.scenario !== "show") board.item.close()
    result.unloaded = board.item === null
    report(result)
  }

  property var quick: ({})
  property var pane: null
  property var covered: null

  function visibleText(part) {
    var hit = find(content(), function(o) { return typeof o.text === "string" && o.text === part })
    return hit !== null && hit.visible && hit.width > 0
  }

  function openQuickStart() {
    harness.quick.before = shown()
    var toggle = find(content(), function(o) { return o.text === "?" && o.tooltipText !== undefined })
    mouse.mouseClick(toggle, toggle.width / 2, toggle.height / 2, Qt.LeftButton, Qt.NoModifier, 0)
    harness.stage = harness.scenario === "quick-start" ? checkQuickStart : checkSmall
  }

  function quickStartFlick() {
    return find(content(), function(o) { return o.contentHeight !== undefined && o.parent && o.parent.color !== undefined
      && find(o, function(c) { return c.text === "Open full Help" }) !== null })
  }

  property var list: null

  // Wheel notches, as a mouse sends them: 120 is a notch, negative is down.
  // TestEvent takes the buttons and modifiers before the deltas.
  function wheelAt(item, x, y, notches) {
    mouse.mouseWheel(item, x, y, Qt.NoButton, Qt.NoModifier, 0, notches * 120, 0)
  }

  function wheel(notches) {
    wheelAt(harness.pane, harness.pane.width / 2, harness.pane.height / 2, notches)
  }

  function checkSmall() {
    harness.pane = quickStartFlick()
    harness.list = find(content(), function(o) { return o.positionViewAtIndex !== undefined })
    harness.covered = find(content(), function(o) { return o.text === "Rescan" && o.hot !== undefined })
    var bar = harness.pane.ScrollBar.vertical
    harness.quick.card = shown()
    harness.quick.height = harness.pane.height
    harness.quick.contentHeight = harness.pane.contentHeight
    harness.quick.barShown = bar !== null && bar.visible && bar.width > 0 && bar.height > 0
      && bar.contentItem !== null && bar.contentItem.opacity > 0 && bar.contentItem.height > 0
    harness.quick.board = boardState()
    harness.quick.listY = harness.list.contentY
    wheel(-1)
    harness.stage = afterWheelDown
  }

  function afterWheelDown() {
    harness.quick.wheelDownY = harness.pane.contentY
    wheel(1)
    harness.stage = afterWheelUp
  }

  function afterWheelUp() {
    harness.quick.wheelUpY = harness.pane.contentY
    harness.pane.contentY = 0
    var bar = harness.pane.ScrollBar.vertical
    if (bar) {
      var handleY = bar.position * bar.height + bar.size * bar.height / 2
      mouse.mousePress(bar, bar.width / 2, handleY, Qt.LeftButton, Qt.NoModifier, 0)
      for (var i = 1; i <= 4; i++) mouse.mouseMove(bar, bar.width / 2, handleY + i * 20, 0, Qt.LeftButton, Qt.NoModifier)
      mouse.mouseRelease(bar, bar.width / 2, handleY + 80, Qt.LeftButton, Qt.NoModifier, 0)
    }
    harness.stage = afterDrag
  }

  function afterDrag() {
    harness.quick.dragY = harness.pane.contentY
    // Rescan, the findings list and the search box are all under the Quick
    // Start here. A click, a hover, the wheel and the keys must not reach them.
    var c = harness.covered
    mouse.mouseMove(c, c.width / 2, c.height / 2, 0, Qt.NoButton, Qt.NoModifier)
    mouse.mouseClick(c, c.width / 2, c.height / 2, Qt.LeftButton, Qt.NoModifier, 0)
    var l = harness.list
    wheelAt(l, l.width / 2, Math.min(l.height / 2, 20), -3)
    mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0)
    mouse.keyClick(Qt.Key_J, Qt.NoModifier, 0)
    harness.stage = afterIsolation
  }

  function afterIsolation() {
    harness.quick.coveredHovered = harness.covered.hot
    harness.quick.scanStarted = board.item.busy || board.item.scanFailed
    harness.quick.boardAfter = boardState()
    harness.quick.listYAfter = harness.list.contentY
    harness.quick.cardAfter = shown()
    report(harness.quick)
  }

  function checkQuickStart() {
    var pane = find(content(), function(o) { return o.contentHeight !== undefined && o.parent && o.parent.color !== undefined
      && find(o, function(c) { return c.text === "Open full Help" }) !== null })
    harness.quick.opened = board.item.quickStart
    harness.quick.helpShown = visibleText("Open full Help")
    harness.quick.cards = ["What the levels mean", "Moving around the board", "What it checks", "Read-only by design"]
      .filter(function(title) { return visibleText(title.toUpperCase()) }).length
    harness.quick.scrolls = pane !== null && pane.contentHeight > pane.height
    harness.quick.paneInCard = pane !== null && pane.height > 0
      && pane.mapToItem(content(), 0, pane.height).y <= content().height
    harness.quick.during = shown()
    harness.pane = pane
    harness.quick.board = boardState()
    // Rescan sits under the Quick Start: the pointer over it must not reach it.
    harness.covered = find(content(), function(o) { return o.text === "Rescan" && o.hot !== undefined })
    mouse.mouseMove(harness.covered, harness.covered.width / 2, harness.covered.height / 2, 0, Qt.NoButton, Qt.NoModifier)
    // Tab or Shift+Tab would reach the hidden search box, and j or x would type
    // into it or move the list.
    mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0)
    mouse.keyClick(Qt.Key_J, Qt.NoModifier, 0)
    mouse.keyClick(Qt.Key_Backtab, Qt.ShiftModifier, 0)
    mouse.keyClick(Qt.Key_X, Qt.NoModifier, 0)
    harness.stage = checkCovered
  }

  // What the covered findings board shows: a change here is a leak.
  function boardState() {
    var search = find(content(), function(o) { return o.placeholderText !== undefined })
    return { query: board.item.query, rows: board.item.rows.map(function(f) { return f.id }).join(","),
      selected: board.item.selectedIndex, searchFocused: search.activeFocus, searchText: search.text }
  }

  function checkCovered() {
    harness.quick.boardAfterKeys = boardState()
    harness.quick.coveredHovered = harness.covered.hot
    harness.pane.contentY = 0
    mouse.keyClick(Qt.Key_Down, Qt.NoModifier, 0)
    harness.stage = checkLine
  }

  function checkLine() {
    harness.quick.lineY = harness.pane.contentY
    mouse.keyClick(Qt.Key_PageDown, Qt.NoModifier, 0)
    harness.stage = checkPage
  }

  function checkPage() {
    harness.quick.pageY = harness.pane.contentY
    for (var i = 0; i < 10; i++) mouse.keyClick(Qt.Key_PageDown, Qt.NoModifier, 0)
    harness.stage = checkEnd
  }

  function checkEnd() {
    harness.quick.endY = harness.pane.contentY
    harness.quick.maxY = harness.pane.contentHeight - harness.pane.height
    for (var i = 0; i < 10; i++) mouse.keyClick(Qt.Key_PageUp, Qt.NoModifier, 0)
    mouse.keyClick(Qt.Key_K, Qt.NoModifier, 0)
    harness.stage = firstEscape
  }

  function firstEscape() {
    harness.quick.topY = harness.pane.contentY
    harness.quick.boardAfterScroll = boardState()
    mouse.keyClick(Qt.Key_Escape, Qt.NoModifier, 0)
    harness.stage = secondEscape
  }

  function secondEscape() {
    harness.quick.closedByEscape = !board.item.quickStart
    harness.quick.boardStillOpen = board.item.opened
    harness.quick.after = shown()
    mouse.keyClick(Qt.Key_Escape, Qt.NoModifier, 0)
    harness.stage = afterEscape
  }

  function afterEscape() {
    harness.quick.unloaded = board.item === null
    report(harness.quick)
  }

  TestEvent { id: mouse }
  QtObject { id: omarchy; function hide(id) { board.active = false } }

  Loader {
    id: board
    source: "file://" + Quickshell.env("OMAKEEL_PLUGIN") + "/Panel.qml"
    onLoaded: { item.shell = omarchy; item.open("{}") }
  }

  Timer {
    interval: 100
    running: true
    repeat: true
    onTriggered: if (board.item || harness.stage === afterEscape) harness.stage()
  }

  // Says where it got stuck, rather than leaving the test to time out.
  Timer {
    interval: 20000
    running: true
    onTriggered: harness.report({
      stuck: harness.stage === waitForNotices ? "waiting for the notices" : harness.stage === waitForCard ? "waiting for the card" : "waiting for the failure",
      load: board.item ? board.item.load : "not loaded",
      ended: board.item && board.item.summary ? board.item.summary.woke.length : 0,
      card: board.item ? board.item.cardWidth + "x" + board.item.cardHeight : "",
      notices: harness.notices ? harness.notices.height + " of " + harness.notices.contentHeight : "not found"
    })
  }
}
