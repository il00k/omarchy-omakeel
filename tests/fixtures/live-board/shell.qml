import QtQuick
import QtQuick.Controls
import QtTest
import Quickshell
import qs.Commons as Commons

// Opens the real Panel.qml, plays the scenario named in OMAKEEL_SCENARIO, and
// prints one RESULT line. Closing the board unloads it, as Omarchy does.
//   failed-scan    scroll the notices down, then rescan with a scanner that fails
//   show           print how the board opened
//   drag-close     drag the grip and close with the button still down
//   expand-close   press Expand and close at once
//   drag-expanded  drag the expanded board and let go, then close
//   quick-start    click ?, hover, Tab and type under the Quick Start, scroll
//                  it with keys, then press Escape twice
//   quick-start-small  on a short board, hover and drag the Quick Start's
//                  scroll bar, scroll it with the wheel and keys, and try to
//                  reach the board under it
//   quick-start-rtl    the short board in a right-to-left layout
//   panes-small    on a short board, scroll the findings list, the detail
//                  and the Checks and MCP tabs with the wheel, the keys and
//                  the scroll bar, and filter the list until it fits
//   panes-rtl      the short board's panes in a right-to-left layout
//   panes-fit      on a tall board, the panes whose content fits
//   panes-narrow   on the smallest board, every finding's detail buttons and
//                  links, and the Send to agent confirmation, beside the bar
//   actions        on the narrowest board, the Dismissed tile and tab, and
//                  Pin, Dismiss and Restore on the cards that offer them,
//                  pressed against the real scanner
//   display-look   print the shapes, text sizes, borders and status colors
//                  the board draws with the look in the document
//   display-click  click Checks > Display > High contrast, against the real scanner
//   focus          Tab to a button and look at its ring, click with the
//                  pointer, then Tab under the open Quick Start
//   bar-icon       click Bar icon > Always show, then Hide when clear
//   close-bar      choose Always show, then Hide when clear, and close the board
//                  while the second is written
//   close-bar-old  choose Always show, then Hide when clear, and close the board
//                  at once, while the first is still written
//   close-display  choose High contrast while a scan runs, then press Escape
//   checks-keys    Tab through the Checks tab to Display > High contrast, checking
//                  each focused item is in view, then Enter, Tab and Escape
//   hover          rest the pointer on ?, Expand, and the Quick Start's Open full
//                  Help, past the tooltip delay, then move it away
//   bar-icon-fail  click Always show with an omarchy-bar that fails
//   bar-icon-stale click Always show while the board's first read still runs
//   bar-icon-queue click Always show, then Hide when clear while the first set runs
//   docker-card    pick each Docker finding and print what its card and row
//                  show, the Docker rows on the Checks tab, the Deep Docker
//                  security scan card, and Tab to Dismiss as expected on an old image
//   machine-card   pick each developer tool and kernel finding and print what
//                  its card and row show, the exposure shape, the Machine scan
//                  tile and card, both switches, and Tab to Dismiss as expected
// With OMAKEEL_GRAB set to a folder, the Quick Start and panes scenarios save
// the card there as PNGs, for a look at the real thing.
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
    if (harness.scenario.indexOf("panes") === 0) { startPanes(); return }
    if (harness.scenario === "actions") { startActions(); return }
    if (harness.scenario === "hover") { startHover(); return }
    if (harness.scenario === "checks-keys") { startChecksKeys(); return }
    if (harness.scenario === "docker-card") { startDockerCard(); return }
    if (harness.scenario === "machine-card") { startMachineCard(); return }
    if (harness.scenario === "list-room") {
      var until = Date.now() + 600
      harness.steps = [waitUntil(function() { return Date.now() > until }), reportListRoom]
      harness.stage = nextStep
      return
    }
    if (harness.scenario.indexOf("display") === 0 || harness.scenario === "focus" || harness.scenario.indexOf("bar-icon") === 0
      || harness.scenario.indexOf("close-") === 0) { startDisplay(); return }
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
    // The shell mirrors the whole overlay for a right-to-left language.
    if (harness.scenario === "quick-start-rtl") {
      content().LayoutMirroring.enabled = true
      content().LayoutMirroring.childrenInherit = true
    }
    harness.quick.before = shown()
    var toggle = find(content(), function(o) { return o.text === "?" && o.tooltipText !== undefined })
    mouse.mouseClick(toggle, toggle.width / 2, toggle.height / 2, Qt.LeftButton, Qt.NoModifier, 0)
    harness.stage = harness.scenario === "quick-start" ? checkQuickStart
      : harness.scenario === "quick-start-rtl" ? checkRtl : checkSmall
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

  // The scroll bar, its handle, and where both sit beside the text, in the
  // Quick Start's own coordinates.
  function barState() {
    var f = harness.pane
    var bar = f.ScrollBar.vertical
    var handle = bar.contentItem.children[0]
    var column = find(f, function(o) { return o.text === "Quick Start" }).parent
    var b = bar.mapToItem(f, 0, 0)
    var c = column.mapToItem(f, 0, 0)
    return { shown: bar.visible && bar.width > 0 && bar.height > 0 && handle.height > 0 && handle.opacity > 0,
      barLeft: Math.round(b.x), barRight: Math.round(b.x + bar.width),
      textLeft: Math.round(c.x), textRight: Math.round(c.x + column.width), width: Math.round(f.width),
      handleWidth: handle.width, handleColor: String(handle.color), position: bar.position,
      shownShare: f.contentY / f.contentHeight }
  }

  // How far the Quick Start reaches past the board it covers, on each side
  // but the top, where the title row stays. Borders drawn flush with its edge
  // show through as a line unless it reaches past them.
  function cover() {
    var pane = harness.pane.parent
    var board = find(pane.parent, function(o) { return o !== pane && o.spacing !== undefined && o.parent === pane.parent })
    var p = pane.mapToItem(content(), 0, 0)
    var c = board.mapToItem(content(), 0, 0)
    return { left: c.x - p.x, right: p.x + pane.width - (c.x + board.width),
      bottom: p.y + pane.height - (c.y + board.height) }
  }

  // Saves the card as <name>.png in OMAKEEL_GRAB, then goes on. Without it,
  // it goes straight on.
  function grab(name, next) {
    var dir = Quickshell.env("OMAKEEL_GRAB")
    if (!dir) { next(); return }
    harness.stage = function() {}
    find(content(), function(o) { return o.revealed !== undefined }).grabToImage(function(image) {
      image.saveToFile(dir + "/" + name + ".png")
      next()
    })
  }

  // Waits a few turns, so the handle's highlight has finished growing.
  property int waited: 0

  function waitedTurns() {
    if (harness.waited < 3) { harness.waited++; return false }
    harness.waited = 0
    return true
  }

  function handleCenter(bar) {
    return bar.position * bar.height + bar.size * bar.height / 2
  }

  function checkSmall() {
    harness.pane = quickStartFlick()
    harness.list = find(content(), function(o) { return o.positionViewAtIndex !== undefined })
    harness.covered = find(content(), function(o) { return o.text === "Rescan" && o.hot !== undefined })
    harness.quick.card = shown()
    harness.quick.height = harness.pane.height
    harness.quick.contentHeight = harness.pane.contentHeight
    harness.quick.rest = barState()
    harness.quick.cover = cover()
    harness.quick.board = boardState()
    harness.quick.listY = harness.list.contentY
    grab("quick-start-small", function() {
      var bar = harness.pane.ScrollBar.vertical
      mouse.mouseMove(bar, bar.width / 2, handleCenter(bar), 0, Qt.NoButton, Qt.NoModifier)
      harness.stage = afterHover
    })
  }

  function afterHover() {
    if (!waitedTurns()) return
    harness.quick.hover = barState()
    grab("quick-start-small-hover", function() {
      wheel(-1)
      harness.stage = afterWheelDown
    })
  }

  function afterWheelDown() {
    harness.quick.wheelDownY = harness.pane.contentY
    harness.quick.afterWheel = barState()
    wheel(1)
    harness.stage = afterWheelUp
  }

  function afterWheelUp() {
    harness.quick.wheelUpY = harness.pane.contentY
    mouse.keyClick(Qt.Key_Down, Qt.NoModifier, 0)
    mouse.keyClick(Qt.Key_J, Qt.NoModifier, 0)
    harness.stage = afterKeys
  }

  function afterKeys() {
    harness.quick.afterKeys = barState()
    harness.pane.contentY = 0
    var bar = harness.pane.ScrollBar.vertical
    harness.handleY = handleCenter(bar)
    mouse.mousePress(bar, bar.width / 2, harness.handleY, Qt.LeftButton, Qt.NoModifier, 0)
    for (var i = 1; i <= 2; i++) mouse.mouseMove(bar, bar.width / 2, harness.handleY + i * 20, 0, Qt.LeftButton, Qt.NoModifier)
    harness.stage = midDrag
  }

  property real handleY: 0

  function midDrag() {
    if (!waitedTurns()) return
    harness.quick.dragging = barState()
    grab("quick-start-small-drag", function() {
      var bar = harness.pane.ScrollBar.vertical
      for (var i = 3; i <= 4; i++) mouse.mouseMove(bar, bar.width / 2, harness.handleY + i * 20, 0, Qt.LeftButton, Qt.NoModifier)
      mouse.mouseRelease(bar, bar.width / 2, harness.handleY + 80, Qt.LeftButton, Qt.NoModifier, 0)
      harness.stage = afterDrag
    })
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
    if (!waitedTurns()) return
    harness.quick.left = barState()
    harness.quick.coveredHovered = harness.covered.hot
    harness.quick.scanStarted = board.item.busy || board.item.scanFailed
    harness.quick.boardAfter = boardState()
    harness.quick.listYAfter = harness.list.contentY
    harness.quick.cardAfter = shown()
    report(harness.quick)
  }

  function checkRtl() {
    harness.pane = quickStartFlick()
    harness.quick.mirrored = harness.pane.LayoutMirroring.enabled
    harness.quick.rest = barState()
    harness.quick.cover = cover()
    grab("quick-start-small-rtl", function() { report(harness.quick) })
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

  // ---- the board's own panes

  property var panes: ({})
  property var steps: []

  // Runs one step a turn, so the board answers each before the next.
  function nextStep() {
    var step = harness.steps.shift()
    step()
  }

  function findingList() {
    return find(content(), function(o) { return o.positionViewAtIndex !== undefined })
  }

  // What a pane scrolls: the column of a Flickable, or the card of every row
  // the list has made.
  function paneContent(pane) {
    if (!pane.itemAtIndex) return pane.contentItem.children.filter(function(o) { return o.spacing !== undefined })
    var cards = []
    for (var i = 0; pane.itemAtIndex(i); i++) cards.push(pane.itemAtIndex(i).children[0])
    return cards
  }

  // A pane's scroll bar and where it sits beside the content, in the pane's
  // own coordinates. textLeft and textRight span all of the content.
  function paneState(pane) {
    var bar = pane.ScrollBar.vertical
    var b = bar.mapToItem(pane, 0, 0)
    var lefts = paneContent(pane).map(function(o) { return o.mapToItem(pane, 0, 0).x })
    var rights = paneContent(pane).map(function(o) { return o.mapToItem(pane, o.width, 0).x })
    var handle = bar.contentItem.children[0]
    return { overflows: pane.contentHeight > pane.height + 1,
      shown: bar.visible && bar.width > 0 && bar.height > 0 && handle.height > 0,
      barLeft: Math.round(b.x), barRight: Math.round(b.x + bar.width),
      textLeft: Math.round(Math.min.apply(null, lefts)), textRight: Math.round(Math.max.apply(null, rights)),
      width: Math.round(pane.width), pieces: lefts.length,
      contentY: pane.contentY, maxY: Math.max(0, pane.contentHeight - pane.height), height: pane.height }
  }

  // Where the last thing the detail shows sits once it is scrolled to the end:
  // the action buttons, inside the pane and not under its bar.
  function lastInDetail(pane) {
    var column = pane.contentItem.children.filter(function(o) { return o.spacing !== undefined })[0]
    var shown = column.children.filter(function(o) { return o.visible && o.height > 0 })
    var last = shown[shown.length - 1]
    var p = last.mapToItem(pane, 0, 0)
    return { top: Math.round(p.y), bottom: Math.round(p.y + last.height), height: Math.round(pane.height),
      buttons: find(last, function(o) { return o.tooltipText !== undefined && o.visible }) !== null }
  }

  function wheelPane(pane, notches) {
    wheelAt(pane, pane.width / 2, Math.min(pane.height / 2, 40), notches)
  }

  function startPanes() {
    if (harness.scenario === "panes-rtl") {
      content().LayoutMirroring.enabled = true
      content().LayoutMirroring.childrenInherit = true
    }
    var p = harness.panes
    var list = findingList()
    var detail = board.item.scrollPanes.detail
    var search = find(content(), function(o) { return o.placeholderText !== undefined })
    p.card = shown()
    // A look at the board first, with OMAKEEL_GRAB set.
    var look = function() { grab(harness.scenario, function() { harness.stage = nextStep }) }
    if (harness.scenario === "panes-rtl") {
      harness.steps = [
        look,
        function() { p.list = paneState(list); p.detail = paneState(detail); board.item.setView("checks") },
        settledPane(function() { return board.item.scrollPanes.other }),
        function() { p.checks = paneState(board.item.scrollPanes.other); report(p) },
      ]
      harness.stage = nextStep
      return
    }
    if (harness.scenario === "panes-narrow") {
      p.worst = []
      var measure = function(name) {
        var edge = paneState(detail)
        var column = paneContent(detail)[0]
        // Buttons and the CVE links: everything in the detail that takes a click.
        var hits = []
        var walk = function(o) {
          if (!o.visible) return
          if (o.tooltipText !== undefined || (o.cursorShape === Qt.PointingHandCursor && o.parent !== column)) hits.push(o)
          for (var i = 0; i < o.children.length; i++) walk(o.children[i])
        }
        walk(column)
        var right = Math.max.apply(null, hits.map(function(o) { return Math.round(o.mapToItem(detail, o.width, 0).x) }))
        p.worst.push({ name: name, clickable: hits.length, right: right, textRight: edge.textRight, barLeft: edge.barLeft })
      }
      harness.steps = []
      for (var i = 0; i < board.item.rows.length; i++) (function(i) {
        harness.steps.push(function() { board.item.selectIndex(i) })
        harness.steps.push(function() { measure(board.item.selected.id) })
      })(i)
      // A longer translation: each action row's first button grows. Taking the
      // first one, a row that does not wrap pushes the rest into the gutter.
      var lengthen = function(text) {
        var b = find(paneContent(detail)[0], function(o) { return o.tooltipText !== undefined && o.visible && o.text === text })
        if (b) b.text = text + " " + text
        return b !== null
      }
      harness.steps.push(function() { board.item.selectIndex(board.item.rows.map(function(f) { return f.id }).indexOf("cve-package-1")) })
      harness.steps.push(function() { p.lengthened = ["Copy proof", "Acknowledge 7d"].filter(lengthen) })
      harness.steps.push(function() { measure("longer labels") })
      harness.steps.push(function() {
        board.item.selectIndex(0)
        board.item.sendEvent({ type: "start", finding: board.item.selected })
        board.item.sendEvent({ type: "agent", serial: board.item.send.serial, exitCode: 0, output: "claude" })
      })
      harness.steps.push(function() { p.sendState = board.item.sendState; measure("send confirmation"); p.lengthenedSend = lengthen("Launch Claude Code") })
      harness.steps.push(function() { measure("send confirmation, longer") })
      harness.steps.push(function() { p.card = shown(); report(p) })
      harness.stage = nextStep
      return
    }
    if (harness.scenario === "panes-fit") {
      harness.steps = [
        // A finding short enough to fit, and the MCP tab, which is short too.
        function() { p.list = paneState(list); search.text = "stale" },
        function() { p.selected = board.item.selected.id; p.detail = paneState(detail); search.text = ""; board.item.setView("mcp") },
        function() { p.mcp = paneState(board.item.scrollPanes.other); report(p) },
      ]
      harness.stage = nextStep
      return
    }
    var bar = detail.ScrollBar.vertical
    harness.steps = [
      look,
      function() {
        p.list = paneState(list)
        p.detail = paneState(detail)
        p.selected = board.item.selectedIndex
        wheelPane(detail, -1)
      },
      function() {
        p.detailWheelY = detail.contentY
        p.listYAfterDetailWheel = list.contentY
        detail.contentY = 0
        mouse.keyClick(Qt.Key_PageDown, Qt.NoModifier, 0)
      },
      function() {
        p.detailPageY = detail.contentY
        mouse.keyClick(Qt.Key_Down, Qt.ShiftModifier, 0)
      },
      function() {
        p.detailShiftY = detail.contentY
        p.selectedAfterScrollKeys = board.item.selectedIndex
        mouse.keyClick(Qt.Key_Up, Qt.ShiftModifier, 0)
      },
      function() {
        p.detailShiftUpY = detail.contentY
        for (var i = 0; i < 20; i++) mouse.keyClick(Qt.Key_PageDown, Qt.NoModifier, 0)
      },
      function() {
        p.detailEnd = paneState(detail)
        p.last = lastInDetail(detail)
        detail.contentY = 0
        harness.handleY = handleCenter(bar)
        mouse.mousePress(bar, bar.width / 2, harness.handleY, Qt.LeftButton, Qt.NoModifier, 0)
        for (var i = 1; i <= 4; i++) mouse.mouseMove(bar, bar.width / 2, harness.handleY + i * 20, 0, Qt.LeftButton, Qt.NoModifier)
        mouse.mouseRelease(bar, bar.width / 2, harness.handleY + 80, Qt.LeftButton, Qt.NoModifier, 0)
      },
      function() {
        p.detailDragY = detail.contentY
        mouse.keyClick(Qt.Key_J, Qt.NoModifier, 0)
      },
      function() {
        p.selectedAfterJ = board.item.selectedIndex
        p.detailYAfterJ = detail.contentY
        wheelPane(list, -1)
      },
      function() {
        p.listWheelY = list.contentY
        mouse.mouseClick(search, search.width / 2, search.height / 2, Qt.LeftButton, Qt.NoModifier, 0)
      },
      function() {
        p.searchFocused = search.activeFocus
        mouse.keyClick(Qt.Key_PageDown, Qt.NoModifier, 0)
      },
      function() {
        p.detailPageFromSearchY = detail.contentY
        p.selectedAfterSearchPage = board.item.selectedIndex
        mouse.keyClick(Qt.Key_Down, Qt.ShiftModifier, 0)
      },
      function() {
        p.detailShiftFromSearchY = detail.contentY
        p.selectedAfterSearchShift = board.item.selectedIndex
        // j is a letter in the search box: it types, and moves nothing.
        mouse.keyClick(Qt.Key_J, Qt.NoModifier, 0)
      },
      function() {
        p.searchText = search.text
        search.text = "kernel"
      },
      function() {
        p.filteredRows = board.item.rows.length
        p.listFiltered = paneState(list)
        search.text = ""
        p.searchFocusedBeforeTab = search.activeFocus
        p.selectedBeforeTabs = board.item.selectedIndex
      },
    ]
    for (var view of ["checks", "mcp"]) harness.steps.push.apply(harness.steps, paneSteps(view))
    harness.steps.push(function() { report(p) })
    harness.stage = nextStep
  }

  // A button in the detail pane by its label, or null when none is shown.
  function detailButton(text) {
    var column = paneContent(board.item.scrollPanes.detail)[0]
    var hit = find(column, function(o) { return o.tooltipText !== undefined && o.text === text && o.visible && o.width > 0 })
    return hit
  }

  function detailShows(part) {
    var column = paneContent(board.item.scrollPanes.detail)[0]
    return find(column, function(o) { return typeof o.text === "string" && o.text.indexOf(part) >= 0 && o.visible && o.width > 0 }) !== null
  }

  function pick(id) {
    board.item.selectIndex(board.item.rows.map(function(f) { return f.id }).indexOf(id))
  }

  // A step that waits, a turn at a time, until ready() holds.
  function waitUntil(ready) {
    var step = function() { if (!ready()) harness.steps.unshift(step) }
    return step
  }

  function cardState() {
    return { pin: detailButton("Pin this change") !== null, dismiss: detailButton("Dismiss as expected") !== null,
      acknowledge: detailButton("Acknowledge 7d") !== null, restore: detailButton("Restore finding") !== null,
      pinHint: detailShows("Trusts this change as it is now"), dismissHint: detailShows("Hides it until something about it changes"),
      secretNote: detailShows("A key or password in a file can't be dismissed for good"),
      dismissedNote: detailShows("Dismissed as expected on"), status: board.item.actionStatus }
  }

  // The shape a finding's row draws, found after the list scrolled to it.
  function rowGlyph(id) {
    var row = find(findingList(), function(o) { return o.subtitle !== undefined && o.modelData && o.modelData.id === id })
    var glyph = row ? find(row, function(o) { return o.status !== undefined && o.font !== undefined && o.text !== "" }) : null
    return glyph ? { text: glyph.text, status: glyph.status, color: String(glyph.color), visible: glyph.visible } : null
  }

  // What the card of the selected finding shows, from the board's own words for it.
  function dockerCardState(id) {
    var words = board.item.selectedDescribed
    var fix = board.item.selectedFix
    return {
      id: board.item.selected ? board.item.selected.id : "",
      title: detailShows(words.title), why: detailShows(words.why.slice(0, 60)),
      guidance: detailShows(fix.guidance.slice(0, 60)), command: fix.command === "" || detailShows(fix.command),
      commandText: fix.command, proof: board.item.selectedProof.length > 0 && detailShows(board.item.selectedProof[0].slice(0, 40)),
      dismiss: detailButton("Dismiss as expected") !== null,
      coverageNote: detailShows("A check that can't run can't be dismissed for good"),
      acknowledge: detailButton("Acknowledge 7d") !== null,
      row: rowGlyph(id)
    }
  }

  function startDockerCard() {
    var p = harness.panes
    var ids = board.item.rows.filter(function(f) { return f.category === "docker" }).map(function(f) { return f.id })
    p.cards = []
    p.tabs = []
    harness.steps = []
    ids.forEach(function(id) {
      harness.steps.push(function() { pick(id) })
      harness.steps.push(function() { findingList().positionViewAtIndex(board.item.selectedIndex, ListView.Contain) })
      harness.steps.push(function() { p.cards.push(dockerCardState(id)) })
    })
    var tab = function() {
      var f = focusState()
      p.tabs.push(f.text)
      if (f.text === "Dismiss as expected") { p.focus = f; return }
      if (p.tabs.length > 120) return
      mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0)
      harness.steps.unshift(tab)
    }
    harness.steps = harness.steps.concat([
      function() { p.look = lookState(); pick("docker:image:db-ancient") },
      function() { grab("docker-old-card", function() { harness.stage = nextStep }) },
      // The first scan's end reloads the document and can move the selection, and the card's buttons are off
      // while the scanner runs, so the walk starts once it is done and the old-image card is selected again.
      waitUntil(function() { return !board.item.busy }),
      function() { pick("docker:image:db-ancient") },
      waitUntil(function() { return board.item.selected && board.item.selected.id === "docker:image:db-ancient" }),
      function() { p.atTab = { selected: board.item.selected.id, view: board.item.view, busy: board.item.busy } },
      function() { mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0) },
      tab,
      function() { board.item.setView("checks") },
      settledPane(function() { return board.item.scrollPanes.other }),
      function() {
        p.checks = ["Docker containers and images", "Newer Docker images online"].map(function(label) { return textItem(label) !== null })
        p.deep = deepCardState()
        grab("docker-card", function() { report(p) })
      },
    ])
    harness.stage = nextStep
  }

  // The Deep Docker security scan card on the Checks tab: each line's shape and
  // words, the last-checked time and the what-it-covers note, as drawn.
  function deepCardState() {
    var card = find(content(), function(o) { return o.heading === "Deep Docker security scan" && o.visible })
    if (!card) return null
    var glyphs = findAll(card, function(o) { return o.status !== undefined && o.font !== undefined && o.text !== "" && o.visible })
    return {
      lines: glyphs.map(function(g) {
        var words = find(g.parent, function(o) { return o !== g && typeof o.text === "string" && o.text !== "" && o.visible })
        return { glyph: g.text, status: g.status, color: String(g.color), text: words ? words.text : "" }
      }),
      last: find(card, function(o) { return typeof o.text === "string" && o.text.indexOf("Images last checked") === 0 && o.visible }) !== null,
      protectedHeading: find(card, function(o) { return o.text === "How do I know I'm protected?" && o.visible }) !== null,
      covers: find(card, function(o) { return typeof o.text === "string" && o.text.indexOf("This scan covers") === 0 && o.visible }) !== null,
      toggle: textItem("Deep Docker security scan") !== null
    }
  }

  // What a machine scan card shows, on top of what every finding card shows.
  function machineCardState(id) {
    var state = dockerCardState(id)
    var reach = board.item.selectedReach.length > 0 ? board.item.selectedReach[0] : ""
    state.reach = reach === "" || detailShows(reach)
    state.reachText = reach
    state.urgentNote = detailShows("Urgent findings can't be dismissed for good")
    state.nvdOnly = detailShows("NVD") && !detailShows("Arch Security Tracker")
    return state
  }

  function startMachineCard() {
    var p = harness.panes
    var ids = board.item.rows.filter(function(f) { return f.category === "runtimes" || f.category === "kernel" }).map(function(f) { return f.id })
    p.cards = []
    p.tabs = []
    harness.steps = []
    ids.forEach(function(id) {
      harness.steps.push(function() { pick(id) })
      harness.steps.push(function() { findingList().positionViewAtIndex(board.item.selectedIndex, ListView.Contain) })
      harness.steps.push(function() { p.cards.push(machineCardState(id)) })
    })
    var tab = function() {
      var f = focusState()
      p.tabs.push(f.text)
      if (f.text === "Dismiss as expected") { p.focus = f; return }
      if (p.tabs.length > 120) return
      mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0)
      harness.steps.unshift(tab)
    }
    harness.steps = harness.steps.concat([
      function() {
        p.look = lookState()
        p.tile = textItem("Machine scan") !== null && textItem(board.item.posture[3].value) !== null
        pick("kernel-cve:CVE-2026-145930:exposure-not-loaded")
      },
      function() { grab("machine-kernel-card", function() { harness.stage = nextStep }) },
      function() { mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0) },
      tab,
      function() { board.item.setView("checks") },
      settledPane(function() { return board.item.scrollPanes.other }),
      function() {
        p.checks = ["Developer tools (Node.js, Python, Go and more)", "Kernel security fixes"].map(function(label) { return textItem(label) !== null })
        var card = board.item.machine
        p.machine = [card.summary].concat(card.lines).map(function(line) { return textItem(line) !== null })
        grab("machine-checks", function() { report(p) })
      },
    ])
    harness.stage = nextStep
  }

  function startActions() {
    var p = harness.panes
    var settled = function() { return !board.item.busy && board.item.action.phase !== "running" && board.item.queue.length === 0 }
    harness.steps = [
      function() {
        var tiles = []
        var walk = function(o) { if (o.tally !== undefined && o.visible) tiles.push(o); for (var i = 0; i < o.children.length; i++) walk(o.children[i]) }
        walk(content())
        var row = tiles.length > 0 ? tiles[0].parent : null
        p.tiles = tiles.map(function(o) { return { label: o.label, tally: o.tally, width: Math.round(o.width) } })
        p.tilesRight = tiles.length > 0 ? Math.round(tiles[tiles.length - 1].x + tiles[tiles.length - 1].width) : 0
        p.tilesRow = row ? Math.round(row.width) : 0
        p.tab = find(content(), function(o) { return o.tooltipText !== undefined && o.text === "Dismissed (1)" && o.visible }) !== null
        var list = findingList()
        var ring = find(list, function(o) { return o.status === "dismissed" && o.font !== undefined })
        var dot = find(list, function(o) { return o.status !== undefined && o.status !== "dismissed" && o.font !== undefined })
        p.ring = ring ? { text: ring.text, visible: ring.visible } : null
        p.dot = dot ? dot.text : null
        p.card = shown()
        pick("agent-mcp-drift-1")
      },
      function() { p.drift = cardState(); pick("agent-plaintext-secret-1") },
      function() { p.secret = cardState(); pick("stale-app-1") },
      function() { p.dismissed = cardState(); var item = find(findingList(), function(o) { return o.subtitle !== undefined && o.modelData && o.modelData.id === "stale-app-1" }); p.dismissedSubtitle = item ? item.subtitle : ""; pick("exposure-listener-1") },
      function() { p.open = cardState(); detailButton("Dismiss as expected").clicked(); p.whileDismissing = board.item.actionStatus },
      waitUntil(function() { return settled() && board.item.selected && board.item.selected.dismissed === true }),
      function() {
        p.afterDismiss = cardState()
        p.afterDismissCount = board.item.summary.dismissed
        p.selectedAfterDismiss = board.item.selected.id
        detailButton("Restore finding").clicked()
      },
      waitUntil(function() { return settled() && board.item.selected && board.item.selected.dismissed !== true }),
      function() { p.afterRestore = cardState(); p.afterRestoreCount = board.item.summary.dismissed; pick("agent-mcp-drift-1") },
      function() {
        detailButton("Pin this change").clicked()
        p.whilePinning = board.item.actionStatus
        p.buttonsWhilePinning = { pin: detailButton("Pin this change").enabled, ack: detailButton("Acknowledge 7d").enabled }
      },
      waitUntil(function() { return settled() && board.item.action.phase !== "" }),
      function() { p.afterPin = cardState(); p.scanFailed = board.item.scanFailed; pick("kernel-reboot-1") },
      function() { p.otherCard = board.item.actionStatus; report(p) },
    ]
    harness.stage = nextStep
  }

  // A step that waits for a tab the board just built: on a busy machine its
  // scroll bar takes more than a turn to lay out.
  function settledPane(pane) {
    return waitUntil(function() {
      var state = paneState(pane())
      return !state.overflows || state.shown
    })
  }

  // The keys and the wheel on the Checks or MCP tab.
  function paneSteps(view) {
    var p = harness.panes
    var tab = {}
    p[view] = tab
    var other = function() { return board.item.scrollPanes.other }
    return [
      function() {
        // Click the tab, as a user would, with the search box still focused on the first.
        var button = find(content(), function(o) { return o.text === (view === "mcp" ? "MCP servers" : "Checks") && o.tooltipText !== undefined })
        mouse.mouseClick(button, button.width / 2, button.height / 2, Qt.LeftButton, Qt.NoModifier, 0)
      },
      settledPane(other),
      function() {
        tab.view = board.item.view
        tab.rest = paneState(other())
        mouse.keyClick(Qt.Key_J, Qt.NoModifier, 0)
      },
      function() {
        tab.jY = other().contentY
        tab.selectedAfterJ = board.item.selectedIndex
        mouse.keyClick(Qt.Key_PageDown, Qt.NoModifier, 0)
      },
      function() {
        tab.pageY = other().contentY
        mouse.keyClick(Qt.Key_K, Qt.NoModifier, 0)
      },
      function() {
        tab.kY = other().contentY
        other().contentY = 0
        wheelPane(other(), -1)
      },
      function() {
        tab.wheelY = other().contentY
        tab.selected = board.item.selectedIndex
      },
    ]
  }

  // ---- the Display section, keyboard focus and the bar icon

  // Every item under from, shown, that passes test.
  function findAll(item, test, out) {
    var hits = out || []
    if (!item.visible) return hits
    if (test(item)) hits.push(item)
    for (var i = 0; i < item.children.length; i++) findAll(item.children[i], test, hits)
    return hits
  }

  function inside(item, test) {
    for (var o = item ? item.parent : null; o; o = o.parent) if (test(o)) return o
    return null
  }

  function button(text) {
    // A chosen Display button leads its label with a check mark.
    return find(content(), function(o) { return o.tooltipText !== undefined && (o.text === text || o.text === "\u2713 " + text) && o.visible && o.width > 0 })
  }

  function clickOn(item) {
    mouse.mouseClick(item, item.width / 2, item.height / 2, Qt.LeftButton, Qt.NoModifier, 0)
  }

  // Scrolls the Checks and MCP pane until a button is in view, so the pointer can reach it.
  function reveal(text) {
    var pane = board.item.scrollPanes.other
    var b = button(text)
    var top = b.mapToItem(pane.contentItem, 0, 0).y
    pane.contentY = Math.max(0, Math.min(top - pane.height / 2, pane.contentHeight - pane.height))
    return b
  }

  // What the look draws: the shapes, where they are, the text sizes, the
  // border widths, and the status colors next to the theme's own.
  function lookState() {
    var glyphs = findAll(content(), function(o) { return o.status !== undefined && o.font !== undefined && o.text !== "" })
    var where = function(test) { return glyphs.filter(function(g) { return inside(g, test) !== null }).map(function(g) { return g.text }) }
    var tiles = findAll(content(), function(o) { return o.tally !== undefined })
    var cards = findAll(content(), function(o) { return o.heading !== undefined && o.width > 0 })
    var urgentGlyph = glyphs.filter(function(g) { return g.text === "\u25B2" })[0]
    var title = find(content(), function(o) { return o.text === "OmaKeel" && o.font !== undefined })
    var caption = find(content(), function(o) { return typeof o.text === "string" && o.text.indexOf("Last scan") === 0 })
    return {
      rows: where(function(o) { return o.positionViewAtIndex !== undefined }),
      tiles: where(function(o) { return o.tally !== undefined }),
      // Each tile's shape and the color it is drawn in, as rendered.
      tileShapes: glyphs.filter(function(g) { return inside(g, function(o) { return o.tally !== undefined }) !== null })
        .map(function(g) { return { text: g.text, status: g.status, color: String(g.color) } }),
      posture: where(function(o) { return o.modelData !== undefined && o.modelData !== null && o.modelData.tone !== undefined }),
      urgentGlyphColor: urgentGlyph ? String(urgentGlyph.color) : "",
      titlePx: title.font.pixelSize, captionPx: caption.font.pixelSize,
      tileBorders: tiles.map(function(t) { return t.border.width }),
      cardBorders: cards.map(function(c) { return c.border.width }),
      tints: tiles.map(function(t) { return String(t.tint) }),
      theme: { urgent: String(Commons.Color.urgent), warning: String(Commons.Color.warning), quiet: String(Commons.Color.muted) },
      light: board.item.lightSurface,
      foreground: String(board.item.foreground), themeForeground: String(Commons.Color.popups.text),
      background: String(board.item.background)
    }
  }

  // The rings drawn now, and the item with the keys.
  function rings() {
    return findAll(content(), function(o) { return o.target !== undefined && o.border !== undefined })
  }

  function focusState() {
    var item = content().Window.activeFocusItem
    var ring = item ? find(item, function(o) { return o.target === item && o.border !== undefined }) : null
    var origin = ring ? ring.mapToItem(item, 0, 0) : null
    return {
      text: item && typeof item.text === "string" ? item.text : (item ? String(item) : ""),
      button: !!item && item.tooltipText !== undefined,
      ring: ring !== null && ring.visible, ringWidth: ring ? ring.border.width : 0,
      outside: origin !== null && origin.x < 0 && origin.y < 0 && ring.width > item.width,
      ringColor: ring ? String(ring.border.color) : "", foreground: String(board.item.foreground),
      covered: !!item && inside(item, function(o) { return o.enabled === false }) !== null,
      // In the Quick Start's own pane, or the header buttons and the grip it leaves uncovered.
      clear: !!item && (inside(item, function(o) { return o.overlap !== undefined }) !== null
        || ["?", "Expand", "Restore", "Close"].indexOf(item.text) >= 0
        || find(item, function(c) { return c.startWidth !== undefined }) !== null)
    }
  }

  // The button's own tooltip, a Popup among its resources.
  function tooltipOf(b) {
    for (var i = 0; i < b.data.length; i++) {
      var o = b.data[i]
      if (o && o.delay !== undefined && o.text === b.tooltipText) return o
    }
    return null
  }

  // Rests the pointer on a button, past its tooltip's 400 ms delay, and records
  // what the pointer shows there, then moves it to an empty corner of the card.
  function hoverSteps(name, out) {
    var b = null
    var rest = ""
    var until = 0
    return [
      function() {
        b = button(name)
        rest = String(b.color)
        mouse.mouseMove(b, b.width / 2, b.height / 2, 0, Qt.NoButton, Qt.NoModifier)
        until = Date.now() + 900
      },
      waitUntil(function() { return Date.now() > until }),
      function() {
        var tip = tooltipOf(b)
        out[name] = { tooltipText: b.tooltipText, hot: b.hot === true, restColor: rest, hoverColor: String(b.color),
          tooltip: tip !== null && tip.visible === true && tip.opened === true, keyboard: board.item.keyboardFocus === true }
        mouse.mouseMove(content(), 2, content().height - 2, 0, Qt.NoButton, Qt.NoModifier)
        until = Date.now() + 300
      },
      waitUntil(function() { return Date.now() > until }),
      function() {
        var tip = tooltipOf(b)
        out[name].left = { hot: b.hot === true, color: String(b.color), tooltip: tip !== null && tip.visible === true }
      },
    ]
  }

  // How much of the findings list shows: its viewport and one row, and what
  // the header above it takes.
  function reportListRoom() {
    var list = findingList()
    report({ card: shown(), listHeight: Math.round(list.height), rowHeight: board.item.findingRowHeight,
      shortCard: board.item.shortCard, textScale: board.item.look.textScale })
  }

  // Where the item with the keys is, and whether all of it, ring included,
  // shows inside the pane it scrolls in.
  function keysAt() {
    var item = content().Window.activeFocusItem
    var out = { text: item && typeof item.text === "string" ? item.text : String(item), inPane: null }
    var pane = item ? item.parent : null
    while (pane && (pane.contentY === undefined || pane.contentItem === undefined)) pane = pane.parent
    if (item && pane) {
      var top = item.mapToItem(pane, 0, 0).y
      out.inPane = top >= 3 && top + item.height <= pane.height - 3
      out.top = Math.round(top)
      out.paneHeight = Math.round(pane.height)
    }
    return out
  }

  function startChecksKeys() {
    var p = harness.panes
    p.stops = []
    var target = "High contrast"
    var at = function() { var k = keysAt(); return k.text === target || k.text === "\u2713 " + target }
    var tab = function() {
      var k = keysAt()
      p.stops.push(k)
      if (at() || p.stops.length > 60) return
      mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0)
      harness.steps.unshift(tab)
    }
    harness.steps = [
      function() { board.item.setView("checks") },
      settledPane(function() { return board.item.scrollPanes.other }),
      function() { mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0) },
      tab,
      function() {
        p.reached = at()
        p.paneYBefore = Math.round(board.item.scrollPanes.other.contentY)
        mouse.keyClick(Qt.Key_Return, Qt.NoModifier, 0)
      },
      waitUntil(function() { return board.item.look.palette === "contrast" && !board.item.busy && board.item.queue.length === 0 }),
      function() {
        var k = keysAt()
        p.afterEnter = { text: k.text, inPane: k.inPane, keyboard: board.item.keyboardFocus, ring: focusState().ring }
        mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0)
      },
      function() {
        p.afterTab = keysAt()
        mouse.keyClick(Qt.Key_Escape, Qt.NoModifier, 0)
        p.closedByEscape = board.item === null || board.item.opened === false
        report(p)
      },
    ]
    harness.stage = nextStep
  }

  function startHover() {
    var p = harness.panes
    var help = "Open full Help"
    harness.steps = [].concat(
      hoverSteps("?", p),
      hoverSteps("Expand", p),
      [function() { board.item.toggleQuickStart() }, waitUntil(function() { var b = button(help); return b !== null && b.height > 0 })],
      hoverSteps(help, p),
      [function() { report(p) }])
    harness.stage = nextStep
  }

  function startDisplay() {
    var p = harness.panes
    var settled = function() { return !board.item.busy && board.item.queue.length === 0 }
    if (harness.scenario === "display-look") {
      harness.steps = [function() { p.look = lookState(); grab("display-look", function() { report(p) }) }]
    } else if (harness.scenario === "display-click") {
      harness.steps = [
        function() { p.before = board.item.look.palette; board.item.setView("checks") },
        settledPane(function() { return board.item.scrollPanes.other }),
        function() { p.found = button("High contrast") !== null; reveal("High contrast") },
        function() { clickOn(button("High contrast")) },
        waitUntil(function() { return settled() && board.item.look.palette === "contrast" }),
        function() {
          p.after = board.item.look.palette
          p.selected = button("High contrast").selected
          p.themeSelected = button("Theme default").selected
          p.labels = [button("High contrast").text, button("Theme default").text]
          p.foreground = String(board.item.foreground)
          p.light = board.item.lightSurface
          p.scanFailed = board.item.scanFailed
          grab("display-contrast", function() { report(p) })
        },
      ]
    } else if (harness.scenario === "focus") {
      harness.steps = [
        function() { p.ringsBefore = rings().length; mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0) },
        function() { p.first = focusState(); p.ringsAfterTab = rings().length; mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0) },
        function() { p.second = focusState(); grab("focus-ring", function() { harness.stage = nextStep }) },
        // The pointer rests on the focused button while the keys press it: still a keyboard press.
        function() { var b = content().Window.activeFocusItem; mouse.mouseMove(b, b.width / 2, b.height / 2, 0, Qt.NoButton, Qt.NoModifier) },
        function() { p.hotAtEnter = content().Window.activeFocusItem.hot === true; mouse.keyClick(Qt.Key_Return, Qt.NoModifier, 0) },
        function() {
          p.expandedByEnter = board.item.expanded
          p.afterHoveredEnter = { keyboard: board.item.keyboardFocus, ring: focusState().ring }
          var b = content().Window.activeFocusItem
          mouse.mouseMove(b, b.width / 2, b.height / 2, 0, Qt.NoButton, Qt.NoModifier)
        },
        function() { p.hotAtSpace = content().Window.activeFocusItem.hot === true; mouse.keyClick(Qt.Key_Space, Qt.NoModifier, 0) },
        function() {
          p.restoredByEnter = !board.item.expanded
          p.afterHoveredSpace = { keyboard: board.item.keyboardFocus, ring: focusState().ring }
          clickOn(button("Checks"))
        },
        function() { p.view = board.item.view; p.ringsAfterClick = rings().length; p.afterClick = board.item.keyboardFocus; board.item.toggleQuickStart() },
        function() {
          p.quickStart = board.item.quickStart
          p.board = boardState()
          p.under = []
          mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0)
        },
      ]
      for (var i = 0; i < 8; i++) harness.steps.push(function() { p.under.push(focusState()); mouse.keyClick(Qt.Key_Tab, Qt.NoModifier, 0) })
      harness.steps.push(function() { p.boardAfter = boardState(); report(p) })
    } else if (harness.scenario === "close-bar") {
      harness.steps = [
        function() { board.item.setView("checks") },
        settledPane(function() { return board.item.scrollPanes.other }),
        function() { reveal("Always show") },
        function() { clickOn(button("Always show")) },
        function() { clickOn(button("Hide when clear")) },
        // The first write ends, and the second, Hide when clear, is running.
        waitUntil(function() { return board.item.barIcon.writing === false && board.item.barIcon.queued === null }),
        function() {
          var b = board.item.barIcon
          p.atClose = { writing: b.writing, queued: b.queued, shown: b.shown }
          mouse.keyClick(Qt.Key_Escape, Qt.NoModifier, 0)
          p.closed = board.item === null || board.item.opened === false
          report(p)
        },
      ]
    } else if (harness.scenario === "close-bar-old") {
      harness.steps = [
        function() { board.item.setView("checks") },
        settledPane(function() { return board.item.scrollPanes.other }),
        function() { reveal("Always show") },
        function() { clickOn(button("Always show")) },
        function() {
          clickOn(button("Hide when clear"))
          var b = board.item.barIcon
          p.atClose = { writing: b.writing, queued: b.queued, shown: b.shown }
          mouse.keyClick(Qt.Key_Escape, Qt.NoModifier, 0)
          p.closed = board.item === null || board.item.opened === false
          report(p)
        },
      ]
    } else if (harness.scenario === "close-display") {
      harness.steps = [
        function() { board.item.setView("checks") },
        settledPane(function() { return board.item.scrollPanes.other }),
        function() { reveal("High contrast"); board.item.rescan() },
        function() {
          p.scanning = board.item.busy
          clickOn(button("High contrast"))
          mouse.keyClick(Qt.Key_Escape, Qt.NoModifier, 0)
          p.closed = board.item === null || board.item.opened === false
          report(p)
        },
      ]
    } else if (harness.scenario === "bar-icon-stale" || harness.scenario === "bar-icon-queue") {
      var barState = function() {
        return { on: board.item.barAlwaysShow, alwaysSelected: button("Always show").selected,
          hideSelected: button("Hide when clear").selected, failed: board.item.barIconFailed }
      }
      var until = 0
      harness.steps = [
        function() { board.item.setView("checks") },
        settledPane(function() { return board.item.scrollPanes.other }),
        function() { reveal("Always show") },
        function() { clickOn(button("Always show")) },
        function() {
          if (harness.scenario === "bar-icon-queue") {
            clickOn(button("Hide when clear"))
            var s = barState()
            p.during = { on: s.on, alwaysSelected: s.alwaysSelected, hideSelected: s.hideSelected }
          }
          until = Date.now() + 4000
        },
        // Long enough for the slow read or both slow writes, and the reads after them.
        waitUntil(function() { return Date.now() > until }),
        function() { p.settled = barState(); report(p) },
      ]
    } else {
      harness.steps = [
        function() { p.before = board.item.barAlwaysShow; board.item.setView("checks") },
        settledPane(function() { return board.item.scrollPanes.other }),
        function() { reveal("Always show") },
        function() { clickOn(button("Always show")) },
        // A failed write reads the setting back, which turns the optimistic choice off again.
        waitUntil(function() { return harness.scenario === "bar-icon-fail" ? board.item.barIconFailed && !board.item.barAlwaysShow : board.item.barAlwaysShow }),
        function() {
          p.always = { on: board.item.barAlwaysShow, alwaysSelected: button("Always show").selected, hideSelected: button("Hide when clear").selected }
          var note = textItem("The bar icon setting was not changed")
          p.failed = board.item.barIconFailed
          p.note = note !== null && note.visible ? { text: note.text, plain: note.textFormat === Text.PlainText } : null
          if (harness.scenario === "bar-icon-fail") { report(p); return }
          clickOn(button("Hide when clear"))
        },
        waitUntil(function() { return !board.item.barAlwaysShow }),
        function() {
          p.hide = { on: board.item.barAlwaysShow, alwaysSelected: button("Always show").selected, hideSelected: button("Hide when clear").selected }
          report(p)
        },
      ]
    }
    harness.stage = nextStep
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
      notices: harness.notices ? harness.notices.height + " of " + harness.notices.contentHeight : "not found",
      steps: harness.steps.length, view: board.item ? board.item.view : "", busy: board.item ? board.item.busy : null,
      sofar: harness.panes
    })
  }
}
