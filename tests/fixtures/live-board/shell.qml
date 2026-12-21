import QtQuick
import Quickshell

// Opens the real Panel.qml, scrolls its notices to the end, rescans with a
// scanner that fails, and prints where the failure message ended up.
ShellRoot {
  id: harness
  property var notices: null
  property var stage: waitForNotices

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

  Loader {
    id: board
    source: "file://" + Quickshell.env("OMAKEEL_PLUGIN") + "/Panel.qml"
    onLoaded: item.open("{}")
  }

  Timer {
    interval: 100
    running: true
    repeat: true
    onTriggered: if (board.item) harness.stage()
  }

  // Says where it got stuck, rather than leaving the test to time out.
  Timer {
    interval: 20000
    running: true
    onTriggered: harness.report({
      stuck: harness.stage === waitForNotices ? "waiting for the notices" : "waiting for the failure",
      load: board.item ? board.item.load : "not loaded",
      ended: board.item && board.item.summary ? board.item.summary.woke.length : 0,
      card: board.item ? board.item.cardWidth + "x" + board.item.cardHeight : "",
      notices: harness.notices ? harness.notices.height + " of " + harness.notices.contentHeight : "not found"
    })
  }
}
