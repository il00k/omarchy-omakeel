import QtQuick
import Quickshell
import qs.Ui

// Loads the real BarWidget.qml on a stand-in bar and prints one RESULT line.
// It reads the throwaway latest.json first, then swaps in documents for each
// state the bar shows, with the palette that document picks:
//   bar-states  the label, its alert color and whether the icon shows, per
//               state; alwaysShow as "yes", true and "true" on a clean scan;
//               the card's preview rows; then the card's Always show button
ShellRoot {
  id: harness
  property var result: ({})
  property var steps: []

  function find(item, test) {
    if (test(item)) return item
    for (var i = 0; i < item.children.length; i++) {
      var hit = find(item.children[i], test)
      if (hit) return hit
    }
    return null
  }

  function findAll(item, test, out) {
    var hits = out || []
    if (test(item)) hits.push(item)
    for (var i = 0; i < item.children.length; i++) findAll(item.children[i], test, hits)
    return hits
  }

  function report(result) {
    console.log("RESULT " + JSON.stringify(result))
    Qt.quit()
  }

  // The card's column: the PopupCard is a window, so it is in the widget's
  // data, and its contentItem lists what the widget put in it.
  function card() {
    for (var i = 0; i < widget.item.data.length; i++)
      if (widget.item.data[i].anchorItem !== undefined) return widget.item.data[i].contentItem[0]
    return null
  }

  function label() {
    var button = find(widget.item, function(o) { return o.activeColor !== undefined })
    var parts = find(button, function(o) { return o.spacing !== undefined && o.children.length === 3 && o.children[1].textFormat !== undefined })
    var drawn = parts && parts.visible ? [0, 1, 2].map(function(i) { return { text: parts.children[i].text, color: String(parts.children[i].color) } }) : null
    return { text: button.text, active: button.active, color: String(button.activeColor), shown: widget.item.visible,
      split: drawn, labelVisible: button.labelVisible, foreground: String(button.foreground) }
  }

  // The loaded document with only these findings and counts.
  function variant(findings, counts) {
    var doc = JSON.parse(JSON.stringify(harness.base))
    doc.findings = findings
    doc.summary = Object.assign(doc.summary, counts)
    return doc
  }

  property var base: null
  property var toggle: null

  function show(doc) {
    widget.item.load = "ok"
    widget.item.doc = doc
  }

  function start() {
    var r = harness.result
    var w = widget.item
    harness.base = w.doc
    var urgent = w.doc.findings.filter(function(f) { return f.level === "urgent" })
    var warning = w.doc.findings.filter(function(f) { return f.level === "warning" })
    var gap = { id: "tool-arch-audit-missing", kind: "tool-arch-audit-missing", category: "tool", level: "quiet",
      snoozed: false, params: {}, title: "", why: "" }
    var themed = function(doc) { var copy = JSON.parse(JSON.stringify(doc)); delete copy.config.palette; return copy }
    var urgentDoc = variant(urgent.concat(warning), { urgent: urgent.length, warning: warning.length, barVisible: true })
    var warningDoc = variant(warning, { urgent: 0, warning: warning.length, barVisible: true })
    var clearDoc = variant([], { urgent: 0, warning: 0, quiet: 0, snoozed: 0, barVisible: false })
    var unknownDoc = variant([gap], { urgent: 0, warning: 0, quiet: 1, snoozed: 0, barVisible: false })
    r.palette = w.look.palette
    harness.steps = [
      function() { show(urgentDoc) },
      function() { r.urgent = label(); show(warningDoc) },
      function() { r.warning = label(); show(clearDoc) },
      function() { r.clear = label(); w.settings = { alwaysShow: "yes" } },
      function() { r.yes = label(); w.settings = { alwaysShow: true } },
      function() { r.alwaysTrue = label(); w.settings = { alwaysShow: "true" } },
      function() { r.alwaysString = label(); w.settings = { alwaysShow: false }; show(unknownDoc) },
      function() { r.unknown = label(); w.load = "none"; w.doc = null; w.busy = true },
      // The same alerts on a vertical bar, then back to a horizontal one.
      function() { r.scanning = label(); w.busy = false; barApi.vertical = true; show(urgentDoc) },
      function() { r.verticalUrgent = label(); show(warningDoc) },
      function() { r.verticalWarning = label(); barApi.vertical = false; show(themed(urgentDoc)) },
      function() { r.themeUrgent = label(); show(themed(warningDoc)) },
      function() { r.themeWarning = label(); show(themed(clearDoc)); w.settings = { alwaysShow: true } },
      function() { r.themeClear = label(); w.open() },
      function() {
        var glyph = find(card(), function(o) { return o.visible && o.textFormat !== undefined && o.text === "\u2713" })
        var line = find(card(), function(o) { return o.visible && o.textFormat !== undefined && o.text === w.headline && o.text !== "" })
        r.clearHeadline = { glyph: glyph !== null, text: line ? line.text : "" }
        w.close()
        w.settings = { alwaysShow: false }
        show(themed(urgentDoc))
        w.open()
      },
      function() {
        var rows = findAll(card(), function(o) { return o.visible && o.textFormat !== undefined && ["\u25B2", "\u25C6"].indexOf(o.text) >= 0 })
        r.themePreviewGlyphs = rows.map(function(o) { return o.text })
        w.close()
        show(urgentDoc)
        w.open()
      },
      function() {
        var content = card()
        r.cardFound = content !== null
        var rows = findAll(content, function(o) { return o.visible && o.textFormat !== undefined && ["\u25B2", "\u25C6"].indexOf(o.text) >= 0 })
        r.previewGlyphs = rows.map(function(o) { return o.text })
        var toggle = find(content, function(o) { return o.tooltipText !== undefined && (o.text === "Off" || o.text === "On") })
        r.toggle = toggle ? { text: toggle.text, selected: toggle.selected } : null
        var name = find(content, function(o) { return o.text === "Always show icon in bar" })
        r.toggleLabel = name !== null && name.visible
        harness.toggle = toggle
        toggle.clicked()
      },
      function() {
        var t = harness.toggle
        r.afterFirst = { text: t.text, selected: t.selected, enabled: t.enabled }
        t.clicked()
      },
      function() { r.afterSecond = { text: harness.toggle.text, selected: harness.toggle.selected } },
    ]
    // Each set takes 1s in the background; wait for both, then report.
    for (var i = 0; i < 30; i++) harness.steps.push(function() {})
    harness.steps.push(function() {
      r.failed = w.barIconFailed
      r.settled = { text: harness.toggle.text, pending: w.barIconPending }
      report(r)
    })
  }

  PluginBarApi {
    id: barApi
    pluginId: "io.github.il00k.omakeel"
    moduleName: "io.github.il00k.omakeel"
    foreground: "#cdd6f4"
    barForeground: "#cdd6f4"
    background: "#1e1e2e"
    urgent: "#f38ba8"
    barSize: 30
  }

  FloatingWindow {
    visible: true
    implicitWidth: 400
    implicitHeight: 60

    Loader {
      id: widget
      source: "file://" + Quickshell.env("OMAKEEL_PLUGIN") + "/BarWidget.qml"
      onLoaded: item.bar = barApi
    }
  }

  Timer {
    interval: 100
    running: true
    repeat: true
    onTriggered: {
      if (!widget.item) return
      if (harness.steps.length === 0) {
        if (widget.item.load === "ok" && harness.base === null) harness.start()
        return
      }
      harness.steps.shift()()
    }
  }

  // Says where it got stuck, rather than leaving the test to time out.
  Timer {
    interval: 20000
    running: true
    onTriggered: harness.report({ stuck: true, load: widget.item ? widget.item.load : "not loaded", sofar: harness.result })
  }
}
