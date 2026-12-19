import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// OmaKeel bar widget: stays out of the bar while the last scan found nothing
// urgent and no warnings, unless "Always show icon in bar" is on. A click
// opens a compact peek: counts, last scan, a few urgent or warning titles,
// Rescan, and Open board. The full review lives in Panel.qml.
//
// Once the manifest declares the panel kind, omarchy-shell summon/hide/toggle
// for this id routes to Panel.qml. This widget therefore keeps no ShellIpc
// handler for those verbs, so the two surfaces cannot fight over the same id.
//
// It reads one file, latest.json, through a FileView watch (inotify, no
// polling). The scanner runs on Rescan, on the optional user timer, or from the
// optional pacman hook, and writes that file when it finishes.
BarWidget {
  id: root
  moduleName: "io.github.il00k.omakeel"

  readonly property string pluginId: "io.github.il00k.omakeel"
  readonly property string stateDir: (Quickshell.env("XDG_STATE_HOME") || (Quickshell.env("HOME") + "/.local/state")) + "/omakeel"
  readonly property string scannerPath: String(Qt.resolvedUrl("bin/omakeel-scan")).replace(/^file:\/\//, "")
  readonly property string shieldIcon: "\u{F0ECC}"
  readonly property var formatLocale: Qt.locale(Commons.I18n.formatLocale)
  readonly property var defaultConfig: ({ host_cves: true, kernel: true, exposure: true })

  property var doc: null
  property var queue: []
  property bool busy: false
  property bool scanFailed: false
  property string lastError: ""
  property bool scanAttempted: false
  property bool popupOpen: false

  readonly property var summary: doc ? doc.summary : null
  readonly property bool hasAlert: summary ? summary.barVisible === true : false
  readonly property var preview: Model.barPreview(doc ? doc.findings : [])

  // Hidden while nothing is urgent or a warning, except while its card is open
  // or "Always show icon in bar" is on, so a clean machine can still be opened.
  visible: Model.barShown(root.hasAlert, root.popupOpen, setting("alwaysShow", false))
  implicitWidth: visible ? button.implicitWidth : 0
  implicitHeight: button.implicitHeight

  function open() { popupOpen = true }
  function close() { popupOpen = false }
  function toggle() { popupOpen = !popupOpen }
  function rescan() { runScanner(["scan"]) }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  FileView {
    id: latestFile
    path: root.stateDir + "/latest.json"
    watchChanges: true
    printErrors: false
    onLoaded: root.doc = Model.parseDocument(text())
    onLoadFailed: {
      root.doc = null
      // First run on a machine with no scan yet: scan once, so the card has data.
      if (!root.scanAttempted) {
        root.scanAttempted = true
        root.runScanner(["scan"])
      }
    }
    onFileChanged: reload()
  }

  // Scanner runs are queued and run one at a time, so quick clicks apply in order.
  Process {
    id: runner
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.lastError = text.trim()
    }
    onExited: function(exitCode) {
      root.busy = false
      root.scanFailed = exitCode !== 0
      latestFile.reload()
      root.pumpQueue()
    }
  }

  function runScanner(args) {
    root.queue = root.queue.concat([args])
    root.pumpQueue()
  }

  function pumpQueue() {
    if (runner.running || root.queue.length === 0) return
    var next = root.queue[0]
    root.queue = root.queue.slice(1)
    root.busy = true
    root.scanFailed = false
    root.lastError = ""
    runner.command = ["python3", root.scannerPath].concat(next)
    runner.running = true
  }

  function openBoard() {
    root.popupOpen = false
    if (root.bar && root.bar.shell && typeof root.bar.shell.summon === "function") {
      root.bar.shell.summon(root.pluginId, "{}")
      return
    }
    Quickshell.execDetached(["omarchy-shell", "shell", "summon", root.pluginId, "{}"])
  }

  function levelColor(level) {
    if (level === "urgent") return Commons.Color.urgent
    if (level === "warning") return Commons.Color.warning
    return Commons.Color.muted
  }

  function scannedText(stamp) {
    return stamp > 0 ? new Date(stamp * 1000).toLocaleString(root.formatLocale, Locale.ShortFormat) : ""
  }

  function countText(summary) {
    if (!summary) return ""
    return strings.t("summary.full")
      .arg(Commons.I18n.formatNumber(summary.urgent))
      .arg(Commons.I18n.formatNumber(summary.warning))
      .arg(Commons.I18n.formatNumber(summary.quiet))
      .arg(Commons.I18n.formatNumber(summary.snoozed))
  }

  onPopupOpenChanged: if (popupOpen) latestFile.reload()

  // ---- Bar
  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    active: root.summary !== null && root.summary.urgent > 0
    text: root.hasAlert
      ? root.shieldIcon + " " + Commons.I18n.formatNumber(root.summary.urgent + root.summary.warning)
      : root.shieldIcon
    tooltipText: root.summary ? Model.tooltip(root.summary, strings.t) : strings.t("title")
    onPressed: function(mouseButton) { root.popupOpen = !root.popupOpen }
  }

  // ---- Card
  component Label: Text {
    textFormat: Text.PlainText
    color: Commons.Color.popups.text
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    wrapMode: Text.Wrap
  }

  component Caption: Label {
    color: Commons.Color.muted
    font.pixelSize: Style.font.caption
  }

  component Divider: Rectangle {
    width: parent ? parent.width : 0
    height: 1
    color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.12)
  }

  component PreviewRow: Row {
    id: row
    required property var finding
    readonly property var described: Model.describe(row.finding, strings.t)
    width: parent ? parent.width : 0
    spacing: Style.space(8)

    Rectangle {
      width: Style.space(8)
      height: Style.space(8)
      radius: width / 2
      anchors.verticalCenter: parent.verticalCenter
      color: root.levelColor(row.finding.level)
    }

    Label {
      width: parent.width - Style.space(16)
      text: row.described.title
      elide: Text.ElideRight
      wrapMode: Text.NoWrap
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(340))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.space(10)

      Label {
        width: parent.width
        text: strings.t("title")
        font.pixelSize: Style.font.subtitle
        font.bold: true
      }

      Label {
        width: parent.width
        visible: root.summary !== null
        text: root.countText(root.summary)
      }

      Caption {
        width: parent.width
        visible: root.doc !== null
        text: root.doc ? strings.t("scanned").arg(root.scannedText(root.doc.scannedAt)) : ""
      }

      Caption {
        width: parent.width
        visible: text !== ""
        text: root.summary && root.summary.drift ? Model.driftLine(root.summary.drift, strings.t) : ""
      }

      Caption {
        width: parent.width
        visible: root.scanFailed
        color: Commons.Color.urgent
        text: strings.t("scan.failed").arg(root.lastError !== "" ? root.lastError : "exit status")
      }

      Caption {
        width: parent.width
        visible: root.busy && !root.scanFailed
        text: strings.t("scanning")
      }

      Caption {
        width: parent.width
        visible: root.doc === null
        text: strings.t("never")
      }

      Caption {
        width: parent.width
        visible: root.doc !== null && root.preview.quietOnly
        text: Model.quietSummary(root.summary, strings.t)
      }

      Divider { width: parent.width; visible: root.preview.highlights.length > 0 }

      Repeater {
        model: root.preview.highlights
        delegate: PreviewRow {
          required property var modelData
          finding: modelData
        }
      }

      Caption {
        width: parent.width
        visible: root.preview.extra > 0
        text: strings.t("bar.more").arg(Commons.I18n.formatNumber(root.preview.extra))
      }

      Divider { width: parent.width }

      Row {
        width: parent.width
        spacing: Style.space(8)

        Button {
          text: root.busy ? strings.t("scanning") : strings.t("rescan")
          bordered: true
          enabled: !root.busy
          onClicked: root.rescan()
        }
        Button {
          text: strings.t("bar.open")
          bordered: true
          onClicked: root.openBoard()
        }
      }
    }
  }
}
