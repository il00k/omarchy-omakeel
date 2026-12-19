import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// OmaKeel: stays out of the bar while the last scan found nothing urgent and
// no warnings, unless "Always show icon in bar" is on. When it did, the icon
// shows the count, and a click opens the card: what each finding means here,
// one copyable fix, and 7 or 30 day snoozes.
//
// It reads one file, latest.json, through a FileView watch (inotify, no
// polling). The scanner runs on Rescan, on the optional user timer, or from the
// optional pacman hook, and writes that file when it finishes.
BarWidget {
  id: root
  moduleName: "io.github.il00k.omakeel"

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
  property string copiedId: ""
  property bool popupOpen: false

  readonly property var summary: doc ? doc.summary : null
  readonly property bool hasAlert: summary ? summary.barVisible === true : false
  readonly property var config: doc && doc.config ? doc.config : defaultConfig
  readonly property var grouped: Model.groups(doc ? doc.findings : [])

  // Hidden while nothing is urgent or a warning, except while its card is open
  // or "Always show icon in bar" is on, so a clean machine can still be opened.
  visible: Model.barShown(root.hasAlert, root.popupOpen, setting("alwaysShow", false))
  implicitWidth: visible ? button.implicitWidth : 0
  implicitHeight: button.implicitHeight

  function open() { popupOpen = true }
  function close() { popupOpen = false }
  function toggle() { popupOpen = !popupOpen }
  function rescan() { runScanner(["scan"]) }

  Commons.ShellIpc {
    target: "io.github.il00k.omakeel"
    function open(): void { root.open() }
    function close(): void { root.close() }
    function toggle(): void { root.toggle() }
    function rescan(): void { root.rescan() }
  }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  FileView {
    id: latestFile
    path: root.stateDir + "/latest.json"
    watchChanges: true
    printErrors: false
    onLoaded: root.doc = Model.parseDocument(text())
    onLoadFailed: {
      root.doc = null
      // First run on a machine with no scan yet: scan once, so the panel has data.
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

  function snooze(findingId, days) {
    runScanner(["snooze", findingId, "--days", String(days)])
  }

  function unsnooze(findingId) {
    runScanner(["unsnooze", findingId])
  }

  function setSwitch(key, on) {
    runScanner(["config", "--set", key + "=" + (on ? "on" : "off")])
    runScanner(["scan"])
  }

  Process {
    id: copyProcess
  }

  Timer {
    id: copiedTimer
    interval: 1600
    onTriggered: root.copiedId = ""
  }

  function copyFix(finding) {
    var text = Model.copyable(finding)
    if (text === "") return
    root.copiedId = finding.id
    copiedTimer.restart()
    copyProcess.command = ["wl-copy", text]
    copyProcess.running = true
  }

  function levelColor(level) {
    if (level === "urgent") return Commons.Color.urgent
    if (level === "warning") return Commons.Color.warning
    return Commons.Color.muted
  }

  function scannedText(stamp) {
    return stamp > 0 ? new Date(stamp * 1000).toLocaleString(root.formatLocale, Locale.ShortFormat) : ""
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

  component FindingRow: Column {
    id: row
    required property var finding
    readonly property var described: Model.describe(row.finding, strings.t)
    readonly property bool snoozed: row.finding.snoozed === true
    readonly property bool canCopy: Model.copyable(row.finding) !== ""
    width: parent ? parent.width : 0
    spacing: Style.space(6)

    Row {
      width: parent.width
      spacing: Style.space(8)

      Rectangle {
        width: Style.space(8)
        height: Style.space(8)
        radius: width / 2
        color: root.levelColor(row.finding.level)
      }

      Column {
        width: parent.width - Style.space(16)
        spacing: Style.space(3)

        Label {
          width: parent.width
          text: row.described.title
          font.bold: true
        }
        Label {
          width: parent.width
          text: row.described.why
        }
        Caption {
          width: parent.width
          visible: text !== ""
          text: row.described.reach
        }
      }
    }

    Rectangle {
      id: fixBox
      visible: row.canCopy
      width: parent.width
      height: fixText.implicitHeight + Style.space(10)
      color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.07)

      Label {
        id: fixText
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.margins: Style.space(6)
        font.family: Style.font.family
        text: row.canCopy ? Model.copyable(row.finding) : ""
        elide: Text.ElideRight
      }

      Caption {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: Style.space(3)
        visible: root.copiedId === row.finding.id
        text: strings.t("fix.copied")
      }

      MouseArea {
        anchors.fill: parent
        cursorShape: Qt.PointingHandCursor
        onClicked: root.copyFix(row.finding)
      }
    }

    Row {
      visible: !row.snoozed
      spacing: Style.space(8)

      Button {
        text: strings.t("ack.7")
        bordered: true
        onClicked: root.snooze(row.finding.id, 7)
      }
      Button {
        text: strings.t("ack.30")
        bordered: true
        onClicked: root.snooze(row.finding.id, 30)
      }
    }

    Column {
      visible: row.snoozed
      width: parent.width
      spacing: Style.space(6)

      Caption {
        width: parent.width
        text: strings.t("snoozed.until").arg(root.scannedText(row.finding.snoozeUntil))
      }
      Button {
        text: strings.t("unsnooze")
        bordered: true
        onClicked: root.unsnooze(row.finding.id)
      }
    }
  }

  component Section: Column {
    id: section
    required property string heading
    required property var items
    width: parent ? parent.width : 0
    spacing: Style.space(8)
    visible: items.length > 0

    Label {
      width: parent.width
      text: section.heading
      font.bold: true
      font.pixelSize: Style.font.subtitle
    }

    Repeater {
      model: section.items
      delegate: FindingRow {
        required property var modelData
        finding: modelData
      }
    }
  }

  component CheckToggle: Toggle {
    required property string key
    required property string title
    required property string hint
    width: parent ? parent.width : 0
    label: title
    description: hint
    checked: root.config[key] !== false
    onClicked: root.setSwitch(key, !checked)
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(380))
    contentHeight: popup.fittedContentHeight(column.implicitHeight, Style.space(640))

    Flickable {
      id: flick
      anchors.fill: parent
      contentWidth: width
      contentHeight: column.implicitHeight
      // Scroll only when the card is too tall, so a touchpad tap can't flick it.
      interactive: contentHeight > height
      clip: true
      boundsBehavior: Flickable.StopAtBounds

      Column {
        id: column
        width: flick.width
        spacing: Style.space(12)

        Label {
          width: parent.width
          text: strings.t("title")
          font.pixelSize: Style.font.subtitle
          font.bold: true
        }

        Label {
          width: parent.width
          visible: root.summary !== null
          text: root.summary ? Model.summaryLine(root.summary, strings.t) : ""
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

        Repeater {
          model: root.summary ? root.summary.woke : []
          delegate: Caption {
            required property var modelData
            width: parent.width
            text: Model.wakeText(modelData, strings.t)
          }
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
          visible: root.doc !== null && root.summary !== null && !root.hasAlert
            && root.grouped.quiet.length === 0 && root.grouped.snoozed.length === 0
          text: strings.t("clear")
        }

        Divider { width: parent.width; visible: root.doc !== null }

        Section {
          heading: strings.t("section.urgent")
          items: root.grouped.urgent
        }
        Section {
          heading: strings.t("section.warning")
          items: root.grouped.warning
        }
        Section {
          heading: strings.t("section.quiet")
          items: root.grouped.quiet
        }
        Section {
          heading: strings.t("section.snoozed")
          items: root.grouped.snoozed
        }

        Caption {
          width: parent.width
          visible: root.grouped.hidden > 0
          text: strings.t("section.hidden").arg(Commons.I18n.formatNumber(root.grouped.hidden))
        }

        Divider { width: parent.width }

        Label {
          width: parent.width
          text: strings.t("checks")
          font.bold: true
          font.pixelSize: Style.font.subtitle
        }

        CheckToggle {
          key: "host_cves"
          title: strings.t("check.host-cves")
          hint: strings.t("check.host-cves.hint")
        }
        CheckToggle {
          key: "kernel"
          title: strings.t("check.kernel")
          hint: strings.t("check.kernel.hint")
        }
        CheckToggle {
          key: "exposure"
          title: strings.t("check.exposure")
          hint: strings.t("check.exposure.hint")
        }

        Divider { width: parent.width }

        Button {
          text: root.busy ? strings.t("scanning") : strings.t("rescan")
          bordered: true
          enabled: !root.busy
          onClicked: root.rescan()
        }
      }
    }
  }
}
