import QtQuick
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
// The board reads latest.json, never writes the system, and opens only
// allowlisted CVE tracker URLs. Fixes are copied with wl-copy; OmaKeel never
// runs them.
Item {
  id: root

  property var shell: null
  property var manifest: null
  property bool opened: false
  property bool hiding: false

  readonly property string pluginId: (root.manifest && root.manifest.id)
    ? String(root.manifest.id) : "io.github.il00k.omakeel"
  readonly property string stateDir: (Quickshell.env("XDG_STATE_HOME") || (Quickshell.env("HOME") + "/.local/state")) + "/omakeel"
  readonly property string scannerPath: String(Qt.resolvedUrl("bin/omakeel-scan")).replace(/^file:\/\//, "")
  readonly property var formatLocale: Qt.locale(Commons.I18n.formatLocale)
  readonly property var defaultConfig: ({ host_cves: true, kernel: true, exposure: true })

  property var doc: null
  property var queue: []
  property bool busy: false
  property bool scanFailed: false
  property string lastError: ""
  property bool scanAttempted: false
  property string copiedId: ""
  property string filter: "all"
  property string query: ""
  property int selectedIndex: 0
  property string selectedId: ""
  property var rows: []

  readonly property var summary: doc ? doc.summary : null
  readonly property var config: doc && doc.config ? doc.config : defaultConfig
  readonly property var selected: rows.length > 0 && selectedIndex >= 0 && selectedIndex < rows.length
    ? rows[selectedIndex] : null
  readonly property var selectedDescribed: selected ? Model.describe(selected, strings.t) : null
  readonly property var selectedCves: selected ? Model.cveLinks(selected) : []
  readonly property var selectedReach: selected ? Model.reachDetail(selected, strings.t) : []

  property color background: Commons.Color.popups.background
  property color foreground: Commons.Color.popups.text
  property color border: Commons.Color.popups.border
  property color scrim: Commons.Color.menu.scrim
  readonly property int cornerRadius: Style.cornerRadius
  property int cardWidth: Math.min(Style.space(980), overlay.width - Style.gapsOut * 2)
  property int cardHeight: Math.min(Style.space(640), overlay.height - Style.gapsOut * 2)

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function open(payloadJson) {
    root.opened = true
    root.filter = "all"
    root.query = ""
    searchField.text = ""
    root.selectedIndex = 0
    root.selectedId = ""
    latestFile.reload()
    root.rebuildRows()
    Qt.callLater(function() { keyCatcher.forceActiveFocus() })
  }

  function close() {
    root.opened = false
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
    if (root.selectedId !== keepId) detailFlick.contentY = 0
    Qt.callLater(function() {
      if (root.rows.length > 0) findingList.positionViewAtIndex(root.selectedIndex, ListView.Contain)
    })
  }

  function selectIndex(index) {
    if (root.rows.length === 0) return
    root.selectedIndex = Math.max(0, Math.min(index, root.rows.length - 1))
    root.rememberSelection()
    findingList.positionViewAtIndex(root.selectedIndex, ListView.Contain)
    detailFlick.contentY = 0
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

  FileView {
    id: latestFile
    path: root.stateDir + "/latest.json"
    watchChanges: true
    printErrors: false
    onLoaded: {
      root.doc = Model.parseDocument(text())
      root.rebuildRows()
    }
    onLoadFailed: {
      root.doc = null
      root.rebuildRows()
      if (!root.scanAttempted) {
        root.scanAttempted = true
        root.runScanner(["scan"])
      }
    }
    onFileChanged: reload()
  }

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

  function rescan() { runScanner(["scan"]) }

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

  Process { id: copyProcess }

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
    copyProcess.command = ["wl-copy", "--", text]
    copyProcess.running = true
  }

  function openCve(url) {
    var safe = Model.safeUrl(url)
    if (safe === "") return
    Qt.openUrlExternally(safe)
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

  function versionText(finding) {
    if (!finding) return ""
    var installed = finding.installed ? String(finding.installed) : ""
    var fixed = finding.fixed ? String(finding.fixed) : ""
    if (installed !== "" && fixed !== "") return strings.t("detail.versions").arg(installed).arg(fixed)
    if (installed !== "") return strings.t("detail.installed-only").arg(installed)
    return ""
  }

  onDocChanged: root.rebuildRows()

  component Label: Text {
    textFormat: Text.PlainText
    color: root.foreground
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    wrapMode: Text.Wrap
  }

  component Caption: Label {
    color: Commons.Color.muted
    font.pixelSize: Style.font.caption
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
      opacity: overlay.contentRevealed ? 1 : 0
      scale: overlay.contentRevealed ? 1 : 0.97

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

      Item {
        id: keyCatcher
        anchors.fill: parent
        focus: true
        Keys.priority: Keys.BeforeItem
        Keys.onPressed: function(event) {
          if (event.key === Qt.Key_Escape) {
            root.close()
            event.accepted = true
          } else if (event.key === Qt.Key_J || event.key === Qt.Key_Down) {
            if (!searchField.activeFocus || event.key === Qt.Key_Down) {
              root.selectDelta(1)
              event.accepted = true
            }
          } else if (event.key === Qt.Key_K || event.key === Qt.Key_Up) {
            if (!searchField.activeFocus || event.key === Qt.Key_Up) {
              root.selectDelta(-1)
              event.accepted = true
            }
          }
        }

        Column {
          anchors.fill: parent
          anchors.topMargin: card.contentTopInset
          anchors.rightMargin: card.contentRightInset
          anchors.bottomMargin: card.contentBottomInset
          anchors.leftMargin: card.contentLeftInset
          spacing: Style.space(10)

          // Header
          Row {
            width: parent.width
            spacing: Style.space(10)

            Column {
              width: parent.width - closeButton.width - parent.spacing
              spacing: Style.space(4)

              Label {
                width: parent.width
                text: strings.t("title")
                font.pixelSize: Style.font.heading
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
            }

            Button {
              id: closeButton
              text: strings.t("board.close")
              bordered: true
              anchors.verticalCenter: parent.verticalCenter
              onClicked: root.close()
            }
          }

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
              text: strings.t("check.host-cves")
              bordered: true
              selected: root.config.host_cves !== false
              onClicked: root.setSwitch("host_cves", root.config.host_cves === false)
            }
            Button {
              text: strings.t("check.kernel")
              bordered: true
              selected: root.config.kernel !== false
              onClicked: root.setSwitch("kernel", root.config.kernel === false)
            }
            Button {
              text: strings.t("check.exposure")
              bordered: true
              selected: root.config.exposure !== false
              onClicked: root.setSwitch("exposure", root.config.exposure === false)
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
            visible: root.doc === null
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

          Rectangle {
            width: parent.width
            height: 1
            color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)
          }

          // Master-detail
          Row {
            width: parent.width
            height: parent.height - y
            spacing: Style.space(12)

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
                    { key: "snoozed", label: "section.snoozed" }
                  ]
                  delegate: Button {
                    required property var modelData
                    text: strings.t(modelData.label)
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
                onTextChanged: if (text !== root.query) root.setQuery(text)
              }

              ListView {
                id: findingList
                width: parent.width
                height: parent.height - y
                clip: true
                model: root.rows
                spacing: Style.space(4)
                boundsBehavior: Flickable.StopAtBounds

                delegate: Rectangle {
                  id: row
                  required property int index
                  required property var modelData
                  readonly property var described: Model.describe(row.modelData, strings.t)
                  readonly property bool current: index === root.selectedIndex
                  width: ListView.view.width
                  height: Style.space(44)
                  radius: Style.cornerRadius
                  color: current
                    ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)
                    : "transparent"

                  Row {
                    anchors.fill: parent
                    anchors.margins: Style.space(8)
                    spacing: Style.space(8)

                    Rectangle {
                      width: Style.space(8)
                      height: Style.space(8)
                      radius: width / 2
                      anchors.verticalCenter: parent.verticalCenter
                      color: root.levelColor(row.modelData.snoozed ? "quiet" : row.modelData.level)
                    }
                    Column {
                      width: parent.width - Style.space(16)
                      anchors.verticalCenter: parent.verticalCenter
                      Label {
                        width: parent.width
                        text: row.described.title
                        elide: Text.ElideRight
                        wrapMode: Text.NoWrap
                        font.bold: row.current
                      }
                      Caption {
                        width: parent.width
                        text: row.modelData.snoozed ? strings.t("section.snoozed") : strings.t("section." + row.modelData.level)
                        elide: Text.ElideRight
                      }
                    }
                  }

                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: {
                      root.selectIndex(row.index)
                      keyCatcher.forceActiveFocus()
                    }
                  }
                }

                Label {
                  anchors.centerIn: parent
                  visible: root.rows.length === 0
                  width: parent.width - Style.space(16)
                  horizontalAlignment: Text.AlignHCenter
                  text: strings.t("board.empty")
                  color: Commons.Color.muted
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
              interactive: contentHeight > height
              onVisibleChanged: if (visible) contentY = 0

              Column {
                id: detailColumn
                width: detailFlick.width
                spacing: Style.space(8)

                Label {
                  width: parent.width
                  visible: root.selected === null
                  text: strings.t("board.select")
                  color: Commons.Color.muted
                }

                Label {
                  width: parent.width
                  visible: root.selected !== null
                  text: root.selectedDescribed ? root.selectedDescribed.title : ""
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                }

                Row {
                  visible: root.selected !== null
                  spacing: Style.space(8)
                  Rectangle {
                    width: levelBadge.implicitWidth + Style.space(12)
                    height: levelBadge.implicitHeight + Style.space(6)
                    radius: Style.cornerRadius
                    color: Qt.rgba(root.levelColor(root.selected && root.selected.snoozed ? "quiet" : (root.selected ? root.selected.level : "quiet")).r,
                                   root.levelColor(root.selected && root.selected.snoozed ? "quiet" : (root.selected ? root.selected.level : "quiet")).g,
                                   root.levelColor(root.selected && root.selected.snoozed ? "quiet" : (root.selected ? root.selected.level : "quiet")).b, 0.18)
                    Label {
                      id: levelBadge
                      anchors.centerIn: parent
                      text: root.selected
                        ? (root.selected.snoozed ? strings.t("section.snoozed") : strings.t("section." + root.selected.level))
                        : ""
                    }
                  }
                }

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
                  text: root.versionText(root.selected)
                }

                Label {
                  width: parent.width
                  visible: root.selectedCves.length > 0
                  text: strings.t("detail.cves")
                  font.bold: true
                }

                Repeater {
                  model: root.selectedCves
                  delegate: Column {
                    id: cveRow
                    required property var modelData
                    width: parent.width
                    spacing: Style.space(4)

                    Row {
                      spacing: Style.space(8)
                      Label {
                        text: cveRow.modelData.id
                        font.bold: true
                      }
                      Rectangle {
                        visible: cveRow.modelData.kev
                        width: kevBadge.implicitWidth + Style.space(10)
                        height: kevBadge.implicitHeight + Style.space(4)
                        radius: Style.cornerRadius
                        color: Qt.rgba(Commons.Color.urgent.r, Commons.Color.urgent.g, Commons.Color.urgent.b, 0.2)
                        Label {
                          id: kevBadge
                          anchors.centerIn: parent
                          text: strings.t("detail.kev")
                          color: Commons.Color.urgent
                          font.pixelSize: Style.font.caption
                        }
                      }
                    }

                    Row {
                      spacing: Style.space(12)
                      Label {
                        text: strings.t("detail.arch")
                        color: Commons.Color.accent
                        font.underline: true
                        MouseArea {
                          anchors.fill: parent
                          cursorShape: Qt.PointingHandCursor
                          onClicked: root.openCve(cveRow.modelData.arch)
                        }
                      }
                      Label {
                        text: strings.t("detail.nvd")
                        color: Commons.Color.accent
                        font.underline: true
                        MouseArea {
                          anchors.fill: parent
                          cursorShape: Qt.PointingHandCursor
                          onClicked: root.openCve(cveRow.modelData.nvd)
                        }
                      }
                    }
                  }
                }

                Rectangle {
                  visible: root.selected !== null && Model.copyable(root.selected) !== ""
                  width: parent.width
                  height: fixText.implicitHeight + Style.space(12)
                  color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.07)
                  radius: Style.cornerRadius

                  Label {
                    id: fixText
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.margins: Style.space(8)
                    text: root.selected ? Model.copyable(root.selected) : ""
                    elide: Text.ElideRight
                  }
                  Caption {
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    anchors.margins: Style.space(4)
                    visible: root.selected !== null && root.copiedId === root.selected.id
                    text: strings.t("fix.copied")
                  }
                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: if (root.selected) root.copyFix(root.selected)
                  }
                }

                Row {
                  visible: root.selected !== null && root.selected.snoozed !== true
                  spacing: Style.space(8)
                  Button {
                    text: strings.t("ack.7")
                    bordered: true
                    onClicked: if (root.selected) root.snooze(root.selected.id, 7)
                  }
                  Button {
                    text: strings.t("ack.30")
                    bordered: true
                    onClicked: if (root.selected) root.snooze(root.selected.id, 30)
                  }
                }

                Column {
                  visible: root.selected !== null && root.selected.snoozed === true
                  width: parent.width
                  spacing: Style.space(6)
                  Caption {
                    width: parent.width
                    text: root.selected ? strings.t("snoozed.until").arg(root.scannedText(root.selected.snoozeUntil)) : ""
                  }
                  Button {
                    text: strings.t("unsnooze")
                    bordered: true
                    onClicked: if (root.selected) root.unsnooze(root.selected.id)
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
