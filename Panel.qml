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
  readonly property string scannerPath: String(Qt.resolvedUrl("bin/omakeel-scan")).replace(/^file:\/\//, "")
  readonly property var formatLocale: Qt.locale(Commons.I18n.formatLocale)
  readonly property var defaultConfig: ({ host_cves: true, kernel: true, exposure: true })

  property var doc: null
  property var queue: []
  property bool busy: false
  property bool scanFailed: false
  property string lastError: ""
  property bool scanAttempted: false
  property string copiedKey: ""
  property string filter: "all"
  property string query: ""
  property int selectedIndex: 0
  property string selectedId: ""
  property var rows: []

  readonly property var summary: doc ? doc.summary : null
  readonly property var config: doc && doc.config ? doc.config : defaultConfig
  readonly property var counts: Model.filterCounts(doc ? doc.findings : [])
  readonly property var posture: Model.postureRows(doc, strings.t)
  readonly property var selected: rows.length > 0 && selectedIndex >= 0 && selectedIndex < rows.length
    ? rows[selectedIndex] : null
  readonly property string selectedLevel: selected ? (selected.snoozed ? "quiet" : selected.level) : "quiet"
  readonly property var selectedDescribed: selected ? Model.describe(selected, strings.t) : null
  readonly property var selectedCves: selected ? Model.cveLinks(selected, strings.t) : []
  readonly property var selectedReach: selected ? Model.reachDetail(selected, strings.t) : []
  readonly property var selectedFix: selected ? Model.fixPlan(selected, strings.t) : null
  readonly property var selectedTarget: selected ? Model.openTarget(selected.evidence) : null
  readonly property string selectedCopyPath: selected ? Model.copyablePath(selected.evidence) : ""
  readonly property var selectedPaths: selected ? Model.evidencePaths(selected.evidence) : []
  readonly property var selectedProof: selected ? Model.proofLines(selected.evidence) : []

  property color background: Commons.Color.popups.background
  property color foreground: Commons.Color.popups.text
  property color border: Commons.Color.popups.border
  property color scrim: Commons.Color.menu.scrim
  // Secondary text: the foreground at SECONDARY_ALPHA, readable on every theme.
  readonly property color secondaryText: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, Model.SECONDARY_ALPHA)
  readonly property int cornerRadius: Style.cornerRadius
  property int cardWidth: Math.min(Style.space(980), overlay.width - Style.gapsOut * 2)
  property int cardHeight: Math.min(Style.space(680), overlay.height - Style.gapsOut * 2)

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
    onTriggered: root.copiedKey = ""
  }

  // Copies text with wl-copy. The key tells the card which "Copied" note to show.
  function copyText(key, text) {
    if (!text) return
    root.copiedKey = key
    copiedTimer.restart()
    copyProcess.command = ["wl-copy", "--", text]
    copyProcess.running = true
  }

  function openCve(url) {
    var safe = Model.safeUrl(url)
    if (safe === "") return
    Qt.openUrlExternally(safe)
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

  function levelColor(level) {
    if (level === "urgent") return Commons.Color.urgent
    if (level === "warning") return Commons.Color.warning
    return Commons.Color.muted
  }

  function toneColor(tone) {
    if (tone === "urgent") return Commons.Color.urgent
    if (tone === "warning") return Commons.Color.warning
    if (tone === "ok") return Commons.Color.accent
    return Commons.Color.muted
  }

  function scannedText(stamp) {
    return stamp > 0 ? new Date(stamp * 1000).toLocaleString(root.formatLocale, Locale.ShortFormat) : ""
  }

  onDocChanged: root.rebuildRows()

  component Label: Text {
    textFormat: Text.PlainText
    color: root.foreground
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    wrapMode: Text.Wrap
  }

  // Secondary text: 11px, at SECONDARY_ALPHA contrast.
  component Caption: Label {
    color: root.secondaryText
    font.pixelSize: Style.font.bodySmall
  }

  // A count tile for the header: a bold number over its label, tinted by level.
  component CountTile: BorderSurface {
    id: tile
    property string label: ""
    property int tally: 0
    property color tint: Commons.Color.muted

    color: root.tinted(tile.tint, 0.12)
    borderSpec: Border.flat(root.tinted(tile.tint, 0.45), Math.max(1, Style.space(1)))
    radius: root.cornerRadius
    padding: Style.space(8)
    height: tileColumn.implicitHeight + tile.contentTopInset + tile.contentBottomInset

    Column {
      id: tileColumn
      x: tile.contentLeftInset
      y: tile.contentTopInset
      width: tile.width - tile.contentLeftInset - tile.contentRightInset
      spacing: Style.space(2)

      Label {
        width: parent.width
        text: Commons.I18n.formatNumber(tile.tally)
        font.pixelSize: Style.font.heading
        font.bold: true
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
    borderSpec: Border.flat(Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.14), Math.max(1, Style.space(1)))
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

          // Header: title, scan time, and the count tiles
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
            id: headerTiles
            width: parent.width
            spacing: Style.space(8)
            visible: root.summary !== null

            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 3) / 4
              label: strings.t("section.urgent")
              tally: root.summary ? root.summary.urgent : 0
              tint: Commons.Color.urgent
            }
            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 3) / 4
              label: strings.t("section.warning")
              tally: root.summary ? root.summary.warning : 0
              tint: Commons.Color.warning
            }
            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 3) / 4
              label: strings.t("section.quiet")
              tally: root.summary ? root.summary.quiet : 0
              tint: Commons.Color.muted
            }
            CountTile {
              width: (headerTiles.width - headerTiles.spacing * 3) / 4
              label: strings.t("section.snoozed")
              tally: root.summary ? root.summary.snoozed : 0
              tint: Commons.Color.muted
            }
          }

          // System posture: kernel, reboot and firewall, shown even when healthy
          Column {
            width: parent.width
            spacing: Style.space(4)
            visible: root.doc !== null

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
                  width: (postureRow.width - postureRow.spacing * 2) / 3
                  height: postureColumn.implicitHeight + postureItem.contentTopInset + postureItem.contentBottomInset
                  radius: root.cornerRadius
                  padding: Style.space(8)
                  color: root.tinted(root.toneColor(postureItem.modelData.tone), 0.10)
                  borderSpec: Border.flat(root.tinted(root.toneColor(postureItem.modelData.tone), 0.40), Math.max(1, Style.space(1)))

                  Column {
                    id: postureColumn
                    x: postureItem.contentLeftInset
                    y: postureItem.contentTopInset
                    width: postureItem.width - postureItem.contentLeftInset - postureItem.contentRightInset
                    spacing: Style.space(2)

                    Caption {
                      width: parent.width
                      text: postureItem.modelData.label
                      font.bold: true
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
                  readonly property string subtitle: Model.rowSubtitle(row.modelData, strings.t)
                  readonly property bool current: index === root.selectedIndex
                  width: ListView.view.width
                  height: Style.space(54)
                  radius: root.cornerRadius
                  color: current
                    ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)
                    : "transparent"

                  Rectangle {
                    id: rowDot
                    anchors.left: parent.left
                    anchors.leftMargin: Style.space(10)
                    anchors.top: parent.top
                    anchors.topMargin: Style.space(12)
                    width: Style.space(8)
                    height: Style.space(8)
                    radius: width / 2
                    color: root.levelColor(row.modelData.snoozed ? "quiet" : row.modelData.level)
                  }
                  Column {
                    anchors.left: rowDot.right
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
                      root.selectIndex(row.index)
                      keyCatcher.forceActiveFocus()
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
              interactive: contentHeight > height
              onVisibleChanged: if (visible) contentY = 0

              Column {
                id: detailColumn
                width: detailFlick.width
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
                  font.pixelSize: Style.font.subtitle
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
                    Label {
                      id: levelBadge
                      anchors.centerIn: parent
                      text: root.selected
                        ? (root.selected.snoozed ? strings.t("section.snoozed") : strings.t("section." + root.selected.level))
                        : ""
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
                }

                // Local location and proof, with the verified snippet
                Card {
                  visible: root.selected !== null
                  heading: strings.t("card.proof")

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
                      font.pixelSize: Style.font.bodySmall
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
                        font.pixelSize: Style.font.bodySmall
                        wrapMode: Text.WrapAnywhere
                      }
                    }
                  }
                  Caption {
                    width: parent.width
                    visible: root.selectedProof.length === 0
                    text: strings.t("proof.none")
                  }

                  Row {
                    width: parent.width
                    spacing: Style.space(8)

                    Button {
                      visible: root.selectedProof.length > 0
                      text: root.copiedKey === "proof:" + (root.selected ? root.selected.id : "") ? strings.t("path.copied") : strings.t("card.proof.copy")
                      bordered: true
                      onClicked: root.copyText("proof:" + root.selected.id, root.selectedProof.join("\n"))
                    }
                    Button {
                      visible: root.selectedTarget !== null
                      text: root.selectedTarget && root.selectedTarget.kind === "folder"
                        ? strings.t("path.open-folder") : strings.t("path.open-file")
                      bordered: true
                      onClicked: root.openSelectedTarget()
                    }
                    Button {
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

                        Label {
                          id: cveId
                          anchors.left: parent.left
                          anchors.top: parent.top
                          text: cveRow.modelData.id
                          font.bold: true
                          font.underline: true
                          MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.openCve(cveRow.modelData.arch)
                          }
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
                          color: root.tinted(Commons.Color.urgent, Model.BADGE_TINT)
                          border.color: Commons.Color.urgent
                          border.width: Math.max(1, Style.space(1))
                          Label {
                            id: kevText
                            anchors.centerIn: parent
                            text: strings.t("detail.kev")
                            font.bold: true
                            font.pixelSize: Style.font.bodySmall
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
                          cveRow.modelData.status
                        ].filter(function(part) { return part !== "" }).join(" · ")
                        visible: text !== ""
                      }

                      Row {
                        spacing: Style.space(12)
                        Label {
                          text: strings.t("detail.arch")
                          font.underline: true
                          MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.openCve(cveRow.modelData.arch)
                          }
                        }
                        Label {
                          text: strings.t("detail.nvd")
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
                        font.pixelSize: Style.font.bodySmall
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
                      onClicked: if (root.selected && root.selectedFix) root.copyText("fix:" + root.selected.id, root.selectedFix.command)
                    }
                  }

                  Label {
                    width: parent.width
                    visible: root.selectedFix !== null
                    text: root.selectedFix ? root.selectedFix.guidance : ""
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
