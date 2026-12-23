import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// OmaKeel bar widget: stays out of the bar while the last scan found nothing
// urgent and no warnings, unless "Always show icon in bar" is on. When a
// check could not run (arch-audit missing or failing, KEV unavailable) it
// shows a neutral "?" instead, so a partial scan never looks all clear. The
// "?" also stands for a latest.json that could not be read and a first scan
// that failed, and the first scan shows as "…" while it runs. A click
// opens a short peek: one headline, the last scan, up to three urgent or
// warning titles, Rescan, and Open board. Count tiles and tab counts live on
// the board, Panel.qml.
//
// Once the manifest declares the panel kind, omarchy-shell summon/hide/toggle
// for this id routes to Panel.qml. This widget therefore keeps no ShellIpc
// handler for those verbs, so the two surfaces cannot fight over the same id.
//
// It reads one file, latest.json, through a bounded `omakeel-scan read-latest`
// run that a FileView watch (inotify, no polling) triggers on change. The scanner runs on Rescan, on the optional user timer, or from the
// optional pacman hook, and writes that file when it finishes.
BarWidget {
  id: root
  moduleName: "io.github.il00k.omakeel"

  readonly property string pluginId: "io.github.il00k.omakeel"
  readonly property string stateDir: (Quickshell.env("XDG_STATE_HOME") || (Quickshell.env("HOME") + "/.local/state")) + "/omakeel"
  // Shared with the board, so their writes to alwaysShow land in order.
  readonly property string barLock: Model.barIconLock(Quickshell.env("XDG_RUNTIME_DIR"), root.stateDir)
  readonly property string scannerPath: String(Qt.resolvedUrl("bin/omakeel-scan")).replace(/^file:\/\//, "")
  readonly property string shieldIcon: "\u{F0ECC}"
  readonly property var formatLocale: Qt.locale(Commons.I18n.formatLocale)
  readonly property var defaultConfig: ({ host_cves: true, kernel: true, exposure: true })

  // The look picked on the board under Checks > Display, from the document.
  // The default is the theme's colors and normal text, with each status's shape.
  readonly property var look: Model.displaySettings(doc ? doc.config : null)
  readonly property var themeStatus: ({ urgent: Commons.Color.urgent, warning: Commons.Color.warning, ok: Commons.Color.accent, quiet: Commons.Color.muted })
  // The card picks its palette colors by the popup background. The bar can be
  // transparent, so it goes by its text instead: light text means a dark bar.
  readonly property var statusColors: Model.statusPalette(root.look.palette, Model.isLight(Commons.Color.popups.background.r,
    Commons.Color.popups.background.g, Commons.Color.popups.background.b))
  readonly property color barText: root.bar ? root.bar.barForeground : Commons.Color.foreground
  readonly property var barColors: Model.statusPalette(root.look.palette, !Model.isLight(root.barText.r, root.barText.g, root.barText.b))
  readonly property string barAlert: Model.barAlert(root.summary, root.look.palette)
  readonly property color textColor: root.statusColors && root.statusColors.text !== "" ? root.statusColors.text : Commons.Color.popups.text
  readonly property var borderLook: Model.borderStyle(root.look.strongBorders, root.look.palette)
  readonly property int edgeWidth: Math.max(root.borderLook.width, Style.space(root.borderLook.width))

  // Text on the card: the popup's own text color at SECONDARY_ALPHA. The theme's
  // muted token is too faint on dark palettes, so it is never used for text.
  // High contrast draws it at full strength.
  readonly property color secondaryText: Qt.rgba(root.textColor.r, root.textColor.g, root.textColor.b,
    Model.secondaryAlpha(root.look.palette))

  // "Always show icon in bar": only a real true (or the string true that
  // `omarchy bar set` writes without --json) is on.
  readonly property bool alwaysShow: Model.alwaysShowOn(setting("alwaysShow", false))
  // The card's changes to it, as the Model.barIconReduce state machine: while
  // a write runs or waits, the switch shows the latest choice, and after that
  // the setting the shell hands back, so a quick second click is never lost.
  property var barIcon: Model.BAR_ICON_IDLE
  readonly property bool barIconPending: root.barIcon.writing !== null || root.barIcon.queued !== null
  readonly property bool alwaysShowShown: root.barIconPending ? root.barIcon.shown : root.alwaysShow
  readonly property bool barIconFailed: root.barIcon.failed

  property var doc: null
  // ok | none | error, from the last read-latest run (Model.readLatestResult).
  property string load: "none"
  property var queue: []
  property bool busy: false
  property bool scanFailed: false
  property string lastError: ""
  property bool scanAttempted: false
  property bool latestReread: false
  property bool popupOpen: false

  readonly property var summary: doc ? doc.summary : null
  readonly property string surface: Model.surfaceState(load, busy, scanFailed, summary, doc ? doc.findings : [])
  readonly property bool hasAlert: surface === "alert"
  readonly property string headline: Model.barHeadline(summary, doc ? doc.findings : [], strings.t)
  readonly property var preview: Model.barPreview(doc ? doc.findings : [])

  // Hidden while nothing is urgent or a warning, except while its card is open
  // or "Always show icon in bar" is on, so a clean machine can still be opened.
  visible: Model.barShown(Model.surfaceMarked(root.surface), root.popupOpen, root.alwaysShow)
  implicitWidth: visible ? button.implicitWidth : 0
  implicitHeight: button.implicitHeight

  function open() { popupOpen = true }
  function close() { popupOpen = false }
  function toggle() { popupOpen = !popupOpen }
  function rescan() { runScanner(["scan"]) }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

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
    // First run on a machine with no scan yet: scan once, so the card has
    // data. The board may start the same first scan; --if-missing makes the
    // second one wait for the scan lock, find latest.json, and stop.
    if (result.load === "none" && !root.scanAttempted) {
      root.scanAttempted = true
      root.runScanner(["scan", "--if-missing"])
    }
    if (root.latestReread) {
      root.latestReread = false
      root.readLatest()
    }
  }

  // Scanner runs are queued and run one at a time, so quick clicks apply in order.
  Process {
    id: runner
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.lastError = Model.errorLine(text)
    }
    onExited: function(exitCode) {
      root.busy = false
      root.scanFailed = exitCode !== 0
      root.readLatest()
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

  // The status colors as Qt colors: the palette's, or the theme's tokens.
  QtObject {
    id: statusPaint
    readonly property color urgent: root.statusColors ? root.statusColors.urgent : root.themeStatus.urgent
    readonly property color warning: root.statusColors ? root.statusColors.warning : root.themeStatus.warning
    readonly property color quiet: root.statusColors ? root.statusColors.quiet : root.themeStatus.quiet
    readonly property color ok: root.statusColors ? root.statusColors.ok : root.themeStatus.ok
  }

  function levelColor(level) {
    if (level === "urgent") return statusPaint.urgent
    if (level === "warning") return statusPaint.warning
    return statusPaint.quiet
  }

  // A shape's color: the palette's, or the theme's where it clears 3:1 on
  // the card, else the card's text color.
  function shapeColor(state) {
    var color = state === "ok" ? statusPaint.ok : root.levelColor(state)
    return root.statusColors !== null || Model.shapeReadable(color, Commons.Color.popups.background, root.textColor) ? color : root.textColor
  }

  // A pixel size at the picked text size.
  function px(size) {
    return Math.round(size * root.look.textScale)
  }

  // A notice border: opaque in the status color, and 2px with Strong borders,
  // in the text color where the theme's own red is not measured to clear 3:1.
  function edge(tint) {
    return root.look.strongBorders && !root.borderLook.tint ? root.textColor : tint
  }

  // alwaysShow is the bar's own setting, so the card changes it only through
  // Omarchy's CLI, which writes shell.json through the shell. An argv run,
  // never a shell line; the shell then hands the widget its new settings.
  Process {
    id: barSetter
    onExited: function(exitCode) { root.barIconEvent({ type: "written", ok: exitCode === 0 }) }
  }

  // Runs the next write the state machine holds, one at a time.
  function barIconEvent(event) {
    root.barIcon = Model.barIconReduce(root.barIcon, event)
    if (root.barIcon.writing !== null && !barSetter.running) {
      barSetter.command = Model.barIconArgs(root.pluginId, root.barIcon.writing, root.barLock)
      barSetter.running = true
    }
  }

  function setAlwaysShow(on) {
    root.barIconEvent({ type: "choose", on: on })
  }

  function scannedText(stamp) {
    return stamp > 0 ? new Date(stamp * 1000).toLocaleString(root.formatLocale, Locale.ShortFormat) : ""
  }

  onPopupOpenChanged: if (popupOpen) root.readLatest()

  // ---- Bar
  readonly property var barParts: Model.barTextParts(root.surface, root.summary, root.shieldIcon, Commons.I18n.formatNumber)
  // In an accessible palette the status color goes on the shape alone: as
  // text, the palette's amber and magenta fall under 4.5:1 on a light bar, so
  // the shield and the count keep the bar's own text color, on a horizontal
  // bar and a vertical one alike.
  readonly property bool splitLabel: root.barColors !== null && root.barAlert !== ""

  component BarPart: Text {
    textFormat: Text.PlainText
    color: button.foreground
    font.family: button.fontFamily
    font.pixelSize: button.fontSize
    renderType: Text.NativeRendering
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    // Urgent colors the label, and in an accessible palette warning does too,
    // in that palette's color for the bar. The theme keeps the bar's own red.
    active: root.barAlert !== ""
    activeColor: root.barColors ? (root.barAlert === "warning" ? root.barColors.warning : root.barColors.urgent)
      : (root.bar ? root.bar.urgent : root.themeStatus.urgent)
    text: root.barParts.lead + root.barParts.glyph + root.barParts.tail
    labelVisible: !root.splitLabel
    tooltipText: Model.surfaceTooltip(root.surface, root.summary, strings.t)
    onPressed: function(mouseButton) { root.popupOpen = !root.popupOpen }

    // The kit's label, drawn in parts, centered on the figures as it centers them.
    Row {
      id: splitRow
      visible: root.splitLabel
      anchors.centerIn: parent
      // The kit centers the figures only on a horizontal, one-line label.
      anchors.verticalCenterOffset: button.vertical || !button.centerFigures ? 0
        : (barMetrics.descent - barMetrics.ascent + barMetrics.tightBoundingRect("0").height) / 2
      rotation: button.textRotation
      scale: button.pressScale
      BarPart { text: root.barParts.lead }
      BarPart { text: root.barParts.glyph; color: button.activeColor }
      BarPart { text: root.barParts.tail }
    }

    FontMetrics {
      id: barMetrics
      font.family: button.fontFamily
      font.pixelSize: button.fontSize
    }
  }

  // ---- Card
  component Label: Text {
    textFormat: Text.PlainText
    color: root.textColor
    font.family: Style.font.family
    font.pixelSize: root.px(Style.font.body)
    wrapMode: Text.Wrap
  }

  // Secondary text: readable at 11px and at SECONDARY_ALPHA contrast.
  component Caption: Label {
    color: root.secondaryText
    font.pixelSize: root.px(Style.font.bodySmall)
  }

  component Divider: Rectangle {
    width: parent ? parent.width : 0
    height: 1
    color: Qt.rgba(root.textColor.r, root.textColor.g, root.textColor.b, 0.12)
  }

  component PreviewRow: Item {
    id: row
    required property var finding
    readonly property var described: Model.describe(row.finding, strings.t)
    width: parent ? parent.width : 0
    implicitHeight: title.implicitHeight

    // The level's shape, in its color, so urgent and warning differ in more than color.
    Text {
      id: glyph
      anchors.left: parent.left
      anchors.top: parent.top
      width: Math.max(implicitWidth, Style.space(10))
      horizontalAlignment: Text.AlignHCenter
      textFormat: Text.PlainText
      text: Model.statusGlyph(row.finding.level)
      color: root.shapeColor(row.finding.level)
      font.family: Style.font.family
      font.pixelSize: root.px(Style.font.body)
      font.bold: true
    }

    Label {
      id: title
      anchors.left: glyph.right
      anchors.leftMargin: Style.space(8)
      anchors.right: parent.right
      anchors.top: parent.top
      text: row.described.title
      // Titles wrap to two lines, then end in an ellipsis, never mid-word.
      maximumLineCount: 2
      elide: Text.ElideRight
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(400))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.space(10)

      Label {
        width: parent.width
        text: strings.t("title")
        font.pixelSize: root.px(Style.font.subtitle)
        font.bold: true
      }

      // The headline leads with the state's shape, as the bar does: ✓ when
      // all is clear, so the card never says it in words alone.
      Row {
        width: parent.width
        spacing: Style.space(6)
        visible: headline.text !== ""

        Text {
          id: headlineGlyph
          visible: text !== ""
          textFormat: Text.PlainText
          text: root.barParts.glyph
          color: root.shapeColor(root.barParts.state)
          font.family: Style.font.family
          font.pixelSize: root.px(Style.font.body)
          font.bold: true
        }
        Label {
          id: headline
          width: parent.width - (headlineGlyph.visible ? headlineGlyph.width + parent.spacing : 0)
          text: root.headline
          font.bold: root.hasAlert
        }
      }

      Caption {
        width: parent.width
        visible: root.doc !== null
        text: root.doc ? strings.t("scanned").arg(root.scannedText(root.doc.scannedAt)) : ""
      }

      // Urgent red as text fails 4.5:1 on light themes; the tint carries the red.
      Rectangle {
        width: parent.width
        visible: Model.loadNotice(root.load) !== ""
        height: loadFailedText.implicitHeight + Style.space(12)
        radius: Style.cornerRadius
        color: Qt.rgba(statusPaint.urgent.r, statusPaint.urgent.g, statusPaint.urgent.b, Model.BADGE_TINT)
        border.color: root.edge(statusPaint.urgent)
        border.width: root.edgeWidth

        Label {
          id: loadFailedText
          x: Style.space(8)
          y: Style.space(6)
          width: parent.width - Style.space(16)
          text: Model.loadNotice(root.load) !== "" ? strings.t(Model.loadNotice(root.load)) : ""
        }
      }

      Rectangle {
        width: parent.width
        visible: root.scanFailed
        height: scanFailedText.implicitHeight + Style.space(12)
        radius: Style.cornerRadius
        color: Qt.rgba(statusPaint.urgent.r, statusPaint.urgent.g, statusPaint.urgent.b, Model.BADGE_TINT)
        border.color: root.edge(statusPaint.urgent)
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
        visible: root.busy && !root.scanFailed
        text: strings.t("scanning")
      }

      Caption {
        width: parent.width
        visible: root.surface === "none"
        text: strings.t("never")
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

      // "Always show icon in bar", as a button that says On or Off, so the
      // state reads as a word and not only as the button's fill.
      Row {
        width: parent.width
        spacing: Style.space(8)

        Label {
          width: parent.width - alwaysButton.width - parent.spacing
          anchors.verticalCenter: parent.verticalCenter
          text: strings.t("bar.always")
        }
        Button {
          id: alwaysButton
          text: root.alwaysShowShown ? strings.t("bar.always.on") : strings.t("bar.always.off")
          bordered: true
          selected: root.alwaysShowShown
          fontSize: root.px(Style.font.body)
          foreground: root.statusColors && root.statusColors.text !== "" ? root.textColor : Commons.Color.foreground
          Accessible.name: strings.t("bar.always") + ": " + text
          onClicked: root.setAlwaysShow(!root.alwaysShowShown)
        }
      }

      Label {
        width: parent.width
        visible: root.barIconFailed
        text: strings.t("board.display.bar.failed")
      }

      Row {
        width: parent.width
        spacing: Style.space(8)

        Button {
          text: root.busy ? strings.t("scanning") : strings.t("rescan")
          bordered: true
          enabled: !root.busy
          fontSize: root.px(Style.font.body)
          foreground: alwaysButton.foreground
          onClicked: root.rescan()
        }
        Button {
          text: strings.t("bar.open")
          bordered: true
          fontSize: root.px(Style.font.body)
          foreground: alwaysButton.foreground
          onClicked: root.openBoard()
        }
      }
    }
  }
}
