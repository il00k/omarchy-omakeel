import QtQuick
import Quickshell

// Stands in for Omarchy's OverlayWindow, which needs a layer-shell compositor.
// The board reads only these properties of it.
FloatingWindow {
  property bool shown: false
  readonly property bool contentRevealed: shown
  visible: shown
  implicitWidth: 1280
  implicitHeight: 900
}
