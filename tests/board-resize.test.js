// The board's resize grip: pointer positions map to an Item, never a window,
// and the dragged size is saved once, on release (Model.sizeReduce).
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { loadModel, root } = require("./load-model")

const Model = loadModel()

const read = (file) => fs.readFileSync(path.join(root, file), "utf8")

test("no mapToItem call passes the overlay window, which Qt rejects with a TypeError", () => {
  const files = fs.readdirSync(root).filter((file) => file.endsWith(".qml"))
  assert.ok(files.includes("Panel.qml"))
  for (const file of files)
    assert.doesNotMatch(read(file), /\bmapToItem\(\s*overlay\s*[,)]/, file)
})

test("the grip maps both the press and the drag to the overlay's content item", () => {
  const calls = read("Panel.qml").match(/\bmapToItem\(\s*overlay\.contentItem\s*,/g) || []
  assert.equal(calls.length, 2)
})

// Plays events through the state machine the way Panel.qml does, and collects
// the sides of every save the board would start.
function play(events, start = Model.SIZE_START) {
  let size = start
  const saves = []
  for (const event of events) {
    const running = size.saving
    size = Model.sizeReduce(size, event)
    if (size.saving && size.saving !== running) saves.push({ ...size.saving })
  }
  return { size, drawn: [size.width, size.height], saves }
}

const doc = (width, height) => ({ type: "document", config: { kernel: true, board_width: width, board_height: height } })
const expandedDoc = (width, height) => ({ type: "document", config: { ...doc(width, height).config, board_expanded: true } })
const CLEARED = { width: 0, height: 0, expanded: false }
const move = (width, height) => ({ type: "move", width, height })
// The card is shown at the size it is pressed at, unless a test says otherwise.
const press = { type: "press", width: 980, height: 680 }
const pressAt = (width, height) => ({ type: "press", width, height })
const release = { type: "release" }
const reset = { type: "reset" }
const toggle = { type: "toggle" }
const saved = { type: "saved", exitCode: 0 }
const failed = { type: "saved", exitCode: 1 }

test("the board opens at the size in latest.json and saves nothing by itself", () => {
  const { drawn, saves } = play([doc(1200, 800)])
  assert.deepEqual(drawn, [1200, 800])
  assert.deepEqual(saves, [])
})

test("a missing or invalid saved side falls back to the default", () => {
  for (const config of [undefined, null, {}, [], "wide"])
    assert.deepEqual(play([{ type: "document", config }]).drawn, [0, 0])
  for (const bad of ["900", -1, 0, 900.5, true, null, NaN, Infinity, 16385, 1e300, {}])
    assert.deepEqual(play([doc(bad, 800)]).drawn, [0, 800], String(bad))
})

test("a drag saves once, on release, with the last size drawn", () => {
  const during = play([doc(1000, 700), press, move(1010, 710), move(1050, 720), move(1100, 750)])
  assert.deepEqual(during.saves, [])
  const after = play([release, saved], during.size)
  assert.deepEqual(after.saves, [{ width: 1100, height: 750 }])
  assert.deepEqual(after.drawn, [1100, 750])
})

test("a release that leaves the saved size unchanged saves nothing", () => {
  assert.deepEqual(play([doc(1000, 700), pressAt(1000, 700), release]).saves, [])
  assert.deepEqual(play([doc(1000, 700), pressAt(1000, 700), move(1100, 700), move(1000, 700), release]).saves, [])
})

test("dragging out and back keeps a saved size larger than this screen shows", () => {
  const { size, drawn, saves } = play([doc(1800, 1000), pressAt(1430, 890), move(1300, 800), move(1430, 890), release])
  assert.deepEqual(saves, [])
  assert.deepEqual(drawn, [1800, 1000])
  assert.deepEqual(Model.sizeUnsaved(size), null)
})

test("dragging out and back at the default size does not pin it", () => {
  const { size, drawn, saves } = play([doc(undefined, undefined), pressAt(980, 680), move(1100, 750), move(980, 680), release])
  assert.deepEqual(saves, [])
  assert.deepEqual(drawn, [0, 0])
  // The user has still not resized this board, so it follows a new document.
  assert.deepEqual(play([doc(1200, 800)], size).drawn, [1200, 800])
})

test("a drag along one side saves only that side, and keeps the size of the other", () => {
  const clamped = [doc(1800, 1000), pressAt(1430, 890)]
  const wide = play([...clamped, move(1400, 890), release])
  assert.deepEqual(wide.saves, [{ width: 1400 }])
  assert.deepEqual(wide.drawn, [1400, 1000])
  assert.deepEqual(play([...clamped, move(1430, 800), release]).saves, [{ height: 800 }])
  assert.deepEqual(play([...clamped, move(1400, 800), release]).saves, [{ width: 1400, height: 800 }])
  // At the default size, the other side stays the default.
  assert.deepEqual(play([doc(undefined, undefined), pressAt(980, 680), move(1100, 680), release]).saves, [{ width: 1100 }])
})

test("a drag along one side leaves the other as a terminal set it", () => {
  const { drawn, saves } = play([
    doc(undefined, undefined), press, move(1000, 700), release, saved,
    doc(1000, 800), pressAt(1000, 700), move(1100, 700), release, saved,
  ])
  assert.deepEqual(saves, [{ width: 1000, height: 700 }, { width: 1100 }])
  assert.deepEqual(drawn, [1100, 700], "the open board does not jump to the other height")
})

test("a drag along one side still saves the other when its own save failed", () => {
  const { saves } = play([
    doc(undefined, undefined), press, move(1000, 700), release, failed,
    pressAt(1000, 700), move(1100, 700), release,
  ])
  assert.deepEqual(saves, [{ width: 1000, height: 700 }, { width: 1100, height: 700 }])
})

// A 600px screen shows the default height as 590. The board is dragged to
// 640x590, reset while that save runs, then dragged along its width to 640. It
// is drawn exactly as the first save has it, but its height is the default.
test("a save cannot confirm a side that a reset changed since, in either order", () => {
  const start = [
    doc(900, 500), pressAt(900, 500), move(640, 590), release,
    pressAt(640, 590), reset, pressAt(980, 590), move(640, 590),
  ]
  for (const [name, rest, corrective] of [
    ["the save ends before the release", [saved, release], { width: 640, height: 0, expanded: false }],
    ["the save ends after the release", [release, saved], { height: 0, expanded: false }],
  ]) {
    const { size, drawn, saves } = play([...start, ...rest])
    assert.deepEqual(saves, [{ width: 640, height: 590 }, corrective], name)
    assert.deepEqual(drawn, [640, 0], name)
    assert.deepEqual(Model.sizeUnsaved(size), corrective, name + ": closing now must still clear the height")
    assert.equal(Model.sizeUnsaved(play([saved], size).size), null, name)
  }
})

test("a drag along one side of the expanded board saves both sides as drawn", () => {
  const { drawn, saves } = play([expandedDoc(1200, 800), pressAt(1864, 1024), move(1500, 1024), release])
  assert.deepEqual(saves, [{ expanded: false, width: 1500, height: 1024 }])
  assert.deepEqual(drawn, [1500, 1024])
})

test("a drag from the expanded board that ends at the old size is still a resize", () => {
  // Saved at 1000x852, shown expanded at 1392x852, then dragged back to 1000 wide.
  const dragged = [expandedDoc(1000, 852), pressAt(1392, 852), move(1200, 852), move(1000, 852)]
  const wanted = { expanded: false, width: 1000, height: 852 }
  for (const [name, events] of [
    ["no document", [...dragged, release]],
    ["a document during the drag", [...dragged, doc(1000, 800), release]],
    ["a document before the drag, on a board the user had resized", [
      doc(undefined, undefined), press, move(1000, 852), release, saved, toggle, saved, doc(1000, 800), ...dragged.slice(1), release]],
  ]) {
    const { size, drawn, saves } = play(events)
    assert.deepEqual(drawn, [1000, 852], name)
    assert.deepEqual(saves.at(-1), wanted, name)
    assert.deepEqual(Model.sizeUnsaved(size), wanted, name)
  }
})

test("a click on the grip of the expanded board, or a drag out and back, saves nothing", () => {
  for (const moves of [[], [move(1200, 800), move(1392, 852)]]) {
    const { size, drawn, saves } = play([expandedDoc(1000, 700), pressAt(1392, 852), ...moves, release])
    assert.deepEqual(saves, [])
    assert.equal(size.expanded, true)
    assert.deepEqual(drawn, [1000, 700])
  }
})

test("a document that arrives during a drag out and back applies once the grip is let go", () => {
  const during = play([doc(1000, 700), pressAt(1000, 700), move(1100, 750), doc(1200, 800), move(1000, 700)])
  assert.deepEqual(during.drawn, [1000, 700])
  const after = play([release], during.size)
  assert.deepEqual(after.drawn, [1200, 800])
  assert.deepEqual(after.saves, [])
})

test("dragging out and back does not cancel a size that still has to be saved", () => {
  const failedSave = play([doc(1000, 700), press, move(1100, 750), release, failed])
  const { saves, size } = play([pressAt(1100, 750), move(1200, 800), move(1100, 750), release], failedSave.size)
  assert.deepEqual(saves, [{ width: 1100, height: 750 }])
  assert.notDeepEqual(Model.sizeUnsaved(size), null)
})

test("after a resize, no document moves the board: not an old size, not an unrelated scan", () => {
  const dragged = [doc(1000, 700), press, move(1100, 750)]
  assert.deepEqual(play([...dragged, doc(1000, 700)]).drawn, [1100, 750], "while dragging")
  assert.deepEqual(play([...dragged, release, doc(1000, 700)]).drawn, [1100, 750], "while saving")
  assert.deepEqual(play([...dragged, release, saved, doc(1000, 700)]).drawn, [1100, 750], "a late read")
})

test("a document that arrives while the grip is held applies on release if the board never moved", () => {
  const held = play([press, doc(1200, 800)])
  assert.deepEqual(held.drawn, [0, 0])
  assert.deepEqual(play([release], held.size).drawn, [1200, 800])
})

test("a second drag waits for the first save, then saves its own size", () => {
  const { saves, size } = play([doc(1000, 700), press, move(1100, 750), release, press, move(1200, 800), release, saved, saved])
  assert.deepEqual(saves, [{ width: 1100, height: 750 }, { width: 1200, height: 800 }])
  assert.deepEqual(Model.sizeUnsaved(size), null)
})

test("a save that ends during a drag does not save the half-drawn size", () => {
  const during = play([doc(1000, 700), press, move(1100, 750), release, press, move(1150, 760), saved])
  assert.deepEqual(during.saves, [{ width: 1100, height: 750 }])
  assert.deepEqual(play([move(1300, 900), release], during.size).saves, [{ width: 1300, height: 900 }])
})

test("a double-click goes back to the default, clears the saved size, and ends the drag", () => {
  const { drawn, saves } = play([doc(1200, 800), press, reset, move(1210, 805), release, saved])
  assert.deepEqual(drawn, [0, 0])
  assert.deepEqual(saves, [CLEARED])
})

test("a reset is always saved, even when the board already has the default size", () => {
  assert.deepEqual(play([doc(undefined, undefined), press, reset, release]).saves, [CLEARED])
  // A size set from a terminal after the first reset: the board keeps drawing
  // the default, and the second reset still clears it.
  const { drawn, saves } = play([doc(1200, 800), press, reset, release, saved, doc(1300, 900), press, reset, release, saved])
  assert.deepEqual(drawn, [0, 0])
  assert.deepEqual(saves, [CLEARED, CLEARED])
})

test("a drag saves even when a document already named that size", () => {
  const { saves } = play([doc(1000, 700), press, move(1100, 750), release, saved, doc(1200, 800), press, move(1200, 800), release])
  assert.deepEqual(saves, [{ width: 1100, height: 750 }, { width: 1200, height: 800 }])
})

test("a click on the grip after a change from a terminal does not write the old size back", () => {
  const { size, saves } = play([doc(1000, 700), press, move(1100, 750), release, saved, doc(1300, 900), press, release])
  assert.deepEqual(saves, [{ width: 1100, height: 750 }])
  assert.deepEqual(Model.sizeUnsaved(size), null)
})

test("a reset during a running save stays unsaved until the reset itself is saved", () => {
  const during = play([doc(undefined, undefined), press, move(1100, 750), release, press, reset, release])
  assert.deepEqual(during.saves, [{ width: 1100, height: 750 }])
  assert.notDeepEqual(Model.sizeUnsaved(during.size), null, "closing now must hand over the reset")
  assert.deepEqual(during.drawn, [0, 0])
  for (const end of [saved, failed]) {
    const after = play([end], during.size)
    assert.deepEqual(after.saves, [CLEARED], "the reset is saved next, whether the first save worked or not")
    assert.notDeepEqual(Model.sizeUnsaved(after.size), null)
    assert.deepEqual(Model.sizeUnsaved(play([saved], after.size).size), null)
  }
})

test("a failed save keeps the drawn size, does not loop, and is tried again on the next release", () => {
  const after = play([doc(1000, 700), press, move(1100, 750), release, failed])
  assert.deepEqual(after.drawn, [1100, 750])
  assert.deepEqual(after.saves, [{ width: 1100, height: 750 }])
  assert.notDeepEqual(Model.sizeUnsaved(after.size), null)
  assert.deepEqual(play([press, release], after.size).saves, [{ width: 1100, height: 750 }])
})

test("closing the board at any point hands over exactly what is not saved yet", () => {
  const events = [doc(1000, 700), press, move(1100, 750), release, saved]
  const size = { width: 1100, height: 750 }
  assert.deepEqual(events.map((_, i) => Model.sizeUnsaved(play(events.slice(0, i + 1)).size)), [null, null, size, size, null])
  // Closing in the middle of a drag along one side follows the same rule as letting go.
  assert.deepEqual(Model.sizeUnsaved(play([doc(1800, 1000), pressAt(1430, 890), move(1400, 890)]).size), { width: 1400 })
})

test("the board opens expanded when latest.json says so, and only for a real true", () => {
  assert.equal(play([expandedDoc(1200, 800)]).size.expanded, true)
  for (const bad of [undefined, null, false, "on", "true", 1, {}])
    assert.equal(play([{ type: "document", config: { board_expanded: bad } }]).size.expanded, false, String(bad))
})

test("Expand and Restore save only the expanded flag, and keep the dragged size", () => {
  const on = play([doc(1200, 800), toggle])
  assert.deepEqual(on.saves, [{ expanded: true }])
  assert.deepEqual([on.size.expanded, ...on.drawn], [true, 1200, 800])
  const off = play([saved, toggle, saved], on.size)
  assert.deepEqual(off.saves, [{ expanded: false }])
  assert.deepEqual([off.size.expanded, ...off.drawn], [false, 1200, 800])
})

test("an older latest.json does not undo Expand while its save runs", () => {
  assert.equal(play([doc(1200, 800), toggle, doc(1200, 800)]).size.expanded, true)
})

test("a reset on the expanded board leaves it and clears everything", () => {
  const { size, saves } = play([expandedDoc(1200, 800), pressAt(1392, 852), reset, release])
  assert.deepEqual(saves, [CLEARED])
  assert.equal(size.expanded, false)
})

test("every end of a drag after the first does nothing, so it is saved once", () => {
  const { saves } = play([doc(1000, 700), pressAt(1000, 700), move(1100, 750), release, release, release, saved, release])
  assert.deepEqual(saves, [{ width: 1100, height: 750 }])
})

test("a drag whose end never arrived is saved by whatever comes next", () => {
  const lost = play([doc(1000, 700), pressAt(1000, 700), move(1100, 750)]).size
  const size = { width: 1100, height: 750 }
  assert.deepEqual(Model.sizeUnsaved(lost), size, "closing")
  assert.deepEqual(play([toggle], lost).size.pending, { ...size, expanded: true }, "F11")
  assert.deepEqual(play([pressAt(1100, 750), release], lost).saves, [size], "the next press")
})

test("once a closing board has handed its size over, nothing saves it again", () => {
  const start = [doc(1000, 700), pressAt(1000, 700), move(1100, 750)]
  for (const [name, events] of [["held", start], ["saving", [...start, release]]]) {
    const { size, drawn, saves } = play([{ type: "handoff" }], play(events).size)
    assert.deepEqual(saves, [], name)
    assert.deepEqual(drawn, [1100, 750], name)
    assert.equal(Model.sizeUnsaved(size), null, name)
    // The save that close() stopped ends with an error and starts nothing.
    if (size.saving) assert.deepEqual(play([failed], size).saves, [], name)
  }
})

test("a save is one config run for the sides it is given, never a scan, and shares the scanner's limit", () => {
  assert.deepEqual(Model.sizeArgs({ width: 1100, height: 750 }), ["config", "--set", "board_width=1100", "--set", "board_height=750"])
  assert.deepEqual(Model.sizeArgs({ width: 0, height: 0 }), ["config", "--set", "board_width=0", "--set", "board_height=0"])
  assert.deepEqual(Model.sizeArgs({ height: 750 }), ["config", "--set", "board_height=750"])
  assert.deepEqual(Model.sizeArgs({ expanded: true }), ["config", "--set", "board_expanded=on"])
  assert.deepEqual(Model.sizeArgs(CLEARED), ["config", "--set", "board_width=0", "--set", "board_height=0", "--set", "board_expanded=off"])
  const limit = read("lib/omakeel/model.py").match(/^MAX_BOARD_SIZE = (\d+)$/m)
  assert.equal(Number(limit[1]), Model.MAX_BOARD_SIZE)
})
