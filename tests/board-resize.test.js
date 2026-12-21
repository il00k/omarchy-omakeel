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
// the size of every save the board would start.
function play(events, start = Model.SIZE_START) {
  let size = start
  const saves = []
  for (const event of events) {
    const running = size.saving
    size = Model.sizeReduce(size, event)
    if (size.saving && size.saving !== running) saves.push([size.saving.width, size.saving.height])
  }
  return { size, drawn: [size.width, size.height], saves }
}

const doc = (width, height) => ({ type: "document", config: { kernel: true, board_width: width, board_height: height } })
const move = (width, height) => ({ type: "move", width, height })
// The card is shown at the size it is pressed at, unless a test says otherwise.
const press = { type: "press", width: 980, height: 680 }
const pressAt = (width, height, expanded = false) => ({ type: "press", width, height, expanded })
const release = { type: "release" }
const reset = { type: "reset" }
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
  assert.deepEqual(after.saves, [[1100, 750]])
  assert.deepEqual(after.drawn, [1100, 750])
})

test("a release that leaves the saved size unchanged saves nothing", () => {
  assert.deepEqual(play([doc(1000, 700), press, release]).saves, [])
  assert.deepEqual(play([doc(1000, 700), press, move(1100, 700), move(1000, 700), release]).saves, [])
})

test("dragging out and back keeps a saved size larger than this screen shows", () => {
  const { size, drawn, saves } = play([doc(1800, 1000), pressAt(1430, 890), move(1300, 800), move(1430, 890), release])
  assert.deepEqual(saves, [])
  assert.deepEqual(drawn, [1800, 1000])
  assert.equal(size.unsaved, false)
})

test("dragging out and back at the default size does not pin it", () => {
  const { size, drawn, saves } = play([doc(undefined, undefined), pressAt(980, 680), move(1100, 750), move(980, 680), release])
  assert.deepEqual(saves, [])
  assert.deepEqual(drawn, [0, 0])
  // The user has still not resized this board, so it follows a new document.
  assert.deepEqual(play([doc(1200, 800)], size).drawn, [1200, 800])
})

test("a drag along one side keeps the saved size of the other, not what this screen shows of it", () => {
  const clamped = [doc(1800, 1000), pressAt(1430, 890)]
  assert.deepEqual(play([...clamped, move(1400, 890), release]).saves, [[1400, 1000]])
  assert.deepEqual(play([...clamped, move(1430, 800), release]).saves, [[1800, 800]])
  assert.deepEqual(play([...clamped, move(1400, 800), release]).saves, [[1400, 800]])
  // At the default size, the other side stays the default.
  assert.deepEqual(play([doc(undefined, undefined), pressAt(980, 680), move(1100, 680), release]).saves, [[1100, 0]])
})

test("a drag along one side of the expanded board saves both sides as drawn", () => {
  const { drawn, saves } = play([doc(1200, 800), pressAt(1864, 1024, true), move(1500, 1024), release])
  assert.deepEqual(saves, [[1500, 1024]])
  assert.deepEqual(drawn, [1500, 1024])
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
  assert.deepEqual(saves, [[1100, 750]])
  assert.equal(size.unsaved, true)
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
  assert.deepEqual(saves, [[1100, 750], [1200, 800]])
  assert.equal(size.unsaved, false)
})

test("a save that ends during a drag does not save the half-drawn size", () => {
  const during = play([doc(1000, 700), press, move(1100, 750), release, press, move(1150, 760), saved])
  assert.deepEqual(during.saves, [[1100, 750]])
  assert.deepEqual(play([move(1300, 900), release], during.size).saves, [[1300, 900]])
})

test("a double-click goes back to the default, clears the saved size, and ends the drag", () => {
  const { drawn, saves } = play([doc(1200, 800), press, reset, move(1210, 805), release, saved])
  assert.deepEqual(drawn, [0, 0])
  assert.deepEqual(saves, [[0, 0]])
})

test("a reset is always saved, even when the board already has the default size", () => {
  assert.deepEqual(play([doc(undefined, undefined), press, reset, release]).saves, [[0, 0]])
  // A size set from a terminal after the first reset: the board keeps drawing
  // the default, and the second reset still clears it.
  const { drawn, saves } = play([doc(1200, 800), press, reset, release, saved, doc(1300, 900), press, reset, release, saved])
  assert.deepEqual(drawn, [0, 0])
  assert.deepEqual(saves, [[0, 0], [0, 0]])
})

test("a drag saves even when a document already named that size", () => {
  const { saves } = play([doc(1000, 700), press, move(1100, 750), release, saved, doc(1200, 800), press, move(1200, 800), release])
  assert.deepEqual(saves, [[1100, 750], [1200, 800]])
})

test("a click on the grip after a change from a terminal does not write the old size back", () => {
  const { size, saves } = play([doc(1000, 700), press, move(1100, 750), release, saved, doc(1300, 900), press, release])
  assert.deepEqual(saves, [[1100, 750]])
  assert.equal(size.unsaved, false)
})

test("a reset during a running save stays unsaved until the reset itself is saved", () => {
  const during = play([doc(undefined, undefined), press, move(1100, 750), release, press, reset, release])
  assert.deepEqual(during.saves, [[1100, 750]])
  assert.equal(during.size.unsaved, true, "closing now must hand over the reset")
  assert.deepEqual(during.drawn, [0, 0])
  for (const end of [saved, failed]) {
    const after = play([end], during.size)
    assert.deepEqual(after.saves, [[0, 0]], "the reset is saved next, whether the first save worked or not")
    assert.equal(after.size.unsaved, true)
    assert.equal(play([saved], after.size).size.unsaved, false)
  }
})

test("a failed save keeps the drawn size, does not loop, and is tried again on the next release", () => {
  const after = play([doc(1000, 700), press, move(1100, 750), release, failed])
  assert.deepEqual(after.drawn, [1100, 750])
  assert.deepEqual(after.saves, [[1100, 750]])
  assert.equal(after.size.unsaved, true)
  assert.deepEqual(play([press, release], after.size).saves, [[1100, 750]])
})

test("the size is unsaved from the first move until its save succeeds, so closing the board can finish it", () => {
  const events = [doc(1000, 700), press, move(1100, 750), release, saved]
  assert.deepEqual(events.map((_, i) => play(events.slice(0, i + 1)).size.unsaved), [false, false, true, true, false])
})

test("a save is one config run for both sides, never a scan, and shares the scanner's limit", () => {
  assert.deepEqual(Model.sizeArgs({ width: 1100, height: 750 }), ["config", "--set", "board_width=1100", "--set", "board_height=750"])
  assert.deepEqual(Model.sizeArgs({ width: 0, height: 0 }), ["config", "--set", "board_width=0", "--set", "board_height=0"])
  const limit = read("lib/omakeel/model.py").match(/^MAX_BOARD_SIZE = (\d+)$/m)
  assert.equal(Number(limit[1]), Model.MAX_BOARD_SIZE)
})
