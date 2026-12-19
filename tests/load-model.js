// Loads Model.js for node tests. Model.js is a QML `.pragma library` script
// with no exports, so this copies it to a temp .cjs file with the pragma
// dropped and a module.exports tail added. Model.js itself stays untouched.
const fs = require("fs")
const os = require("os")
const path = require("path")

const root = path.join(__dirname, "..")

// Every name the tests read. Add a name here when a test needs a new export.
const EXPORTS = [
  "SCHEMA", "BAR_PREVIEW", "SECONDARY_ALPHA", "BADGE_TINT", "KINDS", "AGENT_KINDS", "INTEL_KINDS",
  "parseDocument", "fill", "describe", "reachText", "reachDetail", "wakeText", "copyable", "tooltip",
  "driftLine", "barShown", "isCveId", "safeUrl", "isDocUrl", "cveLinks", "findingStatus", "matchesQuery",
  "matchesFilter", "boardFindings", "barPreview", "indexOfFinding", "quietSummary", "filterCounts",
  "postureRows", "typeText", "isLocalPath", "isTextPath", "fileUrl", "openTarget", "evidencePaths",
  "proofLines", "copyablePath", "fixPlan", "rowContext", "rowSubtitle", "versionLine", "mirrorLine",
  "barState", "coverageLine", "barHeadline", "kindKeyBase", "kindText", "clip", "owaspTags", "docLinks",
  "owaspChips", "TARGETS", "targetLabel", "fixPrompt", "sendPlan", "mcpView", "switchRows", "switchOn",
  "prereqRows", "SWITCHES", "DEFAULT_ON"
]

function loadModel() {
  const source = fs.readFileSync(path.join(root, "Model.js"), "utf8").replace(/^\.pragma library\s*/, "")
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "omakeel-model-"))
  try {
    const file = path.resolve(dir, "Model.cjs")
    fs.writeFileSync(file, source + `\nmodule.exports = { ${EXPORTS.join(", ")} }\n`)
    return require(file)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

module.exports = { loadModel, root }
