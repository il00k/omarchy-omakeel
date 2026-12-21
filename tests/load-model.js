// Loads Model.js for node tests. Model.js is a QML `.pragma library` script
// with no exports, so this copies it to a temp .cjs file with the pragma
// dropped and a module.exports tail added. Model.js itself stays untouched.
const fs = require("fs")
const os = require("os")
const path = require("path")

const root = path.join(__dirname, "..")

// Every top-level function and var in Model.js, so a test can read any of
// them without a list to keep in step.
function topLevelNames(source) {
  const names = new Set()
  for (const match of source.matchAll(/^(?:function\s+([A-Za-z_$][\w$]*)|var\s+([A-Za-z_$][\w$]*))/gm)) {
    names.add(match[1] || match[2])
  }
  return [...names]
}

function loadModel() {
  const source = fs.readFileSync(path.join(root, "Model.js"), "utf8").replace(/^\.pragma library\s*/, "")
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "omakeel-model-"))
  try {
    const file = path.resolve(dir, "Model.cjs")
    fs.writeFileSync(file, source + `\nmodule.exports = { ${topLevelNames(source).join(", ")} }\n`)
    return require(file)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

module.exports = { loadModel, root }
