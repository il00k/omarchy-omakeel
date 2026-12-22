// Every ufw allow command OmaKeel tells you to run must work on Omarchy,
// whose ufw ships an SSH profile and no OpenSSH one.
// Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("fs")
const path = require("path")
const { root } = require("./load-model")

const files = ["i18n/en.json", "README.md", ...fs.readdirSync(path.join(root, "docs")).map((name) => "docs/" + name)]

test("every ufw allow command names a port or the SSH profile", () => {
  let seen = 0
  for (const file of files) {
    const text = fs.readFileSync(path.join(root, file), "utf8")
    for (const [, target] of text.matchAll(/ufw allow ([^\s`",.]+)/g)) {
      seen++
      assert.match(target, /^(\d+(\/(tcp|udp))?|<port>\/tcp|SSH)$/, `${file}: ufw allow ${target}`)
    }
  }
  assert.ok(seen >= 3, `${seen} commands found`)
})
