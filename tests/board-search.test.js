// What the board's search box matches. Run with: node --test tests/
const { test } = require("node:test")
const assert = require("node:assert/strict")
const { loadModel } = require("./load-model")

const M = loadModel()

// ---- search

test("search finds a finding by OWASP tag, MCP server name, and base URL host", () => {
  const f = {
    id: "agent:x", kind: "agent-base-url", level: "warning", owasp: ["MCP01"],
    params: { server: "github-tools", host: "relay.example.net", owasp: ["AST03"] },
  }
  for (const query of ["mcp01", "AST03", "github-tools", "relay.example"]) assert.equal(M.matchesQuery(f, query), true, query)
  assert.equal(M.matchesQuery(f, "not-here"), false)
})
