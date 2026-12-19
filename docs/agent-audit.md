# AI agent and MCP audit

OmaKeel checks the AI agent setup in your home folder: settings, credentials,
MCP servers, rules and skills. It is offline, static and read-only. It never
runs an agent, an MCP server, `npx`, `uvx` or any package from a config, and it
never sends anything over the network.

It is switched on by default. `omakeel-scan config --set agents=off` turns it off.

## What is read

Each folder is read with `lstat`. Files over 1 MiB are not read, and the scan
stops adding files after a fixed count. Caches, transcripts and project history
(`cache`, `projects`, `sessions`, `logs` and similar folders) are skipped.

- `~/.claude/` (settings, local settings, credentials, `CLAUDE.md`, `skills/`, and `hooks/` for links only) and `~/.claude.json`
- `~/.codex/` (`auth.json`, `config.toml`, `AGENTS.md`, `skills/`)
- `~/.gemini/` (`settings.json`, `oauth_creds.json`, `GEMINI.md`)
- `~/.cursor/` (`mcp.json`, `hooks.json`, `rules/`)
- `~/.grok/`, `~/.t3/` (top-level config and instruction files only)
- `~/.agents/skills/`
- `~/.config/opencode/` (`opencode.json`, `auth.json`, `AGENTS.md`)
- `~/.mcp.json`

Symlinks are checked too. A link that leads outside your home folder is noted,
and its target is never read. A link into Omarchy's own skill folder
(`/usr/share/omarchy`) is expected and is not flagged or read.

## Rules

| Kind | What it means | OWASP | Level |
| --- | --- | --- | --- |
| `agent-credential-perms` | A credential file is readable by your group or other users | MCP07 | Warning. Urgent when other users can read it and it holds a key with a known provider shape |
| `agent-plaintext-secret` | A key or token is written in an agent or MCP config (a known provider shape, or a long value under a key named like `api_key`, `token`, `secret`, `password`) | MCP01 | Warning. Urgent when other users can read the file and the key has a known provider shape |
| `agent-risky-flag` | `bypassPermissions`, `--yolo`, `--dangerously-skip-permissions`, `Bash(*)`, `enableAllProjectMcpServers: true`, or skipping the dangerous-mode prompt | MCP07, AST03 | Warning |
| `agent-base-url` | A model or telemetry base URL points at a host that is not a model vendor, loopback, or Tailscale | MCP01 | Urgent |
| `agent-hidden-unicode` | Bidi overrides, zero-width characters, a byte order mark in the middle of a line, or Unicode tag characters in an instruction or skill file | AST01 | Warning |
| `agent-injection` | An instruction file tells an agent to ignore its rules, hide actions from you, exfiltrate data, or pipe `curl` or `wget` into a shell | AST01 | Warning |
| `agent-symlink-escape` | A link under an agent or skill folder resolves outside your home folder | AST01 | Quiet |
| `agent-mcp-drift` | An MCP server's command or settings changed since you last accepted them | MCP04 | Warning when new, quiet after |
| `agent-skill-drift` | A skill file changed since you last accepted it | AST07 | Warning when new, quiet after |

The exposure check also marks a listening port as `mcp` when the program behind
it is an AI agent or MCP server (`claude`, `codex`, `gemini`, `grok`, `opencode`,
`cursor`, or any name containing `mcp`). The port's level does not change.

Vendor hosts that are not flagged: `anthropic.com`, `openai.com`, `googleapis.com`,
`x.ai`, `grok.com`, `cursor.sh`, `cursor.com`, `githubcopilot.com`, and the model
providers Omarchy's launcher offers (`fireworks.ai`, `openrouter.ai`, `deepseek.com`,
`minimax.io`, `minimaxi.com`, `z.ai`, `synthetic.new`), plus loopback,
`100.64.0.0/10` (Tailscale) and `*.ts.net`. Subdomains of each count.

Two exceptions keep the noise down. Cache files (any name containing `cache`, such
as a provider's model list) are not read. A `curl | sh` line in a `README` is
install documentation, so only the other injection patterns apply to it.

### Why these levels

- A secret in a file other users can read is the most likely leak, so it is urgent.
  A secret in a file only you can read is still a warning, because the file is
  in plain text and any program running as you can read it.
- A credential file is a token store, so its plaintext form is expected. The
  check looks at its permissions instead of reporting the token itself.
- An API base URL to an unknown host can carry your API key off the machine. That is urgent.
- Risky flags turn off approval prompts, which is a choice you may have made on purpose. So they are warnings.
- Hidden characters and injection phrases are warnings. A legitimate file can
  contain them (for example, emoji joiners or a security document), so OmaKeel
  never calls them urgent.
- "Live" means a value has the shape of a provider key. OmaKeel does not contact
  the provider, so it cannot tell whether a key still works.

## Redaction

OmaKeel never stores, prints or shows any part of a secret value. A finding
carries the key name, the line number, the provider name and the host of a base
URL. Each proof line says `[redacted]` where a value would be. Server names,
commands and keys are cleaned the same way, so a secret used as a name is also
redacted. The stored baseline holds the hashes, plus each entry's cleaned name and file path.

## Drift and the pin workflow

The first scan records a baseline of hashes, one for each MCP server entry and
each skill file. It flags nothing on that scan.

Later scans compare each hash with the baseline. A changed server or skill is
drift, and it stays drift until you accept it. New servers and skills are added
to the baseline without a finding, and a removed entry keeps its old hash, so
removing and re-adding a server with a new command is still flagged.

To accept the current state:

```bash
omakeel-scan agents-pin
```

It writes only `agents-baseline.json` in the OmaKeel state folder. It prints one
line per server or skill it accepted. It does not rescan and does not change
`latest.json`.

## Packages for the intel check

For an MCP server launched by `npx`, `bunx`, `pnpx` or `uvx` with an exact
version (`pkg@1.2.3` or `pkg==1.2.3`), the scan records the name, version and
ecosystem. The scan itself does not check these against any database. Ranges,
`latest` and values that look like secrets are not recorded.

## Limits

- A file over 1 MiB, or a scan that hits its entry cap, marks the check as
  incomplete. While it is incomplete, existing agent snoozes are kept.
- Symlinks into Omarchy's skill folder are not read, so their content is not
  checked for drift or injection.
- Credential files are checked for permissions, not for plaintext tokens.
