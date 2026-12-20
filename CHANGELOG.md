# Changelog

All notable changes to OmaKeel. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## 1.4.0

### Added

- **AI agent and MCP audit.** An offline, static, read-only check of `.claude`, `.codex`, `.gemini`, `.cursor`, `.grok`, `.t3`, `.agents`, `.config/opencode`, and `.mcp.json`. It covers credential file permissions, plaintext keys, bypass flags, redirected API base URLs, hidden Unicode and injection text in instruction and skill files, symlinks that leave the home folder, and drift in MCP servers and skills. Findings carry OWASP MCP Top 10 and Agentic Skills Top 10 tags. Secret values are never shown, stored, or copied. See `docs/agent-audit.md`.
- `omakeel-scan agents-pin` accepts the current MCP and skill baseline.
- **Shared MCP view.** The board lists each MCP server once, with every agent that sets it up, and marks shared, drifted, and linked servers.
- **Opt-in intelligence.** Five switches, all off by default: `osv` (OSV.dev malware and advisory lookup for AI coding tools and pinned MCP packages), `circl` (CIRCL CVE details), `kev_notify` (one desktop alert per newly exploited package), `firmware` (`fwupdmgr get-updates`, read only), and `stale_apps` (launchers whose program is gone, and old AppImages). See `docs/intel.md`.
- **Prerequisite chooser.** The Checks tab shows which optional tool an enabled check needs, with the install command. OmaKeel shows it and never runs it.
- **Send to agent.** Hands a finding to the default agent with an ask-first prompt. It runs only on an explicit click.
- **Copy fix prompt** for Claude Code, Codex, Gemini, Grok, and T3 Code, built from the redacted fields only.
- Board tests for the Omarchy palettes (Catppuccin Mocha and Latte, Rose Pine Dawn, Matte Black) that check the WCAG 4.5:1 contrast of every text pair the board draws.
- A 1600x900 `preview.png`, rendered from example data by `tools/render-preview.py`.

### Changed

- The scanner's switches are `host_cves`, `kernel`, `exposure` and `agents` (on by default), and the five opt-in checks above (off by default).
- Exposed ports that an AI or MCP tool listens on are marked on their existing finding.
- Marketplace polish: a new `preview.png` with the bar widget and the full board, also shown at the top of the README; `manifest.json` descriptions mention the AI agent and MCP audit; the README lists requirements (Python 3, optional `arch-audit`) and a Removal section, and names the OWASP tags and references card.

### Fixed

- A partial upgrade no longer says "Arch fixed the rest" when some advisories on the package have no released fix. The check records `reason: unreleased-rest`, and the board and proof say those advisories have no released fix yet. (Carried over from PR #6.)
- Copy fix copies only a real shell command. Agent findings show their by-hand fix as text.
- Titles for agent and intel findings fill their placeholders, and intel tool notices use their own text.
- The preview fixture's stale-app entry now uses the `name` and `program` fields the scanner writes, so a re-rendered `preview.png` no longer shows a blank app name.
