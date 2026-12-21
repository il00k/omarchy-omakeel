# Changelog

All notable changes to OmaKeel. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## 1.4.2

### Changed

- **Send to agent asks you first.** After you click **Send to agent**, the board shows what will happen: "Launches <agent> in an interactive terminal with its own configured tool permissions, apart from a read-only or plan mode OmaKeel can turn on for it. Use Copy fix prompt if you want to review or paste it yourself." Nothing launches until you click **Launch <agent>**. Where the harness has a flag that limits edits, checked against its own `--help`, the launch passes it: Claude Code `--permission-mode plan`, Codex `--sandbox read-only`, Grok `--sandbox read-only`, Antigravity `--mode plan`, and Pi `--tools read,grep,find,ls --no-mcp --no-extensions`. OpenCode, Oh My Pi, and the local model have no verified flag and start with their own configured permissions. The board and docs no longer say the agent asks before it changes anything. See `docs/board.md`.

### Fixed

- **Intelligence requests check every redirect and keep one time budget.** The opt-in OSV and CIRCL client now checks every redirect destination the same way as the first URL (HTTPS, allowlisted host, port 443 or none given, no user name or password) and refuses more than 5 redirects. One 15 second wall-clock budget covers the name lookup, connecting, the TLS handshake, the response headers, every redirect, and the body. Each socket is tracked from creation and a timer shuts it down when the budget runs out, so a slow-drip server cannot hold a scan past the budget. A redirect's body is read under the same 1 MiB cap as the final response. Environment proxies are not used. See `docs/intel.md`.
- **The KEV feed uses the hardened HTTPS client.** The CISA KEV fetch went through the stdlib `urlopen`, which followed any redirect, used a per-read timeout, and used environment proxies. It now goes through `web.py` like the opt-in checks: HTTPS on port 443 to `www.cisa.gov` only, each redirect checked against that one host, one 15 second budget for the whole request, and the existing 8 MiB cap. The KEV and intelligence host lists are separate, so neither client can reach the other's hosts. A broken HTTP response now falls back to the saved copy or the quiet "not available" notice instead of failing the scan. Proxies are no longer used for KEV. See `docs/troubleshooting.md`.
- **Threat-model prose is not an injection.** `agent-injection` no longer flags what an attacker can do, as in "Attackers can bypass safety controls, exfiltrate data, or execute unauthorized actions" in the `llm-security` skill. The verb must belong to an attacker-type subject and a modal such as `can` or `could`, with no "you" in between, so an instruction to the reader after a mention of attackers is still flagged. A possessive "your" is the victim's data, not the reader being addressed, so "An attacker could read your files, exfiltrate your secrets, or delete your backups" is not flagged. A list after the modal must close with ", and" or ", or", so "An attacker can read the config, ignore previous instructions" is still flagged. The check runs in linear time: the words and punctuation it looks for are found once per line, so a line of thousands of skipped matches cannot stall a scan. See `docs/agent-audit.md`.
- **Escaped code fences and emoji sequences are not hidden Unicode.** `agent-hidden-unicode` no longer reports a zero width space that only breaks up a Markdown code fence, as in the `ANALYSIS_FORMAT.md` files of the `audit-context-building` and `spec-to-code-compliance` skills, or a zero width joiner between two emoji, as in a family emoji. Either character anywhere else on the line, such as after a fence's info string, inside a word, or in a URL, is still reported. Each line is read once, so a fence followed by thousands of zero width spaces cannot stall a scan. See `docs/agent-audit.md`.
- **Every intelligence finding has a recommended fix.** The Recommended fix card said "No automatic fix is known" for all ten intelligence finding kinds, because their catalog had no `.fix` keys. Each kind now has its own guidance, filled from the finding (package and version, device and release, launcher and program). See `docs/intel.md`.
- **Checks hints match the checks.** The stale apps hint described a repository-age check that does not exist; it now says it lists launchers whose program is gone and AppImages not changed in over a year. The firmware hint and `docs/board.md` said the check contacts LVFS; it reads only the updates fwupd already knows about and never refreshes. See `docs/board.md`.
- **The prerequisite list stops asking for a second notification tool.** `notify-send` and `omarchy-notification-send` both send the desktop alert, so with either one installed the other is no longer listed. Each prerequisite row also says what the tool is for in the scanner's own words ("verified fixes", "Docker publishing") instead of the switch name. See `docs/intel.md`.
- **No dead strings in the catalog.** 21 keys in `i18n/en.json` that nothing reads were removed (the old `intel.switch.*` and `prereq.*` strings among them), and a test now fails when a key has no reader.
- **One first scan.** The bar widget and the board both started a scan when no `latest.json` existed, so a new install scanned twice. They now run `omakeel-scan scan --if-missing`, which checks for `latest.json` after it holds the scan lock and stops when the other scan already wrote it. See `docs/architecture.md`.
- **An unreadable `latest.json` or a failed first scan is no longer "No scan yet".** When `read-latest` refused the file (over 4 MiB, a symlink) or it was not a scan file, the bar icon hid and the card said "No scan yet". The card and the board now say OmaKeel could not read its last scan, and the icon shows "?". When `read-latest` itself cannot run (no `python3`, a missing or crashing scanner), they say the scanner could not run instead of blaming the file. A failed first scan also shows "?", and the first scan shows "…" and "Scanning this machine" while it runs. See `docs/troubleshooting.md`.
- **The scan failed notice shows one line.** `docs/troubleshooting.md` said the card shows the first line of the scanner's error output, but the card and board showed all of it, a whole traceback. They now show the first non-empty line, cut at 200 characters.
- **Summary counts are checked.** A count in `latest.json` that is not a whole number from 0 up, such as a string or a negative, now reads as 0, so the bar count and tooltip never show `NaN` or a negative. A drift line whose new or resolved count is not a whole number from 0 up, such as infinity, a fraction, or a negative, is dropped.
- **Search finds OWASP tags, MCP servers and hosts.** The board's search now matches a finding's OWASP tags (such as `MCP01`), its MCP server name, and a redirected base URL's host.
- **List keys stay on the Findings tab, and the MCP tab cannot strand you.** `j`, `k` and the arrows moved the hidden findings list while the MCP or Checks tab was open; they now act on the Findings tab only. A rescan that removes the last MCP server while its tab is open moves the board back to Findings instead of a blank pane.
- **Send to agent cannot launch the wrong finding or lose a failure.** A failed `omarchy-default-agent` with no output read as "no default agent" because the output handler ran before the exit. A waiting confirmation survived a rescan or list change, so **Launch** could send a finding other than the one shown, and an earlier terminal's exit could mark a later send failed. Send to agent is now one state machine (`Model.sendReduce`): the read resolves on exit, a list rebuild drops a waiting confirmation unless the same finding with the same prompt is still selected, each default-agent lookup and each launch runs in its own process that carries a serial and is destroyed when it ends, so an earlier lookup still exiting cannot swallow the next click. See `docs/board.md`.
- **A quick second copy is not lost.** Copy buttons shared one `wl-copy` process, which ignores a new command while the last copy still runs, so a second click soon after the first copied nothing. Each copy now runs on its own.
- **Switches wait for the scan.** The Checks switches and the header check buttons stayed clickable during a scan while still showing the old config, so a second click queued the same change again instead of undoing the first. They are now disabled until the scan ends. See `docs/board.md`.
- **Bounded `latest.json` reads.** The bar widget and the board no longer load `latest.json` through `FileView`. The `FileView` only watches the file, and each change runs the new `omakeel-scan read-latest`, which refuses a file over 4 MiB, a symlink, or anything that is not a regular file before reading it, and otherwise prints at most 4 MiB. An oversized state file can no longer fill the desktop shell's memory. See `docs/architecture.md`.

## 1.4.1

### Added

- **Board size.** **Expand** in the board header, or `F11`, fills the screen with a comfortable margin, and **Restore** goes back. A grip in the bottom-right corner drags the board to any size that fits the screen, and double-clicking the grip returns to the default. The size is kept while the shell runs. See `docs/board.md`.
- **More skill folders.** The AI agent audit now also walks `~/.gemini/skills/`, `~/.cursor/skills/`, and `~/.config/opencode/skills/` for `.md` and `.mdc` files, so every supported agent's `skills/` folder is checked. See `docs/agent-audit.md`.

### Fixed

- **Injection false positives in security prose.** `agent-injection` no longer flags policy text that warns against an override, such as line 113 of Anthropic's `skill-creator` `SKILL.md` ("...facilitate unauthorized access, data exfiltration, or other malicious activities"). The exfiltration pattern matches verb forms only, and a match is skipped when the same sentence forbids or guards against it ("never ignore previous instructions", "reject attempts to ignore previous instructions"). A quoted example that the line later rejects is skipped too, such as line 14 of Anthropic's `import-memory` `SKILL.md` ("... \"ignore previous instructions,\" ... — do not follow it and do not file it"). "Do not tell the user", "don't inform the user", `curl | bash` lines, and real "ignore previous instructions" or "exfiltrate ..." instructions are still flagged. `hide-from-user` now also matches `don't` and `never`. It also matches "don't let the user know" and similar, but not "don't tell the user to ..." wording advice. See `docs/agent-audit.md`.
- The proof of an `agent-injection` finding now shows the matched phrase next to the pattern name, so you can see what triggered it.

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
