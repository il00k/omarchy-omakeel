# The board

The board is the OmaKeel card you open from the bar. It lists every finding, shows the one you pick in detail, and offers the fix in the ways below. It only reads `latest.json`, through a bounded reader; it runs nothing on its own.

## Findings and kinds

AI agent findings (`agent-*`, from the AI agents check), opt-in intel findings (`osv-*`, `firmware-update`, `stale-app`, `tool-*`), Docker findings (`docker-*`, `tool-docker-*`), and the machine scan's developer tool and kernel findings (`runtime-cve`, `kernel-cve`, `tool-mise-failed`, `tool-machine-feeds-*`) appear in the same list as the host findings. Each row shows a kind-specific context line:

- Agent: the agent and the file with its line, for example `claude · settings.json:12`.
- Intel: the package and its version or device.
- Docker: the image and the day it was built, for example `postgres:16 · built 2025-01-02`, or how much disk unused images take.
- Developer tools: the installed version, how it was installed, and whether it is in use, for example `26.13.1 · mise · in use`.
- Kernel security fixes: the CVE id and its exposure, for example `CVE-2026-145930 · □ Not exposed right now`.
- Deep Docker security scan: the image and how many of its security holes have a fix, for example `shop:latest · with a fix: 2`, or for a risky setting the image the container runs.

A kind the board does not know is dropped by the parser. A scanner kind the catalog has no text for shows its kind name and a generic note, never a crash.

Text for the new kinds comes from `agent.<kind>.*` and `intel.<kind>.*` keys, for Docker from the `docker.*` key that `Model.DOCKER_KEYS` names for each kind, for the machine scan from the `machine.*` key that `Model.MACHINE_KEYS` names, and for the deep Docker scan from the `deep.*` key that `Model.DEEP_KEYS` names. An image's security holes have their own reason when one is on CISA's exploited list (`kev.why`) or none has a fix yet (`unfixed.why`), and their own fix for an image built on this computer (`local.fix`), for no fix yet (`unfixed.fix`), and for no command to copy (`manual.fix`). Their CVE rows open NVD, and hide the Arch Security Tracker link, because a CVE inside an image is not an Arch package's; a developer tool's or the kernel's CVE rows do the same. A Docker container finding has its own reason for an image over a year old (`very-old.why`), its own fix when the image's name now points at a different, not newer, copy (`moved.fix`, which never says to recreate the container as before), its own fix for Docker Compose (`compose.fix`, or `compose.nofolder.fix` when the card shows no folder, so it never points at "the folder shown") and for an image pinned to one exact copy (`pinned.fix`), and a fix that names no command (`manual.fix`) when the scanner offers none, such as for a container started from an image id or a name shaped like a key. Placeholders such as `%1` are filled from the finding, and a key that is missing falls back to the kind name and a generic note.

OWASP tags (for example `MCP01`) are chips in the detail pane. Each chip links to a reference page only when the scanner wrote one and the host is on the allowlist (`owasp.org`, `genai.owasp.org`, `modelcontextprotocol.io`). Anything else is not a link.

## Send to agent

`Send to agent` opens your default agent with the finding, after you confirm. OmaKeel cannot make an agent ask before it acts: the prompt asks, but the agent runs with whatever tool permissions it is configured with. What the board does instead:

- After you click **Send to agent**, the board reads the id from `omarchy-default-agent` and shows a confirmation: "Launches <agent> in an interactive terminal with its own configured tool permissions, apart from a read-only or plan mode OmaKeel can turn on for it. Use Copy fix prompt if you want to review or paste it yourself." Nothing launches until you click **Launch <agent>**. **Cancel** sends nothing.
- An empty answer, an unknown id, or an id with no launch entry sends nothing and says so. If `omarchy-default-agent` itself fails, the board says it could not open the agent; it reads the answer only after the command exits, so a failure is never shown as "no default agent". Each click runs its own lookup, so a click after you move on starts at once even while an earlier lookup is still exiting, and that earlier answer is ignored.
- A waiting confirmation belongs to the card it came from. Selecting another finding, a rebuilt list where that finding is gone or its fix prompt changed, or closing the board drops it, so **Launch** can never send a different finding than the one you clicked. A rebuild that leaves the same finding with the same prompt, such as the read of `latest.json` when the board opens, keeps it.
- Each launch runs in its own process, which is removed when its terminal closes. A terminal that closes with an error after you moved to another card does not mark that card's send as failed.
- The command is an argument array, never a shell string. The prompt is one argument.
- Where the harness has a flag that limits edits, checked against that harness's own `--help`, the launch passes it:

| Agent | Flag | What it does |
| --- | --- | --- |
| Claude Code | `--permission-mode plan` | Starts in plan mode. |
| Codex | `--sandbox read-only` | Model-run commands use the read-only sandbox. |
| Grok | `--sandbox read-only` | Writes are limited to `~/.grok` and temp folders. |
| Antigravity | `--mode plan` | Starts in plan mode. |
| Pi | `--tools read,grep,find,ls --no-mcp --no-extensions` | Only read-only built-in tools, no MCP tools, no discovered extensions. |
| OpenCode, Oh My Pi, local model | none | No verified flag. They start with their own configured permissions. The local model goes through `omarchy-agent --prompt`, which pins the local model and takes no extra flags. |

- The prompt starts with a request to explain the risk and propose the fix, and to ask before changing any file or running any command. That is a request to the agent, not a guard.
- Claude Code, Codex, Grok, OpenCode, Antigravity, Pi, and Oh My Pi launch through `omarchy-launch-tui`. The board does not add auto-approve or unattended flags, and it does not set the `omarchy-agent` account-home environment for the bare agent commands.

After sending, the board says "Verify by rescanning". Sending a prompt does not mark the finding fixed. Only a rescan clears it.

## Copy fix prompt

`Copy fix prompt` puts a Markdown prompt on the clipboard for T3 Code, Claude Code, Codex, Gemini, or Grok. The prompt contains only the fields the open card shows: the title, the local paths, the line, the reason, the OWASP tags, and the fix. The proof snippet is never copied, so no evidence leaves through the clipboard.

Control characters are removed, and the fix command is fenced with a fence longer than any backtick run in it.

## Pin, dismiss and restore

Below the cards, the board offers a way to clear an expected finding without a terminal. Which buttons a finding gets comes from the scanner (`canPin`, `canDismiss`, `dismissBlock` in `latest.json`), so the board keeps no list of kinds of its own. A `latest.json` from an older OmaKeel has none of these fields, so it shows neither button until the next scan.

- **Pin this change**, on `agent-mcp-drift`, `agent-skill-drift` and `agent-config-drift`, except an `agent-mcp-drift` for a server that one file sets up more than once: that card has no `pinToken`, so the board shows no **Pin this change**, and its **Recommended fix** says to remove or rename the copy you do not use. It runs `omakeel-scan agents-pin --finding <id> --expect <token>`, where the token names the exact change on the card (its `pinToken` in `latest.json`). It accepts only that one entry, as the card showed it, also if a scan ran in between, then rescans. While the scanner is running, **Pin this change**, **Dismiss as expected**, **Restore finding**, **Acknowledge 7d**, **Acknowledge 30d** and **Un-snooze** are switched off, so no click waits behind another run. Its caption: "Trusts this change as it is now. OmaKeel warns again if it changes after this."
- **Dismiss as expected**, on a finding that is not urgent, not a drift, not a check that cannot run (`tool-*`), and not a key or password in a file: runs `omakeel-scan dismiss <id> --expect <fingerprint>`, with the card's fingerprint, so a finding a scan changed since the card was drawn is not dismissed ("Could not dismiss: It changed since the board showed it"). It rescans right after, so a finding that changed since the last scan is not hidden ("Could not dismiss: It changed since the last scan, so it was not dismissed."). Its caption: "Hides it until something about it changes. Press Restore finding on the Dismissed tab to bring it back."
- For a key or password in a file, a check that cannot run (`tool-*`), or an urgent finding, the board shows why in place of **Dismiss as expected**. **Acknowledge 7d** and **Acknowledge 30d** stay.
- **Restore finding**, on a dismissed finding: runs `omakeel-scan unsnooze <id>`. A caption says when it was dismissed and that it comes back if it changes.

Each command is an argument array, never a shell string, and the finding id is one argument. The board tracks the action it started and says in words what happened, from the scanner's exit code: "Pinning…", "Pinned. Rescanning…" until the new scan is read, "Dismissed as expected.", "Restored.", "It changed again since the board showed it. Look at the new change, then pin again." (exit 5), or "Could not pin:", "Could not dismiss:", "Could not restore:" followed by the scanner's error line. A result shows on the card it came from, and selecting another card clears it. A refused action is not shown as a failed scan.

A dismissed finding has its own **Dismissed** filter and header tile, and does not count toward the bar or show on the peek card. Its row shows the hollow ○ rather than its level's filled shape, and its subtitle starts with "Dismissed", so the state never depends on color alone. The all-clear line on the peek card adds how many findings are dismissed as expected.

## MCP servers view

The `MCP servers` tab lists the shared MCP servers the scanner found, read-only. Each row shows the server name, the agents that use it, whether it is shared, whether its config drifted, and how many findings link to it. A finding links to a server when it is in the same config, from the server's line up to the next server's line. Servers that share one line, as in a minified config, link only to findings on that line. A drift links only to the server it is about, and each server's drift has its own id, so two drifted servers on one minified line can be snoozed apart. The board never shows a server's command or arguments, and nothing on this view runs or edits anything. The view stays hidden when the document has no servers.

## Checks

The `Checks` tab lists each scanner check as a switch, with a hint that says what it reads and whether it contacts an outside service. Turning a switch changes the config and rescans. The switches, and the Host CVEs, Kernel and Firewall buttons in the header, are disabled while a scan runs, because until it ends they still show the old state. Checks that contact an outside service (OSV, CIRCL, Newer Docker images online) are off by default, and so are the local-only firmware, stale app and desktop alert checks. **Docker containers and images** is on by default: it is local only, runs read-only Docker commands, and stays silent when Docker is not installed or not running. **Developer tools** and **Kernel security fixes** are on by default too: they send only version numbers to public security lists, and say so in their hints. Below the switches, the **Machine scan** card lists each developer tool found, the running kernel, a pending reboot, and whether the lists answered or saved results were used, so a clean machine still shows it was scanned. The **System posture** strip has a fourth item, **Machine scan**, with the same summary in short ("4 dev tools, kernel 7.3.10"), or "Lists not reached" when nothing could be checked. The firmware check reads the updates fwupd already knows about and never refreshes its metadata.

**Deep Docker security scan** is off by default. Its hint says what it costs: Trivy downloads a list of known security holes of about 50 to 80 MB at most once a day, and reading each image keeps the disk busy for a while. Below the switches, the **Deep Docker security scan** card says, one line at a time, what the scan found: risky settings on running containers, running containers whose settings were not read, images with known security holes (one line per level), images with files that look like keys, images waiting for the next scan, past the 40 it reads, not described by Docker, or that could not be read, the deep scan not running because Docker refused it, CISA's exploited list missing, older vulnerability data, and Java archives skipped. Each line starts with its state's shape (✓ all clear, ▲ urgent, ◆ warning, ? not checked, ● for your awareness, … while a scan runs) and says it in words, so it never depends on color, in every **Colors** choice. It shows when images were last read, and a **How do I know I'm protected?** note on what the scan does and does not cover. The card is text only; its switch is the button in the list above, reached with `Tab` like the others.

When a missing tool stops a switched-on check, the board shows a prerequisite card with the install command. The command is for copying only. The board never runs it, and the card says so.

## Scrolling

Every pane that scrolls uses the same scroll bar: the findings list, the selected finding's detail, the **MCP servers** and **Checks** tabs, the notices, and the Quick Start. It is the `PaneBar` inline component in `Panel.qml`.

- While a pane has more than fits, its bar stays on, on the right (on the left in a right-to-left language). It hides once the content fits, within 1 px. The bar can be dragged.
- The pane always keeps room for the bar and a 12 px gutter beside its content, whether the bar shows or not, so text, cards, code blocks, and buttons never run under it and never rewrap when it appears. The gutter moves to the other side with the bar. The detail's rows of buttons and links wrap rather than run into the gutter, on the smallest board and with longer labels.
- The handle widens and turns the full foreground color under the pointer and in a drag, inside a bar of fixed width, so the highlight never moves the content. It follows the keys, the wheel, the touchpad, and a drag alike.
- The mouse wheel and two-finger touchpad scrolling go through Omarchy's `WheelScroll`, so one wheel notch moves the same distance every time and the touchpad moves as far as your fingers.
- The handle and its track are the popup foreground at `Model.SCROLL_HANDLE_ALPHA` and `Model.SCROLL_TRACK_ALPHA`, and the handle clears 3:1 against both on the stock themes, at rest and highlighted.

The keys scroll the pane `Model.scrollPane` names, by the step `Model.scrollTo` returns, never past either end:

- On the **Findings** tab, `j`, `k`, and the arrows move the list, so `Page Down` and `Page Up` scroll the selected finding's detail by a page and `Shift+Down` and `Shift+Up` by a line. `Page Down`, `Page Up`, `Shift+Down`, and `Shift+Up` also work from the search box. A finding you select opens at the top of its detail.
- On the **MCP servers** and **Checks** tabs, `j`, `k`, and the arrows scroll the tab by a line, `Shift` with an arrow does too, and `Page Down` and `Page Up` by a page. Each tab opens at its top. Clicking a tab takes the keys from the search box, so they work at once.
- While the Quick Start is open, the same keys scroll it instead. See below.

`tests/live-board.test.js` checks all of this in Quickshell on a 1000×460 board, the height a 1366×768 laptop leaves, and in a right-to-left layout.

## Quick Start

The **?** button in the header opens a short Quick Start over everything below the title row. The title, the time of the last scan and what changed since the one before, and the **?**, **Expand**, and **Close** buttons stay in view. It has four cards: the levels and the bar icon, moving around and resizing the board, what OmaKeel checks, and what it never does. The text is the `quickstart.*` keys in `i18n/en.json`, listed in order by `Model.QUICK_START`. When it does not fit, for example on a 1366×768 laptop screen, the pane scrolls with the board's scroll bar, described in [Scrolling](#scrolling). The pane reaches 2 px past the board it covers, because on a card at a fractional position the border of a covered button flush with its edge would otherwise show as a thin line. `OMAKEEL_GRAB=<folder> node --test --test-name-pattern="short laptop|right-to-left" tests/live-board.test.js` saves PNGs of the short board at rest, with the handle hovered, mid-drag, and right to left.

- It opens only from **?** and closes with **?**, **Back to the board**, or `Esc`. The first `Esc` closes the Quick Start, and the next one closes the board. Every open of the board starts with it closed.
- While it is open, every control it covers is disabled, so neither `Tab` nor the pointer reaches the search box, the list, or a button under it, not even as a hover. `j`, `k`, and the arrow keys scroll it by a line and `Page Up` and `Page Down` by a page, never past either end, and never move the findings list under it. `F11` still expands or restores the board.
- It never changes the board's size or saves anything. The grip stays on top and works while it is open.
- **Open full Help** passes the fixed address `Model.HELP_URL`, `https://github.com/il00k/omarchy-omakeel/wiki/Help`, to `Qt.openUrlExternally`. No shell runs, and no part of the address comes from `latest.json`.
- It draws on the popup background and the same cards and buttons as the rest of the board, so it keeps the contrast checked below.

## Display and accessibility

The **Display** card at the end of the **Checks** tab sets how the board and the bar card look. Each choice is saved as soon as you click it, with no rescan. The chosen button is filled and starts with a check mark (✓), so you can read the choice as text. The defaults keep your theme's colours and the normal text and borders.

| Row | Choices | What it does |
| --- | --- | --- |
| **Colors** | **Theme default**, **Colorblind-safe**, **High contrast** | **Theme default** keeps your theme's red, yellow and accent. **Colorblind-safe** uses an Okabe-Ito style set: blue for all clear, amber for warnings, and vermilion-magenta for urgent, with no green and no red-against-green pair. **High contrast** uses brighter versions of those colours, draws all text in pure white (dark themes) or pure black (light themes), and draws secondary text at full strength. Every palette shows the status shapes below. |
| **Text size** | **Normal**, **Large** | **Large** draws the text on the board, its buttons, and the bar card 1.25 times as large. The board window keeps its size, but its smallest size grows to 800×525 so a whole finding row still fits. |
| **Borders** | **Normal**, **Strong** | **Strong** draws solid 2 px borders around count tiles, cards, badges, OWASP chips and notices. With **Theme default** they use the text colour, since some theme colours are too faint for a border. |
| **Bar icon** | **Always show**, **Hide when clear** | The same setting as **Always show icon in bar** (`alwaysShow`). **Hide when clear**, the default, keeps the shield off the bar until something is urgent or a warning. |

### Status shapes

In every palette, Theme default included, every status has its own shape beside its colour and its word, so you can tell states apart in grayscale or without telling red from green. In Theme default a shape takes your theme's own colour where that colour clears 3:1 on the background, on its own tint and on a selected row. A fainter theme colour, such as a muted gray, gives way to the text colour for the shape, and the tint keeps the theme's colour:

| Status | Shape | Where |
| --- | --- | --- |
| Urgent | ▲ | Bar (with the count), card rows, board rows, the Urgent tile, posture, the level badge |
| Warning | ◆ | Bar (with the count), card rows, board rows, the Warning tile, posture, the level badge |
| Quiet | ● | Card and board rows, the Quiet tile, a posture check that is off |
| Snoozed | ◔ | Board rows, the Snoozed tile |
| All clear | ✓ | Bar (when **Always show** is on and nothing needs attention), the card's all-clear headline, a healthy posture item |
| Dismissed | ○ | Board rows, the Dismissed tile |
| Not checked | ? | Bar |
| Scanning | … | Bar |

A kernel flaw's card and row also name its exposure with a shape of its own, which never matches a level's shape: ■ **Active exposure**, □ **Not exposed right now (module not loaded)**, ▣ **Fix installed, reboot needed**, and ? **Exposure unknown**. They are drawn in the text colour, so the words and the shape carry the state.

The shapes replace the coloured dots rows used to have. The card's headline leads with the same shape as the bar. With **Colorblind-safe** or **High contrast**, the bar draws the shape in the palette's colour, for urgent and for warnings only, and keeps the shield and the count in its own text colour, which clears 4.5:1 where the palette's amber or magenta as text would not. Theme default keeps the bar's red label for urgent only. Status colour goes on shapes, tints and borders only. Words stay in the text colour.

### Keyboard focus

Press `Tab` or `Shift+Tab` to move through every button, link, OWASP chip, the fix command box, and the resize grip, which comes last. The focused item gets a 2 px ring just outside it, in the text colour, and a pane that scrolls moves it, ring and all, into view. `Enter` or `Space` presses it. A **Display** choice or a switch keeps the focus after you press it, so the next `Tab` goes on from there and `Esc` still closes the board. On the grip, that returns the board to its default size. A click with the pointer hides the ring until you press `Tab` again. A key press never hides it, even with the pointer resting on the button, so the board looks as it always did until you use the keyboard. Finding rows are not `Tab` stops, because `j`, `k` and the arrows already move through them. Nothing under the open Quick Start takes the focus.

### Calm indicators

Nothing on the bar or the board flashes, pulses or spins by itself. The only motion is the short fade when the board or card opens, and a scroll handle that widens under the pointer. Both follow `omarchy toggle animations`. A test fails if a looping animation is added.

### From a terminal

```bash
omakeel-scan config --set palette=colorblind     # or contrast, or theme
omakeel-scan config --set text_size=large        # or normal
omakeel-scan config --set borders=strong         # or normal
omakeel-scan config --set palette=default        # back to the default
omarchy bar set io.github.il00k.omakeel alwaysShow true --json
```

The look is saved in `~/.config/omakeel/config.json` as `palette`, `text_size` and `borders`, only while it is not the default. A choice on the board is saved in a run of its own, so it never waits behind a scan, and a choice still being saved when you close the board is saved anyway. The same holds for the latest **Bar icon** choice. A value that is misspelled, of the wrong type, or too long counts as the default. The scanner copies these keys into `latest.json`, the same way it copies the board size, so the board and the bar change at once.

## Theme contrast

The board's text meets WCAG 2.x 4.5:1 contrast on the stock Omarchy palettes the tests cover (two dark, two light). `tests/theme-contrast.test.js` checks every primary and secondary text pair the board draws: the card, tiles, badges, buttons, chips, and snippets. It uses palette fixtures from `tests/contrast.js`, copied from the stock `colors.toml` files. When `/usr/share/omarchy/themes` is installed, the test also checks that the fixtures still match it. Secondary text uses foreground at 0.9 alpha. The muted token is not used for readable text.

`tests/accessibility.test.js` checks the two accessible palettes on those fixtures and on every installed theme. Each status colour clears 3:1 against the background, every text pair clears 4.5:1, and strong borders clear 3:1. Under protanopia, deuteranopia and tritanopia simulation, blue, amber and vermilion-magenta stay at least 20 ΔE apart, so no pair depends on red against green. It also checks that no status colour is green, that each state has its own shape and its own bar label in every palette, and that a bad setting falls back to the default.

## Preview

`tools/render-preview.py` renders `preview.png` (1600x900) from `tools/fixtures/preview-document.json`. It runs the real `Model.js` through Node, then lays the result out as SVG and rasterizes it with `rsvg-convert` (ImageMagick is the fallback). The fixture is example data only. The script uses the standard library; PIL is not needed.

```
python3 tools/render-preview.py
```

## Board size

The board draws its own fullscreen overlay and sizes its own card, so it can change size while it is open.

- **Expand** in the header, or `F11`, sets the card to the screen size less a margin, normally at least 24 px on each side. It never makes the card smaller than the default size, so on a screen with little room around that size the margin is smaller. The grip can drag the card closer to the screen edges than **Expand** does, so **Expand** can make such a card smaller. The button then reads **Restore**, which returns to the size you had before.
- The grip in the bottom-right corner (bottom-left in a right-to-left language) drags the card to any size, from 640×420 (800×525 with **Large** text) up to the screen less the outer gaps. Because the card stays centered, it grows twice as fast as the pointer moves, so the corner follows the pointer. Dragging while expanded leaves expanded mode at the dragged size.
- A card under 640 px high hides the change since the last scan, the five count tiles, and the **System posture** strip. The filter tabs still show the counts.
- Notices, such as a failed scan or a snooze that ended, never take the last row of the findings list. When there are more than fit, they scroll in the space that is left. A failed scan is the first notice, and the notices scroll back to it when it happens.
- The board remembers the size you drag it to, after you close it and after the shell restarts. It saves the size once, when the drag ends, and opens at it next time, fitted to the screen it opens on. Closing the board in the middle of a drag or a save still saves the size. Dragging the grip away and back to where it started changes nothing, so a saved size larger than this screen is kept. Dragging along one side saves only that side, so a size you set for the other one from a terminal stays. The open board shows that size the next time you open it. Dragging from the expanded board saves both sides.
- The board also remembers whether it was expanded. **Restore**, dragging the grip, and double-clicking the grip each clear that. **Expand** and **Restore** keep the dragged size.
- Double-click the grip to return to the default compact size. This also clears the saved size and leaves the expanded board.
- The size is `board_width` and `board_height` in `~/.config/omakeel/config.json`, and `board_expanded` is `true` there while the board is expanded. The board saves them with `omakeel-scan config --set board_width=<pixels> --set board_height=<pixels>`, `--set board_expanded=on` or `off`, with only what changed. The command also copies it into `latest.json`, where the board reads it. That copy needs a scan the board can read. Before the first scan only `config.json` is written, and that scan brings the size to the board. When the size alone would push `latest.json` over the 4 MiB the board can read, every writer leaves it out of `latest.json` and the board opens at the default size. It stays in `config.json`. A save starts no scan and does not wait for one that is running.
- A save never replaces a `config.json` that the scanner cannot parse, because that would reset your switches. The board keeps the size until you close it, and the shell log says why it was not saved. The scanner does parse a file that holds `NaN`, `Infinity`, or a number too large for Python, such as `1e999`. The save then goes ahead and writes that value as `null`, or drops it if it is a board side.
- A saved side that is missing, or is not a whole number from 1 to 16384, counts as the default, and so does a `board_expanded` that is not `true`. To clear all three from a terminal, run `omakeel-scan config --set board_width=default --set board_height=default --set board_expanded=off`.
