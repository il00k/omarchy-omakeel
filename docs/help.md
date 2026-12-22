# Help

This page lists every view, control, key, and command in OmaKeel 1.4.2. If you have just installed it, start with the [Quick Start](quickstart.md).

## Open and close the board

Press **Open board** on the peek card, or run:

```bash
omarchy-shell shell summon io.github.il00k.omakeel '{}'
omarchy-shell shell toggle io.github.il00k.omakeel '{}'
omarchy-shell shell hide io.github.il00k.omakeel
```

To close the board, press **Close**, press `Esc`, or click the dimmed backdrop. The board always opens on the **Findings** tab, with the **All** filter, an empty search box, and the Quick Start closed.

## Views

The board has three tabs: **Findings**, **MCP servers**, and **Checks**. Snoozed findings are not a tab of their own. They are a filter on the **Findings** tab.

### Findings

The list is on the left, and the selected finding is on the right. Host, AI agent, and opt-in findings share the one list. The colored dot on a row shows its level: urgent, warning, or quiet. [Scoring rules](scoring.md) explains the levels.

### MCP servers

This tab appears only when the last scan found MCP servers. It lists each server once, with the agents that use it and the number of linked findings. It shows at most 60 servers, in name order, and at most 8 agents for each server. It does not say when it leaves some out. A **Shared** badge means more than one agent uses the server. A **Drift** badge means its settings changed since you accepted them. The tab is read-only and never shows a server's command or arguments. See [AI agent and MCP audit](agent-audit.md).

### Checks

Each check has an **On** or **Off** switch and a hint that says what it reads or sends. A click changes the setting and rescans.

| Switch on the board | Key for `omakeel-scan config` | Default |
| --- | --- | --- |
| **Host CVEs** | `host_cves` | On |
| **Kernel and reboot** | `kernel` | On |
| **Firewall and ports** | `exposure` | On |
| **AI agents and MCP servers** | `agents` | On |
| **Malicious and vulnerable packages (OSV)** | `osv` | Off |
| **CVE scores and summaries (CIRCL)** | `circl` | Off |
| **Desktop alert for exploited packages** | `kev_notify` | Off |
| **Firmware updates (fwupd)** | `firmware` | Off |
| **Stale apps** | `stale_apps` | Off |

When a switched-on check needs a tool that is not installed, the tab also shows **Install a tool to enable a check**. **Copy command** copies the install command. OmaKeel never runs it. See [Opt-in intelligence](intel.md) for what each opt-in check sends.

### Snoozed

Press the **Snoozed** filter on the **Findings** tab to list the findings you acknowledged. They do not count toward the bar. The **All** filter lists them too. See [Snoozes](snoozes.md).

## Quick Start on the board

Press **?** in the board header for a short tour inside the board: what Urgent, Warning, and Quiet mean, how to move around and resize the board, what OmaKeel checks, and what it never does. It covers everything below the title row, so only the title, the time of the last scan and what changed since the one before, and the **?**, **Expand**, and **Close** buttons stay in view. Everything it covers is switched off while it is open, so neither the pointer nor `Tab` reaches the search box, the list, or a button under it. When it does not fit, as on a laptop screen, a scroll bar shows on its right (on its left in a right-to-left language), with a gap that keeps it off the text. The handle widens and brightens under the pointer and while you drag it, and it follows every way of scrolling. Drag the scroll bar, or scroll with the mouse wheel, two fingers on the touchpad, `j`, `k`, the arrow keys, `Page Up`, or `Page Down`. Your tab, filter, search, selection, and board size stay as they were.

**Open full Help** opens this page on the [GitHub Wiki](https://github.com/il00k/omarchy-omakeel/wiki/Help) in your browser. The address is fixed in the plugin. To close the Quick Start, press **?** again, press **Back to the board**, or press `Esc`.

## Header controls

| Control | What it does |
| --- | --- |
| **?** | Opens or closes the [Quick Start](#quick-start-on-the-board) |
| **Expand** / **Restore** | Fills the screen with a margin, or goes back to the default size |
| **Close** | Closes the board |
| **Urgent**, **Warning**, **Quiet**, and **Snoozed** tiles | Show the counts. They are not buttons |
| **System posture** | Shows the running kernel, whether a reboot is needed, and the firewall state |
| **Rescan** | Runs every check that is switched on. It reads "Scanning this machine" while the board is busy |
| **Host CVEs**, **Kernel and reboot**, **Firewall and ports** | Switch that check on or off, then rescan. They are the same switches as on the **Checks** tab, not filters |

The header also shows the time of the last scan, and how many findings are new or resolved since the one before. **Rescan** and the switches are disabled while the board runs a scan or a change of its own, such as a switch or a snooze. A scan started elsewhere, such as from the peek card, a terminal, or the daily timer, does not disable them. If you press **Rescan** during such a scan, the board waits for it to end and then runs its own.

### Filters and search

On the **Findings** tab, the filters are **All**, **Urgent**, **Warning**, **Quiet**, and **Snoozed**, each with its count. The search box narrows the current filter. It matches package names, versions, severities, CVE ids, ports, processes, containers, agents, OWASP tags, MCP servers, hosts, and finding ids.

## Actions on a finding

A button appears only when it applies to the selected finding. The copy buttons need `wl-copy` from `wl-clipboard`.

| Button | Card | What it does |
| --- | --- | --- |
| **Copy proof** | **Proof & location** | Copies the proof snippet |
| **Open folder** / **Open file** | **Proof & location** | Opens the folder, or a text or config file that is not executable. OmaKeel checks the path again when you click |
| **Copy path** | **Proof & location** | Copies the local path |
| **Copy fix** | **Recommended fix** | Copies the fix command. A click on the command itself does the same. OmaKeel never runs it |
| **Copy fix prompt** | **Recommended fix** | Copies a Markdown prompt for the agent you pick under **Prompt for**: T3 Code, Claude Code, Codex, Gemini, or Grok. The proof snippet is left out |
| **Send to agent** | **Recommended fix** | Asks you to confirm, then opens your default agent with the finding |
| **Acknowledge 7d** / **Acknowledge 30d** | Below the cards | Snoozes the finding for 7 or 30 days. It can wake early if the finding changes |
| **Un-snooze** | Below the cards | Replaces the two **Acknowledge** buttons on a snoozed finding, and ends the snooze |

In the **CVEs** card, a CVE id and **Arch Security Tracker** both open the Arch page for that CVE. **NVD** opens its NVD page. An underlined OWASP tag opens its reference page.

### Send to agent

1. Press **Send to agent**. The board reads your default agent from Omarchy and shows which agent it will launch. Nothing has launched yet.
2. Press **Launch**, followed by the agent's name, to open the agent in a terminal. Press **Cancel** to send nothing.
3. Review what the agent proposes, apply the fix, then press **Rescan**. Sending a finding does not mark it fixed.

The prompt asks the agent to explain the risk and to ask before it changes a file or runs a command. That is a request, not a guard. The agent runs with its own configured tool permissions, apart from a read-only or plan mode that OmaKeel turns on where the agent supports one. [The board](board.md#send-to-agent) lists the flag for each agent.

If you select another finding or close the board before you confirm, the confirmation is dropped.

## Keyboard and mouse

### Keyboard

| Key | Where | What it does |
| --- | --- | --- |
| `j` or `Down` | **Findings** tab | Selects the next finding. After the last one it goes to the first |
| `k` or `Up` | **Findings** tab | Selects the previous finding. Before the first one it goes to the last |
| `Down` and `Up` | Search box | Still move through the findings |
| `j` and `k` | Search box | Type the letters. Click a finding to leave the search box |
| `Page Down`, `Page Up` | **Findings** tab, also in the search box | Scroll the selected finding's detail by a page, down to its fix and buttons |
| `Shift+Down`, `Shift+Up` | **Findings** tab, also in the search box | Scroll the selected finding's detail by a line |
| `j`, `k`, `Down`, `Up` | **MCP servers** and **Checks** tabs | Scroll the tab by a line |
| `Page Down`, `Page Up` | **MCP servers** and **Checks** tabs | Scroll the tab by a page |
| `F11` | Anywhere on the board | Same as **Expand** or **Restore** |
| `j`, `k`, `Down`, `Up` | Quick Start open | Scroll the Quick Start by a line |
| `Page Down`, `Page Up` | Quick Start open | Scroll the Quick Start by a page |
| `Esc` | Quick Start open | Closes the Quick Start and leaves the board open |
| `Esc` | Anywhere else on the board, also in the search box | Closes the board |

On the **MCP servers** and **Checks** tabs, and while the Quick Start is open, `j`, `k`, and the arrow keys do not move the findings list. They scroll the tab or the Quick Start instead, and while the Quick Start is open `Tab` does not reach the search box under it.

### Mouse

| Action | What it does |
| --- | --- |
| Click the bar shield | Opens or closes the peek card |
| Click outside the peek card | Closes it |
| Click a finding | Selects it, and moves the keyboard from the search box to the list |
| Click the dimmed backdrop | Closes the board |
| Drag the grip in the bottom-right corner | Resizes the board. See [Board size](#board-size) |
| Double-click the grip | Returns the board to the default size and clears the saved size |
| Wheel or two-finger scroll over a pane | Scrolls the findings list, the finding's detail, a tab, or the Quick Start |
| Drag a scroll bar | Scrolls its pane. A bar shows on every pane with more than fits |

### Board size

The board opens at up to 980×680. Use **Expand** or `F11` to make it larger, or drag the grip in the bottom-right corner (bottom-left in a right-to-left language). The board remembers the size you drag it to and whether it was expanded, also after the shell restarts. Double-click the grip to return to the default size. You can also set the size from a terminal, as shown below. See [board.md](board.md#board-size) for the details.

## Command line

The scanner is `bin/omakeel-scan` in the plugin folder. Go to that folder first:

```bash
cd ~/.config/omarchy/plugins/io.github.il00k.omakeel
python3 bin/omakeel-scan status
```

The other commands run the same way:

```bash
python3 bin/omakeel-scan scan                              # scan now and write latest.json
python3 bin/omakeel-scan scan --json                       # scan, and print the result as JSON
python3 bin/omakeel-scan scan --if-missing                 # scan only when there is no scan yet
python3 bin/omakeel-scan status                            # show the last scan and the finding ids
python3 bin/omakeel-scan status --json                     # print the last scan as JSON
python3 bin/omakeel-scan snooze exposure:tcp:9000 --days 7 # hide one finding for 7 or 30 days
python3 bin/omakeel-scan unsnooze exposure:tcp:9000        # show it again
python3 bin/omakeel-scan config                            # show the check switches
python3 bin/omakeel-scan config --set kernel=off           # switch a check on or off
python3 bin/omakeel-scan config --set board_width=1200 --set board_height=800  # save a board size in pixels
python3 bin/omakeel-scan config --set board_width=default  # go back to the default width
python3 bin/omakeel-scan config --set board_expanded=on    # open the board expanded
python3 bin/omakeel-scan agents-pin                        # accept the current MCP servers, skills and risky settings
python3 bin/omakeel-scan read-latest                       # print latest.json, for the bar and the board
python3 bin/omakeel-scan open-check -- /etc/pacman.conf    # print the folder or text file that is safe to open
python3 bin/omakeel-scan --help                            # list the commands
```

- `exposure:tcp:9000` is an example. Take a real finding id from `status`.
- `--days` accepts only `7` or `30`.
- `unsnooze` does not check that the finding id exists. An unknown id also exits with `0`.
- `config --set` and `agents-pin` do not rescan. Run `scan` afterwards to update the bar and the board.
- `open-check` only prints the answer. It opens nothing.
- Add `--help` after a command to see its options, for example `python3 bin/omakeel-scan snooze --help`.

| Exit code | Meaning |
| --- | --- |
| `0` | The command worked. A scan that finds problems also exits with `0` |
| `2` | `snooze` got a finding id that is not in the last scan, `config --set` got an unknown switch or an invalid value, or a command or option is not valid |
| `3` | There is no scan yet |
| `4` | `read-latest` refused the file, or `open-check` found nothing safe to open |

## Files

| Path | What it holds |
| --- | --- |
| `~/.local/state/omakeel/latest.json` | The last scan |
| `~/.local/state/omakeel/snoozes.json` | Your snoozes |
| `~/.config/omakeel/config.json` | The check switches |

If you set `XDG_STATE_HOME` or `XDG_CONFIG_HOME`, OmaKeel uses those folders instead.

## More help

- [Troubleshooting](troubleshooting.md): what the card and board messages mean and how to fix them
- [Installation](installation.md): requirements, the daily timer, the pacman hook, updating, and removing
- [Scoring rules](scoring.md): what each level means and why
- [AI agent and MCP audit](agent-audit.md): what is read, and the pinned baseline
- [Opt-in intelligence](intel.md): the five checks that are off by default
- [The board](board.md): how the board works in detail
- [Snoozes](snoozes.md): when a snooze wakes early
- [Architecture](architecture.md): the scanner, the bar widget, the board, and the data files
- [GitHub Wiki](https://github.com/il00k/omarchy-omakeel/wiki): the same topics as wiki pages
- [Issues](https://github.com/il00k/omarchy-omakeel/issues): report a problem
