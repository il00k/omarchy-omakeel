# OmaKeel

A quiet security posture monitor for the Omarchy bar. It stays hidden while your machine is clean, and when something needs attention it says what, why it matters here, and how to fix it.

OmaKeel ranks findings by their real blast radius on this machine: whether an exploited CVE is loaded by a running program, whether a service is reachable past the firewall, and whether a kernel fix is waiting for a reboot.

## What it watches

| Level | Bar | Examples |
| --- | --- | --- |
| **Urgent** (red) | shown | A CVE on CISA's exploited list, a vulnerable package in use by a running program, a kernel waiting for reboot, a Docker or local service on every interface that the firewall does not block |
| **Warning** (amber) | shown | A high-severity CVE with a pacman fix ready, the firewall (ufw) off or missing, a new port that the firewall blocks |
| **Quiet** | board only | Unfixed or low/medium CVEs, known ports the firewall blocks, tool hints such as arch-audit not installed |

The full rules, with the reasons for each decision, are in [docs/scoring.md](docs/scoring.md).

## Features

- **Hidden until it matters.** The bar icon appears only for urgent or warning findings. Its count is the number of those.
- **Never a false all-clear.** When a check could not run (arch-audit is missing or failed, or CISA's exploited list is not available), the bar shows a neutral **?** and the card names what was not checked. Switch the category off to opt out. Turn on [Always show icon in bar](#settings) to keep it visible on a clean machine.
- **Compact bar peek.** A click opens a short card with one headline (the alert count, what could not be checked, or the all-clear), the last scan, up to three urgent or warning titles, and **Open board**. Quiet findings stay off this card. The count tiles and tab counts live on the board.
- **Review board.** **Open board** (or `omarchy-shell shell summon io.github.il00k.omakeel '{}'`) opens a two-column board with count tiles, a **System posture** strip (kernel, reboot, firewall), live counts on every filter tab, search, snoozes, and detail cards.
- **Detail cards.** Each finding's detail pane is split into **Overview**, **Proof & location**, **CVEs**, and **Recommended fix**.
- **Plain-English reasons.** Each finding has a title, a sentence on why it matters, and where it is reachable from. List rows name what the finding is about, such as the installed version, the CVE count, or the port.
- **Proof and location.** A finding lists the local files or folders it came from, with a short proof snippet. **Copy proof** copies the snippet. **Open folder** opens an existing folder, and **Open file** opens only a regular, non-executable text or config file, judged after resolving symlinks. The scanner checks the path on disk again when you click, so an edited `latest.json` cannot open a program. Programs, `.so` libraries, `.desktop` launchers, and anything under `/proc`, `/sys`, or `/dev` are never handed to `xdg-open`. **Copy path** is always there when a path is listed. Paths under `/proc`, `/sys`, and `/dev` are never listed or copied. The running kernel version appears in the proof text instead. A package that none of your processes load says how many processes, such as root daemons, are not visible without root, instead of implying nothing uses it.
- **CVE trackers.** Each CVE id is a link to the [Arch Security Tracker](https://security.archlinux.org/), with a short description of its advisory type beside it. The **NVD** link is next to it. Ids on CISA's exploited list are marked **CISA KEV**.
- **Verified fixes.** OmaKeel asks your configured mirror whether each package's fix is there right now, with stock `checkupdates` from `pacman-contrib` (no `sudo`, never touches pacman's own database). It says whether the fix is available now, fixed upstream but not on your mirror yet, or could not be verified (for example offline). It also explains when there is no fix or the package comes from the AUR. The recommended command is always a full upgrade, `omarchy update` (or `sudo pacman -Syu`), never a partial `pacman -S <pkg>`. Kernel, reboot, firewall, and port findings each get a plain description and a labeled **Recommended fix**.
- **One copyable fix.** Click a fix command to copy it with `wl-copy`. OmaKeel never runs it.
- **Snoozes.** Acknowledge a finding for 7 or 30 days from the board. Snoozes end early if the finding changes, for example when a fix appears.
- **Drift.** Each scan shows how many findings are new and how many resolved since the last one.
- **Zero polling.** The widget and the board read one file and watch it for changes. The scanner runs on Rescan, on an optional daily timer, or after pacman transactions with an optional hook.
- **Read-only.** The scanner never runs `sudo`, never writes to `/etc`, and never changes the firewall.
- **Graceful gaps.** A missing tool, an offline KEV feed, or a failed command costs one quiet hint. The other checks still run.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| **Always show icon in bar** (`alwaysShow`) | Off | Keeps the icon on the bar while nothing is urgent or a warning. It shows the shield with no count and no alert color. A click still opens the card. |

With the default (off), OmaKeel stays hidden while the machine is clean. To look at the icon on a clean machine, turn the setting on, then off again when you are done:

```bash
omarchy bar set io.github.il00k.omakeel alwaysShow true --json    # show the icon while clean
omarchy bar set io.github.il00k.omakeel alwaysShow false --json   # hide it again while clean
```

Keep `--json`, so the value is saved as a boolean. The change applies to the running bar. You can also add the key by hand to the OmaKeel entry in the `right` section of `~/.config/omarchy/shell.json`:

```json
{ "id": "io.github.il00k.omakeel", "alwaysShow": true }
```

If the bar does not update after an edit, run `omarchy-shell shell reloadPlugins`.

## Open the board

From the bar card, press **Open board**. From a terminal or a keybinding:

```bash
omarchy-shell shell summon io.github.il00k.omakeel '{}'
omarchy-shell shell toggle io.github.il00k.omakeel '{}'
omarchy-shell shell hide io.github.il00k.omakeel
```

Because the plugin declares both `bar-widget` and `panel`, those shell commands open the review board, not the bar card. Click the bar icon for the compact peek. On the board, `j`/`k` and the arrow keys move through findings, Escape or a click on the dimmed backdrop closes it.

## Install

```bash
omarchy plugin add https://github.com/il00k/omarchy-omakeel --enable
```

For the optional package checker and the scheduled scan, see [docs/installation.md](docs/installation.md).

## Documentation

- [Installation](docs/installation.md): requirements, optional daily timer, optional pacman hook, updating and removing
- [Scoring rules](docs/scoring.md): what each level means and why
- [Snoozes](docs/snoozes.md): acknowledging, un-snoozing, and when a snooze wakes early
- [Architecture](docs/architecture.md): scanner layers, bar widget, review board, data files, and design choices
- [Troubleshooting](docs/troubleshooting.md): what the card and board messages mean and how to fix them

## Command line

The scanner is `bin/omakeel-scan`, plain Python 3. Run it from the plugin folder (shown below as `omakeel-scan`):

```bash
omakeel-scan scan                              # scan now and write latest.json
omakeel-scan status [--json]                   # show the last scan
omakeel-scan snooze <finding-id> --days 7|30   # hide one finding
omakeel-scan unsnooze <finding-id>             # show it again
omakeel-scan config --set kernel=off           # switch a category on or off
omakeel-scan open-check -- <path>              # print the safe folder or text file to open
```

Switches: `host_cves`, `kernel`, `exposure`.

## Development

```bash
python3 -m unittest discover -s tests -t tests   # scanner
node --test tests/*.test.js                      # widget and board logic (CI)
node --test tests/                               # same suite, directory form
omarchy plugin validate .                        # manifest and entry points
```

GitHub Actions runs the scanner and widget tests on every pull request and on pushes to `main` (`ci.yml`), along with actionlint, zizmor, CodeQL, dependency review, and Semgrep. Mend Renovate keeps GitHub Actions pinned and updated through `renovate.json`.

The scanner keeps parsing, scoring, snoozing, and I/O in separate modules, so the logic is tested without root, a firewall, or network access. See [docs/architecture.md](docs/architecture.md).

## License

MIT, see [LICENSE](LICENSE).
