# OmaKeel

A quiet security posture monitor for the Omarchy bar. It stays hidden while your machine is clean, and when something needs attention it says what, why it matters here, and how to fix it.

OmaKeel ranks findings by their real blast radius on this machine: whether an exploited CVE is loaded by a running program, whether a service is reachable past the firewall, whether a kernel fix is waiting for a reboot, and whether the developer tools and the kernel you run have known serious flaws.

![OmaKeel preview](preview.png)

It also audits the AI agent setup in your home folder (Claude Code, Codex, Gemini, Cursor, Grok, T3, the shared `.agents` skills, OpenCode, and `.mcp.json`). That check is offline and static. It never runs an agent or an MCP server.

## What it watches

| Level | Bar | Examples |
| --- | --- | --- |
| **Urgent** ▲ | shown | A CVE on CISA's exploited list, a vulnerable package in use by a running program, a kernel waiting for reboot, a Docker or local service on every interface that the firewall does not block, an AI agent base URL that sends requests to an unknown host, your default Node.js (or Go, or pnpm) with a fixed Critical or High flaw, a kernel flaw in a part of Linux that is loaded right now, and with the opt-in deep Docker scan (in review, coming in v1.5.0) a CVE on that list in a running container's image |
| **Warning** ◆ | shown | A high-severity CVE with a pacman fix ready, the firewall (ufw) off or missing, a new port that the firewall blocks, a plaintext key or risky flag in an agent setting, a hidden or injected instruction in an agent file, a running Docker container on an image built over a year ago, an old developer tool version that is installed but not your default, a Critical kernel flaw OmaKeel cannot place, and with the opt-in deep Docker scan a privileged container, Docker's socket shared into a container, a key-shaped file in an image, a fixable High or Critical CVE in a running container's image, or a CVE on CISA's exploited list in an image no container runs |
| **Quiet** ● | board only | Unfixed or low/medium CVEs, known ports the firewall blocks, tool hints such as arch-audit not installed, symlinks that leave your home folder, a Docker container on an image over six months old or older than one already downloaded, unused Docker images filling the disk, a kernel flaw in a part of Linux that is not loaded right now, a note that the security lists could not be reached |

Each level has its own shape on the bar, the card and the board, so it never depends on telling red from green. For colours made for colorblind eyes, choose **Checks** > **Display** > **Colors** > **Colorblind-safe** on the board; see [Accessibility](#accessibility). The full rules, with the reasons for each decision, are in [docs/scoring.md](docs/scoring.md).

## Features

- **Hidden until it matters.** The bar icon appears only for urgent or warning findings. Its count is the number of those, after the shape of the worst one: `▲ 3` when something is urgent, `◆ 2` for warnings only.
- **Never a false all-clear.** When a check could not run (arch-audit is missing or failed, CISA's exploited list is not available, or, with the opt-in deep Docker scan, an image or running container was not read), the bar shows a neutral **?** and the card names what was not checked. Switch the category off to opt out. Turn on [Always show icon in bar](#settings) to keep it visible on a clean machine.
- **Compact bar peek.** A click opens a short card with one headline, led by its state's shape (the alert count, what could not be checked, or the ✓ all-clear), the last scan, up to three urgent or warning titles, an **Always show icon in bar** button that reads **On** or **Off**, **Rescan**, and **Open board**. Quiet findings stay off this card. The count tiles and tab counts live on the board.
- **Review board.** **Open board** (or `omarchy-shell shell summon io.github.il00k.omakeel '{}'`) opens a two-column board with count tiles, a **System posture** strip (kernel, reboot, firewall, machine scan), live counts on every filter tab, search, snoozes, detail cards, and one-click **Pin this change** for a reviewed AI agent drift and **Dismiss as expected** for an expected warning or quiet finding.
- **Quick Start on the board.** Press **?** in the board header for a short tour: what each level means, how to move around and resize the board, what OmaKeel checks, and what it never does. **Open full Help** opens the [Help page](https://github.com/il00k/omarchy-omakeel/wiki/Help) in your browser. `Esc` closes the tour first, then the board.
- **Detail cards.** Each finding's detail pane is split into **Overview**, **Proof & location**, **CVEs**, and **Recommended fix**. AI agent and MCP findings also get an **OWASP tags and references** card, with chips such as `MCP01` that link to the matching OWASP page.
- **Plain-English reasons.** Each finding has a title, a sentence on why it matters, and where it is reachable from. List rows name what the finding is about, such as the installed version, the CVE count, or the port.
- **Proof and location.** A finding lists the local files or folders it came from, with a short proof snippet. **Copy proof** copies the snippet. **Open folder** opens an existing folder, and **Open file** opens only a regular, non-executable text or config file, judged after resolving symlinks. The scanner checks the path on disk again when you click, so an edited `latest.json` cannot open a program. Programs, `.so` libraries, `.desktop` launchers, and anything under `/proc`, `/sys`, or `/dev` are never handed to `xdg-open`. **Copy path** is always there when a path is listed. Paths under `/proc`, `/sys`, and `/dev` are never listed or copied. The running kernel version appears in the proof text instead. A package that none of your processes load says how many processes, such as root daemons, are not visible without root, instead of implying nothing uses it.
- **CVE trackers.** Each CVE id is a link to the [Arch Security Tracker](https://security.archlinux.org/), with a short description of its advisory type beside it. The **NVD** link is next to it. A CVE inside a Docker image (deep Docker scan) links to NVD only. Ids on CISA's exploited list are marked **CISA KEV**.
- **Verified fixes.** OmaKeel asks your configured mirror whether each package's fix is there right now, with stock `checkupdates` from `pacman-contrib` (no `sudo`, never touches pacman's own database). It says whether the fix is available now, fixed upstream but not on your mirror yet, or could not be verified (for example offline). It also explains when there is no fix or the package comes from the AUR. The recommended command is always a full upgrade, `omarchy update` (or `sudo pacman -Syu`), never a partial `pacman -S <pkg>`. Kernel, reboot, firewall, and port findings each get a plain description and a labeled **Recommended fix**.
- **One copyable fix.** Click a fix command to copy it with `wl-copy`. OmaKeel never runs it.
- **Snoozes and dismissals.** Acknowledge a finding for 7 or 30 days from the board, or press **Dismiss as expected** to hide an expected warning or quiet finding until it changes. Both end early if the finding changes, for example when a fix appears or a new program uses a port, and a dismissal also ends if the finding becomes urgent. A key or password in a file, a drift, a check that cannot run, and an urgent finding are never dismissed for good. **Restore finding** on the **Dismissed** tab brings a finding back.
- **Drift.** Each scan shows how many findings are new and how many resolved since the last one.
- **Zero polling.** The widget and the board read one file and watch it for changes. The scanner runs on Rescan, on an optional daily timer, or after pacman transactions with an optional hook.
- **AI agent and MCP audit.** Checks credential file permissions, plaintext keys in agent and MCP settings, bypass flags such as `bypassPermissions` and `--yolo`, redirected API base URLs, hidden Unicode and instruction-override text in `AGENTS.md`, `CLAUDE.md` and `SKILL.md`, and symlinks that leave your home folder. Each finding carries OWASP MCP Top 10 or Agentic Skills Top 10 tags. Secret values are never shown, stored or copied. A pinned baseline flags an MCP server or skill that changes after you accepted it, and a config that gains a bypass permission, an unpinned `npx -y` package, or a new remote server. **Pin this change** on the board accepts one reviewed change and rescans, with no terminal. See [docs/agent-audit.md](docs/agent-audit.md).
- **Docker containers and images.** On by default, and silent when Docker is not installed or not running. With read-only Docker commands only, OmaKeel tells you when a running container uses an old copy of its software, when a newer copy is already downloaded but the container still runs the old one, and when unused images with no name take 1 GB or more of disk. It never downloads, starts, stops, removes or changes anything, and never reads a container's environment, command line or files. The fix is a command to copy, such as `docker compose -p <project> pull && docker compose -p <project> up -d` (with your project's own name filled in) or `docker image prune`, with a plain note on what it does. See [docs/scoring.md](docs/scoring.md#docker-containers-and-images-docker-).
- **Developer tools and kernel security fixes.** Two checks, on by default, scan the machine itself. **Developer tools** finds Node.js, pnpm, Go, Python, Bun, Deno and Ruby installed outside pacman (by mise, nvm, asdf, pyenv or by hand). It checks the exact version of Node.js, pnpm and Go against public security lists (the Node.js security list and OSV); Python, Bun, Deno and Ruby are listed on the **Machine scan** card but not checked yet. For example "Node.js 26.13.1 has a known security flaw", with where it is installed, the fixed release, and a command to copy such as `mise use -g node@26.15.1`. **Kernel security fixes** asks a public security list (OSV) which known flaws affect the exact kernel you run, before the Arch tracker lists them, and labels each one **■ Active exposure**, **□ Not exposed right now (module not loaded)**, **▣ Fix installed, reboot needed** or **? Exposure unknown**. Only version numbers are sent, answers are saved for 24 hours (the first scan of a day can take up to about a minute longer while the kernel lookup answers), and offline costs one quiet note. Tools pacman installed stay with the Arch check. The **Machine scan** card on the **Checks** tab shows what was checked, even when the machine is clean. See [docs/scoring.md](docs/scoring.md#developer-tools-runtime-cve) and [docs/intel.md](docs/intel.md#the-machine-scan-runtimes-and-kernel_cves).
- **Deep Docker security scan (opt-in, in review, coming in v1.5.0).** Off by default. One switch on the **Checks** tab also reads your Docker images with [Trivy](https://trivy.dev) for known security holes (High and Critical CVEs), files that look like passwords or keys (only the file's path and kind are kept, never the key), and risky build settings such as running as root, and checks running containers for privileged mode, host networking and a shared `docker.sock`. It never downloads an image, never scans licenses, and never uses `sudo`. Trivy downloads its list of about 50 to 80 MB at most once a day, each image is read at most once a day, one at a time, within 6 minutes a scan, and at most 40 images (running containers' images first; the rest are a "not checked" notice). Without Trivy, one quiet note shows how to install it, and the container settings check still runs. See [docs/intel.md](docs/intel.md#docker_deep-deep-docker-security-scan).
- **Shared MCP view.** The board's **MCP servers** tab lists each server once, with every agent that sets it up, and marks servers that are shared, drifted, or linked to a finding.
- **Opt-in intelligence.** Seven checks are off until you turn them on, the deep Docker security scan above among them (in review, coming in v1.5.0). The other six: OSV.dev malware and advisory lookup for AI coding tools and pinned MCP packages, CIRCL CVE details, desktop alerts for newly exploited packages, firmware updates from `fwupdmgr`, stale user apps, and newer copies of your Docker images on Docker Hub (it never downloads one). Each one says what it sends. See [docs/intel.md](docs/intel.md).
- **Prerequisite chooser.** When an enabled check needs an optional tool that is not installed, the **Checks** tab shows the package and its command. OmaKeel never runs it.
- **Send to agent.** A finding can be handed to your default agent with a prompt that asks it to explain the risk and propose the fix, and to ask before changing any file. It runs only on your click, and only after you confirm a note that says the agent opens with its own configured tool permissions. Where the agent has a read-only or plan-mode flag, OmaKeel passes it. **Copy fix prompt** does the same without launching anything. See [docs/board.md](docs/board.md).
- **Read-only.** The scanner never runs `sudo`, never writes to `/etc`, never changes the firewall, runs only Docker commands that read, and runs developer tools only for their version, from `/` with a cleaned environment, never a shim or a project script.
- **Graceful gaps.** A missing tool, an offline KEV feed, or a failed command costs one quiet hint. The other checks still run.
- **One hardened HTTPS client.** The KEV feed and the opt-in checks reach only fixed hosts, over HTTPS on port 443, with every redirect checked, one 15 second budget per request, and a size cap. See [docs/architecture.md](docs/architecture.md).

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| **Always show icon in bar** (`alwaysShow`) | Off | Keeps the icon on the bar while nothing is urgent or a warning. It shows the shield and a check mark (✓), with no count and no alert color. A click still opens the card. Turn it on or off from the bar card, or from **Checks** > **Display** > **Bar icon** on the board. |
| **Colors** (`palette`) | Theme default | **Colorblind-safe** or **High contrast** recolour every status with blue, amber and vermilion-magenta, never red against green. Every status has its own shape in every palette. |
| **Text size** (`text_size`) | Normal | **Large** draws the board's and the card's text 1.25 times as large. The board's smallest size grows to 800×525 so a finding row still fits. |
| **Borders** (`borders`) | Normal | **Strong** draws solid 2 px borders around tiles, cards, badges and notices. |

The scanner's category switches are in `~/.config/omakeel/config.json`, and `omakeel-scan config` lists them. The size you drag the board to is saved in the same file, as `board_width` and `board_height`, and `board_expanded` while it is expanded. `host_cves`, `kernel`, `exposure`, `agents`, `docker`, `runtimes` and `kernel_cves` are on by default. `osv`, `circl`, `kev_notify`, `firmware`, `stale_apps`, `docker_updates` and `docker_deep` are off by default. See [docs/intel.md](docs/intel.md) for what each opt-in sends.

With the default (off), OmaKeel stays hidden while the machine is clean. To keep the icon on the bar, use the **Always show icon in bar** row on the bar card, just above **Rescan**, whose button reads **On** or **Off**, or **Checks** > **Display** > **Bar icon** on the board. Both change only OmaKeel's own `alwaysShow` key, through Omarchy's `omarchy bar set`, and never edit `shell.json` themselves. From a terminal:

```bash
omarchy bar set io.github.il00k.omakeel alwaysShow true --json    # show the icon while clean
omarchy bar set io.github.il00k.omakeel alwaysShow false --json   # hide it again while clean
```

Keep `--json`, so the value is saved as a boolean. The change applies to the running bar. You can also add the key by hand to the OmaKeel entry in the `right` section of `~/.config/omarchy/shell.json`:

```json
{ "id": "io.github.il00k.omakeel", "alwaysShow": true }
```

If the bar does not update after an edit, run `omarchy-shell shell reloadPlugins`.

## Accessibility

On the board, open **Checks** and scroll to **Display**. Each choice applies to the board and the bar card at once, and the defaults keep the usual colours.

- **Colors**: **Colorblind-safe** uses blue for all clear, amber for warnings, and vermilion-magenta for urgent, with no green. **High contrast** uses brighter colours and pure black or white text. Both are measured against WCAG on dark and light Omarchy themes.
- **Shapes**: every status has its own shape, in every palette, Theme default included. ▲ urgent, ◆ warning, ● quiet, ◔ snoozed, ○ dismissed, ✓ all clear, ? not checked, … scanning. The bar shows it beside the count, for example `▲ 3`, so urgent and warnings-only never differ by colour alone.
- **Text size** and **Borders**: **Large** text and **Strong** 2 px borders.
- **Keyboard**: `Tab` reaches every button, link and chip on the board and draws a clear ring around it. `Enter` or `Space` presses it.
- **Calm**: nothing flashes or pulses.

See [docs/board.md](docs/board.md#display-and-accessibility) for the details and the terminal commands.

## Open the board

From the bar card, press **Open board**. From a terminal or a keybinding:

```bash
omarchy-shell shell summon io.github.il00k.omakeel '{}'
omarchy-shell shell toggle io.github.il00k.omakeel '{}'
omarchy-shell shell hide io.github.il00k.omakeel
```

Because the plugin declares both `bar-widget` and `panel`, those shell commands open the review board, not the bar card. Click the bar icon for the compact peek. On the **Findings** tab, `j`/`k` and the arrow keys move through findings (in the search box, only the arrows do), and `Page Up`/`Page Down` or `Shift` with an arrow scroll the selected finding down to its fix and buttons. On **MCP servers** and **Checks**, `j`/`k`, the arrows and `Page Up`/`Page Down` scroll the tab. Every pane that has more than fits shows a scroll bar you can drag, and the mouse wheel and touchpad scroll it. Escape or a click on the dimmed backdrop closes the board. Press **?** in the header for a short Quick Start, with a link to the full Help.

### Board size

The board opens as a compact card (up to 980×680). Press **Expand** in the header, or `F11`, to fill most of the screen, and press **Restore** or `F11` again to go back. You can also drag the grip in the bottom corner (right, or left in a right-to-left language) to draw the board out to any size that fits your screen, between 640×420 (800×525 with **Large** text) and the screen edges. The board remembers the size you drag it to and whether it was expanded, also after the shell restarts. Double-click the grip to return to the default size and forget the saved one.

## Requirements

- **Required:** Omarchy 4.6.1 or later, and **Python 3**. The scanner uses only the Python 3 standard library, so there is nothing to `pip install`.
- **Optional:** `arch-audit` for package vulnerabilities. Without it, OmaKeel shows a quiet hint and still runs the other checks.
- **Recommended:** `pacman-contrib` (`checkupdates`) to verify fixes against your mirror, and `iproute2` (`ss`) for listening ports.
- **Optional, for the deep Docker security scan only (in review, coming in v1.5.0):** `trivy`. Without it, that scan still checks running containers' settings and shows a quiet note with the install command.

The full list is in [docs/installation.md](docs/installation.md#requirements).

## Install

```bash
omarchy plugin add https://github.com/il00k/omarchy-omakeel --enable
```

For the optional package checker and the scheduled scan, see [docs/installation.md](docs/installation.md).

## Removal

```bash
omarchy plugin remove io.github.il00k.omakeel
```

If you added the optional daily timer or pacman hook, remove those too:

```bash
systemctl --user disable --now omakeel-scan.timer
rm -f ~/.config/systemd/user/omakeel-scan.{service,timer}
systemctl --user daemon-reload
sudo rm -f /etc/pacman.d/hooks/omakeel-scan.hook
```

Removing the plugin leaves your scan data, snoozes, and dismissals in `~/.local/state/omakeel/` and `~/.config/omakeel/`. Delete those directories to clear everything.

## Documentation

- [Quick Start](docs/quickstart.md): install, read the first scan, and open the board in five minutes
- [Help](docs/help.md): how to use OmaKeel day to day, what to do with each finding, when to pin, dismiss, snooze, or fix, and every view, button, key, and command
- [Installation](docs/installation.md): requirements, optional daily timer, optional pacman hook, updating and removing
- [Scoring rules](docs/scoring.md): what each level means and why
- [AI agent and MCP audit](docs/agent-audit.md): what is read, the OWASP mapping, levels, and the pinned baseline
- [Opt-in intelligence](docs/intel.md): the seven switches that are off by default, what each sends, and what it caches
- [The board](docs/board.md): the views, Send to agent, the copy prompt, and the theme contrast promise
- [Snoozes](docs/snoozes.md): acknowledging, dismissing as expected, restoring, and when a snooze or a dismissal wakes early
- [Architecture](docs/architecture.md): scanner layers, bar widget, review board, data files, and design choices
- [Troubleshooting](docs/troubleshooting.md): what the card and board messages mean and how to fix them
- [GitHub Wiki](https://github.com/il00k/omarchy-omakeel/wiki): the same topics as wiki pages

## Command line

The scanner is `bin/omakeel-scan`, plain Python 3. Run it from the plugin folder (shown below as `omakeel-scan`):

```bash
omakeel-scan scan                              # scan now and write latest.json
omakeel-scan status [--json]                   # show the last scan
omakeel-scan snooze <finding-id> --days 7|30   # hide one finding
omakeel-scan unsnooze <finding-id>             # show a snoozed or dismissed finding again
omakeel-scan dismiss <finding-id>              # hide one expected finding until it changes
omakeel-scan config --set kernel=off           # switch a category on or off
omakeel-scan config --set board_width=default  # forget the saved board width
omakeel-scan agents-pin                        # accept the current agent and MCP baseline
omakeel-scan agents-pin --finding <id>         # accept one drift the board shows, then rescan (not if refused: exit 2 or 4)
omakeel-scan open-check -- <path>              # print the safe folder or text file to open
```

Switches: `host_cves`, `kernel`, `exposure`, `agents`, `docker`, `runtimes`, `kernel_cves` (on by default), and `osv`, `circl`, `kev_notify`, `firmware`, `stale_apps`, `docker_updates`, `docker_deep` (off by default).

Board size: `board_width` and `board_height`, in pixels, or `default` to clear one. `board_expanded` is `on` or `off`.

## Development

```bash
python3 -m unittest discover -s tests -t tests   # scanner
node --test tests/*.test.js                      # widget and board logic (CI)
node --test tests/                               # same suite, directory form
omarchy plugin validate .                        # manifest and entry points
```

GitHub Actions runs the scanner and widget tests on every pull request and on pushes to `main` (`ci.yml`), along with actionlint, zizmor, CodeQL, dependency review, and Semgrep. Native GitHub Dependabot keeps GitHub Actions pinned and updated through `.github/dependabot.yml`.

The scanner keeps parsing, scoring, snoozing, and I/O in separate modules, so the logic is tested without root, a firewall, or network access. See [docs/architecture.md](docs/architecture.md).

## License

MIT, see [LICENSE](LICENSE).
