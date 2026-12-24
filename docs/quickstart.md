# Quick Start: your first 5 minutes

This page takes you from install to your first reviewed finding on OmaKeel 1.4.2. For every control, key, and command, see [Help](help.md).

## 1. Check the requirements

You need Omarchy 4.6.1 or later and Python 3. There is nothing to `pip install`.

Three optional packages turn on more checks:

| Package | What it adds |
| --- | --- |
| `arch-audit` | Known CVEs in your installed packages |
| `pacman-contrib` | `checkupdates`, which checks whether your mirror has a fix yet |
| `iproute2` | `ss`, which lists listening ports |

Install them with:

```bash
sudo pacman -Syu --needed arch-audit pacman-contrib iproute2
```

OmaKeel never runs this for you. The full list is in [Installation](installation.md#requirements).

If you already use Docker, there is nothing to add. The **Docker containers and images** check is on by default. It tells you when a running container uses an old copy of its software (a **Warning** once that copy is over a year old) and when unused images pile up on disk. It only reads, and stays silent when Docker is not installed or not running. Your user must be able to reach Docker, which usually means being in the `docker` group; see [Troubleshooting](troubleshooting.md#docker-containers-and-images-are-not-checked) before you add yourself. **Newer Docker images online** asks Docker Hub whether newer copies exist. It is off until you turn it on under **Checks**, and needs the Docker check on and an internet connection. Do not install Docker just for OmaKeel.

There is nothing to add for the **Developer tools** and **Kernel security fixes** checks either. Both are on by default. They find Node.js, pnpm, Go, Python, Bun, Deno and Ruby installed outside pacman (by mise, nvm, asdf, pyenv or by hand), and the kernel you are running. Node.js, pnpm, Go and the kernel are checked against public security lists, sending only version numbers; Python, Bun, Deno and Ruby are listed but not checked yet. The first scan of a day can take up to about a minute longer while the kernel lookup answers; later scans that day use the saved answer. A kernel flaw says whether this computer is exposed right now. The **Machine scan** card on the **Checks** tab shows what was checked, even when nothing was found. See [Help](help.md#developer-tools-nodejs-python-go-and-more).

**Deep Docker security scan** (in review, coming in v1.5.0) also reads your images for known security holes, files that look like passwords or keys, and risky settings, and checks running containers for settings that give them power over your computer. It is off by default because it downloads a list of about 50 to 80 MB once a day and keeps the disk busy while it reads each image. The image part needs Trivy: `sudo pacman -Syu --needed trivy`. See [Help](help.md#deep-docker-security-scan).

## 2. Install the plugin

```bash
omarchy plugin add https://github.com/il00k/omarchy-omakeel --enable
```

In a terminal, Omarchy asks you to confirm the repository and to pick a section of the bar. The default section is `right`.

## 3. Let the first scan run

The first scan starts by itself when no scan exists yet. While it runs, the bar shows a shield with **…**, and the card says "Scanning this machine".

The result is saved to `~/.local/state/omakeel/latest.json`. After this first scan, OmaKeel scans only when you ask, unless you set up the optional [daily timer or pacman hook](installation.md#optional-daily-scan-with-a-systemd-user-timer).

## 4. Read the bar shield

| Bar | Meaning |
| --- | --- |
| No icon | The last scan found nothing urgent and no warnings |
| Shield, ▲ and a number | That many urgent and warning findings, at least one of them urgent |
| Shield, ◆ and a number | That many warnings, and nothing urgent |
| Shield and **?** | OmaKeel cannot say the machine is clear, for example because `arch-audit` is not installed |
| Shield and **…** | The first scan is running |
| Shield and ✓ | Nothing is urgent or a warning, and **Always show icon in bar** is on |

The shapes tell urgent and warnings-only apart without relying on colour.

Click the shield to open the peek card. It shows one headline, the time of the last scan, and up to three urgent or warning titles. Below them are the **Always show icon in bar** switch, **Rescan**, and **Open board**. Click the shield again, or click anywhere outside the card, to close it.

## 5. Keep the shield visible (optional)

On a clean machine the shield is hidden, so there is nothing to click. To keep it on the bar, press the button beside **Always show icon in bar** on the card so it reads **On**. Press it again for **Off**. On the board, the same switch is **Checks** > **Display** > **Bar icon**, with **Always show** and **Hide when clear**. That works even while the shield is hidden.

From a terminal:

```bash
omarchy bar set io.github.il00k.omakeel alwaysShow true --json    # always show
omarchy bar set io.github.il00k.omakeel alwaysShow false --json   # hide when clear, the default
```

Keep `--json`, so the value is saved as a boolean. The running bar picks up the change.

## 6. Open the board

Press **Open board** on the peek card, or run one of these from a terminal or a keybinding:

```bash
omarchy-shell shell summon io.github.il00k.omakeel '{}'   # open the board
omarchy-shell shell toggle io.github.il00k.omakeel '{}'   # open it, or close it if it is open
```

These commands work while the shield is hidden.

The findings are on the left. Press `j` and `k` to move through them, and read the selected one on the right. On a small screen, `Page Down` and `Page Up` scroll it down to the fix and its buttons, and every pane with more than fits shows a scroll bar. **Overview** says why it matters, and **Recommended fix** says what to do. OmaKeel never runs a fix for you. Press `Esc` to close the board.

Press **?** in the board header for a short tour of the board inside the board itself. Its **Open full Help** button opens the [Help page](https://github.com/il00k/omarchy-omakeel/wiki/Help) in your browser.

To make OmaKeel easier to see, open the **Checks** tab and scroll to **Display**. **Colors** offers **Colorblind-safe**, which uses blue, amber and vermilion-magenta and never red against green, and **High contrast**. Every status has its own shape in every palette. **Text size** offers **Large**, and **Borders** offers **Strong**. Press `Tab` to move between buttons, with a clear ring around the one that has the focus. See [Display and accessibility](board.md#display-and-accessibility).

## 7. Rescan after a fix

Press **Rescan** on the peek card or the board. From a terminal:

```bash
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan scan
```

There is one kind of scan: it runs every check that is switched on. `arch-audit` downloads fresh data each time, which can take up to two minutes on a slow connection. The card and the board update when the scan ends. If the fix worked, the finding is gone from the list.

Not sure whether a finding is a real problem? Some are expected, such as a skill that updated itself or a test server you started. [What to do with each finding](help.md#what-to-do-with-each-finding) in Help explains each kind, and [Pin, dismiss, snooze, or fix](help.md#pin-dismiss-snooze-or-fix) shows how to accept, hide, quiet, or undo it.

You can clear an expected finding from the board itself, with no terminal. On an AI agent change you reviewed and trust, press **Pin this change**. If a file sets up the same MCP server twice, there is no Pin button until you remove the extra copy. On a warning or quiet finding you expect to keep, press **Dismiss as expected**. It comes back by itself if it changes, and **Restore finding** on the **Dismissed** filter brings it back at any time. A key or password in a file, a check that cannot run, and an urgent finding cannot be dismissed for good.

## Where to go next

- [Help](help.md): how to use OmaKeel day to day, what to do with each finding, and every view, button, key, and command
- [Troubleshooting](troubleshooting.md): what the messages mean and how to fix them
- [GitHub Wiki](https://github.com/il00k/omarchy-omakeel/wiki): the same topics as wiki pages
