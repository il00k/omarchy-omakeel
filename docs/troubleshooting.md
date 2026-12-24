# Troubleshooting

Start with the scanner's own view of the machine:

```bash
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan status
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan status --json
```

`status` shows the last scan time, the counts, and each finding. `--json` prints the full document (`latest.json`).

## The icon never appears

The icon is hidden on purpose while nothing is urgent or a warning. Check that:

- A scan has run. The card says "No scan yet" otherwise. Press **Rescan**. While the first scan runs, the icon shows "…" and the card says "Scanning this machine".
- `status` shows `urgent 0 warning 0`. Quiet findings alone never show the icon. Open the board to see them.
- **Always show icon in bar** is off, which is the default. Turn it on to keep the icon visible on a clean machine: on the board, **Checks** > **Display** > **Bar icon** > **Always show**, or see [Settings](../README.md#settings).
- The finding is not snoozed or dismissed. Snoozed and dismissed findings never count. The **Snoozed** and **Dismissed** tabs on the board list them.

## The icon shows "?"

The icon shows "?" whenever OmaKeel cannot say the machine is clear:

- **OmaKeel could not read its last scan.** `latest.json` is over 4 MiB, a symlink, not a regular file, or not a scan file. The card and the board say so. Press **Rescan** to write a new one.
- **OmaKeel could not run its scanner to read the last scan.** `omakeel-scan read-latest` did not run or crashed, so `latest.json` was never checked: `python3` is missing, or the plugin's `bin/omakeel-scan` is gone or broken. The bar icon shows "?", and the card and the board say so. Install `python3` or reinstall the plugin, then reopen the board. OmaKeel does not start a first scan here, since the scan needs the same scanner.
- **The first scan failed.** The card shows "The scan failed" with the first line of the error. See [below](#the-scan-failed-in-the-card-or-board).
- **A check could not run.** The card names what was not checked:

  - **arch-audit is not installed:** see [Install arch-audit for package checks](#install-arch-audit-for-package-checks).
  - **arch-audit failed:** see [arch-audit could not check packages](#arch-audit-could-not-check-packages).
  - **CISA's exploited list (not available):** see [CISA's exploited list is not available](#cisas-exploited-list-is-not-available).
  - **Docker images or running containers (deep Docker scan):** an image or container the opt-in deep scan could not read, Trivy missing, or Docker refusing the scan. See [The deep Docker scan did not check every image](#the-deep-docker-scan-did-not-check-every-image).

Fix the cause and press **Rescan**. To stop checking packages instead, switch **Host CVEs** off on the board.

## "The scan failed" in the card or board

The card and the board show the first non-empty line of the scanner's error output, cut at 200 characters. Run the scan in a terminal to see the full message:

```bash
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan scan
```

A failure usually means one of these:

- `python3` is not on your `PATH`. Install `python`, which provides it on Arch.
- The state directory is not writable. Check `ls -ld ~/.local/state/omakeel`.

## "Install arch-audit for package checks"

`arch-audit` is optional. Without it, OmaKeel still checks the kernel, firewall, listening ports, and Docker. To enable package checks:

```bash
sudo pacman -Syu --needed arch-audit
```

Then press **Rescan**.

## "arch-audit could not check packages"

The board shows the error arch-audit reported, such as a timeout or a network failure. It can take up to two minutes on a slow connection. Rescan later to retry. If it keeps failing, run it by hand:

```bash
arch-audit --json | head
```

## "CISA's exploited list is not available"

OmaKeel could not fetch the KEV feed and has no saved copy. Package findings still appear, just without the exploited mark. This clears once the machine can reach `https://www.cisa.gov` directly and you press **Rescan**. OmaKeel does not use `HTTPS_PROXY` or other proxy variables, so a network that allows the web only through a proxy shows this notice.

"Using a saved copy" means the fetch failed but an older copy exists. Its age is 24 hours or more and it will refresh on the next scan that can reach the feed.

## Listening ports are missing

The port check needs `ss` (`iproute2`). If it is missing or fails, the board shows "Listening ports could not be listed".

The check also sees only what your user can read. A port owned by a root process shows "process not visible without root", but the port itself is still listed.

## "Not visible without root"

OmaKeel runs as your user and never uses `sudo`, so it cannot read the memory maps of root daemons or other users' processes. When a vulnerable package is not loaded by any process you can see, the board says how many processes it could not see instead of saying nothing uses the package. Treat it as possibly in use.

## The firewall shows "could not be read"

OmaKeel reads `/etc/ufw/ufw.conf` and `/etc/default/ufw`. If those files are missing or unreadable, the firewall state is unknown. Listening ports are then treated as not blocked, so they show as urgent. This is deliberate: an unknown firewall should not be read as protection.

## Docker ports are not reported

The ports check runs `docker ps`. It needs your user to reach the Docker daemon (usually membership in the `docker` group). Without access it adds no port findings. With **Docker containers and images** on (the default), Docker saying permission denied also shows one quiet note, "OmaKeel cannot see Docker". See [Docker containers and images are not checked](#docker-containers-and-images-are-not-checked) before you add yourself to the `docker` group.

## Docker containers and images are not checked

The **Docker containers and images** check runs only read-only Docker commands, as your own user, never with `sudo`.

- **Docker is not installed, or not running.** OmaKeel says nothing: there are no containers to check. Start Docker (`sudo systemctl start docker`) and press **Rescan** if you want them checked.
- **"OmaKeel cannot see Docker"**. Docker said permission denied. Your user is usually not in the `docker` group, or you have not logged out and back in since you were added. Check with `groups`. Being in that group lets any program you run take full control of this computer through Docker, so it is a real choice. To allow it: `sudo usermod -aG docker $USER`, then log out and back in. If you would rather not, switch **Docker containers and images** off on the **Checks** tab and the notice goes away.
- **"Docker could not be checked"**. Docker did not answer within 8 seconds, printed more than OmaKeel reads, or printed something it could not read. Run `docker ps` in a terminal to see the error, then rescan.
- **"Docker Hub could not be checked"**. Only with **Newer Docker images online** on. You are offline, Docker Hub did not answer in time, or it sent an answer OmaKeel could not read. Your other Docker findings are unchanged, and OmaKeel tries again on the next scan.

None of these notices lights the bar.

## The deep Docker scan did not check every image

Only with **Deep Docker security scan** on. None of these notices turns the bar red or amber, and none is ever an all clear: while one shows (other than "Using older vulnerability data") and nothing else needs attention, the bar shows **?** and names what was not checked. Java programs skipped (below) is only a line on the **Checks** card and does not change the bar.

- **"Trivy is not installed, so images were not checked"**. Install it with `sudo pacman -Syu --needed trivy`, then rescan. OmaKeel never runs `sudo`. The check of running containers' settings still runs without Trivy.
- **"The list of known security holes could not be downloaded"**. Trivy has no list yet and could not download one (about 50 to 80 MB). Check that you are online and rescan. To see Trivy's own error, run `trivy image --download-db-only` in a terminal.
- **"Using older vulnerability data"**. The daily download failed, so Trivy used the list it already had. OmaKeel tries again within a day.
- **"Images waiting for the next scan"**. Each scan reads images for at most 6 minutes, so a big first scan takes a few scans. Results are kept for a day, so later scans only read what is left. Press **Rescan** to go on now.
- **"Could not check the image …"**. Trivy did not finish within 4 minutes, ran out of room for its temporary files, printed more than 16 MiB, printed something OmaKeel could not read, or another Trivy run (yours, or another tool's) was using Trivy's files at the same moment. Except for the last, when the image had its full 4 minutes, OmaKeel remembers the failure for a day and tries the image again tomorrow, so one image never takes every scan's time. An image cut short only because the scan's 6 minutes ran out waits for the next scan instead. To see why, run `trivy image <name>` in a terminal.
  - **Out of room** (`space`): Trivy copies large files from the image, such as a big program, to a temporary folder. Omarchy keeps `/tmp` in memory, and it can fill up. Scanning that image yourself with a temporary folder on disk works: `TMPDIR=~/.cache/trivy/tmp trivy image <name>` (make the folder first with `mkdir -p ~/.cache/trivy/tmp`). OmaKeel itself keeps Trivy's default.
- **"Images not checked, because OmaKeel reads at most 40"**. With more than 40 images, running containers' images come first and the rest are not read. Removing images you no longer use (`docker image prune -a` deletes every image no container uses; it asks first) brings the count down.
- **"Some Docker images were not checked"**. Docker listed images it then did not describe to OmaKeel. Rescan; if it stays, run `docker image ls` and remove images you no longer use.
- **"The deep Docker scan could not run"**. Docker refused OmaKeel or failed. See [Docker containers and images are not checked](#docker-containers-and-images-are-not-checked) for the cause, then rescan. Cards from earlier scans are not called fixed while it shows.
- **"CISA's list of exploited security holes could not be read"**. Only with the host CVE check off and no saved copy of the list. Image cards still show, but none can be **Urgent**. Go online and rescan, or switch **Host CVEs** on.
- **Java programs inside images were skipped**. Trivy needs its separate Java data to read `.jar` files, and without it the whole image would fail, so OmaKeel skips those files. Run `trivy image --download-java-db-only` once yourself to add it; it is much larger than the main list.
- **The scan takes a long time, or the disk is busy**. That is Trivy reading image layers, at most once a day per image. Switch **Deep Docker security scan** off on the **Checks** tab to stop it; nothing deeper than the normal Docker check runs then.
- **"Your running containers' settings could not be checked"**. Docker did not answer in time. Run `docker ps` to see whether it works, then rescan.
- **"Some running containers' settings were not checked"**. Docker listed a running container OmaKeel could not read: a name longer than 128 characters, more than 200 mounts, or more than 200 running containers. Stop the ones you do not need, or give a long-named one a shorter name with `docker rename`, then rescan.

## A snooze did not hold

A snooze or a dismissal ends early when the finding changes, and a dismissal also ends when the finding becomes urgent. The board says why on the scan where it woke. See [snoozes](snoozes.md#when-a-snooze-ends-early).

## The kernel reboot finding stays after I rebooted

The running kernel must match the newest installed kernel. Check:

```bash
uname -r
ls /usr/lib/modules
```

If the newest kernel in `/usr/lib/modules` is newer than `uname -r`, you have not rebooted yet. After rebooting, press **Rescan**.

## The card or board is stale

The widget and the board reload when `latest.json` changes and each time you open them. If they still look wrong, press **Rescan**. A timer-driven scan may still be running; the lock makes Rescan wait for it.

## An update changed nothing

The files are new but the board still behaves as before, for example it does not remember its size. The running shell keeps the QML it has already loaded, and `omarchy-shell shell reloadPlugins` does not replace it. Run `omarchy restart shell`.

## The board does not open

`omarchy-shell shell summon io.github.il00k.omakeel '{}'` opens `Panel.qml`. If nothing appears:

- Confirm the plugin is enabled and on the bar: `omarchy plugin list`.
- Reload plugins: `omarchy-shell shell reloadPlugins`.
- From the bar card, press **Open board**. That path uses `bar.shell.summon`, then the same shell command as a fallback.

A click on the bar icon still opens the compact peek. The shell summon command opens the board because the plugin declares the `panel` kind.

## A CVE link does not open

The board opens a CVE only when the id matches `CVE-YYYY-NNNN` (four or more digits after the year). Clicking the id opens the Arch Security Tracker; the **Arch Security Tracker** link beside it does the same, and **NVD** opens NVD. A CVE in a developer tool, the kernel, or a Docker image has no Arch link: its id and **NVD** open NVD. Ids that fail that check are left off the list.

A CVE whose description says "Arch did not list a type. Open the tracker for details." means arch-audit did not report an advisory type for it. That is a gap in the advisory data, not a problem on your machine.

## "Could not verify the fix" or "could not reach your mirror"

OmaKeel checks fixes against your mirror with `checkupdates`. If it says it could not reach your mirror, you were probably offline, or the mirror was down. Check it in a terminal:

```bash
checkupdates
```

If `checkupdates` is not installed, the board asks you to install `pacman-contrib`. OmaKeel never refreshes pacman's own database, and never runs `pacman -Sy`, which can leave the system half-upgraded.

## The fix says "not on your mirror yet" or "comes from no configured repository"

- **Not on your mirror yet:** Arch has fixed the package, but your mirror has not synced the fix. Run `omarchy update` (or `sudo pacman -Syu` outside Omarchy) later, or pick a faster mirror.
- **Fixes some of these CVEs:** your mirror has an update for some advisories, and Arch has no released fix yet for the rest. Run the update now. The rest stay listed until Arch fixes them.
- **Arch fixed the rest, but not on your mirror yet:** your mirror's update fixes some advisories, and a newer fix for the others has not synced yet. Run the update now, and again once your mirror catches up.
- **Not checked yet:** the finding comes from a scan made before OmaKeel checked mirrors. Press **Rescan**.
- **Comes from no configured repository:** the package is from the AUR or a local build. A system upgrade cannot fix it, so update it from its source.
- **No Arch fix:** arch-audit lists no fixed version yet. Nothing can be installed today, so watch for an update.

## The Open file or Open folder button is missing

OmaKeel opens only an existing folder, or a regular text or config file that nobody can execute, such as a `.conf`, a `.json`, or a config file under `/etc/`. It judges the file after resolving symlinks and opens the resolved path. It never opens a program, a `.so` library, a `.desktop` launcher, or anything under `/proc`, `/sys`, or `/dev`. A program or library opens its folder instead. When you click, OmaKeel runs `omakeel-scan open-check` to check the path on disk again. If the file changed into a program, or became executable, since the scan, nothing opens. Rescan to refresh the target. When the finding has a location but no button, the card lists the path, and **Copy path** copies it. When nothing is recorded, the card says "No local file or folder to open."

## Proof says "No local proof was recorded"

Some findings, such as a tool notice, have no file or port to point at. The card still shows the Overview and the Recommended fix.

## Developer tools or the kernel were not checked

The **Developer tools** and **Kernel security fixes** checks ask public security lists (OSV, CIRCL, and the Node.js lists) about version numbers. They run only read-only commands, as your own user, never with `sudo`.

- **"Developer tools and kernel could not be checked"**. OmaKeel could not reach the lists, and has no saved results yet. Check that you are online, then press **Rescan**. Nothing was flagged because of it, and the bar does not light.
- **"Developer tools and kernel were checked with saved results"**. The lists could not be reached this time, so OmaKeel used what it saved on the day the note names (at most 30 days old). Flaws listed since then are not shown yet. Rescan once you are online.
- **The first scan of the day takes longer**. The kernel lookup (OSV, a public security list) can take up to about a minute to answer. OmaKeel never waits more than 100 seconds for all its lookups, saves the answers for 24 hours, and later scans that day send nothing. If it runs out of time, the **Machine scan** card says "Some lookups were left for the next scan".
- **"OmaKeel could not read mise's list of tools"**. Run `mise ls --json` in a terminal from your home folder. If it prints an error, fix that and rescan. Until then, OmaKeel still reads mise's install folder by name, but cannot tell which version is your default.
- **A tool is missing from the Machine scan card**. OmaKeel looks at mise, nvm, asdf and pyenv, and at `node`, `pnpm`, `bun`, `python3`, `go`, `deno` and `ruby` on your PATH. The scanner sees the PATH of whatever started it (the desktop session for **Rescan**, systemd for the daily timer), not the one your terminal sets up in its startup file, so a tool added to PATH only there may be missing. Tools mise installed are found either way. A program in a folder other users can change is never run, so its version is unknown, and so is a tool that printed something OmaKeel could not read.
- **A tool says "checked by the Arch advisory check"**. pacman installed it, so the Host CVEs check covers it, and it is never reported twice.
- **"OmaKeel could not read your kernel's version"**. The kernel's name is not one OmaKeel knows how to read, so the check skipped it. Kernels named like `7.3.10-4-omarchy` or `6.12.5-arch1-1` work.
- **A kernel flaw says "Exposure unknown"**. OmaKeel's small table of kernel modules does not cover that flaw, or `/proc/modules` could not be read. It is not a sign of trouble.

To stop either check, switch **Developer tools** or **Kernel security fixes** off on the **Checks** tab, or run `omakeel-scan config --set runtimes=off` or `kernel_cves=off`.

## The posture strip shows "Not checked" or "ufw could not be read"

- **Not checked:** that check is switched off in the board's **Checks** toggles. Switching a check on or off runs a scan straight away. **Machine scan** also shows "Not checked" until the first scan with this version, and "Lists not reached" when the security lists could not be reached and nothing was saved.
- **Unknown firewall:** `/etc/ufw/ufw.conf` or `/etc/default/ufw` could not be read. See [The firewall shows "could not be read"](#the-firewall-shows-could-not-be-read).

## An agent finding says my key is in plain text

OmaKeel reports the setting name and the line number, never the value. Move the key to an environment variable or a secret store, rotate it, and rescan. OmaKeel never edits the file itself.

## An MCP server or skill is marked as changed

The scanner pins each server and skill the first time it sees it. A change after that is drift. If you made the change on purpose, press **Pin this change** on the finding, or run `omakeel-scan agents-pin` to accept the whole current state. If one file sets up the same MCP server more than once, for example under both `mcpServers` and `mcp`, its card has no **Pin this change**, and `agents-pin --finding` refuses it with exit code 4: remove or rename the copy you do not use, then pin the one you keep. Otherwise restore the previous version. If the board says "It changed again since the board showed it", the file changed after the scan it showed: look at the new change, then pin again.

## A config "gained a riskier setting"

The first scan records which risky settings each agent and MCP config has. A file that later adds one, such as `bypassPermissions`, an `npx -y` package without a version, or a new remote MCP host, is flagged until you accept it. Formatting, renames and removed risks are never flagged. If you added the setting, press **Pin this change**, or run `omakeel-scan agents-pin`. Otherwise remove it. OmaKeel never edits the file.

## "The bar icon setting was not changed"

The card's **Always show icon in bar** button and the board's **Bar icon** row ask Omarchy to change the setting with `omarchy bar set`. That fails while OmaKeel is not on the bar yet. Add OmaKeel to the bar first, then try again. From a terminal:

```bash
omarchy bar put io.github.il00k.omakeel
```

Run `omarchy bar get io.github.il00k.omakeel alwaysShow` to see the value Omarchy has saved. It prints nothing and exits 1 while the setting is unset, which means off.

## The colours did not change

The **Display** choices reach the board and the card through `latest.json`, so they need a scan to have run once. Run `omakeel-scan config` to see what is saved. A value in `~/.config/omakeel/config.json` that is misspelled, has the wrong type, or is too long counts as the default, so fix it with `omakeel-scan config --set palette=colorblind` rather than by hand. The shapes show in every palette. In **Theme default** a shape keeps your theme's own colour only where that colour clears 3:1 on the background, on its own tint and on a selected row. A fainter theme colour, such as a muted gray, gives way to the text colour for the shape, and the tint keeps the theme's colour.

## Reset everything

```bash
rm -r ~/.local/state/omakeel ~/.config/omakeel ~/.cache/omakeel
```

The next scan starts fresh, with no snoozes and no drift baseline.

## Report a problem

Open an issue at [il00k/omarchy-omakeel](https://github.com/il00k/omarchy-omakeel/issues). Include the output of `omakeel-scan status --json` with anything sensitive removed, your Omarchy version, and the exact card or board text.
