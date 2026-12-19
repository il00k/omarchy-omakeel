# Troubleshooting

Start with the scanner's own view of the machine:

```bash
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan status
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan status --json
```

`status` shows the last scan time, the counts, and each finding. `--json` prints the full document (`latest.json`).

## The icon never appears

The icon is hidden on purpose while nothing is urgent or a warning. Check that:

- A scan has run. The panel says "No scan yet" otherwise. Press **Rescan**.
- `status` shows `urgent 0 warning 0`. Quiet findings alone never show the icon. Open the panel to see them.
- **Always show icon in bar** is off, which is the default. Turn it on to keep the icon visible on a clean machine; see [Settings](../README.md#settings).
- The finding is not snoozed. Snoozed findings never count. The **Snoozed** section lists them.

## "The scan failed" in the panel

The panel shows the first line of the scanner's error output. Run the scan in a terminal to see the full message:

```bash
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan scan
```

A failure usually means one of these:

- `python3` is not on your `PATH`. Install `python`, which provides it on Arch.
- The state directory is not writable. Check `ls -ld ~/.local/state/omakeel`.

## "Install arch-audit for package checks"

`arch-audit` is optional. Without it, OmaKeel still checks the kernel, firewall, listening ports, and Docker. To enable package checks:

```bash
sudo pacman -S --needed arch-audit
```

Then press **Rescan**.

## "arch-audit could not check packages"

The panel shows the error arch-audit reported, such as a timeout or a network failure. It can take up to two minutes on a slow connection. Rescan later to retry. If it keeps failing, run it by hand:

```bash
arch-audit --json | head
```

## "CISA's exploited list is not available"

OmaKeel could not fetch the KEV feed and has no saved copy. Package findings still appear, just without the exploited mark. This clears once the machine can reach `cisa.gov` and you press **Rescan**.

"Using a saved copy" means the fetch failed but an older copy exists. Its age is 24 hours or more and it will refresh on the next scan that can reach the feed.

## Listening ports are missing

The port check needs `ss` (`iproute2`). If it is missing or fails, the panel shows "Listening ports could not be listed".

The check also sees only what your user can read. Processes owned by root may show a port without a process name, but the port itself is still listed.

## The firewall shows "could not be read"

OmaKeel reads `/etc/ufw/ufw.conf` and `/etc/default/ufw`. If those files are missing or unreadable, the firewall state is unknown. Listening ports are then treated as not blocked, so they show as urgent. This is deliberate: an unknown firewall should not be read as protection.

## Docker ports are not reported

The Docker check runs `docker ps`. It needs your user to reach the Docker daemon (usually membership in the `docker` group). Without access, the check adds no findings, and nothing is reported as wrong.

## A snooze did not hold

A snooze ends early when the finding changes. The panel says why under **Snoozed** or on the scan where it woke. See [snoozes](snoozes.md#when-a-snooze-ends-early).

## The kernel reboot finding stays after I rebooted

The running kernel must match the newest installed kernel. Check:

```bash
uname -r
ls /usr/lib/modules
```

If the newest kernel in `/usr/lib/modules` is newer than `uname -r`, you have not rebooted yet. After rebooting, press **Rescan**.

## The panel is stale

The widget reloads when `latest.json` changes and each time you open the panel. If it still looks wrong, press **Rescan**. A timer-driven scan may still be running; the lock makes Rescan wait for it.

## Reset everything

```bash
rm -r ~/.local/state/omakeel ~/.config/omakeel ~/.cache/omakeel
```

The next scan starts fresh, with no snoozes and no drift baseline.

## Report a problem

Open an issue at [il00k/omarchy-omakeel](https://github.com/il00k/omarchy-omakeel/issues). Include the output of `omakeel-scan status --json` with anything sensitive removed, your Omarchy version, and the exact panel text.
