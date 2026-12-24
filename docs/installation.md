# Installation

OmaKeel needs Omarchy 4.6.1 or later. Its scanner uses only the Python 3 standard library, so there is nothing to `pip install`.

## Requirements

| Needed for | Package | Required? |
| --- | --- | --- |
| Running the scanner | `python3`, `pacman` (in Arch) | Yes |
| Checking fixes against your mirror | `checkupdates` (part of `pacman-contrib`, which needs `fakeroot`) | Recommended. Without it, the board says the fix could not be verified |
| Listening ports | `ss` (part of `iproute2`) | Recommended |
| Package vulnerabilities | `arch-audit` | Optional. Without it, OmaKeel shows a quiet hint and still runs the other checks |
| Firewall state | `ufw` | Optional. Without it, OmaKeel reports the firewall as not installed |
| Docker ports, and Docker containers and images (on by default), plus Newer Docker images online (off by default, needs the internet) | `docker`, already there if you use Docker (your user must reach the daemon, usually through the `docker` group) | Optional. Without Docker, these checks say nothing. Do not install Docker just for OmaKeel |
| Developer tools (on by default, needs the internet) | Nothing to add. It reads `mise` if you use it, and the tools on your PATH | Optional. Do not install mise or any tool just for OmaKeel |
| Kernel security fixes (on by default, needs the internet) | Nothing to add | Built in |
| Copy-to-clipboard for fixes | `wl-clipboard` (`wl-copy`) | Optional |
| Deep Docker security scan, images part (off by default; in review, coming in v1.5.0) | `trivy` (`sudo pacman -Syu --needed trivy`) | Optional. Without it, that scan still checks running containers' settings and shows a quiet note with the install command |

Install the optional package checker and the mirror check with:

```bash
sudo pacman -Syu --needed arch-audit pacman-contrib
```

OmaKeel never runs this for you.

## Add the plugin

```bash
omarchy plugin add https://github.com/il00k/omarchy-omakeel --enable
```

This clones the plugin into `~/.config/omarchy/plugins/io.github.il00k.omakeel/`. `--enable` puts the bar widget in the right section of the bar. You can move it later with `omarchy plugin enable io.github.il00k.omakeel <placement>`.

To check a copy of the repository before adding it:

```bash
omarchy plugin validate .
```

## First scan

On first run there is no scan yet, so the widget starts one automatically. The bar icon stays hidden while a scan is all clear. It appears when a scan finds something urgent or a warning, and it shows a neutral **?** when a check could not run, for example when `arch-audit` is missing or CISA's KEV list is unavailable. To keep it up while all clear, turn on [Always show icon in bar](../README.md#settings).

To scan on demand:

- Open the OmaKeel bar card or the review board and press **Rescan**, or
- From a terminal:

```bash
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan scan
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan status
```

Results are written to `~/.local/state/omakeel/latest.json`. The scanner never runs in the background unless you turn on one of the optional helpers below.

## Optional: daily scan with a systemd user timer

The timer runs the scan once a day, with a random delay of up to 30 minutes. It runs at the lowest CPU and I/O priority (`Nice=19`, `IOSchedulingClass=idle`).

```bash
PLUGIN=~/.config/omarchy/plugins/io.github.il00k.omakeel
install -Dm644 "$PLUGIN/contrib/systemd/omakeel-scan.service" ~/.config/systemd/user/omakeel-scan.service
install -Dm644 "$PLUGIN/contrib/systemd/omakeel-scan.timer" ~/.config/systemd/user/omakeel-scan.timer
systemctl --user daemon-reload
systemctl --user enable --now omakeel-scan.timer
```

Check it with `systemctl --user list-timers omakeel-scan.timer`. To remove it:

```bash
systemctl --user disable --now omakeel-scan.timer
rm ~/.config/systemd/user/omakeel-scan.{service,timer}
systemctl --user daemon-reload
```

## Optional: rescan after every package change (pacman hook)

This hook asks your systemd user manager to start the scan after each `pacman` transaction. It does not wait for the scan. It needs the user service above.

The hook writes to `/etc`, which OmaKeel will not do for you. Install it by hand:

1. Edit `contrib/pacman/omakeel-scan.hook` and replace `YOUR_USER` with your login name.
2. Install it as root:

```bash
sudo install -Dm644 ~/.config/omarchy/plugins/io.github.il00k.omakeel/contrib/pacman/omakeel-scan.hook \
  /etc/pacman.d/hooks/omakeel-scan.hook
```

Remove it with `sudo rm /etc/pacman.d/hooks/omakeel-scan.hook`.

## Update and remove

```bash
omarchy plugin update io.github.il00k.omakeel     # update, then
omarchy restart shell                              # load the new version
omarchy plugin remove io.github.il00k.omakeel
```

Restart the shell after each update. `omarchy plugin update` puts the new files in place and reloads plugins, but the running shell keeps the QML it has already loaded, so the old board stays until the shell restarts. This was checked with Quickshell 0.3.2.

Removing the plugin leaves your scan data and snoozes in `~/.local/state/omakeel/` and `~/.config/omakeel/`. Delete those directories to clear everything.
