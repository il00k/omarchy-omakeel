# Scoring rules

OmaKeel gives every finding one of three levels. Only **Urgent** and **Warning** light the bar. **Quiet** appears on the review board only.

The rules live in `lib/omakeel/model.py` (`level_of`). The bar icon follows the highest level present.

| Level | Colour | Bar | Meaning |
| --- | --- | --- | --- |
| Urgent | red | shown | Act now. Something is exploitable or reachable from your network. |
| Warning | amber | shown | Act soon. A fix is ready, or a protection is off. |
| Quiet | none | board only | Recorded for your awareness. |

## Vulnerable packages (`cve-package`)

Source: [arch-audit](https://gitlab.archlinux.org/archlinux/arch-audit) for installed packages, plus CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) list for the exploited mark.

| Condition | Level |
| --- | --- |
| The CVE is on CISA's KEV list | **Urgent**, even with no fix yet |
| Fix available, severity High or Critical, and a running program or listening port loads the package | **Urgent** |
| Fix available, severity High or Critical | **Warning** |
| Anything else (no fix yet, or low/medium severity) | **Quiet** |

- "Loaded" means a readable running process executes or maps a file the package owns (file list from `pacman -Ql`, process files from `/proc/<pid>/exe` and `/proc/<pid>/maps`). Processes owned by other users are not visible, so a package used only by them is not marked loaded.
- KEV matches are exact CVE ids. The KEV feed is cached for 24 hours. If the fetch fails, OmaKeel uses the last cached copy and shows a quiet "saved copy" notice. With no cache at all, it shows a quiet "not available" notice. Either way, every other check still runs.

## Kernel (`kernel-reboot`)

A newer kernel from the same package base (`/usr/lib/modules/<name>/pkgbase`) is installed but the running kernel is older. Fixes in the kernel only apply after a reboot.

- **Urgent** whenever a newer installed kernel exists.
- If the running kernel's module directory is gone (pacman removes it on upgrade), every installed kernel with a pkgbase is a candidate.

## Firewall (`firewall-off`)

Read from `/etc/ufw/ufw.conf` (`ENABLED=`) and `/etc/default/ufw` (`DEFAULT_INPUT_POLICY`). Neither file needs root.

- **Warning** when ufw is disabled, or not installed.
- If ufw's state cannot be read, the firewall is reported as unknown (a quiet notice). Listeners are then treated as **not blocked**, which is the conservative choice.

## Listening ports (`exposure-listener`)

Only sockets bound to a wildcard address (`0.0.0.0`, `::`, `*`) count. These are excluded on purpose:

- `127.0.0.1` and `::1` (loopback)
- `100.64.0.0/10` (Tailscale CGNAT range)

A port counts as **blocked** only when ufw is active and its input policy is DROP or REJECT.

| Condition | Level |
| --- | --- |
| Not blocked by ufw | **Urgent** |
| Blocked, and the port is new since the last scan | **Warning** |
| Blocked, and already known | **Quiet** |

## Docker (`exposure-docker`)

A container port published on every interface (`0.0.0.0` or `::`). Docker writes its own iptables rules, so ufw does not see these ports.

- Always **Urgent**. Publish the port on `127.0.0.1` instead, or put it behind a reverse proxy.
- A published range of up to 256 ports gives one finding per port. A wider range is one finding for the whole range, with an id such as `exposure:udp:30000-40000`. The per-port `docker-proxy` listeners Docker starts for that range are part of the same finding, including those `ss` shows without a process name because they run as root. A named program listening inside the range is still its own finding.

## Drift

Each scan is compared with the previous one, by finding id.

- `+N new` counts findings that were not in the previous scan.
- `-N resolved` counts findings that disappeared.
- Drift is unknown on the first scan. The card and the board show no drift line then.

A new listener that is blocked is a **Warning**, not Urgent. A new listener that is open is **Urgent**.

## Tool notices (`tool-*`)

Non-blocking hints about what could not be checked (arch-audit missing or failing, KEV unavailable or stale, ufw state unknown, `ss` unavailable). These are always **Quiet**, so one missing tool never lights the bar. The other checks still run.

## Decision summary

- KEV overrides the quiet rule: an exploited CVE is urgent even without a fix.
- A loaded vulnerable package is urgent only when it is High or Critical and has a fix. Otherwise it is at most a warning.
- Unknown firewall state is treated as not blocking.
- Wildcard listeners behind a DROP firewall are quiet once known, and warnings while new.
- Docker wildcard ports are always urgent.
