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

- "Loaded" means a readable running process executes or maps a file the package owns (file list from `pacman -Ql`, process files from `/proc/<pid>/exe` and `/proc/<pid>/maps`). Processes owned by root or other users are not visible, so a package used only by them is not marked loaded. The board says how many processes it could not see, as "not visible without root", rather than claiming nothing loads the package. The level stays the same.
- KEV matches are exact CVE ids. The KEV feed is cached for 24 hours. If the fetch fails, OmaKeel uses the last cached copy and shows a quiet "saved copy" notice. With no cache at all, it shows a quiet "not available" notice. Either way, every other check still runs.

### Verified fixes

"Fix available" in the table above means arch-audit lists a fixed version. The level comes from that advisory, so the fix check never moves a finding between levels. Its job is to tell you whether pacman can actually install the fix, and it is shown on the board as the **Recommended fix** card.

Each package is checked against your configured mirror with stock `checkupdates` (from `pacman-contrib`), and versions are compared exactly as pacman's `vercmp` does, epochs included. `checkupdates` syncs a private copy of the database under `/tmp`, so it needs no `sudo` and never touches pacman's own database. It runs only when an advisory has a fixed version.

| State | Shown when | What the board tells you |
| --- | --- | --- |
| `available` | Your mirror has an update at or past every advisory's fixed version | The fix is available now. Run `omarchy update` (or `sudo pacman -Syu` outside Omarchy). The command is copied, never run. |
| `partial` | Your mirror's update fixes some of the package's advisories, and the rest have no released fix | The update fixes some of these CVEs now, and Arch has no released fix for the rest. Run `omarchy update` (or `sudo pacman -Syu`). |
| `partial-pending` | Your mirror's update fixes some advisories, and Arch has a newer fix for the rest that your mirror does not have yet | The update fixes some of these CVEs now. Run it, then run it again once your mirror has the newer fix. If some of the rest have no released fix at all, the guidance says so instead of claiming Arch fixed them. |
| `pending` | Arch lists a fix for at least one advisory, but your mirror has no update yet, or only an older one | Fixed upstream, not on your mirror yet. Update later, or pick a faster mirror. |
| `unverified` | `checkupdates` failed (for example offline) or is not installed | OmaKeel could not verify your mirror. Run the update once you are online, or install `pacman-contrib`. |
| `not-in-repos` | No configured repository provides the package (`pacman -Qm`, for example an AUR or local build) | A system upgrade cannot fix it. Update the package from its source. |
| `no-arch-fix` | No advisory has a fixed version outside Testing, and your mirror has no update that carries one | Nothing to install today. Watch for an update. |

A package often has several advisories. One fixed advisory is enough for `partial`, `partial-pending`, or `pending`, so an unfixed advisory beside it never hides the update. A fix that is still in Testing counts only when your mirror already carries it. OmaKeel says Arch has no fix for the rest only when no remaining advisory has a released fix.

OmaKeel never suggests a partial upgrade such as `pacman -S <pkg>` or `pacman -Sy`. Every package fix is a full upgrade.

The level does not depend on the fix check, so `not-in-repos` and `pending` keep the level the advisory gives. Because the level and `fixed` come from the advisory, a repository update never changes a finding's identity or a snooze.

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

## Docker containers and images (`docker-*`)

From the `docker` check, on by default. It reads your containers and images with read-only Docker commands and never downloads, stops, removes or changes anything. It looks only at containers that are running.

| Finding | Condition | Level |
| --- | --- | --- |
| `docker-image-old` | The image a running container uses was built 180 to 364 days ago | **Quiet** |
| `docker-image-old` | Built 365 days ago or more | **Warning** |
| `docker-image-replaced` | A newer copy of the container's image is already downloaded, but the container still runs the old one | **Quiet**, or **Warning** when the old copy was built 365 days ago or more |
| `docker-image-update` | Opt-in `docker_updates` only: Docker Hub lists a newer copy than the one on this computer, and the image is under 180 days old. An older image shows as `docker-image-old` instead, with Docker Hub's answer in its proof | **Quiet** |
| `docker-dangling-images` | Images with no name that no container uses take 1 GB or more | **Quiet** |
| `tool-docker-denied`, `tool-docker-failed`, `tool-docker-hub-unavailable` | Docker refused this user, did not answer in time or answered with something OmaKeel could not read, or Docker Hub could not be reached | **Quiet** |

- An old image alone is for your awareness, so it stays **Quiet** and off the bar. Past a year it very likely misses security fixes, so it becomes a **Warning**.
- No finding from this check is ever **Urgent**. This check does not scan images for CVEs: it says only how old an image is, never that it is vulnerable. The opt-in deep scan below reads images for known security holes, and only its findings can be **Urgent**.
- Some images are built with a fixed placeholder date, such as 1970-01-01, so that two builds are byte for byte the same. A build date before 2013, or in the future, says nothing about age, and such an image is never called old.
- An image pinned to one exact copy (a reference ending in `@sha256:…`) is never called replaced, and its fix does not suggest downloading it again.
- A copy counts as newer only when its build date is later than the one the container runs, and both dates are real. When the image's name now points at a different image that is older or has no real date, OmaKeel never calls it newer and offers no command, because starting the container again or downloading could switch it to that other image. The proof says the name now points at a different image, not a newer one, and the fix says to decide which copy you want and, to keep the current one, to set the container to it by its image id or give it its own name before creating the container again. It never says to recreate the container as before.
- A container whose details OmaKeel cannot read (for example a Docker Compose label with a tab or a line break in it) is left out on its own. The other containers are still checked, so one odd container never hides another one's finding.
- Docker not installed, or its daemon not running, adds nothing. There is nothing to check, so there is nothing to say. The ports check behaves the same way.
- Unused images below 1 GB add nothing. The size is the sum of the images, and images share parts, so deleting them may free less.

Each finding's level, fingerprint and id stay the same from one day to the next. The age in days is in the proof only, so a snooze does not wake every day. It wakes when the image changes, when a newer copy is downloaded, or when the image passes a year. Unused images wake a snooze only when they grow past the next step: 1, 2, 5, 10, 20, 50, 100, 200 or 500 GB.

Every Docker image finding, the year-old **Warning** included, can be dismissed as expected, because keeping an older image on purpose (for example a database version your app needs) is your choice. A dismissal ends when the container gets another image, when a newer copy is downloaded, or when the image passes a year. The three notices cannot be dismissed for good, like every check that cannot run. See [snoozes.md](snoozes.md#what-cannot-be-dismissed).

## Deep Docker security scan (`docker_deep`)

> In review, coming in v1.5.0 (issue #38). Not released yet.

From the opt-in `docker_deep` switch, off by default, which needs the `docker` check on. It reads images with Trivy and running containers' settings with one narrow `docker container inspect`, never with `sudo`, and changes nothing. What it sends, caches and runs is in [intel.md](intel.md#docker_deep-deep-docker-security-scan).

| Finding | Condition | Level |
| --- | --- | --- |
| `docker-image-vulns` | A High or Critical CVE on CISA's exploited list (KEV), in an image a running container uses | **Urgent** |
| `docker-image-vulns` | A KEV CVE in an image no container runs, or a High or Critical CVE with a fixed version in a running container's image | **Warning** |
| `docker-image-vulns` | Any other High or Critical CVE: no fix yet, or an image no container runs, and none of its CVEs on the KEV list | **Quiet** |
| `docker-image-secret` | A file in the image looks like it holds a password, token or private key (Trivy, High or Critical) | **Warning** |
| `docker-image-root` | The image names no normal user, so it runs as root (Trivy's `DS-0002`) | **Quiet** |
| `docker-image-misconfig` | Other High or Critical build settings in the image's own configuration | **Quiet** |
| `docker-privileged` | A running container is privileged | **Warning** |
| `docker-socket` | A running container has Docker's control socket (`docker.sock`), or a folder that holds it (`/`, `/run`, `/var/run`), from this computer | **Warning** |
| `docker-host-network` | A running container uses host networking | **Quiet** |
| `tool-trivy-missing`, `tool-trivy-db-stale`, `tool-trivy-db-failed`, `tool-docker-scan-failed`, `tool-docker-scan-pending`, `tool-docker-host-failed`, `tool-docker-host-partial`, `tool-docker-scan-over`, `tool-docker-kev-unavailable`, `tool-docker-images-unread`, `tool-docker-deep-blocked` | Trivy is not installed, its list is old or missing, one image could not be read, some images wait for the next scan or are past the 40 OmaKeel reads, the settings of all or some running containers could not be read, (with Host CVEs off) CISA's exploited list could not be read, Docker did not describe some images, or Docker refused or failed so the deep scan did not run | **Quiet**. Every one but the older list is a gap in what was checked, so while one shows and nothing is urgent or a warning, the bar shows **?** instead of all clear, like arch-audit missing |

- It mirrors the package rules above: being exploited now (KEV) and in use (a running container, like a loaded package) is what makes a hole urgent. Most images carry many unfixed base-system holes, so those stay **Quiet** and off the bar.
- The fix downloads the tag the running container started from. A container pinned to one exact copy (`@sha256:`) gets no download command, because downloading again gives the same copy; the card says to change the pin. An image built on this computer says to build it again.
- One card per image lists up to 300 CVEs, known-exploited ones first, with the package, the installed version and the fixed one for the 150 most serious. The level, the counts, the KEV match and the fingerprint use every hole, also past the list. Only Medium, Low and Unknown holes are left out. Its id holds the image id, so the same CVE in two images is two cards.
- Whether a container runs the image is not in the fingerprint, so stopping or starting a container never wakes a snooze. A new CVE, a fix appearing, or a change in severity does.
- A running container whose settings cannot be read (a name longer than 128 characters, more than 200 mounts, gone between listing and reading, or more than 200 running) is left out on its own, is counted, proves nothing, and the **Checks** card then says its settings were not all checked instead of showing all clear.
- Privileged mode and a shared `docker.sock` are a **Warning**, not **Urgent**, because you set them yourself when you created the container, and some tools need them. You can dismiss them as expected. Host networking is **Quiet**: its open ports already show up in the listening ports check.
- A file that looks like a key can be dismissed as expected, because public images often ship harmless test keys. OmaKeel never shows the key, only where the file is.
- A KEV hole in a running container is **Urgent**, so it cannot be dismissed for good. The notices cannot be dismissed either. An image that could not be read, or waits for the next scan, proves nothing: its earlier snoozes and dismissals are kept.

## Drift

Each scan is compared with the previous one, by finding id.

- `+N new` counts findings that were not in the previous scan.
- `-N resolved` counts findings that disappeared.
- Drift is unknown on the first scan. The card and the board show no drift line then.

A new listener that is blocked is a **Warning**, not Urgent. A new listener that is open is **Urgent**.

## Tool notices (`tool-*`)

Non-blocking hints about what could not be checked (arch-audit missing or failing, KEV unavailable or stale, ufw state unknown, `ss` unavailable). These are always **Quiet**, so one missing tool never turns the bar red or amber. The other checks still run.

Three of them mean a whole check is missing: arch-audit missing, arch-audit failed, and KEV not available. When nothing is urgent or a warning, those show a neutral **?** on the bar instead of hiding it, so a partial scan never looks all clear. A snooze does not hide the **?**. Switching the category off does. A stale KEV copy still covers its check, so it does not show the **?**.

## AI agent and MCP findings (`agent-*`)

These come from the static audit of your agent and MCP setup. The rules, the OWASP mapping, the levels, and the redaction promise are in [agent-audit.md](agent-audit.md). In short, a plaintext key or a credential file readable by others is **Warning** (**Urgent** when the file is world-readable and the key looks live), a base URL that sends requests to an unknown host is **Urgent**, bypass flags and hidden or injected text are **Warning**, and a symlink that leaves your home folder is **Quiet**. A changed MCP server or skill is **Warning** when it is new, and **Quiet** after it has been seen. A config that gained a riskier setting since you last accepted it is **Warning** until you pin or snooze it.

## Opt-in intelligence (`osv-*`, `firmware-update`, `stale-app`)

A known malicious package from OSV is **Urgent**. An OSV advisory is **Warning** when a fixed version exists, and **Quiet** otherwise. A firmware update is **Warning**. A stale launcher or AppImage is **Quiet**. These checks are off by default; see [intel.md](intel.md).

## Recommended fixes for other findings

Kernel, firewall, listening-port, and Docker findings each have a plain description and a labeled **Recommended fix** on the board. The fix is always shown, even when there is no command to copy.

- **Kernel:** save your work and reboot, because a kernel update runs only after a reboot.
- **Firewall off or missing:** turn ufw on, or install it first. Over SSH, allow SSH before enabling it. The commands are copied, never run.
- **Open port:** turn ufw on with a deny-incoming policy, or bind the service to `127.0.0.1` when only this machine needs it.
- **Blocked port:** ufw already blocks it from the network, so binding it to `127.0.0.1` is enough when nothing else needs it.
- **Docker port:** publish it on `127.0.0.1` and recreate the container. Docker writes its own rules, so ufw cannot block it.

## Decision summary

- KEV overrides the quiet rule: an exploited CVE is urgent even without a fix.
- A loaded vulnerable package is urgent only when it is High or Critical and has a fix. Otherwise it is at most a warning.
- Unknown firewall state is treated as not blocking.
- Wildcard listeners behind a DROP firewall are quiet once known, and warnings while new.
- Docker wildcard ports are always urgent.
- A Docker image is a warning only when it was built over a year ago. Otherwise an old or replaced image is quiet, and no Docker posture finding is urgent.
- With the opt-in deep scan, a KEV CVE in a running container's image is urgent. A KEV CVE in an image no container runs, or a fixable High or Critical one in a running container's image, is a warning, and the rest are quiet. A card or "could not check" notice the scan could not check again (an image not read, or a running container whose settings were not read) is never counted as resolved, and the bar shows **?** for it. A privileged container, a shared `docker.sock` and a file that looks like a key are warnings.
