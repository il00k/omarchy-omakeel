# Opt-in intelligence checks

These seven checks add outside data or extra local reads, and each one is
**off by default**. A switch that is off sends nothing, runs nothing and proves
nothing.

The CISA exploited list (KEV) is not one of these switches. It has been part of
the default scan since 1.0, is fetched at most once every 24 hours, and falls
back to the saved copy when the network is down. It goes through the same
HTTPS client as these checks, with its own host list (`www.cisa.gov` only),
port 443, one 15 second budget, checked redirects, and an 8 MiB cap.

Turn a switch on or off from a terminal:

```bash
omakeel-scan config --set osv=on
omakeel-scan config --set firmware=off
```

Settings live in `~/.config/omakeel/config.json`, and `omakeel-scan config`
prints them all. The same file holds the saved board size (see
[board.md](board.md#board-size)).

## The switches

| Switch | Default | What it sends | What it caches | If it cannot run |
| --- | --- | --- | --- | --- |
| `osv` | off | The ecosystem, package name and version of AI coding tools and MCP servers, to `api.osv.dev`. For a fixed version, the advisory id. | 24 hours, `~/.cache/omakeel/osv.json` | One quiet notice, `tool-osv-unavailable`. Other checks still run. |
| `circl` | off | The CVE ids your package findings cite (at most 10 per scan), to `vulnerability.circl.lu`. | 24 hours, `~/.cache/omakeel/circl.json` | One quiet notice, `tool-circl-unavailable`. Findings stay as they were, without the extra details. |
| `kev_notify` | off | Nothing leaves the machine. It sends a desktop notification. | `~/.local/state/omakeel/notified.json` (CVE ids already notified) | One quiet notice, `tool-notify-missing`, when no notification tool is installed. |
| `firmware` | off | Nothing leaves the machine. It runs `fwupdmgr get-updates --json`. | Nothing | One quiet notice, `tool-fwupd-missing` or `tool-fwupd-failed`. |
| `stale_apps` | off | Nothing leaves the machine. It reads files only. | Nothing | Nothing to show when a folder is missing. |
| `docker_updates` | off | The name and tag of each image your running containers follow on Docker Hub (for example `library/nginx:latest`), at most 20 per scan, to `hub.docker.com`. | 24 hours, `~/.cache/omakeel/dockerhub.json` | One quiet notice, `tool-docker-hub-unavailable`. Local Docker findings stay as they were. |
| `docker_deep` | off | Nothing of yours. Trivy downloads its own list of known security holes (about 50 to 80 MB) at most once a day, and reads your images from Docker on this computer. | 24 hours per image id, `~/.cache/omakeel/docker-deep.json`; Trivy keeps its list in `~/.cache/trivy` | One quiet notice each: `tool-trivy-missing`, `tool-trivy-db-stale` or `tool-trivy-db-failed`, `tool-docker-scan-failed` for one image, `tool-docker-scan-pending`, `tool-docker-scan-over`, `tool-docker-images-unread`, `tool-docker-host-failed`, `tool-docker-host-partial`, `tool-docker-kev-unavailable` (Host CVEs off) and `tool-docker-deep-blocked`. All but `tool-trivy-db-stale` turn the bar to **?**. |

The machine scan, `runtimes` and `kernel_cves`, is not one of these switches
either: both are on by default. See [The machine scan](#the-machine-scan-runtimes-and-kernel_cves)
below for what they send.

The local Docker check, `docker`, is not one of these switches: it is on by
default, sends nothing, and runs only read-only Docker commands. See
[scoring.md](scoring.md#docker-containers-and-images-docker-) for what it
reports. `docker_updates` and `docker_deep` need it on.

### `osv`: malware and advisories for AI tools

OmaKeel finds the installed version of each AI coding tool without running it.
It takes the binary on your `PATH`, follows its symlinks to the real file, and
reads the nearest `package.json` with the matching package name. It checks
`@anthropic-ai/claude-code`, `@openai/codex`, `@google/gemini-cli`,
`opencode-ai` and `@modelcontextprotocol/inspector`. MCP packages come from the
agents facts when the scanner has them.

- One batch request per scan, with at most 50 packages. A malicious id (`MAL-`)
  is urgent. Any other advisory is a warning when OSV lists a fixed version for
  that package, or when its detail could not be read this scan. It is quiet only
  when OSV lists no fix for the package. Looking up a fixed version uses one
  request per advisory (at most 20 per scan), cached like the batch. An advisory
  past that cap, or whose detail request failed, keeps an unknown fix and marks
  the lookup incomplete, so snoozes under `intel:osv:` are kept until a later
  scan reads every detail.
- A response over 1 MiB, a bad shape, or a timeout counts as unavailable. The timeout is one 15 second budget for the whole request: the name lookup, connecting, the TLS handshake, the headers, every redirect, and the body. A redirect's own body is held to the same 1 MiB cap.
- Every request goes to port 443. A URL that names any other port is refused.
- A redirect is followed only to an `https://` URL on the same allowlist and port, with no user name or password, and at most 5 times. Any other redirect counts as unavailable.
- When the lookup fails, its findings are left out of that scan and their
  snoozes are kept, because a failed check proves nothing.

### `circl`: CVE details

For each CVE id the package findings cite, OmaKeel asks CIRCL's vulnerability
lookup for a CVSS score, a 300-character plain summary, and the publish date.
Each id is checked against the CVE pattern before any request. The result is
added to that CVE's `cveDetails` entry as a `circl` object, and nothing else
changes.

### `kev_notify`: desktop alerts

After a scan, each urgent package whose CVE is on CISA's exploited list sends
one notification that names the package and its new CVE ids. Each CVE is
notified once. The command is `omarchy-notification-send` when installed,
otherwise `notify-send`, and always runs with an argument list, never a shell.
Snoozed packages do not notify. A failed send is retried on the next scan.

### `firmware`: firmware updates

`fwupdmgr get-updates --json` lists the updates that fwupd already has. Each
device with an update is a warning holding the device name, its version and the
release version. Serial numbers and device ids are never stored. Exit code 2
means fwupd had nothing to do and is shown as no updates.

OmaKeel never runs `fwupdmgr refresh`, `fwupdmgr update`, or anything with `sudo`.

### `stale_apps`: stale user apps

Read only, and limited to your own folders:

- `~/.local/share/applications/*.desktop`: a launcher whose `Exec` program is
  not an existing file and not on `PATH` is listed. `Hidden=true` and
  `NoDisplay=true` entries are skipped, and so are launchers with no `Exec`.
- `~/Applications` and `~/.local/bin`: an `.AppImage` not changed in over 365 days.

Both lists are quiet and capped at 50 entries. A capped or partial listing
proves nothing about the rest, so snoozes under it stay.

### `docker_updates`: newer images on Docker Hub

For each running container that follows a tag on Docker Hub, such as
`nginx:latest` or `grafana/grafana:11`, OmaKeel reads Docker Hub's public tag
page (`https://hub.docker.com/v2/repositories/<name>/tags/<tag>`) and compares
the copy it names with the one on this computer. When they differ, the board
shows a quiet `docker-image-update` finding titled "<container> runs an older
copy of <image> than Docker Hub has". An image that is already over
180 days old shows as an old image instead, with the Docker Hub answer in its
proof.

- Only Docker Hub images are asked about. An image from another registry, one
  built on this computer, one pinned to an exact copy (`@sha256:…`), or one
  whose newer copy is already downloaded is never sent.
- A tag page is not a download. OmaKeel never runs `docker pull` and never
  asks the registry for an image.
- The host list for this check is `hub.docker.com` only, apart from the KEV
  host and the other opt-in hosts, with the same HTTPS rules, 15 second budget
  and 1 MiB cap. A private or deleted repository has no public page (404) and
  is skipped.
- When Docker Hub cannot be reached, or its answer is over 1 MiB, not JSON,
  or nested too deeply to read, the update findings are left out of that
  scan and their snoozes are kept, because a failed check proves nothing. The
  board shows one quiet "Docker Hub could not be checked" note.
  Local Docker findings never depend on Docker Hub, so they do not change or
  wake.

## The machine scan (`runtimes` and `kernel_cves`)

These two checks are on by default, because a flaw in the Node.js or the
kernel you run every day matters as much as one in a pacman package. They
send only what a public security list needs to answer, and nothing about you.

| Switch | Board name | What it sends | To | If it cannot run |
| --- | --- | --- | --- | --- |
| `runtimes` | **Developer tools (Node.js, Python, Go and more)** | Nothing for Node.js: the whole Node.js security list and release list are downloaded. For Go and pnpm, the ecosystem, the name (`stdlib`, `pnpm`) and the version number. For a flaw, its id; for a severity, the CVE id | `raw.githubusercontent.com` (the `nodejs/security-wg` list), `nodejs.org` (`/dist/index.json`), `api.osv.dev`, `vulnerability.circl.lu` | One quiet notice for the lists, or `tool-mise-failed` when mise answers in a way OmaKeel cannot read |
| `kernel_cves` | **Kernel security fixes** | The kernel's upstream version number, such as `7.3.10`, as ecosystem `Linux`, package `Kernel`. For a flaw, its id; for a severity, the CVE id | `api.osv.dev`, `vulnerability.circl.lu` | The same one quiet notice |

- **Read only.** `runtimes.command` is the one list of commands these checks run, and it refuses everything else: `mise ls --json`, each tool's own version command (`node --version`, `python3 --version`, `bun --version`, `deno --version`, `ruby --version`), run only on a file named like the tool, `pacman -Qo` on absolute paths, and `pacman -Q` on the kernel packages. Each runs from `/`, never from a project folder, with a cleaned environment (a fixed `PATH`, `HOME`, and only the folders mise reads from), so `NODE_OPTIONS`, tokens and project settings never reach it. mise writes its own state even when it only lists (`~/.local/state/mise/tracked-configs`), so its state, cache and temporary folders point at a private folder inside `~/.cache/omakeel/` that is removed after the run: nothing of yours outside OmaKeel's cache is written. A version manager's shim is never run. A program, `mise` included, is run for its version only when pacman does not own it (except `mise`), its real file is named like the tool, and both it and its folder are owned by root or you and cannot be changed by anyone else; the resolved file is what runs. Go is never run: its version comes from its install's `VERSION` file, because `go version` can download a newer Go. nvm, asdf and pyenv folders, and mise's install folder when mise cannot be asked, are read by name only. The kernel side reads `/proc/sys/kernel/osrelease`, `/proc/modules` and `modules.builtin`, each with a 1 MiB cap.
- **Cached.** Every answer is saved for 24 hours in `~/.cache/omakeel/machine.json`, so a rescan with a warm cache sends nothing. When a list cannot be reached, a scan stops asking and uses saved answers up to 30 days old, and says so once. Entries older than 30 days are dropped, and at most 600 are kept.
- **Bounded.** At most 40 requests and 100 seconds a scan, through `web.py` on its own host list (`web.MACHINE_HOSTS`), HTTPS on port 443, every redirect checked, and a 2 MiB cap per answer. OSV's kernel answer gets 50 seconds per page, the others 15 seconds.
- **Quiet.** Only Critical and High flaws are findings; see [scoring.md](scoring.md#developer-tools-runtime-cve) and [scoring.md](scoring.md#kernel-security-fixes-kernel-cve). Offline is at most one quiet note, never an alarm.

Turn them off from a terminal:

```bash
omakeel-scan config --set runtimes=off
omakeel-scan config --set kernel_cves=off
```

### `docker_deep`: deep Docker security scan

One switch, off by default, for two closer looks at Docker. Both only read,
and neither uses `sudo`.

- **Risky settings on running containers.** One `docker container inspect`
  with a narrow format that names only each container's id, name and image,
  whether it is privileged, its network mode, and the two paths of each mount.
  It never reads a container's environment, command line or labels. It flags
  privileged mode (`docker-privileged`, **Warning**), Docker's control socket
  `docker.sock` shared into the container, or a folder that holds it such as
  `/run` or `/` (`docker-socket`, **Warning**), and host networking
  (`docker-host-network`, **Quiet**). It does not need Trivy.
- **Images, read by Trivy.** For every image a container uses or a name points
  at, running containers' images first, up to 40 images (the board counts the
  rest as not checked), OmaKeel runs:

  ```
  trivy image --config /dev/null --no-progress --quiet --skip-version-check
    --disable-telemetry --timeout <n>s --image-src docker --format json
    --scanners vuln,secret,misconfig --image-config-scanners misconfig,secret
    --severity HIGH,CRITICAL --list-all-pkgs=false --skip-db-update
    --skip-java-db-update --skip-check-update --offline-scan --ignorefile=
    --secret-config= -- sha256:<image id>
  ```

  It is one fixed list of words, never a shell line, and the only value in it
  is the full image id, checked against `sha256:` and 64 hex digits and given
  after `--`. `--image-src docker` reads Docker's own copy, so nothing is ever
  downloaded from a registry. Licenses are never scanned. `--config /dev/null`
  and a scanner that drops every `TRIVY_*` setting keep a stray `trivy.yaml`
  or environment variable from adding a scanner or a server, and
  `--ignorefile=` and `--secret-config=` (an empty value turns each off) keep a
  `.trivyignore` or `trivy-secret.yaml` in the working folder (the home folder,
  for the daily timer) from hiding a finding. Without Trivy's
  separate Java data (a much larger download that OmaKeel never starts), Java
  archives (`*.jar`, `*.war`, `*.ear`, `*.par`) are skipped with
  `--skip-files`, and the board says so; the rest of the image is still read.

Trivy's report is read by allowlist. For a security hole OmaKeel keeps the id,
the package, the installed and fixed versions, and the severity. For a file
that looks like a key it keeps only the path inside the image, Trivy's rule id
and category, and the severity: never the matched text, the code lines around
it, or anything made from them. For a build setting it keeps the check id, its
title and severity, and only for the image's own settings, not for example
files that ship inside it. Everything else Trivy prints, the image's own
environment variables included, is dropped as it is parsed.

**Daily, and bounded.** Each image's result is cached for 24 hours by image
id, so a rescan the same day reads no image and runs no Trivy, and a new copy
of an image is read at once. Before reading any image, OmaKeel asks
`trivy version --config /dev/null --format json` how old Trivy's list is, and runs
`trivy image --download-db-only` only when it is over a day old and no
download was tried in the last day, or when there is none. Offline with an
older list, images are still read with it and the board says "Using older
vulnerability data". Each command has a timeout, the whole pass has a
6 minute budget, images are read one at a time, and Trivy's answer is capped
at 16 MiB. An image that does not fit waits for the next scan
(`tool-docker-scan-pending`), and one that fails is one quiet "Could not check
the image" row. Neither is ever an all clear, and neither touches the other
images. The cache file is written atomically, readable by you only, has a
schema number, and is checked again field by field when read, so a broken or
edited cache is ignored.

Every CVE id of an image is kept, with no cap beyond Trivy's 16 MiB report,
and the KEV match, the fingerprint and the critical and fixable counts use
all of them, not only the 150 listed in detail, so a known-exploited or
fixable one is never missed. The card itself lists up to 300 CVE ids, KEV
ones first, with details for the 150 most serious. A report counts as read only when it is
Trivy's own (schema 2) for this image; `{}` or a report for another image is
"Could not check the image".

The accepted shape is exactly what real Trivy 0.77 writes, captured from six local images (alpine, a Debian
service, a Node.js image, a static Go binary close to a scratch image, and two app images, one with Java
archives). Every report had `SchemaVersion` 2, `ArtifactType` `container_image`, and exactly one image config
entry (`Class` `config`, `Type` `dockerfile`, `Target` the image id). The other entries were `os-pkgs` and
`lang-pkgs` (the Go binary image had no `os-pkgs` at all), plus `secret` for a file with a key. A `secret`
entry can have no `Secrets` key at all: Trivy keeps the entry for a file whose only hits were below High
after the severity filter removed them (seen on two recipesage api images), and it means no serious secret
in that file. A clean entry
leaves its list out; it is never `null` or empty. With only High and Critical asked for, every row's
`Severity` is `HIGH` or `CRITICAL`, spelled so. A hole's `Status` is one of Trivy's own (`affected`, `fixed`,
`fix_deferred`, `will_not_fix` were seen), a `fixed` hole names its `FixedVersion`, and a misconfiguration is
listed only with `Status` `FAIL`. Anything else, of any scanner (another severity spelling, a missing or null
field, an unknown status, class or field, a row OmaKeel cannot read), makes the image "Could not check the
image": never clean, never cached as read. A cached entry is checked against the same rules and must agree
with itself. A scan served
wholly from the cache still says when the reports were read with older data,
and the cache file drops its biggest reports first rather than grow past the 4 MiB
OmaKeel reads back, so one huge image is read again instead of every other one. With the host CVE check off, the deep scan reads OmaKeel's
own saved KEV list; when there is none, the board says no card could be
marked **Urgent**.

**Scoring.** One card per image for its security holes (`docker-image-vulns`):
**Urgent** when one is on CISA's exploited list (KEV, OmaKeel's own saved
copy) and a running container uses the image, **Warning** for a KEV hole in an
image no container runs, or a fixable High or Critical hole in a running
container's image, and **Quiet** otherwise. A file that looks like a key
(`docker-image-secret`) is a **Warning**. Running as root (`docker-image-root`)
and other risky build settings (`docker-image-misconfig`) are **Quiet**. See
[scoring.md](scoring.md#deep-docker-security-scan-docker_deep).

## Prerequisite chooser

Every scan writes `prereqs` to `latest.json`. It lists the optional tools that
the enabled checks rely on:

```json
{"tool": "fwupdmgr", "feature": "firmware", "label": "firmware", "present": false,
 "needed": true, "package": "fwupd", "command": "sudo pacman -Syu --needed fwupd"}
```

`feature` is the switch key the board matches on, and `label` is the words it
shows after "Needed for". `needed` is false when the tool, or a tool that does
the same job, is present: `notify-send` and `omarchy-notification-send` both
send the desktop alert, so either one on `PATH` keeps the other off the board. The command is text to copy. OmaKeel never runs it.

| Tool | Package | Relevant when |
| --- | --- | --- |
| `arch-audit` | `arch-audit` | `host_cves` (host CVEs) |
| `checkupdates` | `pacman-contrib` | `host_cves` (verified fixes) |
| `fwupdmgr` | `fwupd` | `firmware` |
| `notify-send` | `libnotify` | `kev_notify` |
| `omarchy-notification-send` | `omarchy` | `kev_notify` |
| `ss` | `iproute2` | `exposure` (ports) |
| `docker` | `docker` | `exposure` (Docker publishing) |
| `trivy` | `trivy` | `docker_deep` (Deep Docker security scan) |

`present` is a `PATH` lookup. The `command` is text for you to read and copy.
OmaKeel never runs it, and it never installs anything.

## Finding kinds

Each intelligence finding has the usual fields (`id`, `kind`, `level`, `params`,
`installed`, `fixed`, `fix`, `reach`, `candidates`, `evidence`). `reach` is
`none` unless the kind says where the risk is: `container` for
`docker-image-update` and for a deep Docker scan card whose image a running
container uses, `image` for one no container runs and for
`tool-docker-scan-failed`, `runtime-active`, `runtime-installed` or
`runtime-unsure` for `runtime-cve`, and `exposure-active`,
`exposure-not-loaded`, `exposure-reboot` or `exposure-unknown` for
`kernel-cve`. `fix` is the command to copy, or `null` when there is none: the
install command on a tool notice that names one, `docker pull` or the Docker
Compose command on `docker-image-update`, `mise` or `nvm` on `runtime-cve`,
`omarchy update` or `systemctl reboot` on `kernel-cve`, and `docker pull` on a
deep scan image card that offers a download. OmaKeel never runs any of them.
`params` lists the values the i18n strings fill, in order: `%1`, `%2`, and so
on, up to `%5` for `runtime-cve`, `kernel-cve` and `docker-image-vulns`.

Each kind's `.fix` key is the Recommended fix card's guidance, filled from the same `params`.

| Kind | Level | `params` (in order) | i18n key |
| --- | --- | --- | --- |
| `osv-malicious` | urgent | `ecosystem`, `package`, `version`, `id` | `intel.osv-malicious.*` |
| `osv-advisory` | warning if `fixed` is a version or unknown, quiet if `fixed` is empty | `ecosystem`, `package`, `version`, `id` | `intel.osv-advisory.*` (`fixed` is the fixed version, or empty) |
| `firmware-update` | warning | `device`, `version`, `release` | `intel.firmware-update.*` |
| `stale-app` | quiet | `name`, `program` | `intel.stale-app.*` |
| `stale-app` (AppImage) | quiet | `name`, `kind` (`appimage`), `age_days` | `intel.stale-appimage.*` |
| `tool-osv-unavailable` | quiet | none | `intel.tool.osv-unavailable.*` |
| `tool-circl-unavailable` | quiet | none | `intel.tool.circl-unavailable.*` |
| `tool-fwupd-missing` | quiet | none, `fix` is the install command | `intel.tool.fwupd-missing.*` |
| `tool-fwupd-failed` | quiet | `error` | `intel.tool.fwupd-failed.*` |
| `tool-notify-missing` | quiet | none, `fix` is the install command | `intel.tool.notify-missing.*` |
| `docker-image-update` | quiet | `container`, `image`, `built`, `age`, `imageId`, `newer`, `compose`, `pinned` | `docker.update.*` |
| `tool-docker-hub-unavailable` | quiet | none | `docker.tool.hub-unavailable.*` |
| `runtime-cve` | urgent, warning or quiet (see [scoring.md](scoring.md#developer-tools-runtime-cve)) | `label`, `version` (as `installed`), `fixed`, `name`, `where` | `machine.runtime.*` |
| `kernel-cve` | urgent, warning or quiet (see [scoring.md](scoring.md#kernel-security-fixes-kernel-cve)) | `running`, `fixed`, `cve`, `modules`, `installed` | `machine.kernel.*` |
| `tool-mise-failed` | quiet | none | `machine.tool.mise.*` |
| `tool-machine-feeds-unavailable` | quiet | none | `machine.tool.feeds.*` |
| `tool-machine-feeds-stale` | quiet | `savedAt` | `machine.tool.feeds-stale.*` |
| `docker-image-vulns` | urgent, warning or quiet (above) | `image`, `critical`, `high`, `fixable`, `total` (also `imageId`, `local`, `kevCount`) | `deep.vulns.*` |
| `docker-image-secret` | warning | `image`, `count` (also `imageId`, `local`, `files`, `rules`) | `deep.secret.*` |
| `docker-image-root` | quiet | `image` (also `imageId`, `local`) | `deep.root.*` |
| `docker-image-misconfig` | quiet | `image` (also `imageId`, `local`, `checks`) | `deep.misconfig.*` |
| `docker-privileged` | warning | `container`, `image` | `deep.privileged.*` |
| `docker-socket` | warning | `container`, `image` | `deep.socket.*` |
| `docker-host-network` | quiet | `container`, `image` | `deep.host-network.*` |
| `tool-trivy-missing` | quiet | none, `fix` is the install command | `deep.tool.trivy-missing.*` |
| `tool-trivy-db-stale`, `tool-trivy-db-failed` | quiet | none | `deep.tool.db-stale.*`, `deep.tool.db-failed.*` |
| `tool-docker-scan-failed` | quiet | `image`, `reason` | `deep.tool.scan-failed.*` |
| `tool-docker-scan-pending` | quiet | `count` | `deep.tool.scan-pending.*` |
| `tool-docker-host-failed` | quiet | `reason` | `deep.tool.host-failed.*` |
| `tool-docker-host-partial` | quiet | `count` | `deep.tool.host-partial.*` |
| `tool-docker-scan-over` | quiet | `count`, `max` | `deep.tool.scan-over.*` |
| `tool-docker-kev-unavailable` | quiet (only with Host CVEs off) | none | `deep.tool.kev-unavailable.*` |
| `tool-docker-images-unread` | quiet | `count` | `deep.tool.images-unread.*` |
| `tool-docker-deep-blocked` | quiet | none | `deep.tool.blocked.*` |

Finding ids: `intel:osv:<ecosystem>:<name>:<advisory>`,
`intel:firmware:<device-slug>`, `intel:stale:launcher:<file name>`,
`intel:stale:appimage:<file name>`, `docker:update:<container name>`,
`tool:docker-hub`, `runtime:<tool>:<version>`, `kernel-cve:<CVE id>`,
`tool:mise`, and `tool:machine-feeds`. A `runtime-cve` finding's `reach` is
`runtime-active`, `runtime-installed` or `runtime-unsure`, and a `kernel-cve`
finding's is its exposure: `exposure-active`, `exposure-not-loaded`,
`exposure-reboot` or `exposure-unknown`.

The deep Docker scan's ids name the image by the first 12 hex digits of its
id, so the same CVE in two images is two cards that never share an id:
`docker:vuln:<image id>`, `docker:secret:<image id>`, `docker:root:<image id>`,
`docker:misconfig:<image id>` and `tool:docker-scan:<image id>`. Its container
ids name the container: `docker:privileged:<name>`, `docker:socket:<name>`,
`docker:hostnet:<name>`. Its notices are `tool:trivy-missing`, `tool:trivy-db`,
`tool:docker-scan-pending`, `tool:docker-host-failed`,
`tool:docker-host-partial`, `tool:docker-scan-over`, `tool:docker-kev`,
`tool:docker-images-unread` and `tool:docker-deep`. Whether a container runs
the image is kept outside `params`, so a container starting or stopping never
wakes a snooze on its image.

Intelligence findings take part in snoozing like any other finding. A snooze
wakes when the installed version, the fixed version, or the severity changes.
An OSV advisory that OSV lists no fix for, or whose fix could not be read this
scan, is the same state: it does not wake the snooze. Only a fixed version
appearing wakes it, as `fix-available`.

The `circl` object on `cveDetails` entries holds `cvss`, `summary` and
`published`. It is present only when CIRCL answered.

`prereqs` is the list described above. It is always written, even when every
switch is off, because it only reads `PATH` and the config.

## What never happens

- Nothing is installed or updated. The one thing refreshed is Trivy's own list
  of known security holes, in Trivy's cache, at most once a day, and only with
  `docker_deep` on.
- No `npx`, `uvx`, MCP server or package manager is executed. The only programs
  the opt-in checks run are `fwupdmgr` (`firmware`), a notification tool
  (`kev_notify`) and `trivy` (`docker_deep`), each with a fixed argument list.
  The machine scan runs only the read-only commands listed in
  [The machine scan](#the-machine-scan-runtimes-and-kernel_cves).
- No Docker image is pulled, and no container is started, stopped or changed.
- No request carries a key, a token, a home-folder path, or anything beyond
  package names, versions, CVE ids, and public Docker Hub image names and tags.
- No version manager, project script or shim is run, and no command runs from a
  project folder.
- With every switch off, a scan makes the same calls as before this feature.
