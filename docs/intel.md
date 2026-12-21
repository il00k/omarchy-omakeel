# Opt-in intelligence checks

These five checks add outside data or extra local reads, and each one is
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

`present` is a `PATH` lookup. The `command` is text for you to read and copy.
OmaKeel never runs it, and it never installs anything.

## Finding kinds

Each intelligence finding has the usual fields (`id`, `kind`, `level`, `params`,
`installed`, `fixed`, `fix`, `reach`, `candidates`, `evidence`). `reach` is
always `none`, and `fix` is only set on the two tool notices. `params` lists
the values the i18n strings fill, in order: `%1`, `%2`, `%3`.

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

Finding ids: `intel:osv:<ecosystem>:<name>:<advisory>`,
`intel:firmware:<device-slug>`, `intel:stale:launcher:<file name>`, and
`intel:stale:appimage:<file name>`.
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

- Nothing is installed, updated or refreshed.
- No binary, `npx`, `uvx`, MCP server or package manager is executed.
- No request carries a key, a token, a home-folder path, or anything beyond
  package names, versions and CVE ids.
- With every switch off, a scan makes the same calls as before this feature.
