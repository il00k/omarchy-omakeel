# Architecture

OmaKeel has two halves that only share one file: a stdlib Python scanner that writes `latest.json`, and QML surfaces that read it.

```
            +----------------------------+
 timer, hook|  bin/omakeel-scan (Python) |  writes latest.json, previous.json,
 Rescan ---->  lib/omakeel/cli.py         |  snoozes.json, config.json, kev.json
            +-------------+--------------+
                          |  one file, atomic replace
                          v
            ~/.local/state/omakeel/latest.json
                          |  FileView watchChanges, reloads on change
                          v
            +----------------------------+     +----------------------------+
            |  BarWidget.qml             |     |  Panel.qml                 |
            |  icon + compact peek       |     |  full review board         |
            +----------------------------+     +----------------------------+
                          \                         /
                           \                       /
                            v                     v
                                 Model.js
```

The widget and the board never poll. They only read `latest.json`, and they reload when the file changes or when they open. They never load the file directly: a `FileView` with `preload: false` and `blockAllReads: true` only watches it, and each change runs `omakeel-scan read-latest`, which refuses a file over 4 MiB, a symlink, or anything that is not a regular file before reading it, and otherwise prints at most 4 MiB. So an oversized state file cannot fill the shell's memory. They start the scanner only on Rescan, on first run (when no scan exists), after a config switch, or when you press a button on a finding: **Acknowledge 7d**, **Acknowledge 30d**, **Un-snooze**, **Pin this change** (`agents-pin --finding <id> --expect <token>`, which rescans unless it refuses with exit 2 or 4), **Dismiss as expected** (`dismiss`, which rescans), or **Restore finding** (`unsnooze`). Those buttons are off while the scanner runs. Saving the board size runs `omakeel-scan config --set`, which starts no scan. On first run both may start it, so they run `omakeel-scan scan --if-missing`: it checks for `latest.json` after it takes the scan lock, so the second run waits for the first and then stops.

The plugin is one Omarchy plugin (`io.github.il00k.omakeel`) with two kinds: `bar-widget` (`BarWidget.qml`) and `panel` (`Panel.qml`). Once `panel` is declared, `omarchy-shell shell summon|toggle|hide` for this id routes to `Panel.qml`. The bar widget therefore does not register IPC handlers for those verbs.

## Scanner (`lib/omakeel/`)

Layered so that the logic is testable without touching the real system.

| Module | Role | Side effects |
| --- | --- | --- |
| `parse.py` | Parses every external format at the boundary: `ss`, `docker ps`, the Docker container and image listings, arch-audit JSON (including each advisory's type), `pacman -Q`/`-Ql`/`-Qmq`, `checkupdates`, `/proc` maps, ufw config, KEV JSON, and version compare (a port of pacman's `vercmp`, checked against the stock binary in the tests). Every JSON answer from outside (KEV, arch-audit, OSV, CIRCL, fwupd, Docker and Docker Hub) is read with `load_json`, so JSON nested too deeply to read counts as unreadable and never stops the scan | None |
| `model.py` | Turns facts into findings with levels, fingerprints, and drift. Holds the scoring rules | None |
| `snooze.py` | Snooze and dismissal records, expiry, auto-wake rules, and `dismiss_refusal`, the one rule for what may be dismissed | None |
| `kev.py` | KEV cache with a 24-hour TTL and stale fallback | Reads and writes the cache through `state` |
| `agents.py` | Static audit of the AI agent and MCP setup under your home folder: rules, redaction, symlink checks, shared-server view, and the pinned drift baseline. Reads text only and executes nothing (see [agent-audit.md](agent-audit.md)) | Reads the agent folders with `lstat`, writes the baseline through `state` |
| `docker.py` | The Docker posture check (see [scoring.md](scoring.md#docker-containers-and-images-docker-)). `command` builds every docker argv OmaKeel runs, the ports check's `docker ps` included, and raises `Refused` for any subcommand, flag, format or argument outside `READ_ONLY`: `ps`, `container ls`, `container inspect`, `image ls` and `image inspect`, each with OmaKeel's own format. The formats name ids, names, image references, build dates, sizes and the two Docker Compose project labels only, so environment variables, command lines, mounts and other labels are never read. Every value is checked against Docker's own shapes in `parse.py`. A container's first proof line starts with its 12-character image id, so the 240-character cut on proof lines never removes the id that the moved-image fix points at. A Compose folder is kept only when it holds letters, digits, spaces and `. / _ + @ % , : = ~ -`, because the board shows it, copies it, and tells you to open a terminal there; one with a character a shell acts on is dropped. Anything shaped like a key is redacted. A fix command that would need redacting is not offered at all, because `[redacted]` pasted into a shell is a pattern that can match a file name. Each command has an 8 second timeout and a 4 MiB output cap. Docker missing or stopped is silent; permission denied or unreadable output is one quiet `tool:docker-cli` notice | Runs read-only `docker` commands through the injected runner |
| `dockerhub.py` | The opt-in `docker_updates` lookup: the digest a Docker Hub tag points at, from its public tag page, cached for 24 hours, at most 20 a scan | Network only through `web.py` (`hub.docker.com`), and only when its switch is on |
| `intel.py`, `osv.py`, `circl.py`, `notify.py`, `firmware.py`, `stale.py`, `prereq.py` | The opt-in checks and the prerequisite chooser (see [intel.md](intel.md)). Each one is off by default, takes injected run and fetch functions, and never installs or refreshes anything | Network only through `web.py`, and only when its switch is on |
| `web.py` | The one HTTP path, for the CISA KEV feed and the opt-in checks. HTTPS only, on port 443, with no user name or password in the URL. Each caller has its own fixed host list: `www.cisa.gov` for KEV, `api.osv.dev` and `vulnerability.circl.lu` for the opt-in checks, and `hub.docker.com` for `docker_updates`, so none can reach another's hosts. Every redirect is checked the same way, and more than 5 redirects is refused. One wall-clock budget of 15 seconds covers the name lookup, connecting, the TLS handshake, the response headers, every redirect, and the body. Each socket is tracked from the moment it is created, and a timer shuts it down when the budget runs out, so a slow-drip server cannot hold a scan open. Every response, a redirect's body included, is capped at 1 MiB (8 MiB for the KEV feed, which is about 2 MB), and environment proxies are not used | Network |
| `collect.py` | Runs `arch-audit`, `ss`, read-only `docker` commands (through `docker.command`), `pacman` (`-Q`, `-Ql`, `-Qmq`), and `checkupdates` (only when an advisory has a fix), reads `/proc`, `/usr/lib/modules`, ufw files, the agent folders, checks which evidence paths exist, and fetches KEV through `web.py`. The opt-in checks run only when their switch is on | Reads the system (read-only, never with `sudo`) |
| `state.py` | Paths from XDG variables, atomic JSON writes, file lock | Writes only under the state and config directories |
| `cli.py` | `scan`, `status`, `snooze`, `unsnooze`, `dismiss`, `config`, `agents-pin` (all, or one drift with `--finding`). Wires everything together | Writes state |

Each scan follows the same steps:

1. Read config and snoozes.
2. Collect facts. Each source has its own timeout and failure notice (`ARCH_AUDIT_TIMEOUT`, `SS_TIMEOUT`, and so on), and a failure only adds a quiet notice. `collect.run_command` runs every command without a shell, with stdin closed, and kills it once its timeout passes or it prints more than 16 MiB on either stream.
3. Build findings and levels (`model.evaluate`), mark drift against the previous scan, mark what each finding may offer (`canPin`, `canDismiss`, `dismissBlock`), and apply snoozes and dismissals.
4. Save the old document as `previous.json`, update snoozes if they changed, then write the new `latest.json` atomically. All of this happens under the scan lock.

A file lock (`<state>/.lock`, `fcntl.flock`) serialises writers, so the timer, the hook, and a Rescan cannot interleave. A scan can take up to two minutes if `arch-audit` is slow, so a second run waits for it to finish. A second, short lock (`<state>/.publish.lock`) covers each write to `latest.json` and `config.json`. Saving the board size takes only that one, so it does not wait for a scan. The same command then copies the size into `latest.json`, but only if the board can read that file and it stays within 4 MiB with the size in it. Otherwise only `config.json` has the size. A running scan reads the size again just before it writes, under the same 4 MiB rule. Changing a switch takes the scan lock first and then the short one, so when `config --set osv=off` returns, no scan is still running with the check on. Atomic writes (temp file, then `os.replace`) mean the widget never reads a half-written file.

The scanner and finding fingerprints are unchanged by the review board. CVE links are built in `Model.js` from the full top-level `finding.cves` list. `params.cves` stays capped at 20 for the scanner's own use.

### Evidence and fix checks

- **Root visibility.** `collect.mapped_paths` counts the processes whose maps the user cannot read, usually root daemons. Package findings that nothing visible loads carry that count as top-level `hiddenProcesses`, and the board says they are not visible without root. Listening ports whose owner `ss` does not name say the same.
- **Evidence.** Every finding carries a top-level `evidence` object with `paths` (up to five local paths), `openPath` with `openKind` (`folder` or `file`), and `proof` (up to six short lines from `ss`, `docker ps`, the firewall config, or the kernel directory). For a package, the `checkupdates` result is always the last line, so the cap never cuts it. The scanner records a path only after it has checked that the path exists on disk. It never records a path under `/proc`, `/sys`, or `/dev`, and `Model.evidencePaths` drops any such path an older document still has, so **Copy path** cannot copy `/proc/version`. A pending kernel cites its modules folder, and its proof text names the running and newest kernel versions. Evidence is read-only and never runs anything.
- **Fix checks.** When any advisory has a fixed version, the scanner runs stock `checkupdates --nocolor`. It syncs a private copy of the database under `/tmp` with `fakeroot`, so it needs no `sudo` and never touches pacman's own database, which a partial upgrade could break. `pacman -Qmq` names packages no repository provides. The result is stored as top-level `fixCheck` with a `state` (`available`, `partial`, `partial-pending`, `pending`, `not-in-repos`, `no-arch-fix`, or `unverified`), the `mirrorVersion` your mirror offers, the `fixedVersion` the state is about, and a `reason` (`missing` or `failed`) when the mirror could not be checked. The suggested command is `omarchy update`.
- **CVE details.** `cveDetails` holds one entry per CVE id with the advisory's `type`, `advisory` name, `fixed` version, and `status`. A type that arch-audit did not report is stored as `unknown`.
- **Fingerprints.** `evidence`, `fixCheck`, and `cveDetails` sit outside `params`, and the fingerprint signature leaves them out. A repository update or a new path therefore never changes a finding's identity, and snoozes survive.

### Scanner tests

Tests run through the public `main()` entry point and pure functions, with fake commands and temporary XDG directories. No test needs root, a real firewall, or network access.

`tests/live-board.test.js` runs `Panel.qml` offscreen in Quickshell with Omarchy's own QML. It is skipped where either is not installed, which includes CI, so run the Node tests on an Omarchy machine before you change the board.

```bash
python3 -m unittest discover -s tests -t tests
node --test tests/*.test.js
```

## Bar widget (`BarWidget.qml`)

- Owns the bar button, the compact `PopupCard`, the scanner queue, and the file watch.
- The peek shows one headline from `Model.barHeadline` (the urgent and warning count, the coverage gap, or the all-clear), the last scan, and at most three urgent or warning titles, urgent first. The count tiles and tab counts are on the board only. Titles wrap to two lines before they end in an ellipsis. The card is 400px wide, and its secondary text uses the popup foreground at `Model.SECONDARY_ALPHA` (0.9), not the theme's muted token. 0.9 clears WCAG 4.5:1 on every stock theme, including the board's tinted tiles on rose-pine and catppuccin-latte. Quiet findings never appear as a long list on this card.
- **Open board** closes the peek and calls `bar.shell.summon(manifest.id, "{}")`, with `omarchy-shell shell summon` as the fallback.
- Uses Omarchy's `Commons.Color`, `Style`, `Button`, and `WidgetButton`.
- `Model.barState` gives `alert`, `unknown`, or `clear`. `unknown` means nothing alerts but arch-audit is missing or failed, or KEV is not available. The icon then shows a neutral `?`, and the card shows `Model.coverageLine` in place of "All clear".
- The icon's visibility is `Model.barShown(barState !== "clear", popupOpen, alwaysShow)`. `alwaysShow` is the optional "Always show icon in bar" setting, declared under `barWidget.defaults` and `barWidget.schema` in `manifest.json` and read with `setting("alwaysShow", false)` from Omarchy's base `BarWidget`. `Model.alwaysShowOn` counts only a JSON `true` or the string `"true"` as on.
- The card's **Always show icon in bar** button and the board's **Bar icon** row change that setting only through Omarchy's own CLI, as the argv `Model.barIconArgs`: `omarchy-bar set io.github.il00k.omakeel alwaysShow true|false --json`. The shell writes `shell.json` itself, through its `setBarWidget` IPC, and changes only that key on OmaKeel's own entry. OmaKeel never opens `shell.json`, never runs a shell line for it, and never touches another widget's entry. The board reads the value back with `omarchy-bar get`, and `Model.barSettingOn` accepts only exit 0 with the output `true`. A failed `set`, for example while OmaKeel is not on the bar, shows a short note.
- The bar label comes from `Model.barTextParts`: the shield, the state's shape, and the count, in every palette. `Model.barAlert` picks the alert colour. In an accessible palette only the shape is drawn in it, and the shield and the count keep the bar's text colour. Theme default keeps the kit's one-colour label. The card's headline leads with the same shape.
- The card's switch and the board's **Bar icon** row share the `Model.barIconReduce` state machine. A choice shows at once. Only one `omarchy-bar set` runs at a time, and the latest choice made meanwhile is written after it, so none is dropped. Every choice and every finished write moves a generation counter, and a `get` that started before either is dropped and read again, so an old read never undoes a newer choice. Every write runs as `flock $XDG_RUNTIME_DIR/omakeel-bar-icon.lock omarchy-bar set …`, from the board and the card alike. Each process a write starts holds the lock, so a write never overtakes an earlier one, even one whose `omarchy-shell` child outlived an unload. `close()` hands a pending Bar icon choice to a detached run under that lock, so the latest choice lands last. Any unsaved Display choice goes to a detached run too, after the running save is stopped.

## Review board (`Panel.qml`)

- Root `Item` with `opened`, `open(payloadJson)`, and `close()`. `close()` hides the overlay and asks `shell.hide(manifest.id)`.
- `OverlayWindow` with a `Commons.Color.menu.scrim` backdrop. Click the scrim or press Escape to dismiss.
- Header: title, last scan, drift, the count tiles (Urgent, Warning, Quiet, Snoozed, Dismissed), Rescan, and category toggles. A **System posture** strip under it shows kernel, reboot, and firewall, even when they are healthy.
- Two-column master-detail layout. The left list has the filter tabs (All, Urgent, Warning, Quiet, Snoozed, Dismissed), each with its live count from `Model.filterCounts`, search (package, CVE, port, process, container, image, OWASP tag, MCP server name, base URL host, or finding id), and keyboard `j`/`k` or arrows, on the Findings tab only. If a rescan leaves no MCP servers while the MCP tab is open, the board goes back to Findings. Each row names what the finding is about through `Model.rowContext`, such as the installed version and CVE count, the port and its process, or the running and newer kernel.
- The right detail pane is four cards: **Overview** (reason, reach, versions, severity, and the verified repo version), **Proof & location** (local paths, a proof snippet, **Copy proof**, **Open file** or **Open folder**, and **Copy path**), **CVEs** (each id links to its tracker, with a short description of its advisory type and any CISA KEV badge), and **Recommended fix** (the command, copied on click, and the verified guidance). Below the cards sit **Pin this change** (drift only, and not for an MCP server one file sets up more than once), **Dismiss as expected** (or, for a key in a file, a check that cannot run, or an urgent finding, a note saying why not), **Acknowledge 7d** and **Acknowledge 30d**, or, on a hidden finding, **Un-snooze** or **Restore finding**. A dismissed row shows the hollow ○ in place of its level's shape.
- The Recommended fix card is always shown, even when a finding has no command. `Model.fixPlan` gives guidance for every finding kind and never leaves the card empty. A reload keeps the selected finding by id, and the detail pane returns to the top when the selection changes.
- CVE ids are validated against `^CVE-\d{4}-\d{4,}$`. Only `https://security.archlinux.org/<id>` and `https://nvd.nist.gov/vuln/detail/<id>` can open, through `Qt.openUrlExternally`. `Model.safeUrl` also lets through the reference pages for OWASP tags and MCP, which `Model.isDocUrl` limits to `https://owasp.org/`, `https://genai.owasp.org/`, and `https://modelcontextprotocol.io/`, with a plain path and no query, fragment, escape, or dot segment. The Quick Start's **Open full Help** opens one more page, the fixed `Model.HELP_URL` (`https://github.com/il00k/omarchy-omakeel/wiki/Help`), which nothing in `latest.json` can change. Ids listed in `finding.kev` show a CISA KEV badge. Link and badge text use the popup foreground, so they clear WCAG 4.5:1 on light themes such as Rosé Pine Dawn, where the accent token measures 3.14:1. Links are underlined. The KEV badge keeps red in its fill (`Model.BADGE_TINT`) and its outline.
- **Open file** and **Open folder** appear only for a target that `Model.openTarget` accepts. That is an absolute path with no `..` or control characters, after repeated slashes and `.` segments are collapsed, so `//proc` is `/proc`. It must be a folder, or a text file (for example a `.conf`, `.json`, or anything under `/etc/`), and it must not sit inside a program folder such as `/usr/bin`. The scanner decides the kind in `collect.judge` after resolving symlinks. A file counts as text only when it is regular, nobody can execute it, and its name is a config or text name. Programs, `.so` libraries, `.desktop` launchers (which `xdg-open` would run), and anything under `/proc`, `/sys`, or `/dev` are never opened.
- The board does not trust `openKind` in `latest.json`. On click, it runs `omakeel-scan open-check -- <path>`, which resolves symlinks and stats the path again. The command prints the resolved folder or text file, or prints nothing and exits 4. The board passes that answer through `Model.openTarget` once more before `Qt.openUrlExternally`. **Copy path** stays available for every listed path. `fileUrl` encodes each path segment, so a `#` or `?` in a name cannot change the target. The board never runs a binary.
- The look comes from `Model.displaySettings(doc.config)`, parsed once where the document comes in. Bad, missing or hostile values give the default: the theme's colours, normal text and borders. The palette's colours come from `Model.statusPalette`, with light or dark decided by `Model.isLight` on the popup background, and the shapes, drawn in every palette, from the `Model.STATUS` table, the one place a state maps to a glyph. `Model.borderStyle` gives the border width and strength. Text sizes go through one scale. The **Display** card writes `palette`, `text_size` and `borders` with `omakeel-scan config --set`, in a process of their own (`displaySaver`, driven by `Model.displaySaveReduce`), outside the scan queue, so a save never waits behind a scan and starts none. In Theme default a shape keeps the theme token only where `Model.shapeReadable` finds it clears 3:1 on the background, its own tint and a selected row, and takes the text colour otherwise. The smallest board, `minCardWidth` by `minCardHeight`, scales with the text size.
- Every button, link, OWASP chip, the fix command box, and the grip take the keyboard focus once `Tab` is pressed, and draw a 2 px `FocusRing` outside themselves. A pointer click leaves keyboard mode. Nothing animates in a loop. `tests/accessibility.test.js` fails if a looping animation or a spinning icon is added. A watch on the window's `activeFocusItem` scrolls the pane around the focused item, and gives the keys back to the board if the focused item goes away. The **Checks** rows use counts, not row arrays, as their models, so a scan or a choice updates their buttons in place and the focus stays on them.
- Display text uses `Text.PlainText`. Strings live in `i18n/en.json`. Numbers use `Commons.I18n.formatNumber`; dates use `Qt.locale(Commons.I18n.formatLocale)`.

## Model (`Model.js`)

Pure JavaScript with no QML. It validates `latest.json` (schema, levels, kinds, size, and summary counts, which must be whole numbers from 0 up or read as 0), writes the plain-English text, builds the bar preview and headline, filters the board, allowlists CVE URLs, and provides the board helpers: `filterCounts`, `postureRows`, `typeText`, `openTarget`, `evidencePaths`, `proofLines`, `copyablePath`, `fixPlan`, `rowContext`, `rowSubtitle`, `versionLine`, and `mirrorLine`. It also holds the state the QML only drives: `readLatestResult` and `surfaceState` for the read and the first scan, `errorLine` for the scan failed notice, `sizeReduce` for the board size and its save, `boardView` and `listStep` for tabs and keys, `scrollPane` and `scrollTo` for the keys that scroll a pane, `QUICK_START` and `HELP_URL` for the in-app Quick Start, and `sendReduce` for Send to agent. A large scan always loads. The board lists every finding that matches the current filter and search. Its tests are the `tests/*.test.js` files, which `node --test tests/` runs; `tests/load-model.js` exports every top-level name in `Model.js` to them.

`i18n/en.json` holds every string the widget, board, and model show.

Scans, snoozes, dismissals, pins, and switch changes go through one queue on each surface, each as an argument array. Rescan, the switches, and the buttons on a finding (Pin this change, Dismiss as expected, Restore finding, Acknowledge 7d and 30d, and Un-snooze) are disabled while a run is in progress, so a click never waits behind another run. The board saves its size outside that queue, in a process of its own (`sizeSaver`), one save at a time. `close()` hands whatever is not saved to a detached run before the shell unloads the board, and counts a drag that is still held as let go.

## Data

| File | Written by | Read by | Purpose |
| --- | --- | --- | --- |
| `~/.local/state/omakeel/latest.json` | scanner | widget, board, `status` | Current findings and summary |
| `~/.local/state/omakeel/previous.json` | scanner | scanner | Drift baseline |
| `~/.local/state/omakeel/snoozes.json` | scanner | scanner | Snooze and dismissal records. A dismissal has `until` and `days` both `null`; see [snoozes.md](snoozes.md#where-snoozes-are-stored) |
| `~/.config/omakeel/config.json` | scanner (`config`) | scanner | Category switches, the saved board size, and the Display choices `palette`, `text_size` and `borders` (the UI reads them from `latest.json`, where the scanner copies the size and the Display choices) |
| `~/.config/omarchy/shell.json` | Omarchy shell (`omarchy-bar set`) | Omarchy shell | The bar layout. OmaKeel changes only its own `alwaysShow`, and only through `omarchy-bar set` |
| `~/.cache/omakeel/kev.json` | scanner | scanner | CISA KEV cache (24 hours) |
| `~/.local/state/omakeel/agents-baseline.json` | scanner, `agents-pin`, `agents-pin --finding` | scanner | Pinned hashes of MCP servers and skills, and fingerprints of each config's risky settings, for drift. Read without following a symlink |
| `~/.local/state/omakeel/notified.json` | scanner (`kev_notify`) | scanner | CVE ids already sent as desktop alerts |
| `~/.cache/omakeel/osv.json`, `circl.json`, `dockerhub.json` | scanner (`osv`, `circl`, `docker_updates`) | scanner | Opt-in lookup caches (24 hours) |

Every path honours `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, and `XDG_CACHE_HOME`.

## Document format

`latest.json` has `schema: 1`. The UI rejects any other value rather than guessing. The main fields are `scannedAt`, `config`, `kev` (status and count), `drift`, `summary` (counts, `barVisible`, `woke`), `posture` (kernel and firewall state, or `null` for a check that is off), `findings`, `mcp` (the shared MCP servers, see [agent-audit.md](agent-audit.md)), and `prereqs` (optional tools and the command to install each, never run). Agent findings use the `ai-agents` category, and their `owasp` and `docs` fields are optional for older documents. Each finding has a stable `id` (for example `exposure:tcp:22`), `kind`, `level`, `reach`, `params`, `fix`, `cves`, `kev`, `snoozed`, `snoozeUntil`, `dismissed`, `dismissedAt`, `canDismiss`, `dismissBlock` (`null`, `secret`, `drift`, `coverage` for a check that cannot run, or `urgent`), `canPin`, `pinToken` (a hash of the exact change a drift shows; the board offers **Pin this change** only when it is present, and passes it as `agents-pin --expect`), and the top-level fields added with the review board: `cveDetails`, `fixCheck`, and `evidence`. `summary` also counts `dismissed`, apart from `snoozed`. Older documents without these fields still load, and the board falls back to plain text for them. A package finding with no `fixCheck` says it is not checked yet and asks for a scan. It does not claim the mirror was unreachable.

## Why it is built this way

- **Zero polling.** The UI watches one file. The scan cost is paid only when you ask for it or when a timer or hook fires.
- **Read-only by default.** The scanner never runs `sudo`, never writes under `/etc`, never changes the firewall, and never runs a Docker command that changes anything. Fixes are copied to the clipboard for you to run.
- **Minimal blast radius.** A failed source costs one notice, not the whole scan.
- **Short bar, full board.** The bar card stays scannable. The review board holds the long list, search, and CVE links.
