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

The widget and the board never poll. They only read `latest.json`, and they reload when the file changes or when they open. They start the scanner only on Rescan, on first run (when no scan exists), or after a config switch.

The plugin is one Omarchy plugin (`io.github.il00k.omakeel`) with two kinds: `bar-widget` (`BarWidget.qml`) and `panel` (`Panel.qml`). Once `panel` is declared, `omarchy-shell shell summon|toggle|hide` for this id routes to `Panel.qml`. The bar widget therefore does not register IPC handlers for those verbs.

## Scanner (`lib/omakeel/`)

Layered so that the logic is testable without touching the real system.

| Module | Role | Side effects |
| --- | --- | --- |
| `parse.py` | Parses every external format at the boundary: `ss`, `docker ps`, arch-audit JSON, `pacman -Q`/`-Ql`, `/proc` maps, ufw config, version compare, KEV JSON | None |
| `model.py` | Turns facts into findings with levels, fingerprints, and drift. Holds the scoring rules | None |
| `snooze.py` | Snooze records, expiry, and auto-wake rules | None |
| `kev.py` | KEV cache with a 24-hour TTL and stale fallback | Reads and writes the cache through `state` |
| `collect.py` | Runs `arch-audit`, `ss`, `docker`, `pacman`, reads `/proc`, `/usr/lib/modules`, ufw files, and fetches KEV | Reads the system (read-only) |
| `state.py` | Paths from XDG variables, atomic JSON writes, file lock | Writes only under the state and config directories |
| `cli.py` | `scan`, `status`, `snooze`, `unsnooze`, `config`. Wires everything together | Writes state |

Each scan follows the same steps:

1. Read config and snoozes.
2. Collect facts. Each source has its own timeout and failure notice (`ARCH_AUDIT_TIMEOUT`, `SS_TIMEOUT`, and so on), and a failure only adds a quiet notice.
3. Build findings and levels (`model.evaluate`), mark drift against the previous scan, and apply snoozes.
4. Save the old document as `previous.json`, update snoozes if they changed, then write the new `latest.json` atomically. All of this happens under the lock.

A file lock (`<state>/.lock`, `fcntl.flock`) serialises writers, so the timer, the hook, and a Rescan cannot interleave. A scan can take up to two minutes if `arch-audit` is slow, so a second run waits for it to finish. Atomic writes (temp file, then `os.replace`) mean the widget never reads a half-written file.

The scanner and finding fingerprints are unchanged by the review board. CVE links are built in `Model.js` from the full top-level `finding.cves` list. `params.cves` stays capped at 20 for the scanner's own use.

### Scanner tests

Tests run through the public `main()` entry point and pure functions, with fake commands and temporary XDG directories. No test needs root, a real firewall, or network access.

```bash
python3 -m unittest discover -s tests -t tests
node --test tests/*.test.js
```

## Bar widget (`BarWidget.qml`)

- Owns the bar button, the compact `PopupCard`, the scanner queue, and the file watch.
- The peek shows counts (urgent, warning, quiet, snoozed), last scan, drift, and at most four urgent or warning titles, urgent first. Quiet findings never appear as a long list on this card. When nothing is urgent or a warning, the card says all clear and how many quiet or snoozed items sit on the board.
- **Open board** closes the peek and calls `bar.shell.summon(manifest.id, "{}")`, with `omarchy-shell shell summon` as the fallback.
- Uses Omarchy's `Commons.Color`, `Style`, `Button`, and `WidgetButton`.
- The icon's visibility is `Model.barShown(hasAlert, popupOpen, alwaysShow)`. `alwaysShow` is the optional "Always show icon in bar" setting, declared under `barWidget.defaults` and `barWidget.schema` in `manifest.json` and read with `setting("alwaysShow", false)` from Omarchy's base `BarWidget`.

## Review board (`Panel.qml`)

- Root `Item` with `opened`, `open(payloadJson)`, and `close()`. `close()` hides the overlay and asks `shell.hide(manifest.id)`.
- `OverlayWindow` with a `Commons.Color.menu.scrim` backdrop. Click the scrim or press Escape to dismiss.
- Two-column master-detail layout: header (title, counts, last scan, drift, Rescan, category toggles, Close), left list (All / Urgent / Warning / Quiet / Snoozed, search, keyboard `j`/`k` and arrows), right detail (reason, reach, versions, severity, CVE links, copyable fix, snooze). A reload keeps the selected finding by id, and the detail pane returns to the top when the selection changes.
- CVE ids are validated against `^CVE-\d{4}-\d{4,}$`. Only `https://security.archlinux.org/<id>` and `https://nvd.nist.gov/vuln/detail/<id>` can open, through `Qt.openUrlExternally`. Ids listed in `finding.kev` show a CISA KEV badge.
- Display text uses `Text.PlainText`. Strings live in `i18n/en.json`. Numbers use `Commons.I18n.formatNumber`; dates use `Qt.locale(Commons.I18n.formatLocale)`.

## Model (`Model.js`)

Pure JavaScript with no QML. It validates `latest.json` (schema, levels, kinds, size), groups findings, writes the plain-English text, builds the bar preview, filters the board, and allowlists CVE URLs. A large scan always loads. The board lists every finding that matches the current filter and search. It has its own tests under `tests/model.test.js`.

`i18n/en.json` holds every string the widget, board, and model show.

Scanner runs go through one queue on each surface. Rapid clicks apply in order, and Rescan is disabled while a run is in progress.

## Data

| File | Written by | Read by | Purpose |
| --- | --- | --- | --- |
| `~/.local/state/omakeel/latest.json` | scanner | widget, board, `status` | Current findings and summary |
| `~/.local/state/omakeel/previous.json` | scanner | scanner | Drift baseline |
| `~/.local/state/omakeel/snoozes.json` | scanner | scanner | Snooze records |
| `~/.config/omakeel/config.json` | scanner (`config`) | scanner | Category switches (the UI reads them from `latest.json`) |
| `~/.cache/omakeel/kev.json` | scanner | scanner | CISA KEV cache (24 hours) |

Every path honours `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, and `XDG_CACHE_HOME`.

## Document format

`latest.json` has `schema: 1`. The UI rejects any other value rather than guessing. The main fields are `scannedAt`, `config`, `kev` (status and count), `drift`, `summary` (counts, `barVisible`, `woke`), and `findings`. Each finding has a stable `id` (for example `exposure:tcp:22`), `kind`, `level`, `reach`, `params`, `fix`, `cves`, `kev`, and `snoozed`.

## Why it is built this way

- **Zero polling.** The UI watches one file. The scan cost is paid only when you ask for it or when a timer or hook fires.
- **Read-only by default.** The scanner never runs `sudo`, never writes under `/etc`, and never changes the firewall. Fixes are copied to the clipboard for you to run.
- **Minimal blast radius.** A failed source costs one notice, not the whole scan.
- **Short bar, full board.** The bar card stays scannable. The review board holds the long list, search, and CVE links.
