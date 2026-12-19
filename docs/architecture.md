# Architecture

OmaKeel has two halves that only share one file: a stdlib Python scanner that writes `latest.json`, and a QML widget that reads it.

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
            +----------------------------+
            |  BarWidget.qml + Model.js  |  icon, panel, Rescan, snooze buttons
            +----------------------------+
```

The widget never polls. It only reads `latest.json`, and it reloads when the file changes or when the panel opens. It starts the scanner only on Rescan, on first run (when no scan exists), or after a config switch.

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

### Scanner tests

Tests run through the public `main()` entry point and pure functions, with fake commands and temporary XDG directories. No test needs root, a real firewall, or network access.

```bash
python3 -m unittest discover -s tests -t tests
node --test tests/
```

## Widget (`BarWidget.qml`, `Model.js`)

- `BarWidget.qml` owns the bar button, the PopupCard, the scanner queue, and the file watch. It uses Omarchy's `Commons.Color`, `Style`, `Button`, `Toggle`, and `WidgetButton`.
- `Model.js` is pure JavaScript with no QML. It validates `latest.json` (schema, levels, kinds, size), groups findings, and writes the plain-English text. A large scan always loads. The panel draws every urgent and warning finding, and at most 50 quiet and 50 snoozed rows, with a line counting the rest. The counts in the summary always cover every finding. It has its own tests under `tests/model.test.js`.
- The icon's visibility is `Model.barShown(hasAlert, popupOpen, alwaysShow)`. `alwaysShow` is the optional "Always show icon in bar" setting, declared under `barWidget.defaults` and `barWidget.schema` in `manifest.json` and read with `setting("alwaysShow", false)` from Omarchy's base `BarWidget`.
- `i18n/en.json` holds every string the widget and model show.

Scanner runs go through one queue. Rapid clicks apply in order, and the panel's Rescan button is disabled while a run is in progress.

## Data

| File | Written by | Read by | Purpose |
| --- | --- | --- | --- |
| `~/.local/state/omakeel/latest.json` | scanner | widget, `status` | Current findings and summary |
| `~/.local/state/omakeel/previous.json` | scanner | scanner | Drift baseline |
| `~/.local/state/omakeel/snoozes.json` | scanner | scanner | Snooze records |
| `~/.config/omakeel/config.json` | scanner (`config`) | scanner | Category switches (the widget reads them from `latest.json`) |
| `~/.cache/omakeel/kev.json` | scanner | scanner | CISA KEV cache (24 hours) |

Every path honours `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, and `XDG_CACHE_HOME`.

## Document format

`latest.json` has `schema: 1`. The widget rejects any other value rather than guessing. The main fields are `scannedAt`, `config`, `kev` (status and count), `drift`, `summary` (counts, `barVisible`, `woke`), and `findings`. Each finding has a stable `id` (for example `exposure:tcp:22`), `kind`, `level`, `reach`, `params`, `fix`, and `snoozed`.

## Why it is built this way

- **Zero polling.** The widget watches one file. The scan cost is paid only when you ask for it or when a timer or hook fires.
- **Read-only by default.** The scanner never runs `sudo`, never writes under `/etc`, and never changes the firewall. Fixes are copied to the clipboard for you to run.
- **Minimal blast radius.** A failed source costs one notice, not the whole scan.
