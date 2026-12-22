# Snoozes

A snooze hides one finding for a fixed time, so a known and accepted risk stops lighting the bar. Snoozed findings move to the **Snoozed** tab of the review board, and they never count toward the bar.

## Acknowledge a finding

On the review board, with the finding selected:

- **Acknowledge 7d** hides it for 7 days.
- **Acknowledge 30d** hides it for 30 days.

Only these two durations exist, on purpose. A finding you keep acknowledging is one you should fix or accept in writing.

The **Snoozed** tile in the board header and the count on the **Snoozed** tab show how many findings are hidden this way.

From a terminal:

```bash
omakeel-scan snooze exposure:tcp:9000 --days 7
```

Use the finding id shown in `omakeel-scan status`. The command exits with code 2 if the id is unknown, and with code 3 if there is no scan yet.

## Un-snooze

Press **Un-snooze** on a snoozed finding, or run:

```bash
omakeel-scan unsnooze exposure:tcp:9000
```

## Where snoozes are stored

`~/.local/state/omakeel/snoozes.json` (or `$XDG_STATE_HOME/omakeel/snoozes.json`). Each record keeps the fingerprint and severity of the finding at the moment you snoozed it, plus the expiry time. Writes are atomic, and the file is never trusted blindly: malformed records are dropped on load.

## When a snooze ends early

A snooze holds only while the finding is the same. It ends early, and the finding returns to its level, when any of these happen:

| Reason | Shown as | Meaning |
| --- | --- | --- |
| `fix-available` | a fix is now available | A package you snoozed now has a pacman fix |
| `severity-changed` | its severity changed | The advisory's severity moved |
| `changed` | it changed | Any other part of the finding changed (for example, ports or processes, or a config gained a risky setting the snooze did not cover; removing one does not wake it) |
| `expired` | the snooze ended | The 7 or 30 days ran out |

The board shows a line such as "exposure:tcp:9000 woke early: its severity changed." for each one, once, on the next scan.

Drift (new or resolved since the last scan) does not count as a change, and neither does a package that a running program has started or stopped using. A listening port is different: the processes and containers behind it are part of the finding, so a new process on a snoozed port does wake the snooze.

## When a finding goes away

A snooze is removed once a scan proves its finding is gone, for example after the package is updated or the port closes.

A scan only proves that when the check behind the finding ran and succeeded. If arch-audit fails, `ss` cannot list ports, the Docker daemon cannot be reached, the ufw state cannot be read, or you switch the category off, the snoozes under that check are kept as they are. They come back into effect on the next scan where the check runs, and they still end on their date.

## Clear every snooze

```bash
rm ~/.local/state/omakeel/snoozes.json
```

The next scan shows every finding again.
