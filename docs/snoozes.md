# Snoozes and dismissals

A snooze hides one finding for a fixed time, so a known and accepted risk stops lighting the bar. Snoozed findings move to the **Snoozed** tab of the review board, and they never count toward the bar.

A dismissal hides one expected finding with no end date, until something about it changes. Dismissed findings move to the **Dismissed** tab, and they never count toward the bar either. See [Dismiss as expected](#dismiss-as-expected).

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

## Dismiss as expected

Some warnings and quiet findings are expected and stay that way, such as a server you run on purpose. Acknowledging one again every 7 or 30 days teaches you to click without reading, so OmaKeel offers a dismissal instead.

On the review board, with the finding selected, press **Dismiss as expected**. The caption above it says what it does: "Hides it until something about it changes. Press Restore finding on the Dismissed tab to bring it back." The board then says "Dismissed as expected.", the finding moves to the **Dismissed** tab, and its row shows the hollow ○.

A dismissal has no end date. It ends by itself, and the finding returns to its level, by the same rules as a snooze (see [When a snooze ends early](#when-a-snooze-ends-early)), and also when the finding becomes urgent.

To end it yourself, select the finding under **Dismissed** and press **Restore finding**. From a terminal:

```bash
omakeel-scan dismiss exposure:tcp:9000    # dismiss as expected
omakeel-scan unsnooze exposure:tcp:9000   # restore it
```

`dismiss` judges the finding as the last scan saw it, then scans again at once with the dismissal held in memory. It is saved to `snoozes.json`, and the bar and the board show the finding as dismissed, only once that scan agrees, so no other change and no interrupted dismiss can hide it earlier. The board also passes `--expect` with the card's fingerprint. If a scan changed the finding after the card was drawn, nothing is dismissed and `dismiss` exits with code 5. If the finding changed since the last scan, for example a program started to use the package and made it urgent, that scan ends the dismissal before it is ever shown, the board says why, and `dismiss` exits with code 5. If the check behind the finding could not run on that scan, the dismissal is kept and applies once the check runs again. It exits with code 2 if the id is unknown, 3 if there is no scan yet, and 4, with the reason, if the finding cannot be dismissed for good.

### What cannot be dismissed

A dismissal must never bury a real risk, so some findings can only be fixed, pinned, or snoozed:

| Finding | Why | What to do instead |
| --- | --- | --- |
| A key or password in a file (`agent-plaintext-secret`, `agent-credential-perms`) | A leaked key stays leaked | Move it out of the file. **Acknowledge 7d** or **30d** while you do |
| AI agent drift (`agent-mcp-drift`, `agent-skill-drift`, `agent-config-drift`) | Pinning is the way to trust a change | Press **Pin this change** after you review it. If one file sets up the same MCP server more than once, its card has no **Pin this change**: remove or rename the copy you do not use, then pin |
| A check that cannot run (`tool-*`, such as `tool-ss-unavailable`, `tool-arch-audit-failed` or `tool-docker-denied`) | Part of this computer would go unchecked, without a word | Fix the cause, switch the check off on the **Checks** tab if you do not need it, or acknowledge it for 7 or 30 days |
| Any urgent finding | It needs action now | Fix it, or acknowledge it for 7 or 30 days |

Developer tool and kernel findings (`runtime-cve`, `kernel-cve`) can be dismissed unless they are urgent: an old Node.js a project needs, or a kernel flaw in a module you never load, is your call. An **Active exposure** kernel flaw, or your default version of a tool with a fix out, is urgent and can only be fixed or acknowledged. A dismissed **Not exposed right now** flaw ends when it becomes urgent: its module loads and a fixed kernel is out. The notes about the security lists (`tool-machine-feeds-*`) and mise (`tool-mise-failed`) are checks that cannot run, so they cannot be dismissed for good.

The deep Docker scan's warnings and quiet cards (`docker-image-vulns` unless it is urgent, `docker-image-secret`, `docker-image-root`, `docker-image-misconfig`, `docker-privileged`, `docker-socket`, `docker-host-network`) can be dismissed as expected too. A dismissal ends when the image gets a new CVE, a fix appears, the severity changes, or the container's settings change. A container stopping or starting never ends it by itself, and never wakes a snooze. The one exception is a dismissal that the start makes urgent: a known-exploited CVE in an image that a container now runs is urgent, and an urgent finding ends its dismissal. Such a card cannot be dismissed for good while a container runs it.

Docker image findings (`docker-image-old`, `docker-image-replaced`, `docker-image-update`, `docker-dangling-images`) can be dismissed, the year-old **Warning** included: keeping an older image on purpose, such as a database version your app needs, is your call, and none of them is ever urgent. A dismissal ends when the container gets another image, a newer copy is downloaded, the image passes a year, or unused images grow past the next size step.

For a key or password in a file, a check that cannot run, and an urgent finding, the board shows the reason in place of the button. A drift shows **Pin this change** instead, except an MCP server that one file sets up more than once, which shows no **Pin this change** and says to remove or rename the extra copy. The scanner checks the same rule on every scan, so a dismissal written into `snoozes.json` by hand for one of these findings ends at once. For a key, a check that cannot run, or a drift, the reason is "it cannot be dismissed for good" (`cannot-dismiss`). For an urgent finding, it is "it became urgent" (`urgent`).

## Where snoozes are stored

`~/.local/state/omakeel/snoozes.json` (or `$XDG_STATE_HOME/omakeel/snoozes.json`). Snoozes and dismissals share the file. Each record keeps the fingerprint and severity of the finding at the moment you snoozed or dismissed it, plus the expiry time. Writes are atomic, and the file is never trusted blindly: malformed records are dropped on load.

Each record, keyed by finding id:

| Field | Snooze | Dismissal |
| --- | --- | --- |
| `until` | When it ends, in seconds since 1970 | `null` |
| `days` | `7` or `30` | `null` |
| `created` | When you set it | When you set it |
| `fingerprint`, `severity`, `fixed` | The finding as it was | The finding as it was |
| `gained` | For a config drift, the settings it covered | The same |

A record whose `until` and `days` are not both whole numbers or both `null` is dropped. An older OmaKeel drops a dismissal it does not understand, so the finding shows again.

## When a snooze ends early

A snooze or a dismissal holds only while the finding is the same. It ends early, and the finding returns to its level, when any of these happen:

| Reason | Shown as | Meaning |
| --- | --- | --- |
| `fix-available` | a fix is now available | A package you snoozed now has a pacman fix |
| `severity-changed` | its severity changed | The advisory's severity moved |
| `changed` | it changed | Any other part of the finding changed (for example, ports or processes, or a config gained a risky setting the snooze did not cover; removing one does not wake it) |
| `expired` | the snooze ended | The 7 or 30 days ran out (snoozes only) |
| `urgent` | it became urgent | A dismissed finding became urgent, for example a running program started to use the package (dismissals only) |
| `cannot-dismiss` | it cannot be dismissed for good | A dismissal of a key or password in a file, of a check that cannot run (`tool-*`), or of a drift, was found in `snoozes.json` (dismissals only) |

The board shows a line such as "exposure:tcp:9000 woke early: its severity changed." for each one, once, on the next scan.

Drift (new or resolved since the last scan) does not count as a change, and neither does a package that a running program has started or stopped using. A listening port is different: the processes and containers behind it are part of the finding, so a new process on a snoozed port does wake the snooze.

## When a finding goes away

A snooze or a dismissal is removed once a scan proves its finding is gone, for example after the package is updated or the port closes.

A scan only proves that when the check behind the finding ran and succeeded. If arch-audit fails, `ss` cannot list ports, the Docker daemon cannot be reached, the ufw state cannot be read, or you switch the category off, the snoozes and dismissals under that check are kept as they are. They come back into effect on the next scan where the check runs, and snoozes still end on their date.

## Clear every snooze and dismissal

```bash
rm ~/.local/state/omakeel/snoozes.json
```

The next scan shows every finding again.
