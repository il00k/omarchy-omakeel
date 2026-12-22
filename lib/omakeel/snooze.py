"""Expiring acknowledgements (7 or 30 days), dismissals, and the rules that wake them early.

A snooze is keyed by finding id and remembers the finding's fingerprint, fixed
version and severity at the time it was set. It stops hiding the finding when
it expires, or when the finding changes in a way that matters: a fix appears,
the severity moves, or anything else in the fingerprint changes. A finding
that lists what it gained (a config drift) also wakes its snooze when it gains
something the snooze did not cover, and not when it loses something.

A dismissal ("Dismissed as expected") is the same record with no end date
(until and days are both null). It holds until the finding changes by those
same rules, or becomes urgent. A key or password in a file and a changed agent
setup are never dismissed for good: see dismiss_refusal.
"""

from __future__ import annotations

DAY = 86400
ALLOWED_DAYS = (7, 30)

# A key or password in a file is real credential exposure, so it may only be
# snoozed for a while. A changed agent setup has its own answer: Pin.
SECRET_KINDS = ("agent-plaintext-secret", "agent-credential-perms")
DRIFT_KINDS = ("agent-mcp-drift", "agent-skill-drift", "agent-config-drift")
# A tool-* finding says a check could not run. Dismissing it for good would
# hide, without end, that part of the machine goes unchecked.
COVERAGE_PREFIX = "tool-"


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def parse_store(raw):
    """Validate snoozes.json contents. Malformed entries are dropped, never trusted.

    A record is a timed snooze (until and days are whole numbers) or a
    dismissal (both are null). Any other mix is dropped.
    """
    records = {}
    if not isinstance(raw, dict) or not isinstance(raw.get("snoozes"), dict):
        return records
    for finding_id, record in raw["snoozes"].items():
        if not isinstance(finding_id, str) or not isinstance(record, dict):
            continue
        until, days, created = record.get("until"), record.get("days"), record.get("created")
        fingerprint, severity, fixed = record.get("fingerprint"), record.get("severity"), record.get("fixed")
        timed = _is_int(until) and _is_int(days)
        dismissal = until is None and days is None and "until" in record and "days" in record
        if not (timed or dismissal) or not _is_int(created):
            continue
        if not isinstance(fingerprint, str):
            continue
        if severity is not None and not isinstance(severity, str):
            continue
        if fixed is not None and not isinstance(fixed, str):
            continue
        records[finding_id] = {
            "until": until, "days": days, "created": created,
            "fingerprint": fingerprint, "severity": severity, "fixed": fixed,
        }
        gained = record.get("gained")
        if isinstance(gained, list) and all(isinstance(item, str) for item in gained):
            records[finding_id]["gained"] = sorted(set(gained))
    return records


def dump_store(records):
    return {"version": 1, "snoozes": {key: records[key] for key in sorted(records)}}


def is_dismissal(record):
    return record["until"] is None


def dismiss_refusal(finding):
    """None when a finding may be dismissed as expected, else why not: secret, drift, coverage or urgent.

    The one place this rule lives: the scanner, the CLI and the board all read it.
    """
    kind = finding.get("kind")
    if kind in SECRET_KINDS:
        return "secret"
    if kind in DRIFT_KINDS:
        return "drift"
    if isinstance(kind, str) and kind.startswith(COVERAGE_PREFIX):
        return "coverage"
    if finding.get("level") == "urgent":
        return "urgent"
    return None


def _record(finding, until, days, now):
    record = {
        "until": until,
        "days": days,
        "created": now,
        "fingerprint": finding["fingerprint"],
        "severity": finding["severity"],
        "fixed": finding["fixed"],
    }
    if isinstance(finding.get("gained"), list):
        record["gained"] = sorted(set(finding["gained"]))
    return record


def make(finding, days, now):
    """A snooze record for one finding, lasting `days` from `now`."""
    if days not in ALLOWED_DAYS:
        raise ValueError(f"days must be one of {ALLOWED_DAYS}")
    return _record(finding, now + days * DAY, days, now)


def make_dismiss(finding, now):
    """A dismissal record for one finding: no end date, so it holds until the finding changes."""
    if dismiss_refusal(finding) is not None:
        raise ValueError(f"{finding['id']} cannot be dismissed: {dismiss_refusal(finding)}")
    return _record(finding, None, None, now)


def wake_reason(record, finding):
    """Why a snooze must end early for this finding, or None if it still holds."""
    if record["fingerprint"] == finding["fingerprint"]:
        if set(finding.get("gained") or ()) <= set(record.get("gained") or ()):
            return None
        return "changed"
    if not record["fixed"] and finding["fixed"]:
        return "fix-available"
    if record["severity"] != finding["severity"]:
        return "severity-changed"
    return "changed"


def _dismiss_wake(record, finding):
    """Why a dismissal ends for this finding, or None if it still holds.

    A record for a finding that may never be dismissed (a hand-edited
    snoozes.json) ends at once. Load state and drift do not change the
    fingerprint but can make a finding urgent, so urgency is checked too.
    """
    refusal = dismiss_refusal(finding)
    if refusal in ("secret", "drift", "coverage"):
        return "cannot-dismiss"
    reason = wake_reason(record, finding)
    if reason is not None:
        return reason
    return "urgent" if refusal == "urgent" else None


def apply(findings, records, now, settled):
    """Mark findings snoozed, dismissed or neither. Returns (findings, kept_records, woke).

    woke lists the snoozes and dismissals that ended early, with a reason.
    settled holds the finding-id prefixes this scan checked in full. A record
    whose finding is gone under one of them is dropped without a note, since
    there is nothing left to hide. Under any other prefix the check did not
    run, so a snooze stays until it ends and a dismissal stays.
    """
    by_id = {f["id"]: f for f in findings}
    kept = {}
    woke = []
    for finding_id in sorted(records):
        record = records[finding_id]
        dismissal = is_dismissal(record)
        finding = by_id.get(finding_id)
        if finding is None:
            if not finding_id.startswith(settled) and (dismissal or record["until"] > now):
                kept[finding_id] = record
            continue
        if not dismissal and record["until"] <= now:
            woke.append({"id": finding_id, "reason": "expired"})
            continue
        reason = _dismiss_wake(record, finding) if dismissal else wake_reason(record, finding)
        if reason is not None:
            woke.append({"id": finding_id, "reason": reason})
            continue
        kept[finding_id] = record
    marked = []
    for finding in findings:
        record = kept.get(finding["id"])
        dismissed = record is not None and is_dismissal(record)
        marked.append(dict(
            finding,
            snoozed=record is not None and not dismissed,
            snoozeUntil=record["until"] if record else None,
            dismissed=dismissed,
            dismissedAt=record["created"] if dismissed else None,
        ))
    return marked, kept, woke
