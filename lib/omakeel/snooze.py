"""Expiring acknowledgements (7 or 30 days) and the rules that wake them early.

A snooze is keyed by finding id and remembers the finding's fingerprint, fixed
version and severity at the time it was set. It stops hiding the finding when
it expires, or when the finding changes in a way that matters: a fix appears,
the severity moves, or anything else in the fingerprint changes.
"""

from __future__ import annotations

DAY = 86400
ALLOWED_DAYS = (7, 30)


def parse_store(raw):
    """Validate snoozes.json contents. Malformed entries are dropped, never trusted."""
    records = {}
    if not isinstance(raw, dict) or not isinstance(raw.get("snoozes"), dict):
        return records
    for finding_id, record in raw["snoozes"].items():
        if not isinstance(finding_id, str) or not isinstance(record, dict):
            continue
        until, days, created = record.get("until"), record.get("days"), record.get("created")
        fingerprint, severity, fixed = record.get("fingerprint"), record.get("severity"), record.get("fixed")
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (until, days, created)):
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
    return records


def dump_store(records):
    return {"version": 1, "snoozes": {key: records[key] for key in sorted(records)}}


def make(finding, days, now):
    """A snooze record for one finding, lasting `days` from `now`."""
    if days not in ALLOWED_DAYS:
        raise ValueError(f"days must be one of {ALLOWED_DAYS}")
    return {
        "until": now + days * DAY,
        "days": days,
        "created": now,
        "fingerprint": finding["fingerprint"],
        "severity": finding["severity"],
        "fixed": finding["fixed"],
    }


def wake_reason(record, finding):
    """Why a snooze must end early for this finding, or None if it still holds."""
    if record["fingerprint"] == finding["fingerprint"]:
        return None
    if record["fixed"] is None and finding["fixed"] is not None:
        return "fix-available"
    if record["severity"] != finding["severity"]:
        return "severity-changed"
    return "changed"


def apply(findings, records, now, settled):
    """Mark findings snoozed or not. Returns (findings, kept_records, woke).

    woke lists the snoozes that ended early, with a reason. settled holds the
    finding-id prefixes this scan checked in full. A snooze whose finding is
    gone under one of them is dropped without a note, since there is nothing
    left to hide. Under any other prefix the check did not run, so the snooze
    stays until it ends.
    """
    by_id = {f["id"]: f for f in findings}
    kept = {}
    woke = []
    for finding_id in sorted(records):
        record = records[finding_id]
        finding = by_id.get(finding_id)
        if finding is None:
            if not finding_id.startswith(settled) and record["until"] > now:
                kept[finding_id] = record
            continue
        if record["until"] <= now:
            woke.append({"id": finding_id, "reason": "expired"})
            continue
        reason = wake_reason(record, finding)
        if reason is not None:
            woke.append({"id": finding_id, "reason": reason})
            continue
        kept[finding_id] = record
    marked = []
    for finding in findings:
        record = kept.get(finding["id"])
        marked.append(dict(finding, snoozed=record is not None, snoozeUntil=record["until"] if record else None))
    return marked, kept, woke
