"""omakeel-scan: scan the machine, and manage snoozes, category switches, the board size and the display settings.

Every command is stdlib only and read-only toward the system. The only files
it writes are its own, under XDG state and config directories.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import time

from . import agents, collect, model, notify, snooze, state

EXIT_OK = 0
EXIT_UNKNOWN_FINDING = 2
EXIT_NO_SCAN = 3
EXIT_REFUSED = 4
EXIT_CHANGED = 5

# The plain-words reason a finding cannot be dismissed for good, by snooze.dismiss_refusal.
DISMISS_REFUSED = {
    "secret": ("A key or password in a file can't be dismissed for good. Move it out of the file, "
               "or snooze it for 7 or 30 days while you do."),
    "drift": ("A changed AI agent setup can't be dismissed. If you trust the change, pin it: "
              "omakeel-scan agents-pin --finding {id}"),
    "urgent": "Urgent findings can't be dismissed for good. Fix it, or snooze it for 7 or 30 days.",
    "coverage": ("A check that can't run can't be dismissed for good, or that part of this computer would go "
                 "unchecked without a word. Fix the cause, switch the check off, or snooze it for 7 or 30 days."),
}
PIN_CHANGED = "It changed again since the board showed it. Look at the new change, then pin again."
DISMISS_CHANGED = ("It changed since the last scan, so it was not dismissed. "
                   "Look at it again; the board shows why it came back.")
PIN_DUPLICATE = ("This file sets up the same MCP server more than once, so it cannot be pinned on its own. "
                 "Remove or rename the copy you do not use, then pin the one you keep.")
DISMISS_MOVED = "It changed since the board showed it, so it was not dismissed. Look at it again, then dismiss it."

ON_VALUES = {"on", "true", "yes", "1"}
OFF_VALUES = {"off", "false", "no", "0"}
DEFAULT_SIZE_VALUES = {"default", "auto", "0"}


def _valid_document(raw):
    return (
        isinstance(raw, dict)
        and isinstance(raw.get("scannedAt"), int)
        and isinstance(raw.get("findings"), list)
        and isinstance(raw.get("summary"), dict)
    )


def _load_document(paths):
    raw = state.read_json(paths.latest, None)
    return raw if _valid_document(raw) else None


def _say(text):
    sys.stdout.write(text + "\n")


def _report(document):
    summary = document["summary"]
    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(document["scannedAt"]))
    _say(f"OmaKeel, last scan {stamp}")
    _say(f"  urgent {summary['urgent']}  warning {summary['warning']}  quiet {summary['quiet']}  "
         f"snoozed {summary['snoozed']}  dismissed {summary.get('dismissed', 0)}")
    if summary["drift"] is not None:
        drift = summary["drift"]
        _say(f"  since the previous scan: +{drift['newCount']} new, -{drift['resolvedCount']} resolved")
    for finding in document["findings"]:
        marker = "dismissed" if finding.get("dismissed") else "snoozed" if finding["snoozed"] else finding["level"]
        _say(f"  [{marker}] {finding['id']}")


def _scan(paths, now, deps, if_missing=False, candidate=None):
    """Scan and write latest.json. With if_missing, a scan that finds
    latest.json already there once it holds the lock returns None instead:
    the bar widget and the board can both ask for the first scan, and only
    one of them runs it.

    candidate holds records that are not stored yet (a new dismissal). They
    are judged with the stored ones, and reach snoozes.json only if this scan
    keeps them, so no other reader ever sees one this scan has not agreed to."""
    with state.locked(paths.state_dir):
        if if_missing and os.path.lexists(paths.latest):
            return None
        config = model.normalize_config(state.read_config(paths.config))
        facts = collect.collect_facts(config, now, paths, deps)
        previous = _load_document(paths)
        stored = snooze.parse_store(state.read_json(paths.snoozes, {}))
        records = {**stored, **(candidate or {})}
        document, kept = model.evaluate(facts, previous, records, now)
        if previous is not None:
            state.write_json(paths.previous, previous)
        if kept != stored:
            state.write_json(paths.snoozes, snooze.dump_store(kept))
        agent_facts = facts.get("agents")
        if agent_facts and agent_facts["baseline_next"] != agent_facts["baseline"]:
            state.write_json(paths.agents_baseline, agent_facts["baseline_next"])
        with state.locked(paths.state_dir, state.PUBLISH_LOCK):
            # The board size or a display setting may have changed since the scan read the config.
            document = _fit_view(model.with_view_settings(document, state.read_config(paths.config)))
            state.write_json(paths.latest, document)
        notify.kev_alerts(document, os.path.join(paths.state_dir, notify.STATE_FILE), now, config, deps.which, deps.run)
    return document


def _pin(paths, sources):
    """Accept the current MCP servers, skills and risky settings as the baseline. Writes only the baseline."""
    with state.locked(paths.state_dir):
        agent_facts = collect.agent_scan(paths, sources)
        merged, lines = agents.pin(agent_facts)
        state.write_json(paths.agents_baseline, merged)
    return lines


def _pin_finding(paths, now, deps, finding_id, expect=None):
    """Pin one drift, then rescan so its card clears.

    Returns (document, exit_code, message, line). The pin happens only while
    the drift is still the change that was shown: the card's pinToken when the
    board passes it as expect, else the drift in latest.json. If it moved
    since, nothing is pinned and the rescan shows the new change. The document
    is None when nothing was scanned.
    """
    document = _load_document(paths)
    if document is None:
        return None, EXIT_NO_SCAN, "No scan yet. Run `omakeel-scan scan` first.", ""
    finding = next((f for f in document["findings"] if f["id"] == finding_id), None)
    if finding is None or finding.get("canPin") is not True:
        return None, EXIT_UNKNOWN_FINDING, f"No AI agent drift named {finding_id} to pin.", ""
    if expect is None:
        expect = agents.pin_token(finding)
    with state.locked(paths.state_dir):
        agent_facts = collect.agent_scan(paths, deps.sources)
        current = agents.current_drift(agent_facts, finding_id)
        if current is not None and current["pinBlock"] is not None:
            return None, EXIT_REFUSED, PIN_DUPLICATE, ""
        pinned = None
        token = agents.pin_token(current) if current is not None else None
        if token is not None and token == expect:
            pinned = agents.pin_one(agent_facts, finding_id)
        if pinned is not None:
            state.write_json(paths.agents_baseline, pinned[0])
    refreshed = _scan(paths, now, deps)
    if pinned is None:
        return refreshed, EXIT_CHANGED, PIN_CHANGED, ""
    return refreshed, EXIT_OK, "", pinned[1]


def _dismissal(paths, now, finding_id, expect=None):
    """The dismissal record for one finding of the last scan, written nowhere.

    Returns (record, exit_code, message); record is None on failure. With
    expect, the board's fingerprint of the card, a finding that a scan has
    changed since the card was drawn is refused.
    """
    document = _load_document(paths)
    if document is None:
        return None, EXIT_NO_SCAN, "No scan yet. Run `omakeel-scan scan` first."
    finding = next((f for f in document["findings"] if f["id"] == finding_id), None)
    if finding is None:
        return None, EXIT_UNKNOWN_FINDING, f"No finding named {finding_id}."
    if expect is not None and finding["fingerprint"] != expect:
        return None, EXIT_CHANGED, DISMISS_MOVED
    refusal = snooze.dismiss_refusal(finding)
    if refusal is not None:
        return None, EXIT_REFUSED, DISMISS_REFUSED[refusal].format(id=finding_id)
    return snooze.make_dismiss(finding, now), EXIT_OK, ""


def _dismiss(paths, now, deps, finding_id, expect=None):
    """Dismiss one finding: judge it on the last scan, then rescan with the
    dismissal in memory only. Returns (document, exit_code, message)."""
    record, code, message = _dismissal(paths, now, finding_id, expect)
    if record is None:
        return None, code, message
    document = _scan(paths, now, deps, candidate={finding_id: record})
    # A finding missing from the rescan is either gone or under a check that
    # did not run (the record is then kept). Only a listed one can come back.
    current = next((f for f in document["findings"] if f["id"] == finding_id), None)
    if current is not None and not current.get("dismissed"):
        return document, EXIT_CHANGED, DISMISS_CHANGED
    return document, EXIT_OK, ""


def _change_snooze(paths, now, finding_id, mode):
    """Set a snooze (mode 7 or 30) or clear a snooze or dismissal (mode None),
    then refresh latest.json.

    Returns (document, exit_code, message). The document is None on failure.
    """
    with state.locked(paths.state_dir), state.locked(paths.state_dir, state.PUBLISH_LOCK):
        document = _load_document(paths)
        if document is None:
            return None, EXIT_NO_SCAN, "No scan yet. Run `omakeel-scan scan` first."
        finding = next((f for f in document["findings"] if f["id"] == finding_id), None)
        if finding is None and mode is not None:
            return None, EXIT_UNKNOWN_FINDING, f"No finding named {finding_id}."
        records = snooze.parse_store(state.read_json(paths.snoozes, {}))
        if mode is None:
            records.pop(finding_id, None)
        else:
            records[finding_id] = snooze.make(finding, mode, now)
        refreshed, kept = model.refresh(document, records, now)
        state.write_json(paths.snoozes, snooze.dump_store(kept))
        state.write_json(paths.latest, _fit_view(refreshed))
    return refreshed, EXIT_OK, ""


def _parse_board_size(text):
    """A board side in pixels, 0 for the default, or None when text is not a size."""
    if text.lower() in DEFAULT_SIZE_VALUES:
        return 0
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= model.MAX_BOARD_SIZE:
        return None
    return int(text)


def _parse_display(key, text):
    """One of the key's DISPLAY_CHOICES, in any case, with default for the first; None for anything else."""
    choices = model.DISPLAY_CHOICES[key]
    value = text.lower()
    if value == "default":
        return choices[0]
    return value if value in choices else None


def _parse_assignments(assignments):
    """KEY=VALUE arguments as {key: value}. Returns (changes, error)."""
    changes = {}
    for assignment in assignments:
        key, _, value = assignment.partition("=")
        if key in model.BOARD_SIZE_KEYS:
            changes[key] = _parse_board_size(value)
            if changes[key] is None:
                return None, (f"Value for {key} must be a whole number of pixels "
                              f"from 1 to {model.MAX_BOARD_SIZE}, or default.")
        elif key in model.DISPLAY_CHOICES:
            changes[key] = _parse_display(key, value)
            if changes[key] is None:
                return None, f"Value for {key} must be one of: {', '.join(model.DISPLAY_CHOICES[key])}, or default."
        elif key not in model.DEFAULT_CONFIG and key not in model.BOARD_KEYS:
            return None, f"Unknown switch {key!r}. Use one of: {', '.join(sorted(model.DEFAULT_CONFIG))}."
        elif value.lower() in ON_VALUES:
            changes[key] = True
        elif value.lower() in OFF_VALUES:
            changes[key] = False
        else:
            return None, f"Value for {key} must be on or off."
    return changes, None


def _fit_view(document):
    """The document, without its view settings if only they put it over what the board can read.

    They stay in config.json, and the board opens at the default size and look.
    """
    if len(state.encode_json(document)) <= state.MAX_LATEST_BYTES:
        return document
    bare = model.with_view_settings(document, {})
    return bare if len(state.encode_json(bare)) <= state.MAX_LATEST_BYTES else document


def _publish_view(paths, config):
    """Copy the view settings from config into latest.json, if there is a scan the board can read.

    Only those are copied: the switches in latest.json say what its scan
    checked, so they change with the next scan.
    """
    status, data = state.read_latest_bounded(paths.latest)
    if status != "ok":
        return
    try:
        document = state.parse_json(data)
    except (ValueError, RecursionError):
        return
    if not _valid_document(document):
        return
    viewed = _fit_view(model.with_view_settings(document, config))
    if viewed != document:
        state.write_json(paths.latest, viewed, limit=state.MAX_LATEST_BYTES)


def _config_set(paths, assignments):
    """Change config.json, and copy the view settings into latest.json. Returns (config, error).

    A size or a display setting takes only the short lock, so it is saved at
    once during a scan. A switch also waits for the scan lock: once it
    returns, no scan is still running with the old switches, so an opt-out has
    really stopped the check.
    """
    changes, error = _parse_assignments(assignments)
    if error is not None:
        return None, error
    view_only = all(key in model.VIEW_KEYS for key in changes)
    scan_lock = contextlib.nullcontext() if view_only else state.locked(paths.state_dir)
    with scan_lock, state.locked(paths.state_dir, state.PUBLISH_LOCK):
        raw = state.read_config(paths.config)
        if raw is None and view_only:
            # Dragging the board or picking a look must never reset the switches in a broken file.
            what = "board size" if all(key in model.BOARD_KEYS for key in changes) else "display setting"
            return None, f"{paths.config} is not valid JSON, so the {what} was not saved. Fix or remove the file."
        # A view setting leaves every other key as it was written.
        merged = {**(raw if view_only else model.normalize_config(raw)), **changes}
        current = {key: value for key, value in merged.items() if key not in model.VIEW_KEYS}
        current.update(model.view_settings(merged))
        state.write_json(paths.config, current)
        current = model.normalize_config(current)
        _publish_view(paths, current)
    return current, None


def build_parser():
    parser = argparse.ArgumentParser(
        prog="omakeel-scan",
        description="Scan this machine for security exposure that matters here.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scan_cmd = commands.add_parser("scan", help="scan now and write latest.json")
    scan_cmd.add_argument("--json", action="store_true", help="print the document as JSON")
    scan_cmd.add_argument("--if-missing", action="store_true",
                          help="scan only when there is no latest.json yet, checked under the scan lock")

    status_cmd = commands.add_parser("status", help="show the last scan")
    status_cmd.add_argument("--json", action="store_true", help="print the document as JSON")

    snooze_cmd = commands.add_parser("snooze", help="hide one finding for 7 or 30 days")
    snooze_cmd.add_argument("finding", help="finding id, such as pkg:openssl")
    snooze_cmd.add_argument("--days", type=int, choices=snooze.ALLOWED_DAYS, required=True)

    unsnooze_cmd = commands.add_parser("unsnooze", help="show a snoozed or dismissed finding again")
    unsnooze_cmd.add_argument("finding")

    dismiss_cmd = commands.add_parser("dismiss", help="hide one expected finding until it changes")
    dismiss_cmd.add_argument("finding", help="finding id, such as exposure:tcp:9000")
    dismiss_cmd.add_argument("--expect", metavar="FINGERPRINT",
                             help="dismiss only if the finding still has this fingerprint, as the board showed it")

    config_cmd = commands.add_parser("config", help="show or change the category switches, the board size and the display settings")
    config_cmd.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                            help="switches (on or off): " + ", ".join(sorted(model.DEFAULT_CONFIG))
                            + "; board size (pixels or default): " + ", ".join(model.BOARD_SIZE_KEYS)
                            + "; board_expanded (on or off); "
                            + "; ".join(f"{key} ({', '.join(choices)}, or default)" for key, choices in model.DISPLAY_CHOICES.items()))

    pin_cmd = commands.add_parser("agents-pin", help="accept the current MCP servers, skills and risky settings as the baseline")
    pin_cmd.add_argument("--finding", metavar="ID",
                         help="pin only this drift, if it is still the change the board showed, then rescan")
    pin_cmd.add_argument("--expect", metavar="TOKEN",
                         help="with --finding: pin only if the drift is still the one with this pinToken")
    commands.add_parser("read-latest", help="print latest.json, reading at most 4 MiB, for the board and bar widget")

    open_cmd = commands.add_parser("open-check", help="print the safe folder or text file to open for a path")
    open_cmd.add_argument("path")
    return parser


def main(argv=None, env=None, now=None, deps=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "agents-pin" and args.expect is not None and args.finding is None:
        parser.error("--expect needs --finding: without it, agents-pin would accept every drift")
    paths = state.Paths(env)
    now = int(time.time()) if now is None else now
    deps = deps or collect.Deps()

    if args.command == "scan":
        document = _scan(paths, now, deps, if_missing=args.if_missing)
        if document is None:
            _say("A scan already exists. Nothing to do.")
            return EXIT_OK
        if args.json:
            _say(json.dumps(document, indent=2, sort_keys=True))
        else:
            _report(document)
        return EXIT_OK

    if args.command == "status":
        document = _load_document(paths)
        if document is None:
            sys.stderr.write("No scan yet. Run `omakeel-scan scan` first.\n")
            return EXIT_NO_SCAN
        if args.json:
            _say(json.dumps(document, indent=2, sort_keys=True))
        else:
            _report(document)
        return EXIT_OK

    if args.command == "dismiss":
        document, code, message = _dismiss(paths, now, deps, args.finding, args.expect)
        if document is not None:
            _report(document)
        if message:
            sys.stderr.write(message + "\n")
        return code

    if args.command in ("snooze", "unsnooze"):
        days = args.days if args.command == "snooze" else None
        document, code, message = _change_snooze(paths, now, args.finding, days)
        if document is None:
            sys.stderr.write(message + "\n")
            return code
        _report(document)
        return EXIT_OK

    if args.command == "config":
        if args.set:
            current, error = _config_set(paths, args.set)
            if error is not None:
                sys.stderr.write(error + "\n")
                return EXIT_UNKNOWN_FINDING
        else:
            current = model.normalize_config(state.read_config(paths.config))
        # The display settings are printed even at their defaults, so the choices show.
        _say(json.dumps({**current, **model.display_settings(current)}, sort_keys=True))
        return EXIT_OK

    if args.command == "agents-pin" and args.finding is not None:
        document, code, message, line = _pin_finding(paths, now, deps, args.finding, args.expect)
        if message:
            sys.stderr.write(message + "\n")
        if line:
            _say(line)
        if document is not None:
            _report(document)
        return code

    if args.command == "agents-pin":
        for line in _pin(paths, deps.sources):
            _say(line)
        return EXIT_OK

    if args.command == "read-latest":
        status, data = state.read_latest_bounded(paths.latest)
        if status == "missing":
            return EXIT_NO_SCAN
        if status != "ok":
            sys.stderr.write("latest.json is too large or not a regular file. Run `omakeel-scan scan` to rewrite it.\n")
            return EXIT_REFUSED
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return EXIT_OK

    if args.command == "open-check":
        target = collect.open_target(args.path)
        if target is None:
            return EXIT_REFUSED
        _say(json.dumps(target, sort_keys=True))
        return EXIT_OK

    return EXIT_UNKNOWN_FINDING
