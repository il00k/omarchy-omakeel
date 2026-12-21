"""omakeel-scan: scan the machine, and manage snoozes, category switches and the board size.

Every command is stdlib only and read-only toward the system. The only files
it writes are its own, under XDG state and config directories.
"""

from __future__ import annotations

import argparse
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
    _say(f"  urgent {summary['urgent']}  warning {summary['warning']}  quiet {summary['quiet']}  snoozed {summary['snoozed']}")
    if summary["drift"] is not None:
        drift = summary["drift"]
        _say(f"  since the previous scan: +{drift['newCount']} new, -{drift['resolvedCount']} resolved")
    for finding in document["findings"]:
        marker = "snoozed" if finding["snoozed"] else finding["level"]
        _say(f"  [{marker}] {finding['id']}")


def _scan(paths, now, deps, if_missing=False):
    """Scan and write latest.json. With if_missing, a scan that finds
    latest.json already there once it holds the lock returns None instead:
    the bar widget and the board can both ask for the first scan, and only
    one of them runs it."""
    with state.locked(paths.state_dir):
        if if_missing and os.path.lexists(paths.latest):
            return None
        config = model.normalize_config(state.read_json(paths.config, {}))
        facts = collect.collect_facts(config, now, paths, deps)
        previous = _load_document(paths)
        records = snooze.parse_store(state.read_json(paths.snoozes, {}))
        document, kept = model.evaluate(facts, previous, records, now)
        if previous is not None:
            state.write_json(paths.previous, previous)
        if kept != records:
            state.write_json(paths.snoozes, snooze.dump_store(kept))
        agent_facts = facts.get("agents")
        if agent_facts and agent_facts["baseline_next"] != agent_facts["baseline"]:
            state.write_json(paths.agents_baseline, agent_facts["baseline_next"])
        with state.locked(paths.state_dir, state.PUBLISH_LOCK):
            # The board size may have changed since the scan read the config.
            document = model.with_board_size(document, state.read_json(paths.config, {}))
            state.write_json(paths.latest, document)
        notify.kev_alerts(document, os.path.join(paths.state_dir, notify.STATE_FILE), now, config, deps.which, deps.run)
    return document


def _pin(paths, sources):
    """Accept the current MCP servers and skills as the baseline. Writes only the baseline."""
    with state.locked(paths.state_dir):
        agent_facts = collect.agent_scan(paths, sources)
        merged, lines = agents.pin(agent_facts)
        state.write_json(paths.agents_baseline, merged)
    return lines


def _change_snooze(paths, now, finding_id, days):
    """Set a snooze (days is 7 or 30) or clear one (days is None), then refresh latest.json.

    Returns (document, exit_code, message). The document is None on failure.
    """
    with state.locked(paths.state_dir), state.locked(paths.state_dir, state.PUBLISH_LOCK):
        document = _load_document(paths)
        if document is None:
            return None, EXIT_NO_SCAN, "No scan yet. Run `omakeel-scan scan` first."
        finding = next((f for f in document["findings"] if f["id"] == finding_id), None)
        if finding is None and days is not None:
            return None, EXIT_UNKNOWN_FINDING, f"No finding named {finding_id}."
        records = snooze.parse_store(state.read_json(paths.snoozes, {}))
        if days is None:
            records.pop(finding_id, None)
        else:
            records[finding_id] = snooze.make(finding, days, now)
        refreshed, kept = model.refresh(document, records, now)
        state.write_json(paths.snoozes, snooze.dump_store(kept))
        state.write_json(paths.latest, refreshed)
    return refreshed, EXIT_OK, ""


def _set_board_size(config, key, text):
    """Set or clear one board size key in config. False when text is not a size."""
    if text.lower() in DEFAULT_SIZE_VALUES:
        config.pop(key, None)
        return True
    if not re.fullmatch(r"[0-9]{1,5}", text):
        return False
    size = model.board_size({key: int(text)})
    config.update(size)
    return bool(size)


def _config_set(paths, assignments):
    """Change config.json, and copy the board size into latest.json.

    Only the size is copied: the switches in latest.json say what its scan
    checked, so they change with the next scan. Returns (config, error).
    """
    with state.locked(paths.state_dir, state.PUBLISH_LOCK):
        current = model.normalize_config(state.read_json(paths.config, {}))
        error = _apply_assignments(current, assignments)
        if error is not None:
            return None, error
        state.write_json(paths.config, current)
        document = _load_document(paths)
        if document is not None:
            resized = model.with_board_size(document, current)
            if resized != document:
                state.write_json(paths.latest, resized)
    return current, None


def _apply_assignments(current, assignments):
    """Apply KEY=VALUE changes to the config in place. Returns an error message or None."""
    for assignment in assignments:
        key, _, value = assignment.partition("=")
        if key in model.BOARD_SIZE_KEYS:
            if not _set_board_size(current, key, value):
                return f"Value for {key} must be a whole number of pixels from 1 to {model.MAX_BOARD_SIZE}, or default."
            continue
        if key not in model.DEFAULT_CONFIG:
            return f"Unknown switch {key!r}. Use one of: {', '.join(sorted(model.DEFAULT_CONFIG))}."
        if value.lower() in ON_VALUES:
            current[key] = True
        elif value.lower() in OFF_VALUES:
            current[key] = False
        else:
            return f"Value for {key} must be on or off."
    return None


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

    unsnooze_cmd = commands.add_parser("unsnooze", help="show a snoozed finding again")
    unsnooze_cmd.add_argument("finding")

    config_cmd = commands.add_parser("config", help="show or change the category switches and the board size")
    config_cmd.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                            help="switches (on or off): " + ", ".join(sorted(model.DEFAULT_CONFIG))
                            + "; board size (pixels or default): " + ", ".join(model.BOARD_SIZE_KEYS))

    commands.add_parser("agents-pin", help="accept the current MCP servers and skills as the baseline")
    commands.add_parser("read-latest", help="print latest.json, reading at most 4 MiB, for the board and bar widget")

    open_cmd = commands.add_parser("open-check", help="print the safe folder or text file to open for a path")
    open_cmd.add_argument("path")
    return parser


def main(argv=None, env=None, now=None, deps=None):
    args = build_parser().parse_args(argv)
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
            current = model.normalize_config(state.read_json(paths.config, {}))
        _say(json.dumps(current, sort_keys=True))
        return EXIT_OK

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
