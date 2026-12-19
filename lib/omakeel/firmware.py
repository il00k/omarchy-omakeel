"""Firmware updates that fwupd already knows about (opt-in `firmware`).

Runs `fwupdmgr get-updates --json` and nothing else. It never refreshes the
metadata, never installs, and never uses sudo. Device serial numbers and
device ids are dropped; only the device name, its version and the release
version are kept.

fwupdmgr exits 2 when there is nothing to do. That is read as "no updates",
not as a failure, when its output has no readable device list.
"""

from __future__ import annotations

import json
import re
import subprocess

from . import parse

ARGV = ["fwupdmgr", "get-updates", "--json"]
TIMEOUT = 60
MAX_DEVICES = 50
NOTHING_TO_DO = 2
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _text(value, limit=80):
    if not isinstance(value, str):
        return None
    cleaned = CONTROL.sub(" ", value).strip()
    return cleaned[:limit] if cleaned else None


def parse_updates(text):
    """[{'device', 'version', 'release'}] for each device with an update. Raises ParseError on bad JSON."""
    if not isinstance(text, str) or len(text) > parse.MAX_TEXT:
        raise parse.ParseError("fwupd output is larger than expected")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise parse.ParseError("fwupd output is not an object")
    devices = data.get("Devices", [])
    if not isinstance(devices, list):
        raise parse.ParseError("fwupd Devices is not a list")
    out = []
    for device in devices:
        if not isinstance(device, dict):
            continue
        releases = device.get("Releases")
        if not isinstance(releases, list) or not releases or not isinstance(releases[0], dict):
            continue
        release = _text(releases[0].get("Version"), 64)
        if release is None:
            continue
        out.append({
            "device": _text(device.get("Name")) or "Unnamed device",
            "version": _text(device.get("Version"), 64),
            "release": release,
        })
        if len(out) == MAX_DEVICES:
            break
    return out


def gather(which, run):
    """{'state': off|missing|ok|failed, 'error', 'devices'} for this scan. Never refreshes or installs."""
    if which("fwupdmgr") is None:
        return {"state": "missing", "error": "", "devices": []}
    try:
        code, out, err = run(list(ARGV), TIMEOUT)
    except FileNotFoundError:
        return {"state": "missing", "error": "", "devices": []}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"state": "failed", "error": _first_line(str(exc)) or type(exc).__name__, "devices": []}
    if code not in (0, NOTHING_TO_DO):
        return {"state": "failed", "error": _first_line(err) or f"exit {code}", "devices": []}
    try:
        devices = parse_updates(out)
    except (parse.ParseError, ValueError):
        if code == NOTHING_TO_DO:
            return {"state": "ok", "error": "", "devices": []}
        return {"state": "failed", "error": "unreadable output", "devices": []}
    return {"state": "ok", "error": "", "devices": devices}


def _first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()[:200]
    return ""
