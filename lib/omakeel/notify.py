"""Desktop notifications for newly exploited packages (opt-in `kev_notify`).

After a scan, each urgent package whose CVE is on CISA's exploited list gets
one notification per CVE that has never been notified. The sent CVE ids are
recorded in notified.json (in the state directory, written atomically), so a
CVE is never notified twice. The command is argv only, never a shell. The
title is fixed; the body has the package name and CVE ids only.
"""

from __future__ import annotations

import subprocess

from . import parse, state

STATE_FILE = "notified.json"
TIMEOUT = 10
TITLE = "Exploited vulnerability on this machine"
# Preferred first: the Omarchy sender when it is installed, else libnotify.
TOOLS = ("omarchy-notification-send", "notify-send")


def pick_tool(which):
    """The first notification command on PATH, or None."""
    for name in TOOLS:
        if which(name) is not None:
            return name
    return None


def argv_for(tool, body):
    """The argv that sends one critical notification. Title and body never start with a dash."""
    if tool == "omarchy-notification-send":
        return [tool, "--app-name", "OmaKeel", "-u", "critical", TITLE, body]
    return [tool, "--app-name=OmaKeel", "--urgency=critical", TITLE, body]


def _load(path):
    raw = state.read_json(path, None)
    entries = raw.get("notified") if isinstance(raw, dict) else None
    if not isinstance(entries, dict):
        return {}
    return {cve: at for cve, at in entries.items()
            if parse.CVE_ID.fullmatch(cve) and isinstance(at, int) and not isinstance(at, bool)}


def body_for(package, cves):
    """The notification body: the package name and the CVE ids, in fixed words."""
    return f"{package}: {', '.join(cves)} is on CISA's list of exploited flaws. Open OmaKeel to see the fix."


def kev_alerts(document, state_path, now, config, which, run):
    """Send the new alerts for this document. Returns how many were sent. Never raises for a failed send."""
    if not config.get("kev_notify"):
        return 0
    tool = pick_tool(which)
    if tool is None:
        return 0
    notified = _load(state_path)
    sent = 0
    for finding in document.get("findings") or []:
        if finding.get("kind") != "cve-package" or finding.get("level") != "urgent" or finding.get("snoozed"):
            continue
        new = sorted({cve for cve in finding.get("kev") or [] if cve not in notified})
        if not new:
            continue
        package = (finding.get("params") or {}).get("package")
        if not isinstance(package, str) or not parse.PACKAGE_NAME.match(package):
            continue
        try:
            code, _, _ = run(argv_for(tool, body_for(package, new)), TIMEOUT)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if code != 0:
            continue
        for cve in new:
            notified[cve] = now
        sent += 1
        try:
            state.write_json(state_path, {"version": 1, "notified": dict(sorted(notified.items()))})
        except OSError:
            pass
    return sent
