"""Opt-in intelligence checks, gathered as facts and turned into findings by model.py.

Each switch in model.DEFAULT_CONFIG is off by default. A switched-off check
records state "off", sends no request and runs no command, and proves nothing.
See docs/intel.md for what each switch sends, caches and shows.
"""

from __future__ import annotations

from . import prereq

OFF = "off"


def gather(config, paths, now, deps, facts):
    """Every intelligence fact for this scan. Returns a plain dict, never raises for a failed check."""
    return {
        "paths": [],
        "tools": prereq.presence(deps.which),
        "osv": {"state": OFF, "error": "", "complete": False, "hits": []},
        "circl": {"state": OFF, "error": "", "data": {}},
        "firmware": {"state": OFF, "error": "", "devices": []},
        "stale": {"state": OFF, "entries": []},
        "notify": {"enabled": False, "tool": None},
    }


def prereqs(facts, config):
    """document["prereqs"]: the optional tools the enabled checks rely on, with presence. Never empty for a switch that is on."""
    data = facts.get("intel") or {}
    return prereq.chooser(config, data.get("tools"))
