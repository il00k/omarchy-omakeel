"""The optional tools behind each feature, and the command that would install one.

Presence is a PATH lookup only. The command is text for the board to show and
copy; OmaKeel never runs it. `needed` is false when the tool, or a tool that
does the same job, is present. A tool is listed only while the switch for its
feature is on, or while an always-on check needs it.
"""

from __future__ import annotations

from . import notify

# (tool, package, feature, the switch that makes the feature relevant)
TOOLS = (
    ("arch-audit", "arch-audit", "host CVEs", "host_cves"),
    ("checkupdates", "pacman-contrib", "verified fixes", "host_cves"),
    ("fwupdmgr", "fwupd", "firmware", "firmware"),
    ("notify-send", "libnotify", "KEV notifications", "kev_notify"),
    ("omarchy-notification-send", "omarchy", "KEV notifications", "kev_notify"),
    ("ss", "iproute2", "ports", "exposure"),
    ("docker", "docker", "Docker publishing", "exposure"),
    ("trivy", "trivy", "Deep Docker security scan", "docker_deep"),
)

# Tools that do the same job. notify.py sends through whichever notification
# command it finds, so one of them on PATH means neither is needed.
ALTERNATIVES = (frozenset(notify.TOOLS),)


def _covered(tool, present):
    """True when tool, or a tool that does the same job, is on PATH."""
    if present.get(tool):
        return True
    return any(tool in group and any(present.get(other) for other in group) for group in ALTERNATIVES)


def presence(which):
    """{tool: bool} for every tool in TOOLS, from the injected PATH lookup."""
    return {tool: which(tool) is not None for tool, _, _, _ in TOOLS}


def chooser(config, present):
    """The prerequisite rows for the switches that are on. [] when presence was not recorded."""
    if not present:
        return []
    rows = []
    for tool, package, feature, switch in TOOLS:
        if not config.get(switch):
            continue
        rows.append({
            "tool": tool,
            "feature": switch,
            "label": feature,
            "present": bool(present.get(tool)),
            "needed": not _covered(tool, present),
            "package": package,
            "command": f"sudo pacman -Syu --needed {package}",
        })
    return rows
