"""Findings, blast-radius levels, drift and the summary the bar reads.

Pure functions: facts in, findings out. The collector gathers facts; nothing
here reads the system, so each rule can be checked against a table of inputs.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from functools import cmp_to_key

from . import snooze
from .parse import vercmp

URGENT = "urgent"
WARNING = "warning"
QUIET = "quiet"

HIGH_SEVERITIES = ("High", "Critical")
SEVERITY_RANK = {"Unknown": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
BLOCKING_POLICIES = ("DROP", "REJECT")
DOCKER_PROXY = "docker-proxy"
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
DEFAULT_CONFIG = {"host_cves": True, "kernel": True, "exposure": True}
SCHEMA = 1


def normalize_config(raw):
    """The three category switches. Anything but a real boolean falls back to on."""
    config = dict(DEFAULT_CONFIG)
    if isinstance(raw, dict):
        for key in DEFAULT_CONFIG:
            if isinstance(raw.get(key), bool):
                config[key] = raw[key]
    return config


def bind_class(address):
    """How a listening address reaches the network.

    Only 'wildcard' (0.0.0.0, ::, *) is exposed. Loopback and the Tailscale
    CGNAT range come back as their own classes so the exclusions are testable.
    """
    if address == "*":
        return "wildcard"
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "other"
    if ip.is_unspecified:
        return "wildcard"
    if ip.is_loopback:
        return "loopback"
    if ip.version == 4 and ip in TAILSCALE_NET:
        return "tailscale"
    return "other"


def firewall_blocks(firewall):
    """True only when ufw is enforcing a dropping or rejecting input policy."""
    return firewall["state"] == "active" and firewall["policy"] in BLOCKING_POLICIES


def kernel_status(running, entries):
    """The newest installed kernel newer than the running one, or None.

    entries maps each /usr/lib/modules directory name to its pkgbase, or None.
    If the running kernel's own directory is gone (pacman removes it on an
    upgrade), every kernel with a pkgbase is a candidate.
    """
    running_base = entries.get(running)
    candidates = [
        name for name, base in entries.items()
        if base and (running_base is None or base == running_base)
    ]
    newer = [name for name in candidates if vercmp(name, running) > 0]
    if not newer:
        return {"running": running, "newest": None}
    return {"running": running, "newest": max(newer, key=cmp_to_key(vercmp))}


def _fingerprint(finding):
    """Short hash of what makes this the same finding a snooze was set on.

    Load state and the drift flag are left out on purpose: they change
    without the risk changing, and must not wake a snooze.
    """
    signature = {
        "kind": finding["kind"],
        "severity": finding["severity"],
        "installed": finding["installed"],
        "fixed": finding["fixed"],
        "cves": finding["cves"],
        "kev": finding["kev"],
        "blocked": finding["blocked"],
        "params": finding["params"],
    }
    raw = json.dumps(signature, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _finding(finding_id, category, kind, **fields):
    record = {
        "id": finding_id,
        "category": category,
        "kind": kind,
        "reach": "none",
        "params": {},
        "fix": None,
        "severity": None,
        "installed": None,
        "fixed": None,
        "cves": [],
        "kev": [],
        "loaded": False,
        "fixable": False,
        "blocked": False,
        "new": False,
        "level": None,
        "fingerprint": None,
        "snoozed": False,
        "snoozeUntil": None,
    }
    record.update(fields)
    record["fingerprint"] = _fingerprint(record)
    return record


def _notice(notice_id, category, kind, params=None, fix=None):
    """A quiet, panel-only line for a check that could not run."""
    return _finding(notice_id, category, kind, params=params or {}, fix=fix)


def _cve_findings(facts):
    arch = facts["arch_audit"]
    out = []
    if arch["state"] == "missing":
        out.append(_notice("tool:arch-audit", "host-cves", "tool-arch-audit-missing",
                           fix="sudo pacman -S --needed arch-audit"))
    elif arch["state"] == "failed":
        out.append(_notice("tool:arch-audit", "host-cves", "tool-arch-audit-failed",
                           params={"error": arch["error"]}))

    kev = facts["kev"]
    if kev["status"] == "unavailable":
        out.append(_notice("tool:kev", "host-cves", "tool-kev-unavailable"))
    elif kev["status"] == "stale":
        out.append(_notice("tool:kev", "host-cves", "tool-kev-stale",
                           params={"fetchedAt": kev["fetchedAt"]}))

    kev_set = set(kev["cves"])
    loaded = set(facts["loaded"])
    installed = facts["installed"]
    groups = {}
    for advisory in arch["advisories"]:
        fixable = advisory["fixed"] is not None and advisory["status"] != "Testing"
        for package in advisory["packages"]:
            group = groups.setdefault(package, {"severity": "Unknown", "cves": set(), "fixed": [], "all_fixable": True})
            if SEVERITY_RANK[advisory["severity"]] > SEVERITY_RANK[group["severity"]]:
                group["severity"] = advisory["severity"]
            group["cves"].update(advisory["issues"] or [advisory["name"]])
            if fixable:
                group["fixed"].append(advisory["fixed"])
            else:
                group["all_fixable"] = False

    for package in sorted(groups):
        group = groups[package]
        fixed = None
        if group["all_fixable"] and group["fixed"]:
            fixed = max(group["fixed"], key=cmp_to_key(vercmp))
        cves = sorted(group["cves"])
        kev_hits = [cve for cve in cves if cve in kev_set]
        is_loaded = package in loaded
        out.append(_finding(
            f"pkg:{package}",
            "host-cves",
            "cve-package",
            reach="loaded" if is_loaded else "installed",
            params={
                "package": package,
                "installed": installed.get(package),
                "fixed": fixed,
                "severity": group["severity"],
                "cves": cves[:20],
                "kevCount": len(kev_hits),
            },
            fix="sudo pacman -Syu" if fixed else None,
            severity=group["severity"],
            installed=installed.get(package),
            fixed=fixed,
            cves=cves,
            kev=kev_hits,
            loaded=is_loaded,
            fixable=fixed is not None,
        ))
    return out


def _kernel_findings(facts):
    status = facts["kernel"]
    if status is None or status["newest"] is None:
        return []
    return [_finding(
        "kernel:reboot",
        "kernel",
        "kernel-reboot",
        reach="kernel",
        params={"running": status["running"], "newest": status["newest"]},
        fix="systemctl reboot",
    )]


def _exposure_findings(facts):
    firewall = facts["firewall"]
    blocked = firewall_blocks(firewall)
    out = []
    if firewall["state"] in ("inactive", "missing"):
        out.append(_finding(
            "firewall:ufw", "exposure", "firewall-off",
            reach="firewall", params={"state": firewall["state"]}, fix="sudo ufw enable",
        ))
    elif firewall["state"] == "unknown":
        out.append(_notice("tool:ufw", "exposure", "tool-firewall-unknown"))

    listeners = facts["listeners"]
    if listeners is None:
        out.append(_notice("tool:ss", "exposure", "tool-ss-unavailable"))

    groups = {}

    def group_for(proto, port, last):
        return groups.setdefault((proto, port, last), {
            "addresses": set(), "processes": set(), "containers": set(), "docker": False,
        })

    published = [p for p in facts["docker"] or [] if bind_class(p["address"]) == "wildcard"]
    wide = [(p["proto"], p["port"], p["last"]) for p in published if p["last"] > p["port"]]

    def span_of(listener):
        # docker-proxy runs one listener per port of a published range; fold them into the range.
        # It runs as root, so ss usually shows it with no process name to a normal user.
        if listener["process"] in (DOCKER_PROXY, ""):
            for proto, first, last in wide:
                if proto == listener["proto"] and first <= listener["port"] <= last:
                    return first, last
        return listener["port"], listener["port"]

    for listener in listeners or []:
        if bind_class(listener["address"]) != "wildcard":
            continue
        group = group_for(listener["proto"], *span_of(listener))
        group["addresses"].add(listener["address"])
        if listener["process"] == DOCKER_PROXY:
            group["docker"] = True
        elif listener["process"]:
            group["processes"].add(listener["process"])

    for entry in published:
        group = group_for(entry["proto"], entry["port"], entry["last"])
        group["docker"] = True
        group["addresses"].add(entry["address"])
        group["containers"].add(entry["container"])

    for (proto, port, last), group in sorted(groups.items()):
        params = {
            "proto": proto,
            "port": port,
            "last": last,
            "addresses": sorted(group["addresses"]),
            "processes": sorted(group["processes"]),
            "containers": sorted(group["containers"]),
        }
        finding_id = f"exposure:{proto}:{port}" if last == port else f"exposure:{proto}:{port}-{last}"
        if group["docker"]:
            # Docker writes its own iptables rules, so ufw never sees these ports.
            containers = sorted(group["containers"])
            fix = f"docker port {containers[0]}" if containers else "docker ps"
            out.append(_finding(
                finding_id, "exposure", "exposure-docker",
                reach="docker", params=params, fix=fix, blocked=False,
            ))
            continue
        params["blocked"] = blocked
        params["firewall"] = firewall["state"]
        if blocked:
            fix = None
        elif firewall["state"] in ("inactive", "missing"):
            fix = "sudo ufw enable"
        else:
            fix = "sudo ufw default deny incoming"
        out.append(_finding(
            finding_id, "exposure", "exposure-listener",
            reach="listening", params=params, fix=fix, blocked=blocked,
        ))
    return out


def build_findings(facts):
    """Every finding the enabled checks produce, before drift and levels."""
    config = {**DEFAULT_CONFIG, **facts["config"]}
    found = []
    if config["host_cves"]:
        found += _cve_findings(facts)
    if config["kernel"]:
        found += _kernel_findings(facts)
    if config["exposure"]:
        found += _exposure_findings(facts)
    return found


def settled(facts):
    """The finding-id prefixes whose absence this scan proves.

    A switched-off check, or a source that failed, proves nothing, so the
    snoozes under it are kept.
    """
    config = {**DEFAULT_CONFIG, **facts["config"]}
    out = []
    if config["host_cves"]:
        out += ["tool:arch-audit", "tool:kev"]
        if facts["arch_audit"]["state"] == "ok":
            out.append("pkg:")
    if config["kernel"] and facts["kernel"] is not None:
        out.append("kernel:")
    if config["exposure"]:
        out += ["tool:ufw", "tool:ss"]
        if facts["firewall"]["state"] != "unknown":
            out.append("firewall:")
        if facts["listeners"] is not None and facts["docker"] is not None:
            out.append("exposure:")
    return tuple(out)


def mark_drift(findings, previous_ids, previous_at):
    """Flag findings new since the last scan and list what resolved.

    previous_ids is None on the first scan, which leaves drift unknown (None).
    """
    if previous_ids is None:
        return [dict(f, new=False) for f in findings], None
    current = {f["id"] for f in findings}
    marked = [dict(f, new=f["id"] not in previous_ids) for f in findings]
    drift = {
        "previousAt": previous_at,
        "newIds": sorted(current - previous_ids),
        "resolvedIds": sorted(previous_ids - current),
    }
    return marked, drift


def level_of(finding):
    """The blast-radius level for one finding. The rules are listed in docs/scoring.md."""
    kind = finding["kind"]
    if kind == "cve-package":
        if finding["kev"]:
            return URGENT
        high = finding["severity"] in HIGH_SEVERITIES
        if finding["fixable"] and high and finding["loaded"]:
            return URGENT
        if finding["fixable"] and high:
            return WARNING
        return QUIET
    if kind in ("kernel-reboot", "exposure-docker"):
        return URGENT
    if kind == "exposure-listener":
        if not finding["blocked"]:
            return URGENT
        return WARNING if finding["new"] else QUIET
    if kind == "firewall-off":
        return WARNING
    return QUIET


def score(findings):
    return [dict(f, level=level_of(f)) for f in findings]


def summarize(findings, drift, woke):
    counts = {URGENT: 0, WARNING: 0, QUIET: 0}
    snoozed = 0
    for finding in findings:
        if finding["snoozed"]:
            snoozed += 1
        else:
            counts[finding["level"]] += 1
    return {
        "urgent": counts[URGENT],
        "warning": counts[WARNING],
        "quiet": counts[QUIET],
        "snoozed": snoozed,
        "barVisible": counts[URGENT] + counts[WARNING] > 0,
        "drift": None if drift is None else {
            "previousAt": drift["previousAt"],
            "newCount": len(drift["newIds"]),
            "resolvedCount": len(drift["resolvedIds"]),
        },
        "woke": woke,
    }


def _document(facts, findings, drift, woke, now):
    kev = facts["kev"]
    return {
        "schema": SCHEMA,
        "scannedAt": now,
        "config": {**DEFAULT_CONFIG, **facts["config"]},
        "kev": {"status": kev["status"], "count": len(kev["cves"]), "fetchedAt": kev["fetchedAt"]},
        "drift": drift,
        "summary": summarize(findings, drift, woke),
        "findings": findings,
    }


def evaluate(facts, previous, snoozes, now):
    """One full pass: facts plus the previous document become the new document.

    previous is the last latest.json document, or None. Returns
    (document, snoozes_kept).
    """
    previous_ids = None
    previous_at = None
    if previous is not None:
        previous_ids = {f["id"] for f in previous["findings"]}
        previous_at = previous["scannedAt"]
    findings = build_findings(facts)
    findings, drift = mark_drift(findings, previous_ids, previous_at)
    findings = score(findings)
    findings, kept, woke = snooze.apply(findings, snoozes, now, settled(facts))
    return _document(facts, findings, drift, woke, now), kept


def refresh(document, snoozes, now):
    """Re-apply snoozes to a stored document without rescanning. Returns (document, kept)."""
    findings = [{k: v for k, v in f.items() if k not in ("snoozed", "snoozeUntil")} for f in document["findings"]]
    findings, kept, woke = snooze.apply(findings, snoozes, now, settled=())
    refreshed = dict(document, findings=findings, summary=summarize(findings, document["drift"], woke))
    return refreshed, kept
