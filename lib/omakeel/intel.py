"""Opt-in intelligence checks, gathered as facts and turned into findings by model.py.

Each switch in model.DEFAULT_CONFIG is off by default. A switched-off check
records state "off", sends no request and runs no command, and proves nothing.
See docs/intel.md for what each switch sends, caches and shows.

gather() fetches and reads facts. findings() turns them into plain specs that
model._intel_findings wraps with _finding, so every finding has the same shape
as the rest of the document.
"""

from __future__ import annotations

import os
import re

from . import circl, firmware, notify, osv, prereq, stale

OFF = "off"
OSV_ID = "intel:osv:"
FIRMWARE_ID = "intel:firmware:"
STALE_ID = "intel:stale:"


def _off(**extra):
    return {"state": OFF, "error": "", **extra}


def gather(config, paths, now, deps, facts):
    """Every intelligence fact for this scan. Returns a plain dict, never raises for a failed check."""
    data = {
        "paths": [],
        "tools": prereq.presence(deps.which),
        "osv": _off(complete=False, hits=[]),
        "circl": _off(data={}),
        "firmware": _off(devices=[]),
        "stale": _off(entries=[]),
        "notify": {"enabled": False, "tool": None},
    }
    if config.get("osv"):
        data["osv"] = osv.gather(facts.get("agents"), deps.which,
                                 os.path.join(paths.cache_dir, osv.CACHE_FILE), now, deps.request)
        data["paths"] += data["osv"].get("paths", [])
    if config.get("circl"):
        cves = circl.candidates(facts["arch_audit"]["advisories"], facts["kev"]["cves"])
        data["circl"] = circl.gather(cves, os.path.join(paths.cache_dir, circl.CACHE_FILE), now, deps.request)
    if config.get("kev_notify"):
        data["notify"] = {"enabled": True, "tool": notify.pick_tool(deps.which)}
    if config.get("firmware"):
        data["firmware"] = firmware.gather(deps.which, deps.run)
    if config.get("stale_apps"):
        data["stale"] = stale.gather(deps.sources, deps.which, now)
        data["paths"] += [entry["path"] for entry in data["stale"]["entries"]]
    return data


def prereqs(facts, config):
    """document["prereqs"]: the optional tools the enabled checks rely on, with presence."""
    data = facts.get("intel") or {}
    return prereq.chooser(config, data.get("tools"))


def settled_prefixes(facts):
    """Finding-id prefixes whose absence this scan proves. A check that failed or was cut short proves nothing."""
    data = facts.get("intel") or {}
    out = []
    osv_fact = data.get("osv") or {}
    if osv_fact.get("state") == "ok" and osv_fact.get("complete"):
        out.append(OSV_ID)
    if (data.get("firmware") or {}).get("state") == "ok":
        out.append(FIRMWARE_ID)
    if (data.get("stale") or {}).get("state") == "ok":
        out.append(STALE_ID)
    return tuple(out)


def _spec(finding_id, category, kind, params=None, fix=None, reach="none", installed=None, fixed=None,
          candidates=(), proof=()):
    return {
        "id": finding_id, "category": category, "kind": kind, "params": params or {}, "fix": fix,
        "reach": reach, "installed": installed, "fixed": fixed,
        "candidates": list(candidates), "proof": list(proof),
    }


def _osv_findings(osv_fact):
    if osv_fact.get("state") == "failed":
        return [_spec("tool:osv", "host-cves", "tool-osv-unavailable")]
    out, seen = [], set()
    for hit in osv_fact.get("hits") or []:
        finding_id = f"intel:osv:{hit['ecosystem']}:{hit['name']}:{hit['id']}"
        if finding_id in seen:
            continue
        seen.add(finding_id)
        params = {"ecosystem": hit["ecosystem"], "package": hit["name"], "version": hit["version"], "id": hit["id"]}
        where = "an AI coding tool on PATH" if hit["source"] == "cli" else "an MCP server config"
        if hit["malicious"]:
            proof = [f"OSV lists {hit['id']} for {hit['name']} {hit['version']}, found for {where}."]
            out.append(_spec(finding_id, "host-cves", "osv-malicious", params=params,
                             installed=hit["version"], candidates=[hit["path"]], proof=proof))
            continue
        fixed = hit.get("fixed")
        proof = [f"OSV lists an advisory ({hit['id']}) for {hit['name']} {hit['version']}, found for {where}."]
        if fixed:
            proof.append(f"OSV lists {fixed} as the fixed version.")
        elif fixed is None:
            proof.append("OmaKeel could not read the fixed version this scan.")
        out.append(_spec(finding_id, "host-cves", "osv-advisory", params=params,
                         installed=hit["version"], fixed=fixed, candidates=[hit["path"]], proof=proof))
    return out


def enrich_cve_details(findings_list, facts):
    """Add a `circl` object to each cveDetails entry CIRCL answered for. Every other field stays as it was."""
    answers = ((facts.get("intel") or {}).get("circl") or {}).get("data") or {}
    if not any(answers.values()):
        return findings_list
    out = []
    for finding in findings_list:
        details = finding.get("cveDetails") or []
        if not any(answers.get(d.get("id")) for d in details):
            out.append(finding)
            continue
        enriched = [dict(d, circl=dict(answers[d["id"]])) if answers.get(d.get("id")) else d for d in details]
        out.append(dict(finding, cveDetails=enriched))
    return out


def _slug(name, used):
    """A stable id part for a device name, unique within one scan."""
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "device"
    slug, number = base, 2
    while slug in used:
        slug = f"{base}-{number}"
        number += 1
    used.add(slug)
    return slug


def _firmware_findings(firmware_fact):
    state = firmware_fact.get("state")
    if state == "missing":
        return [_spec("tool:fwupd", "firmware", "tool-fwupd-missing", fix="sudo pacman -Syu --needed fwupd")]
    if state == "failed":
        return [_spec("tool:fwupd", "firmware", "tool-fwupd-failed", params={"error": firmware_fact.get("error") or ""})]
    out, used = [], set()
    for device in firmware_fact.get("devices") or []:
        params = {"device": device["device"], "version": device["version"], "release": device["release"]}
        out.append(_spec(f"{FIRMWARE_ID}{_slug(device['device'], used)}", "firmware", "firmware-update",
                         params=params, installed=device["version"], fixed=device["release"]))
    return out


def _stale_findings(stale_fact):
    out = []
    for entry in stale_fact.get("entries") or []:
        if entry["kind"] == "appimage":
            params = {"name": entry["name"], "kind": "appimage", "age_days": entry["ageDays"]}
            proof = [f"{entry['name']} was last changed {entry['ageDays']} days ago."]
        else:
            params = {"name": entry["name"], "program": entry["program"]}
            proof = [f"{entry['name']} starts {entry['program']}, which is not installed or not on PATH."]
        out.append(_spec(entry["id"], "apps", "stale-app", params=params, candidates=[entry["path"]], proof=proof))
    return out


def findings(facts):
    """Every intelligence finding spec for this scan. Empty when the facts are missing (tests, old documents)."""
    data = facts.get("intel") or {}
    out = []
    out += _osv_findings(data.get("osv") or {})
    if (data.get("circl") or {}).get("state") == "failed":
        out.append(_spec("tool:circl", "host-cves", "tool-circl-unavailable"))
    out += _firmware_findings(data.get("firmware") or {})
    out += _stale_findings(data.get("stale") or {})
    notify_fact = data.get("notify") or {}
    if notify_fact.get("enabled") and notify_fact.get("tool") is None:
        out.append(_spec("tool:notify", "host-cves", "tool-notify-missing",
                         fix="sudo pacman -Syu --needed libnotify"))
    return out
