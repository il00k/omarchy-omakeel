"""Findings, blast-radius levels, drift and the summary the bar reads.

Pure functions: facts in, findings out. The collector gathers facts; nothing
here reads the system, so each rule can be checked against a table of inputs.

Each finding has top-level fields the board reads: cveDetails (one entry per
CVE id), fixCheck (whether your mirror has the fix right now), and
evidence (local paths and a proof snippet). They sit beside the fingerprinted
fields, never inside params, so a new field never wakes a snooze.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import posixpath
import re
from functools import cmp_to_key

from . import agents, docker, dockerscan, intel, kernel, runtimes, snooze
from .parse import vercmp

URGENT = "urgent"
WARNING = "warning"
QUIET = "quiet"

HIGH_SEVERITIES = ("High", "Critical")
SEVERITY_RANK = {"Unknown": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
BLOCKING_POLICIES = ("DROP", "REJECT")
DOCKER_PROXY = "docker-proxy"
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
# The category switches are on by default. The agent audit, the local,
# read-only Docker check and the machine scan (runtimes and kernel_cves) are
# on too. The machine scan sends only program names and version numbers, or
# an issue id, to the lists in upstream.py. The opt-in intelligence checks
# (docs/intel.md), docker_updates among them, are off until the user turns
# them on; each one sends nothing and runs nothing while off. So is the deep
# Docker scan (docker_deep), which reads images with Trivy.
DEFAULT_CONFIG = {
    "host_cves": True, "kernel": True, "exposure": True, "agents": True, "docker": True,
    "runtimes": True, "kernel_cves": True,
    "osv": False, "circl": False, "kev_notify": False, "firmware": False, "stale_apps": False,
    "docker_updates": False, "docker_deep": False,
}
# How the user left the board: the size dragged out, in pixels, and whether it
# is expanded. A key is there only while it is set, so a missing key means the
# default. The board fits the size to the screen it opens on; the limit here
# only rejects nonsense.
BOARD_SIZE_KEYS = ("board_width", "board_height")
BOARD_KEYS = BOARD_SIZE_KEYS + ("board_expanded",)
MAX_BOARD_SIZE = 16384
# How the user wants the board and the bar drawn, for colorblind and low-vision
# use. The first choice of each is the default, today's look; like the board
# keys, a key is stored only while it holds another choice.
DISPLAY_CHOICES = {
    "palette": ("theme", "colorblind", "contrast"),
    "text_size": ("normal", "large"),
    "borders": ("normal", "strong"),
}
# Every key that says how the user left the view, not what a scan checks.
VIEW_KEYS = BOARD_KEYS + tuple(DISPLAY_CHOICES)
SCHEMA = 1

# The one command OmaKeel suggests for a package fix: a full system upgrade,
# never a partial `pacman -S <pkg>`. The board names `sudo pacman -Syu` as the
# fallback outside Omarchy. OmaKeel never runs either.
UPDATE_COMMAND = "omarchy update"

MAX_EVIDENCE_PATHS = 5
MAX_PROOF_LINES = 6
MAX_PROOF_LINE_CHARS = 240
MAX_PATH_CHARS = 4096
# Files a text editor can open. Anything else opens its folder instead, so a
# program is never launched from the board.
TEXT_SUFFIXES = (
    ".conf", ".cfg", ".ini", ".json", ".toml", ".yaml", ".yml", ".txt", ".md",
    ".rules", ".list", ".env", ".service", ".socket", ".timer", ".hook",
)
CLOSED_TREES = ("/proc", "/sys", "/dev")


def view_settings(raw):
    """The saved VIEW_KEYS in raw.

    A side that is not a whole number from 1 to MAX_BOARD_SIZE is dropped, and
    so is board_expanded unless it is true. A display key is kept only when it
    is one of its other choices, written exactly; anything else, of any type or
    size, is the default.
    """
    view = {}
    if isinstance(raw, dict):
        for key in BOARD_SIZE_KEYS:
            value = raw.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_BOARD_SIZE:
                view[key] = value
        if raw.get("board_expanded") is True:
            view["board_expanded"] = True
        for key, choices in DISPLAY_CHOICES.items():
            value = raw.get(key)
            if isinstance(value, str) and value in choices[1:]:
                view[key] = value
    return view


def display_settings(config):
    """Every display key of config, with the default for each one not set."""
    view = view_settings(config)
    return {key: view.get(key, choices[0]) for key, choices in DISPLAY_CHOICES.items()}


def with_view_settings(document, config):
    """The document with the view settings from config. Its switches still describe the scan that wrote it."""
    current = document.get("config")
    kept = {k: v for k, v in current.items() if k not in VIEW_KEYS} if isinstance(current, dict) else {}
    return dict(document, config={**kept, **view_settings(config)})


def normalize_config(raw):
    """The switches in DEFAULT_CONFIG, plus the saved view settings if there are any.

    Anything but a real boolean keeps that switch's default.
    """
    config = dict(DEFAULT_CONFIG)
    if isinstance(raw, dict):
        for key in DEFAULT_CONFIG:
            if isinstance(raw.get(key), bool):
                config[key] = raw[key]
    config.update(view_settings(raw))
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


def is_local_path(value):
    """An absolute path with no NUL, no newline and no '..' segment, short enough to show."""
    return (
        isinstance(value, str)
        and value.startswith("/")
        and len(value) <= MAX_PATH_CHARS
        and "\x00" not in value
        and "\n" not in value
        and ".." not in value.split("/")
    )


def canonical(path):
    """path with repeated slashes and '.' segments collapsed, so '//proc' is '/proc'."""
    return "/" + "/".join(part for part in path.split("/") if part not in ("", "."))


def in_kernel_tree(path):
    """True under /proc, /sys or /dev. Such a path is never listed, copied or opened."""
    path = canonical(path)
    return any(path == tree or path.startswith(tree + "/") for tree in CLOSED_TREES)


def is_closed_path(path):
    """True for a path the board never opens, whatever the scan says.

    Kernel and device trees, desktop launchers (xdg-open runs them) and shared
    libraries. Launchers and libraries may still be listed as evidence.
    """
    name = posixpath.basename(path).lower()
    return in_kernel_tree(path) or name.endswith(".desktop") or re.search(r"\.so(\.|$)", name) is not None


def is_text_name(path):
    """True for a config or text file name. Libraries, launchers and /proc never qualify.

    The scanner also requires a regular, non-executable file (collect.judge).
    """
    if is_closed_path(path):
        return False
    return path.startswith("/etc/") or posixpath.basename(path).lower().endswith(TEXT_SUFFIXES)


def empty_evidence():
    return {"paths": [], "openPath": None, "openKind": None, "proof": ""}


def _proof(lines, verdict=None):
    """The proof snippet, capped at MAX_PROOF_LINES. verdict always survives the cap, last."""
    room = MAX_PROOF_LINES - (1 if verdict else 0)
    kept = [line[:MAX_PROOF_LINE_CHARS] for line in lines if line][:room]
    if verdict:
        kept.append(verdict[:MAX_PROOF_LINE_CHARS])
    return "\n".join(kept)


def _evidence(facts, candidates, proof_lines, verdict=None):
    """The paths OmaKeel saw on disk, and the one best path to open.

    candidates come in preference order. A candidate counts only when the
    scanner confirmed it exists (facts['fs']) and it is outside /proc, /sys and /dev. openPath is the first text file,
    or the first folder. A program file opens its containing folder instead.
    """
    kinds = facts.get("fs") or {}
    real = facts.get("real") or {}
    seen = []
    for path in candidates:
        if not is_local_path(path) or not kinds.get(path) or path in seen:
            continue
        if in_kernel_tree(path) or in_kernel_tree(real.get(path, path)):
            continue
        seen.append(path)
    open_path = None
    open_kind = None
    for path in seen:
        target = real.get(path, path)
        if not is_local_path(target):
            continue
        if kinds[path] == "dir":
            open_path, open_kind = target, "folder"
        elif kinds[path] == "text":
            open_path, open_kind = target, "file"
        elif kinds.get(posixpath.dirname(target)) == "dir":
            open_path, open_kind = posixpath.dirname(target), "folder"
        if open_path is not None:
            break
    return {
        "paths": seen[:MAX_EVIDENCE_PATHS],
        "openPath": open_path,
        "openKind": open_kind,
        "proof": _proof(proof_lines, verdict),
    }


def _check(state, mirror_version=None, fixed_version=None, reason=None):
    return {"state": state, "mirrorVersion": mirror_version, "fixedVersion": fixed_version, "reason": reason}


def fix_check(fixes, mirror, foreign, package):
    """Whether your configured mirror has the advisories' fixes right now.

    fixes has one (fixed version or None, in Testing) pair per advisory on the
    package. mirror is what stock `checkupdates` reported (see
    collect.mirror_updates), foreign the packages no repository provides. The
    state says what the board can tell the user:
      available        the mirror has an update at or past every advisory's fix
      partial          the mirror's update fixes some advisories; the rest have no released fix
      partial-pending  the mirror's update fixes some advisories; Arch has a newer fix
                       for the rest that your mirror does not have yet. reason is
                       "unreleased-rest" when some of the rest have no released fix
                       at all, so the text never says Arch fixed them
      pending          Arch lists a fix, but your mirror does not have it yet
      unverified       the mirror could not be checked (offline, or no checkupdates)
      no-arch-fix      no advisory has a fix outside Testing, and the mirror has none
      not-in-repos     no repository provides the package (AUR, local build)
    fixedVersion is the fix the state is about: the newest fix the mirror has
    for available and partial, else the newest released fix Arch lists.
    """
    update = mirror["updates"].get(package)
    known = [fixed for fixed, _ in fixes if fixed]
    stable = [fixed for fixed, testing in fixes if fixed and not testing]
    newest = (lambda versions: max(versions, key=cmp_to_key(vercmp)))
    if not known:
        return _check("no-arch-fix", update)
    if package in foreign:
        return _check("not-in-repos")
    if mirror["state"] != "ok":
        if not stable:
            return _check("no-arch-fix", update)
        return _check("unverified", None, newest(stable), "missing" if mirror["state"] == "missing" else "failed")
    covered = [fixed for fixed in known if update is not None and vercmp(update, fixed) >= 0]
    behind = [fixed for fixed in stable if update is None or vercmp(update, fixed) < 0]
    if len(covered) == len(fixes):
        return _check("available", update, newest(covered))
    if covered and behind:
        # Counted per advisory: an advisory is either covered, behind a released
        # fix, or has no released fix at all. Only the last kind makes it "unreleased-rest".
        unreleased = len(fixes) - len(covered) - len(behind)
        return _check("partial-pending", update, newest(behind), "unreleased-rest" if unreleased else None)
    if covered:
        return _check("partial", update, newest(covered))
    if stable:
        return _check("pending", update, newest(stable))
    return _check("no-arch-fix", update)


def cve_fix(check):
    """The command for a package fix, or None when an upgrade cannot install one."""
    return UPDATE_COMMAND if check["state"] in ("available", "partial", "partial-pending", "pending", "unverified") else None


def _check_line(package, check, mirror):
    state = check["state"]
    version = check["mirrorVersion"]
    needed = check["fixedVersion"]
    if state == "no-arch-fix":
        return "arch-audit: no fixed version yet"
    if state == "not-in-repos":
        return f"pacman -Qm: {package} comes from no configured repository"
    if state == "unverified":
        if check["reason"] == "missing":
            return "checkupdates: not installed (pacman-contrib)"
        return f"checkupdates: {mirror.get('error') or 'could not reach your mirror'}"
    if state == "available":
        return f"checkupdates: {package} -> {version} on your mirror"
    if state == "partial":
        return f"checkupdates: {package} -> {version} on your mirror, fixes some advisories, the rest have no released fix"
    if state == "partial-pending":
        if check["reason"] == "unreleased-rest":
            return f"checkupdates: {package} -> {version} on your mirror, fixes some advisories, others need {needed} or have no released fix"
        return f"checkupdates: {package} -> {version} on your mirror, fixes some advisories, the rest need {needed}"
    if version is not None:
        return f"checkupdates: {package} -> {version} on your mirror, fix needs {needed}"
    return f"checkupdates: no update for {package} on your mirror yet, fix needs {needed}"


def _cve_evidence(facts, package, installed, advisories, loaded_paths, check):
    files = (facts.get("files") or {}).get(package, [])
    proof = [f"pacman -Q: {package} {installed}" if installed else f"pacman -Q: {package} is not installed"]
    seen = []
    for advisory in sorted(advisories, key=lambda item: item["name"]):
        if advisory["name"] in seen or len(seen) == 3:
            continue
        seen.append(advisory["name"])
        line = f"arch-audit: {advisory['name']} {advisory['severity']}, {advisory['status']}"
        if advisory["fixed"]:
            line += f", fixed in {advisory['fixed']}"
        proof.append(line)
    if loaded_paths:
        proof += [f"mapped: {path}" for path in loaded_paths[:2]]
    else:
        hidden = facts.get("hidden_processes") or 0
        if hidden:
            proof.append(f"mapped: none of your processes load this package; {hidden} processes are not visible without root")
        else:
            proof.append("mapped: no running program loads this package")
    verdict = _check_line(package, check, facts.get("mirror") or {})
    return _evidence(facts, list(loaded_paths) + list(files), proof, verdict)


def _kernel_evidence(facts, status):
    lines = [f"running kernel: {status['running']}"]
    if status["newest"]:
        lines.append(f"newest installed: {status['newest']}")
    return _evidence(facts, [status.get("dir")], lines)


def _firewall_evidence(facts, firewall):
    state = firewall["state"]
    if state == "missing":
        lines = [f"{firewall.get('confPath') or '/etc/ufw/ufw.conf'}: not found, ufw is not installed"]
    elif state == "unknown":
        lines = ["ufw configuration could not be read"]
    else:
        fallback = "ENABLED=yes" if state == "active" else "ENABLED=no"
        lines = [firewall.get("enabledLine") or fallback]
        if firewall.get("policyLine"):
            lines.append(firewall["policyLine"])
    candidates = [firewall.get("confPath"), firewall.get("defaultPath")]
    return _evidence(facts, candidates, lines)


def _fingerprint(finding):
    """Short hash of what makes this the same finding a snooze was set on.

    Load state and the drift flag are left out on purpose: they change
    without the risk changing, and must not wake a snooze.
    """
    signature = {
        "kind": finding["kind"],
        "severity": finding["severity"],
        "installed": finding["installed"],
        # "" (OSV lists no fix) and None (the detail was not read) are the same
        # state for a snooze: neither is a fix, so neither wakes it.
        "fixed": finding["fixed"] or None,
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
        "dismissed": False,
        "dismissedAt": None,
        "canDismiss": False,
        "dismissBlock": None,
        "canPin": False,
        "cveDetails": [],
        "fixCheck": None,
        "evidence": empty_evidence(),
    }
    record.update(fields)
    record["fingerprint"] = _fingerprint(record)
    return record


def _notice(notice_id, category, kind, params=None, fix=None):
    """A quiet, panel-only line for a check that could not run."""
    return _finding(notice_id, category, kind, params=params or {}, fix=fix)


def _remember_detail(details, cve, advisory):
    """Keep one entry per CVE id. A known advisory type beats an unknown one."""
    known = details.get(cve)
    advisory_type = advisory.get("type") or "unknown"
    if known is not None and (known["type"] != "unknown" or advisory_type == "unknown"):
        return
    details[cve] = {
        "id": cve,
        "type": advisory_type,
        "advisory": advisory["name"],
        "fixed": advisory["fixed"],
        "status": advisory["status"],
    }


def _cve_findings(facts):
    arch = facts["arch_audit"]
    out = []
    if arch["state"] == "missing":
        out.append(_notice("tool:arch-audit", "host-cves", "tool-arch-audit-missing",
                           fix="sudo pacman -Syu --needed arch-audit"))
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
    loaded_paths = facts.get("loaded_paths") or {}
    installed = facts["installed"]
    mirror = facts.get("mirror") or {"state": "off", "updates": {}, "error": ""}
    foreign = set(facts.get("foreign") or [])
    groups = {}
    for advisory in arch["advisories"]:
        fixable = advisory["fixed"] is not None and advisory["status"] != "Testing"
        for package in advisory["packages"]:
            group = groups.setdefault(package, {
                "severity": "Unknown", "cves": set(), "fixed": [], "fixes": [], "all_fixable": True,
                "advisories": [], "details": {},
            })
            if SEVERITY_RANK[advisory["severity"]] > SEVERITY_RANK[group["severity"]]:
                group["severity"] = advisory["severity"]
            ids = advisory["issues"] or [advisory["name"]]
            group["cves"].update(ids)
            group["advisories"].append(advisory)
            group["fixes"].append((advisory["fixed"], advisory["status"] == "Testing"))
            for cve in ids:
                _remember_detail(group["details"], cve, advisory)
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
        installed_version = installed.get(package)
        check = fix_check(group["fixes"], mirror, foreign, package)
        details = [group["details"].get(cve) or {
            "id": cve, "type": "unknown", "advisory": "", "fixed": None, "status": "Unknown",
        } for cve in cves]
        out.append(_finding(
            f"pkg:{package}",
            "host-cves",
            "cve-package",
            reach="loaded" if is_loaded else "installed",
            params={
                "package": package,
                "installed": installed_version,
                "fixed": fixed,
                "severity": group["severity"],
                "cves": cves[:20],
                "kevCount": len(kev_hits),
            },
            fix=cve_fix(check),
            severity=group["severity"],
            installed=installed_version,
            fixed=fixed,
            cves=cves,
            kev=kev_hits,
            loaded=is_loaded,
            fixable=fixed is not None,
            cveDetails=details,
            fixCheck=check,
            hiddenProcesses=0 if is_loaded else facts.get("hidden_processes") or 0,
            evidence=_cve_evidence(facts, package, installed_version, group["advisories"],
                                   loaded_paths.get(package, []), check),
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
        evidence=_kernel_evidence(facts, status),
    )]


def _firewall_fix(firewall):
    if firewall["state"] == "missing":
        return "sudo pacman -Syu --needed ufw && sudo ufw enable"
    return "sudo ufw enable"


def _exposure_findings(facts):
    firewall = facts["firewall"]
    blocked = firewall_blocks(firewall)
    out = []
    if firewall["state"] in ("inactive", "missing"):
        out.append(_finding(
            "firewall:ufw", "exposure", "firewall-off",
            reach="firewall", params={"state": firewall["state"]}, fix=_firewall_fix(firewall),
            evidence=_firewall_evidence(facts, firewall),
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
            "lines": [], "exes": set(), "mappings": [],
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
        if listener.get("line"):
            group["lines"].append(listener["line"])
        if listener.get("exe"):
            group["exes"].add(listener["exe"])
        if listener["process"] == DOCKER_PROXY:
            group["docker"] = True
        elif listener["process"]:
            group["processes"].add(listener["process"])

    for entry in published:
        group = group_for(entry["proto"], entry["port"], entry["last"])
        group["docker"] = True
        group["addresses"].add(entry["address"])
        group["containers"].add(entry["container"])
        group["mappings"].append((entry["container"], entry.get("mapping") or _mapping_text(entry)))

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
            proof = [f"docker ps: {name}  {mapping}" for name, mapping in group["mappings"]]
            out.append(_finding(
                finding_id, "exposure", "exposure-docker",
                reach="docker", params=params, fix=fix, blocked=False,
                evidence=_evidence(facts, [facts.get("docker_config")], proof),
            ))
            continue
        params["blocked"] = blocked
        params["firewall"] = firewall["state"]
        if agents.is_mcp_listener(group["processes"], group["exes"]):
            params["mcp"] = True
        if blocked:
            fix = None
        elif firewall["state"] in ("inactive", "missing"):
            fix = "sudo ufw enable"
        else:
            fix = "sudo ufw default deny incoming"
        proof = group["lines"][:3] + [f"ufw: {firewall['state']}, default input policy {firewall['policy'] or 'unknown'}"]
        out.append(_finding(
            finding_id, "exposure", "exposure-listener",
            reach="listening", params=params, fix=fix, blocked=blocked,
            evidence=_evidence(facts, sorted(group["exes"]), proof),
        ))
    return out


def _mapping_text(entry):
    span = f"{entry['port']}" if entry["last"] == entry["port"] else f"{entry['port']}-{entry['last']}"
    return f"{entry['address']}:{span}"


def _spec_findings(facts, specs):
    """Findings from plain specs (intel.py, docker.py, dockerscan.py, runtimes.py, kernel.py), with the same shape as the rest.

    A spec's optional "fields" (severity, cves, kev, loaded, ...) are set on
    the finding before its fingerprint is taken.
    """
    return [
        _finding(spec["id"], spec["category"], spec["kind"], reach=spec["reach"], params=spec["params"],
                 fix=spec["fix"], installed=spec["installed"], fixed=spec["fixed"],
                 evidence=_evidence(facts, spec["candidates"], spec["proof"]), **spec.get("fields", {}))
        for spec in specs
    ]


FEEDS_ID = "tool:machine-feeds"


def _machine_specs(facts, config):
    """The machine scan's findings: developer tools, kernel flaws, and at most one note about the lists."""
    kev = facts.get("machine_kev") or (facts.get("kev") or {}).get("cves") or []
    specs = []
    if config["runtimes"]:
        specs += runtimes.findings(facts.get("runtimes") or runtimes.off(), kev)
    if config["kernel_cves"]:
        specs += kernel.findings(facts.get("kernel_cves") or kernel.off(), kev)
    feeds = facts.get("feeds") or {}
    if feeds.get("state") in ("unavailable", "stale"):
        stale = feeds["state"] == "stale"
        specs.append({"id": FEEDS_ID, "category": "runtimes", "kind": "tool-machine-feeds-" + feeds["state"],
                      "params": {"savedAt": feeds.get("savedAt")} if stale else {}, "fix": None, "reach": "none",
                      "installed": None, "fixed": None, "candidates": [],
                      "proof": [f"Upstream security lists: {feeds.get('error') or 'not reachable'}"]})
    return specs


def _docker_facts(facts):
    return facts.get("docker_posture") or docker.off()


def _deep_facts(facts):
    return facts.get("docker_deep") or dockerscan.off()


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
    if config["agents"] and facts.get("agents"):
        found += agents.findings(facts, _finding, _evidence)
    if config["docker"]:
        found += _spec_findings(facts, docker.findings(_docker_facts(facts)))
    if config["docker"] and config["docker_deep"]:
        found += _spec_findings(facts, dockerscan.findings(_deep_facts(facts), _docker_facts(facts),
                                                           kev_notice=not config["host_cves"]))
    found += _spec_findings(facts, _machine_specs(facts, config))
    found += _spec_findings(facts, intel.findings(facts))
    return intel.enrich_cve_details(found, facts)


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
    if config["agents"] and facts.get("agents") and facts["agents"]["complete"]:
        out.append("agent:")
    if config["docker"]:
        out += docker.settled_prefixes(_docker_facts(facts), config["docker_updates"])
    if config["docker"] and config["docker_deep"]:
        out += dockerscan.settled_prefixes(_deep_facts(facts))
    if config["runtimes"] or config["kernel_cves"]:
        out.append(FEEDS_ID)
    if config["runtimes"]:
        out += runtimes.settled_prefixes(facts.get("runtimes") or runtimes.off())
    if config["kernel_cves"]:
        out += kernel.settled_prefixes(facts.get("kernel_cves") or kernel.off())
    out += intel.settled_prefixes(facts)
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
    if kind in ("agent-credential-perms", "agent-plaintext-secret"):
        return URGENT if finding["params"].get("world_readable") and finding["params"].get("live") else WARNING
    if kind == "agent-base-url":
        return URGENT
    if kind in ("agent-risky-flag", "agent-hidden-unicode", "agent-injection"):
        return WARNING
    if kind == "agent-config-drift":
        # Unlike hash drift it lists only risks gained since the last pin, so it stays until pinned or snoozed.
        return WARNING
    if kind in ("agent-mcp-drift", "agent-skill-drift"):
        return WARNING if finding["new"] else QUIET
    if kind == "runtime-cve":
        # Like a package, with "in use" (your default version) as loaded. Known exploited counts even with no fix yet.
        if finding["kev"] or finding["fixable"]:
            return URGENT if finding["loaded"] else WARNING
        return QUIET
    if kind == "kernel-cve":
        reach = finding["reach"]
        if reach == "exposure-reboot":
            # The kernel-reboot finding already asks for the restart.
            return WARNING
        if finding["kev"]:
            return URGENT
        if reach == "exposure-active":
            return URGENT if finding["fixable"] else WARNING
        if reach == "exposure-unknown" and finding["severity"] == "Critical":
            return WARNING
        return QUIET
    if kind == "osv-malicious":
        return URGENT
    if kind == "osv-advisory":
        # "" means OSV lists no fix for this package, so there is nothing to install yet.
        return QUIET if finding["fixed"] == "" else WARNING
    if kind == "firmware-update":
        return WARNING
    if kind in ("docker-image-replaced", "docker-image-old"):
        # An old copy alone is for your awareness. Built over a year ago, it very likely misses security fixes.
        return WARNING if finding["params"].get("age") == "very-old" else QUIET
    # ---- the opt-in deep Docker scan (dockerscan.py)
    if kind == "docker-image-vulns":
        # Like a package: known to be exploited and running is urgent; known to be exploited in an image no
        # container runs, or a fix waiting in a running container, is a warning. The rest is for your awareness.
        if finding["kev"]:
            return URGENT if finding["loaded"] else WARNING
        return WARNING if finding["fixable"] and finding["loaded"] else QUIET
    if kind in ("docker-image-secret", "docker-privileged", "docker-socket"):
        return WARNING
    return QUIET


def score(findings):
    return [dict(f, level=level_of(f)) for f in findings]


def mark_actions(findings):
    """What the board may offer for each finding, from its level and kind.

    canDismiss and dismissBlock come from snooze.dismiss_refusal, the one
    place that rule lives, so the board never keeps its own list of kinds.
    They sit outside params, so they never change a fingerprint.
    """
    out = []
    for finding in findings:
        block = snooze.dismiss_refusal(finding)
        out.append(dict(finding, canDismiss=block is None, dismissBlock=block,
                        canPin=finding["kind"] in snooze.DRIFT_KINDS))
    return out


def summarize(findings, drift, woke):
    counts = {URGENT: 0, WARNING: 0, QUIET: 0}
    snoozed = dismissed = 0
    for finding in findings:
        if finding.get("dismissed"):
            dismissed += 1
        elif finding["snoozed"]:
            snoozed += 1
        else:
            counts[finding["level"]] += 1
    return {
        "urgent": counts[URGENT],
        "warning": counts[WARNING],
        "quiet": counts[QUIET],
        "snoozed": snoozed,
        "dismissed": dismissed,
        "barVisible": counts[URGENT] + counts[WARNING] > 0,
        "drift": None if drift is None else {
            "previousAt": drift["previousAt"],
            "newCount": len(drift["newIds"]),
            "resolvedCount": len(drift["resolvedIds"]),
        },
        "woke": woke,
    }


def posture(facts):
    """Kernel and firewall state for the board's posture strip, or None where a check is off."""
    config = {**DEFAULT_CONFIG, **facts["config"]}
    kernel = facts.get("kernel")
    firewall = facts.get("firewall")
    return {
        "kernel": {"running": kernel["running"], "newest": kernel["newest"]} if config["kernel"] and kernel else None,
        "firewall": {"state": firewall["state"], "policy": firewall["policy"]} if config["exposure"] and firewall else None,
    }


def machine(facts, config):
    """What the board's Machine scan card shows: the tools and kernel checked, and how the lists answered."""
    feeds = facts.get("feeds") or {"state": "off", "savedAt": None}
    return {
        "runtimes": runtimes.summary(facts.get("runtimes") or runtimes.off()) if config["runtimes"] else None,
        "kernel": kernel.summary(facts.get("kernel_cves") or kernel.off()) if config["kernel_cves"] else None,
        "feeds": {"state": feeds.get("state"), "savedAt": feeds.get("savedAt"), "answered": feeds.get("answered") is True},
    }


def _document(facts, findings, drift, woke, now):
    kev = facts["kev"]
    config = {**DEFAULT_CONFIG, **facts["config"]}
    return {
        "schema": SCHEMA,
        "scannedAt": now,
        "config": config,
        "kev": {"status": kev["status"], "count": len(kev["cves"]), "fetchedAt": kev["fetchedAt"]},
        "drift": drift,
        "summary": summarize(findings, drift, woke),
        "posture": posture(facts),
        "mcp": agents.mcp_view(facts, findings),
        "prereqs": intel.prereqs(facts, config),
        "dockerDeep": dockerscan.view(_deep_facts(facts)),
        "machine": machine(facts, config),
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
    proven = settled(facts)
    findings, drift = mark_drift(findings, previous_ids, previous_at)
    if drift is not None:
        # A deep Docker card gone because its container or image was not read this scan is not resolved.
        drift = dict(drift, resolvedIds=[i for i in drift["resolvedIds"] if not dockerscan.unproven(i, proven)])
    findings = mark_actions(score(findings))
    findings, kept, woke = snooze.apply(findings, snoozes, now, proven)
    return _document(facts, findings, drift, woke, now), kept


def refresh(document, snoozes, now):
    """Re-apply snoozes and dismissals to a stored document without rescanning. Returns (document, kept)."""
    marks = ("snoozed", "snoozeUntil", "dismissed", "dismissedAt")
    findings = mark_actions([{k: v for k, v in f.items() if k not in marks} for f in document["findings"]])
    findings, kept, woke = snooze.apply(findings, snoozes, now, settled=())
    refreshed = dict(document, findings=findings, summary=summarize(findings, document["drift"], woke))
    return refreshed, kept
