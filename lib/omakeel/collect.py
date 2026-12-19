"""Gathers the facts OmaKeel needs from this machine.

Everything here is read-only and needs no root. Commands are fixed argv lists
with timeouts; nothing is passed through a shell. Missing tools and failed
commands become facts that say so, so the rest of the scan still runs.
"""

from __future__ import annotations

import os
import subprocess
import urllib.request
from dataclasses import dataclass, field

from . import kev, model, parse

ARCH_AUDIT_TIMEOUT = 120
SS_TIMEOUT = 10
DOCKER_TIMEOUT = 8
PACMAN_TIMEOUT = 30
KEV_FETCH_TIMEOUT = 15
MAX_KEV_BYTES = 8 * 1024 * 1024
USER_AGENT = "omakeel/1 (+https://github.com/il00k/omarchy-omakeel)"


@dataclass(frozen=True)
class Sources:
    """Where the kernel and firewall facts are read from. Tests point these at fixtures."""

    modules_dir: str = "/usr/lib/modules"
    ufw_conf: str = "/etc/ufw/ufw.conf"
    ufw_default: str = "/etc/default/ufw"
    proc_dir: str = "/proc"


def run_command(argv, timeout):
    """Run argv without a shell. Returns (returncode, stdout, stderr)."""
    env = dict(os.environ, LC_ALL="C")
    result = subprocess.run(
        argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, check=False, env=env,
    )
    return result.returncode, result.stdout, result.stderr


def fetch_kev(url):
    """The KEV feed text, capped in size. Raises OSError or ValueError on failure."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=KEV_FETCH_TIMEOUT) as response:
        data = response.read(MAX_KEV_BYTES + 1)
    if len(data) > MAX_KEV_BYTES:
        raise ValueError("KEV feed is larger than expected")
    return data.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class Deps:
    """The side effects a scan uses. Tests replace each one."""

    run: object = run_command
    fetch: object = fetch_kev
    sources: Sources = field(default_factory=Sources)
    running: str | None = None


def _failed(message):
    return {"state": "failed", "advisories": [], "error": message}


def _first_line(text):
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:200]
    return ""


def arch_audit(run):
    """Advisories for installed packages, from `arch-audit --json`."""
    try:
        code, out, err = run(["arch-audit", "--json"], ARCH_AUDIT_TIMEOUT)
    except FileNotFoundError:
        return {"state": "missing", "advisories": [], "error": ""}
    except subprocess.TimeoutExpired:
        return _failed("timed out")
    except OSError as exc:
        return _failed(str(exc))
    if code != 0:
        return _failed(_first_line(err) or f"exit {code}")
    try:
        advisories = parse.parse_arch_audit(out)
    except ValueError:
        return _failed("unreadable output")
    return {"state": "ok", "advisories": advisories, "error": ""}


def installed_versions(run, names):
    if not names:
        return {}
    try:
        _, out, _ = run(["pacman", "-Q", *names], PACMAN_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return parse.parse_pacman_q(out)


def mapped_paths(proc_dir):
    """Every file a readable process runs or maps. Other users' processes are skipped."""
    paths = set()
    try:
        entries = os.listdir(proc_dir)
    except OSError:
        return paths
    for entry in entries:
        if not entry.isdigit():
            continue
        base = os.path.join(proc_dir, entry)
        try:
            paths.add(parse.strip_deleted(os.readlink(os.path.join(base, "exe"))))
        except OSError:
            pass
        try:
            with open(os.path.join(base, "maps"), "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    path = parse.parse_maps_path(line)
                    if path:
                        paths.add(path)
        except OSError:
            pass
    return paths


def loaded_packages(run, names, proc_dir):
    """The packages (among names) that own a file a running process uses."""
    if not names:
        return []
    try:
        _, out, _ = run(["pacman", "-Ql", *names], PACMAN_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return []
    owned = parse.parse_pacman_ql(out)
    mapped = mapped_paths(proc_dir)
    return sorted(name for name in names if any(path in mapped for path in owned.get(name, [])))


def listeners(run):
    """Listening TCP and UDP sockets, or None if ss cannot run."""
    try:
        code, out, _ = run(["ss", "-H", "-t", "-u", "-l", "-n", "-p"], SS_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if code != 0:
        return None
    return parse.parse_ss(out)


def docker_published(run):
    """Published container ports, [] without Docker, or None if its daemon is not reachable."""
    try:
        # A real tab, so the output does not depend on docker expanding a typed \t.
        code, out, _ = run(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"], DOCKER_TIMEOUT)
    except FileNotFoundError:
        return []
    except (OSError, subprocess.TimeoutExpired):
        return None
    if code != 0:
        return None
    return parse.parse_docker_ps(out)


def _read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read(64 * 1024)


def kernel_entries(modules_dir):
    """Each installed kernel directory with its pkgbase (or None)."""
    try:
        names = os.listdir(modules_dir)
    except OSError:
        return {}
    entries = {}
    for name in names:
        directory = os.path.join(modules_dir, name)
        if not os.path.isdir(directory):
            continue
        if not (os.path.exists(os.path.join(directory, "vmlinuz")) or os.path.exists(os.path.join(directory, "pkgbase"))):
            continue
        try:
            base = _first_line(_read_text(os.path.join(directory, "pkgbase")))
        except OSError:
            base = ""
        entries[name] = base or None
    return entries


def firewall(sources):
    """ufw's state from its config files, which are readable without root."""
    try:
        conf = _read_text(sources.ufw_conf)
    except FileNotFoundError:
        return {"state": "missing", "policy": None}
    except OSError:
        return {"state": "unknown", "policy": None}
    enabled = (parse.parse_ufw_value(conf, "ENABLED") or "").lower()
    state_name = {"yes": "active", "no": "inactive"}.get(enabled, "unknown")
    policy = None
    try:
        policy = parse.parse_ufw_value(_read_text(sources.ufw_default), "DEFAULT_INPUT_POLICY")
    except OSError:
        pass
    return {"state": state_name, "policy": policy.upper() if policy else None}


def collect_facts(config, now, paths, deps):
    """Every fact a scan needs, for the checks that are switched on."""
    running = deps.running or os.uname().release
    facts = {"config": config}

    if config["host_cves"]:
        audit = arch_audit(deps.run)
        names = sorted({name for advisory in audit["advisories"] for name in advisory["packages"]})
        facts["arch_audit"] = audit
        facts["installed"] = installed_versions(deps.run, names)
        facts["loaded"] = loaded_packages(deps.run, names, deps.sources.proc_dir)
        facts["kev"] = kev.load(paths.kev_cache, now, deps.fetch).as_facts()
    else:
        facts["arch_audit"] = {"state": "ok", "advisories": [], "error": ""}
        facts["installed"] = {}
        facts["loaded"] = []
        facts["kev"] = {"status": "off", "cves": [], "fetchedAt": None}

    if config["kernel"]:
        facts["kernel"] = model.kernel_status(running, kernel_entries(deps.sources.modules_dir))
    else:
        facts["kernel"] = None

    if config["exposure"]:
        facts["firewall"] = firewall(deps.sources)
        facts["listeners"] = listeners(deps.run)
        facts["docker"] = docker_published(deps.run)
    else:
        facts["firewall"] = {"state": "unknown", "policy": None}
        facts["listeners"] = None
        facts["docker"] = None
    return facts
