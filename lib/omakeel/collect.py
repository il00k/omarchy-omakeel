"""Gathers the facts OmaKeel needs from this machine.

Everything here is read-only and needs no root. Commands are fixed argv lists
with timeouts; nothing is passed through a shell. Missing tools and failed
commands become facts that say so, so the rest of the scan still runs.
"""

from __future__ import annotations

import os
import selectors
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass, field

from . import agents, docker, dockerhub, dockerscan, intel, kernel, kev, model, parse, runtimes, state, upstream, web

ARCH_AUDIT_TIMEOUT = 120
SS_TIMEOUT = 10
DOCKER_TIMEOUT = docker.TIMEOUT
PACMAN_TIMEOUT = 30
CHECKUPDATES_TIMEOUT = 90
KEV_FETCH_TIMEOUT = 15
MAX_KEV_BYTES = 8 * 1024 * 1024
# The most any command may print to stdout or stderr. Nothing OmaKeel runs
# prints near this much, so more means the output is not what it expects.
MAX_OUTPUT_BYTES = parse.MAX_TEXT
# Files per package OmaKeel checks on disk. Ranked first, then stat'ed.
CANDIDATES_PER_PACKAGE = 12
# Package paths that are never useful evidence: docs, headers, man pages.
SKIP_PACKAGE_PATHS = (
    "/usr/share/doc/", "/usr/share/man/", "/usr/share/info/", "/usr/include/",
    "/usr/share/licenses/", "/usr/share/locale/",
)


@dataclass(frozen=True)
class Sources:
    """Where the kernel and firewall facts are read from. Tests point these at fixtures."""

    modules_dir: str = "/usr/lib/modules"
    ufw_conf: str = "/etc/ufw/ufw.conf"
    ufw_default: str = "/etc/default/ufw"
    proc_dir: str = "/proc"
    docker_daemon: str = "/etc/docker/daemon.json"
    omarchy_root: str = "/usr/share/omarchy"
    # User launchers and AppImages, read only by the stale_apps switch.
    user_apps: str = field(default_factory=lambda: os.path.expanduser("~/.local/share/applications"))
    appimage_dirs: tuple = field(default_factory=lambda: (
        os.path.expanduser("~/Applications"), os.path.expanduser("~/.local/bin"),
    ))


class OutputTooLarge(OSError):
    """A command printed more than MAX_OUTPUT_BYTES."""


def run_command(argv, timeout, limit=MAX_OUTPUT_BYTES, *, cwd=None, env=None):
    """Run argv without a shell. Returns (returncode, stdout, stderr).

    The command is killed and TimeoutExpired raised once timeout seconds have
    passed, and OutputTooLarge raised once either stream passes limit bytes,
    so no command can hold a scan open or fill its memory. env, when given,
    is the whole environment (the machine scan's scrubbed one); cwd is the
    folder it runs in.
    """
    # TRIVY_* settings (a server to send images to, extra scanners) never reach the deep scan's Trivy, whatever
    # environment the command is given.
    base = dict(os.environ, LC_ALL="C") if env is None else env
    env = {key: value for key, value in base.items() if not key.startswith("TRIVY_")}
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, cwd=cwd) as process:
        buffers = {process.stdout: bytearray(), process.stderr: bytearray()}
        deadline = time.monotonic() + timeout
        try:
            with selectors.DefaultSelector() as selector:
                for stream in buffers:
                    selector.register(stream, selectors.EVENT_READ)
                while selector.get_map():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise subprocess.TimeoutExpired(argv, timeout)
                    for key, _ in selector.select(left):
                        chunk = os.read(key.fd, 64 * 1024)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        buffers[key.fileobj] += chunk
                        if len(buffers[key.fileobj]) > limit:
                            raise OutputTooLarge(f"{argv[0]} printed more than {limit} bytes")
            process.wait(max(0.0, deadline - time.monotonic()))
        except BaseException:
            process.kill()
            process.wait()
            raise
    text = [bytes(buffers[stream]).decode("utf-8", errors="replace") for stream in (process.stdout, process.stderr)]
    return process.returncode, text[0], text[1]


def fetch_kev(url, _context=None):
    """The KEV feed text, through web.py on its own host list. Raises OSError or ValueError on failure.

    The feed is about 2 MB, so it gets its own 8 MiB cap rather than the 1 MiB
    intelligence cap.
    """
    return web.request_text(url, timeout=KEV_FETCH_TIMEOUT, hosts=web.KEV_HOSTS, limit=MAX_KEV_BYTES,
                            _context=_context)


def fetch_docker_hub(url, body=None):
    """A Docker Hub tag page, through web.py on its own host list. Raises OSError, ValueError or NotFound."""
    return web.request_text(url, body, hosts=web.DOCKER_HUB_HOSTS)


def fetch_machine(url, body=None, timeout=web.TIMEOUT):
    """An upstream security list for the machine scan, through web.py on its own host list."""
    return web.request_text(url, body, timeout, hosts=web.MACHINE_HOSTS, limit=upstream.MAX_RESPONSE)


@dataclass(frozen=True)
class Deps:
    """The side effects a scan uses. Tests replace each one."""

    run: object = run_command
    fetch: object = fetch_kev
    sources: Sources = field(default_factory=Sources)
    running: str | None = None
    # Opt-in checks only: PATH lookup, and the intelligence hosts through web.request_text.
    which: object = shutil.which
    request: object = web.request_text
    # Opt-in docker_updates only: Docker Hub's tag pages, on their own host list.
    hub: object = fetch_docker_hub
    # The machine scan (runtimes, kernel_cves): OSV, CIRCL and the Node.js lists, on their own host list.
    machine: object = fetch_machine
    # Opt-in docker_deep only: the clock its time budget runs on.
    clock: object = time.monotonic


def _failed(message):
    return {"state": "failed", "advisories": [], "error": message}


def _first_line(text):
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:200]
    return ""


def arch_audit(run):
    """Advisories for installed packages, from `arch-audit --json`.

    arch-audit fetches the current security tracker on every run, so each scan
    starts from fresh advisory data. OmaKeel never refreshes it with sudo.
    """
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


def mirror_updates(run):
    """Updates your configured mirrors have right now, from stock `checkupdates`.

    checkupdates syncs a private copy of the database under /tmp with fakeroot,
    so it needs no sudo and never touches pacman's own database. Exit 0 lists
    updates, 2 means none, anything else means the mirrors could not be read.
    """
    try:
        code, out, err = run(["checkupdates", "--nocolor"], CHECKUPDATES_TIMEOUT)
    except FileNotFoundError:
        return {"state": "missing", "updates": {}, "error": ""}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"state": "failed", "updates": {}, "error": _first_line(str(exc))}
    if code not in (0, 2):
        return {"state": "failed", "updates": {}, "error": _first_line(err) or f"exit {code}"}
    return {"state": "ok", "updates": parse.parse_checkupdates(out), "error": ""}


def foreign_packages(run):
    """Installed packages that come from no configured repository (`pacman -Qmq`)."""
    try:
        code, out, _ = run(["pacman", "-Qmq"], PACMAN_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return parse.parse_names(out) if code == 0 else set()


def mapped_paths(proc_dir):
    """Every file a readable process runs or maps, and how many processes hid their maps.

    A normal user cannot read the maps of root daemons or other users'
    processes. The count says how much of the machine the loaded check could
    not see, so the board never reads "not loaded" as "nothing uses it".
    """
    paths = set()
    hidden = 0
    try:
        entries = os.listdir(proc_dir)
    except OSError:
        return paths, hidden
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
        except FileNotFoundError:
            pass
        except OSError:
            hidden += 1
    return paths, hidden


def owned_files(run, names):
    """{package: [file paths]} from `pacman -Ql`, for the packages named."""
    if not names:
        return {}
    try:
        _, out, _ = run(["pacman", "-Ql", *names], PACMAN_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return parse.parse_pacman_ql(out)


def loaded_paths(owned, mapped):
    """{package: [paths]} for each package whose file a running process maps or runs."""
    out = {}
    for name, files in owned.items():
        hits = sorted(path for path in files if path in mapped)
        if hits:
            out[name] = hits
    return out


def preferred_files(paths):
    """The program and library files of one package, most useful first, capped for stat."""
    keep = [path for path in paths if not path.startswith(SKIP_PACKAGE_PATHS)]

    def rank(path):
        if "/bin/" in path or "/sbin/" in path:
            return (0, path)
        if ".so" in os.path.basename(path):
            return (1, path)
        return (2, path)

    return sorted(keep, key=rank)[:CANDIDATES_PER_PACKAGE]


def judge(path):
    """(kind, resolved path) for one existing path, or (None, None).

    kind is 'dir', 'text' or 'file'. 'text' is a regular file nobody can
    execute, with a config or text name; only it and 'dir' may be opened.
    Programs, libraries, launchers and /proc files are 'file'.
    """
    if not path or not path.startswith("/"):
        return None, None
    try:
        target = os.path.realpath(path)
        info = os.stat(target)
    except OSError:
        return None, None
    if stat.S_ISDIR(info.st_mode):
        return "dir", target
    if stat.S_ISREG(info.st_mode):
        text = model.is_text_name(target) and not info.st_mode & 0o111
        return ("text" if text else "file"), target
    return None, None


def open_target(path):
    """The resolved folder or text file the board may open for path, or None.

    The board asks again at click time (omakeel-scan open-check), because
    latest.json is only a file: whatever it says, a program, a launcher, a
    library or an executable script never comes back.
    """
    if not model.is_local_path(path):
        return None
    kind, target = judge(path)
    if kind not in ("dir", "text") or model.is_closed_path(target):
        return None
    return {"openPath": target, "openKind": "folder" if kind == "dir" else "file"}


def kinds(paths):
    """What each existing path is, judged by its resolved target, and where symlinks lead.

    Returns ({path: kind}, {path: resolved path}), with kinds from judge(). The
    folder of each file is added, so a program opens its folder.
    """
    found = {}
    real = {}
    for path in paths:
        kind, target = judge(path)
        if kind is None:
            continue
        found[path] = kind
        if target != path:
            real[path] = target
        folder = os.path.dirname(target)
        if kind != "dir" and os.path.isdir(folder):
            found.setdefault(folder, "dir")
    return found, real


def listeners(run, proc_dir):
    """Listening TCP and UDP sockets, or None if ss cannot run.

    Each one carries its ss line and, when the owner's program is readable, the
    path it runs from (exe). Root-owned programs are unreadable without root,
    so exe is None for them.
    """
    try:
        code, out, _ = run(["ss", "-H", "-t", "-u", "-l", "-n", "-p"], SS_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if code != 0:
        return None
    found = parse.parse_ss(out)
    for listener in found:
        listener["exe"] = _exe(proc_dir, listener["pid"]) if listener["pid"] else None
    return found


def _exe(proc_dir, pid):
    try:
        return parse.strip_deleted(os.readlink(os.path.join(proc_dir, str(pid), "exe")))
    except OSError:
        return None


def docker_published(run):
    """Published container ports, [] without Docker, or None if its daemon is not reachable."""
    try:
        code, out, _ = run(docker.command("ps", "--format", docker.PORTS_FORMAT), DOCKER_TIMEOUT)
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
    """ufw's state from its config files, which are readable without root.

    The raw ENABLED and DEFAULT_INPUT_POLICY lines come back too, so the board can
    quote exactly what the file says.
    """
    paths = {"confPath": sources.ufw_conf, "defaultPath": sources.ufw_default}
    try:
        conf = _read_text(sources.ufw_conf)
    except FileNotFoundError:
        return {**paths, "state": "missing", "policy": None, "enabledLine": None, "policyLine": None}
    except OSError:
        return {**paths, "state": "unknown", "policy": None, "enabledLine": None, "policyLine": None}
    enabled = (parse.parse_ufw_value(conf, "ENABLED") or "").lower()
    state_name = {"yes": "active", "no": "inactive"}.get(enabled, "unknown")
    policy = None
    policy_line = None
    try:
        default_text = _read_text(sources.ufw_default)
        policy = parse.parse_ufw_value(default_text, "DEFAULT_INPUT_POLICY")
        policy_line = parse.config_line(default_text, "DEFAULT_INPUT_POLICY")
    except OSError:
        pass
    return {
        **paths,
        "state": state_name,
        "policy": policy.upper() if policy else None,
        "enabledLine": parse.config_line(conf, "ENABLED"),
        "policyLine": policy_line,
    }


def collect_facts(config, now, paths, deps):
    """Every fact a scan needs, for the checks that are switched on."""
    running = deps.running or os.uname().release
    sources = deps.sources
    facts = {"config": config}

    if config["host_cves"]:
        audit = arch_audit(deps.run)
        names = sorted({name for advisory in audit["advisories"] for name in advisory["packages"]})
        owned = owned_files(deps.run, names)
        facts["arch_audit"] = audit
        facts["installed"] = installed_versions(deps.run, names)
        mapped, facts["hidden_processes"] = mapped_paths(sources.proc_dir)
        facts["loaded_paths"] = loaded_paths(owned, mapped)
        facts["loaded"] = sorted(facts["loaded_paths"])
        facts["files"] = {name: preferred_files(owned.get(name, [])) for name in names}
        fixable = any(advisory["fixed"] for advisory in audit["advisories"])
        facts["mirror"] = mirror_updates(deps.run) if fixable else {"state": "off", "updates": {}, "error": ""}
        facts["foreign"] = sorted(foreign_packages(deps.run) & set(names)) if names else []
        facts["kev"] = kev.load(paths.kev_cache, now, deps.fetch).as_facts()
    else:
        facts["arch_audit"] = {"state": "ok", "advisories": [], "error": ""}
        facts["installed"] = {}
        facts["loaded"] = []
        facts["loaded_paths"] = {}
        facts["files"] = {}
        facts["mirror"] = {"state": "off", "updates": {}, "error": ""}
        facts["foreign"] = []
        facts["kev"] = {"status": "off", "cves": [], "fetchedAt": None}

    if config["kernel"]:
        status = model.kernel_status(running, kernel_entries(sources.modules_dir))
        status["dir"] = os.path.join(sources.modules_dir, status["newest"]) if status["newest"] else None
        facts["kernel"] = status
    else:
        facts["kernel"] = None

    if config["exposure"]:
        facts["firewall"] = firewall(sources)
        facts["listeners"] = listeners(deps.run, sources.proc_dir)
        facts["docker"] = docker_published(deps.run)
    else:
        facts["firewall"] = {"state": "unknown", "policy": None}
        facts["listeners"] = None
        facts["docker"] = None
    facts["docker_config"] = sources.docker_daemon
    facts["docker_posture"] = docker_posture(config, paths, now, deps)
    facts["docker_deep"] = docker_deep(config, paths, now, deps, facts)

    if config.get("agents", True):
        facts["agents"] = agent_scan(paths, sources)
    else:
        facts["agents"] = None

    facts.update(machine_scan(config, paths, now, deps, facts, running))

    facts["intel"] = intel.gather(config, paths, now, deps, facts)
    facts["fs"], facts["real"] = kinds(_candidate_paths(facts))
    return facts


def docker_posture(config, paths, now, deps):
    """The Docker check's facts: local, read-only commands, then Docker Hub only when docker_updates is on."""
    if not config.get("docker", True):
        return docker.off()
    facts = docker.gather(deps.run, now)
    if config.get("docker_updates") and facts["state"] == "ok":
        facts["hub"] = dockerhub.gather(docker.hub_targets(facts), os.path.join(paths.cache_dir, dockerhub.CACHE_FILE),
                                        now, deps.hub)
    return facts


def machine_scan(config, paths, now, deps, facts, running):
    """The developer tools and kernel security facts, sharing one upstream cache and request budget."""
    runtimes_on, kernel_on = config.get("runtimes", True), config.get("kernel_cves", True)
    out = {"runtimes": runtimes.off(), "kernel_cves": kernel.off(), "feeds": {"state": "off", "savedAt": None, "error": ""},
           "machine_kev": []}
    if not (runtimes_on or kernel_on):
        return out
    feeds = upstream.Feeds(os.path.join(paths.cache_dir, upstream.CACHE_FILE), now, deps.machine)
    arch_cves = {cve for advisory in facts["arch_audit"]["advisories"] for cve in advisory["issues"]}
    # The exploited list makes a machine flaw urgent. With Host CVEs off it is not loaded for packages, so load it here.
    kev_cves = facts["kev"]["cves"] if facts["kev"]["status"] != "off" else kev.load(paths.kev_cache, now, deps.fetch).as_facts()["cves"]
    out["machine_kev"] = kev_cves
    if runtimes_on:
        out["runtimes"] = runtimes.gather(deps.run, paths.home, deps.which, feeds, arch_cves, paths.cache_dir)
    if kernel_on:
        sources = deps.sources
        release = kernel.running_release(sources.proc_dir, running)
        out["kernel_cves"] = kernel.gather(release, sources, deps.run, paths.home, kernel_entries(sources.modules_dir),
                                           feeds, arch_cves, kev_cves)
    feeds.save()
    state_name = feeds.notice() or ("partial" if not feeds.complete() else "fresh")
    out["feeds"] = {"state": state_name, "savedAt": feeds.saved_at, "error": feeds.error, "answered": feeds.answered}
    return out


def docker_deep(config, paths, now, deps, facts):
    """The opt-in deep Docker scan's facts (dockerscan.py). Runs nothing while docker_deep is off."""
    if not config.get("docker_deep"):
        return dockerscan.off()
    posture = facts["docker_posture"]
    kev_cves = dockerscan.load_kev(facts, paths, now, deps.fetch) if posture["state"] == "ok" else []
    return dockerscan.gather(config, posture, os.path.join(paths.cache_dir, dockerscan.CACHE_FILE), now,
                             deps.which, deps.run, deps.clock, kev_cves)


def agent_scan(paths, sources):
    """The read-only AI agent and MCP facts, against the stored pin baseline."""
    baseline = state.read_json_bounded(paths.agents_baseline, {})
    return agents.scan(paths.home, baseline, omarchy_root=sources.omarchy_root)


def _candidate_paths(facts):
    """Every path a finding might cite, so each one is checked on disk once."""
    found = [facts.get("docker_config")]
    for files in (facts.get("files") or {}).values():
        found += files
    for files in (facts.get("loaded_paths") or {}).values():
        found += files
    kernel = facts.get("kernel") or {}
    found.append(kernel.get("dir"))
    firewall = facts.get("firewall") or {}
    found += [firewall.get("confPath"), firewall.get("defaultPath")]
    for listener in facts.get("listeners") or []:
        found.append(listener.get("exe"))
    found += agents.candidate_paths(facts.get("agents"))
    found += (facts.get("intel") or {}).get("paths") or []
    found += [c["composeDir"] for c in (facts.get("docker_posture") or {}).get("containers") or []]
    for entry in (facts.get("runtimes") or {}).get("entries") or []:
        found += [install["path"] for install in entry["installs"]]
    found.append((facts.get("kernel_cves") or {}).get("dir"))
    return [path for path in found if path]
