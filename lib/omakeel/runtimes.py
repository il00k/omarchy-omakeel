"""The developer tools check (switch `runtimes`, on by default).

It finds the developer tools installed outside pacman (Node.js, pnpm, Bun,
Python, Go, Deno, Ruby), from `mise ls --json`, the folders nvm, asdf and
pyenv keep, and the programs on PATH, and checks each exact version against
the upstream security lists in upstream.py. See docs/scoring.md for levels.

Read only, and nothing a project folder holds is ever run:
  - command() builds every argv this check and the kernel check run, and
    raises Refused for anything else: `mise ls --json`, one tool's own
    version command (`node --version`, `go version`, ...), `pacman -Qo` on
    absolute paths, and `pacman -Q` on the kernel packages.
  - Each command runs from "/" with a scrubbed environment: a fixed PATH,
    HOME, and only the folder variables mise needs. NODE_OPTIONS, tokens and
    every other variable are left out, so no project setting, hook or
    preloaded script can run.
  - A version manager's shim (mise, asdf, pyenv) is never run: mise's own
    listing and the install folders say which versions exist. A version in
    a folder name is read from the name; pnpm's from its package.json.
  - A program on PATH runs only when pacman does not own it, its path is
    absolute, and neither it nor its folder can be changed by other users.
  - A program pacman owns is left to the Arch advisory check, so the same
    flaw is never reported twice.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass

from . import agents, osv, parse, upstream, versions

TIMEOUT = 8
MAX_OUTPUT = 4 * 1024 * 1024
MAX_VERSION_OUTPUT = 64 * 1024
MAX_MISE_TOOLS = 200
MAX_MISE_ENTRIES = 100
MAX_DIR_ENTRIES = 50
MAX_PROOF_CVES = 3
SEVERE = ("Critical", "High")
KERNEL_PACKAGES = ("linux", "linux-lts", "linux-zen", "linux-hardened", "linux-omarchy")
SAFE_PATH = re.compile(r"/[A-Za-z0-9._+@%,:=~/-]{0,4095}", re.ASCII)
MISE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/_.@-]{0,80}", re.ASCII)
OWNED = re.compile(r"(/\S{1,4095}) is owned by ([A-Za-z0-9@._+][A-Za-z0-9@._+-]{0,127}) (\S{1,128})", re.ASCII)
# Where mise reads its settings and installs from. Its state, cache and temporary folders are never passed
# through: mise writes there even for `mise ls` (tracked-configs, incomplete-installs), so they point at a
# private folder in OmaKeel's own cache instead (see private_dirs).
ENV_KEEP = ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "MISE_DATA_DIR", "MISE_CONFIG_DIR", "MISE_GLOBAL_CONFIG_FILE")
MISE_PRIVATE = ("MISE_STATE_DIR", "MISE_CACHE_DIR", "MISE_TMP_DIR")
TOOL_ID = "tool:mise"
PREFIX = "runtime:"


@dataclass(frozen=True)
class Tool:
    key: str
    label: str
    binary: str
    # The version command after the program's path. Empty: never run, read package.json instead.
    args: tuple
    # Matched against the first line the version command prints; group 1 is the version.
    pattern: re.Pattern | None
    mise: tuple
    asdf: tuple
    # ("node",), ("osv", ecosystem, package) or None when no upstream list is checked.
    feed: tuple | None
    # The names the real program file may have. Anything else (a shim such as volta-shim) is never run.
    names: re.Pattern | None = None
    # Read, never run: the npm package whose package.json names the version, or a file beside the install.
    npm: str | None = None
    version_file: str | None = None


TOOLS = (
    Tool("node", "Node.js", "node", ("--version",), re.compile(r"v(\d{1,9}\.\d{1,9}\.\d{1,9})", re.ASCII),
         ("node", "nodejs", "core:node"), ("nodejs",), ("node",), names=re.compile(r"node", re.ASCII)),
    Tool("pnpm", "pnpm", "pnpm", (), None, ("pnpm", "npm:pnpm", "aqua:pnpm/pnpm"), ("pnpm",),
         ("osv", "npm", "pnpm"), npm="pnpm"),
    Tool("bun", "Bun", "bun", ("--version",), re.compile(r"(\d{1,9}\.\d{1,9}\.\d{1,9})", re.ASCII), ("bun", "core:bun"), ("bun",), None,
         names=re.compile(r"bun", re.ASCII)),
    Tool("python", "Python", "python3", ("--version",), re.compile(r"Python (\d{1,9}\.\d{1,9}\.\d{1,9})", re.ASCII),
         ("python", "core:python"), ("python",), None, names=re.compile(r"python3(?:\.\d{1,3})?", re.ASCII)),
    # Go is never run: `go version` can download a toolchain a go.env asks for. Its install's VERSION file says it.
    Tool("go", "Go", "go", (), re.compile(r"go(\d{1,9}\.\d{1,9}(?:\.\d{1,9})?)", re.ASCII),
         ("go", "golang", "core:go"), ("golang",), ("osv", "Go", "stdlib"), version_file="VERSION"),
    Tool("deno", "Deno", "deno", ("--version",), re.compile(r"deno (\d{1,9}\.\d{1,9}\.\d{1,9}) \(.{0,120}\)", re.ASCII),
         ("deno", "core:deno"), ("deno",), None, names=re.compile(r"deno", re.ASCII)),
    Tool("ruby", "Ruby", "ruby", ("--version",), re.compile(r"ruby (\d{1,9}\.\d{1,9}\.\d{1,9})(?:p\d{1,6})? .{0,160}", re.ASCII),
         ("ruby", "core:ruby"), ("ruby",), None, names=re.compile(r"ruby(?:\d{1,2}(?:\.\d{1,2})?)?", re.ASCII)),
)
BY_KEY = {tool.key: tool for tool in TOOLS}
BY_MISE = {name: tool for tool in TOOLS for name in tool.mise}
BY_ASDF = {name: tool for tool in TOOLS for name in tool.asdf}


class Refused(ValueError):
    """A command that is not on the machine scan's read-only list."""


def command(*words):
    """The argv for one read-only machine scan command. Raises Refused for anything else."""
    if not words or not all(isinstance(word, str) and word and not any(ord(c) < 32 for c in word) for word in words):
        raise Refused("every word of a command must be plain text")
    first = words[0]
    if first == "pacman":
        rest = words[2:]
        if words[1:2] == ("-Qo",) and 0 < len(rest) <= 20 and all(SAFE_PATH.fullmatch(w) and ".." not in w.split("/") for w in rest):
            return list(words)
        if words[1:2] == ("-Q",) and rest and len(set(rest)) == len(rest) and all(w in KERNEL_PACKAGES for w in rest):
            return list(words)
        raise Refused("pacman may only be asked who owns a path (-Qo) or which kernel packages are installed (-Q)")
    if not SAFE_PATH.fullmatch(first) or ".." in first.split("/"):
        raise Refused("a program must be named by an absolute path")
    name = os.path.basename(first)
    if name == "mise" and tuple(words[1:]) == ("ls", "--json"):
        return list(words)
    for tool in TOOLS:
        if tool.args and tool.names.fullmatch(name) and tuple(words[1:]) == tool.args:
            return list(words)
    raise Refused(f"{name} {' '.join(words[1:2])} is not a read-only command OmaKeel runs")


def scrubbed_env(home, environ=None, private=None):
    """The environment every machine scan command gets: nothing from the user's shell but mise's read folders.

    private, when given, is a folder inside OmaKeel's cache: mise's state,
    cache and temporary folders go there, so mise writes nothing of the
    user's. mise's auto-install switches are off as well.
    """
    source = os.environ if environ is None else environ
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "LC_ALL": "C", "LANG": "C", "NO_COLOR": "1",
           "COREPACK_ENABLE_NETWORK": "0", "MISE_OFFLINE": "1", "MISE_AUTO_INSTALL": "0",
           "MISE_NOT_FOUND_AUTO_INSTALL": "0", "MISE_EXEC_AUTO_INSTALL": "0", "MISE_TASK_RUN_AUTO_INSTALL": "0"}
    for name in ENV_KEEP:
        value = source.get(name)
        if isinstance(value, str) and value.startswith("/") and len(value) <= 4096 and not any(ord(c) < 32 for c in value):
            env[name] = value
    if private:
        for name, sub in zip(MISE_PRIVATE, ("state", "cache", "tmp")):
            env[name] = os.path.join(private, sub)
        # A mise that does not know the MISE_ names falls back to the XDG ones: they point inside too.
        env["XDG_STATE_HOME"] = os.path.join(private, "xdg-state")
        env["XDG_CACHE_HOME"] = os.path.join(private, "xdg-cache")
    return env


class private_dirs:
    """A fresh folder inside OmaKeel's cache for one mise run, removed afterwards (a context manager)."""

    def __init__(self, cache_dir):
        self.cache_dir = cache_dir
        self.path = None

    def __enter__(self):
        os.makedirs(self.cache_dir, mode=0o700, exist_ok=True)
        self.path = tempfile.mkdtemp(prefix="mise-", dir=self.cache_dir)
        return self.path

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)
        return False


def run_tool(run, home, *words, private=None):
    """(state, stdout) for one allowed command, run from "/" with the scrubbed environment.

    state is ok, missing (no such program), failed (a timeout, an error, or
    too much output) or exit (it ran and failed). Never raises for a failed
    command; raises Refused for one not on the list.
    """
    argv = command(*words)
    try:
        code, out, _ = run(argv, TIMEOUT, cwd="/", env=scrubbed_env(home, private=private))
    except FileNotFoundError:
        return "missing", ""
    except (OSError, subprocess.TimeoutExpired):
        return "failed", ""
    if len(out) > MAX_OUTPUT:
        return "failed", ""
    return ("ok" if code == 0 else "exit"), out


# ---- Parsers for what the commands print


def first_line(text):
    """The first line of a command's output. Only "\\n" ends a line, never U+2028, U+0085 or the like."""
    return parse.lines(text)[0] if isinstance(text, str) and text else ""


def parse_version_output(tool, text):
    """The version a tool's own version command printed, or None when its first line is not the expected shape."""
    if not isinstance(text, str) or len(text) > MAX_VERSION_OUTPUT or tool.pattern is None:
        return None
    match = tool.pattern.fullmatch(first_line(text).strip(" "))
    if match is None:
        return None
    parsed = versions.parse(match.group(1))
    return versions.text(parsed) if parsed else None


def _local_path(value):
    """An absolute path with no control character and no ".." segment, or None."""
    ok = (isinstance(value, str) and value.startswith("/") and len(value) <= 4096
          and not any(ord(c) < 32 or ord(c) == 127 for c in value) and ".." not in value.split("/"))
    return value if ok else None


def parse_mise(text):
    """[{tool, name, version, path, active}] from `mise ls --json`. Raises ParseError on a shape it does not expect.

    Only installed versions of the tools in TOOLS are kept. A version that is
    not a plain version number ("ref:main", "latest", "26.x") is dropped and
    counted in the second value.
    """
    if not isinstance(text, str) or len(text) > MAX_OUTPUT:
        raise parse.ParseError("mise output is larger than expected")
    try:
        data = parse.load_json(text)
    except ValueError:
        raise parse.ParseError("mise output is not JSON") from None
    if not isinstance(data, dict):
        raise parse.ParseError("mise output is not an object")
    out, dropped = [], 0
    for name, entries in list(data.items())[:MAX_MISE_TOOLS]:
        if not isinstance(entries, list):
            raise parse.ParseError("a mise tool is not a list")
        tool = BY_MISE.get(name) if isinstance(name, str) else None
        if tool is None:
            continue
        for entry in entries[:MAX_MISE_ENTRIES]:
            if not isinstance(entry, dict):
                raise parse.ParseError("a mise entry is not an object")
            if entry.get("installed") is not True:
                continue
            parsed = versions.parse(entry.get("version")) if isinstance(entry.get("version"), str) else None
            if parsed is None or not MISE_NAME.fullmatch(name):
                dropped += 1
                continue
            out.append({"tool": tool.key, "name": name, "version": versions.text(parsed), "manager": "mise",
                        "path": _local_path(entry.get("install_path")), "active": entry.get("active") is True})
    return out, dropped


def parse_owners(text):
    """{path: (package, version)} from `pacman -Qo` output, one "<path> is owned by <pkg> <ver>" line each."""
    owners = {}
    for line in parse.lines(text if isinstance(text, str) and len(text) <= MAX_OUTPUT else ""):
        match = OWNED.fullmatch(line.strip(" "))
        if match:
            owners[match.group(1)] = (match.group(2), match.group(3))
    return owners


# ---- Discovery


def _dir_versions(folder, prefix=""):
    """Version folders under folder, by name only. Symlinks (aliases such as "lts" or "26") are skipped."""
    found = []
    try:
        names = sorted(os.listdir(folder))[:500]
    except OSError:
        return found
    for name in names:
        if prefix and not name.startswith(prefix):
            continue
        path = os.path.join(folder, name)
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        parsed = versions.parse(name[len(prefix):])
        if parsed is not None and len(found) < MAX_DIR_ENTRIES:
            found.append((versions.text(parsed), path))
    return found


MISSING = object()


def _small_lines(path):
    """The lines of a small settings file, [] when it does not exist, or MISSING when it cannot be read."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(64 * 1024 + 1)
    except FileNotFoundError:
        return []
    except OSError:
        return MISSING
    return MISSING if len(text) > 64 * 1024 else [line.strip(" \t") for line in parse.lines(text)]


def _newest(found):
    return max(found, key=lambda v: versions.key(versions.parse(v))) if found else None


def _nvm_default(home, found):
    """The version nvm's default alias names, "" for none, or None when OmaKeel cannot tell (lts/*, a chain of aliases)."""
    lines = _small_lines(os.path.join(home, ".nvm", "alias", "default"))
    if lines is MISSING:
        return None
    alias = lines[0] if lines else ""
    if alias == "":
        return ""
    # Only a full version is exact. "26" or "26.13" means the newest installed 26.x or 26.13.x, as nvm reads it.
    parsed = versions.parse(alias) if re.fullmatch(r"v?\d{1,9}\.\d{1,9}\.\d{1,9}(?:-[0-9A-Za-z.]{1,64})?", alias, re.ASCII) else None
    if parsed is not None:
        return versions.text(parsed)
    if alias in ("node", "stable"):
        return _newest(found) or ""
    major = re.fullmatch(r"v?(\d{1,9})(?:\.(\d{1,9}))?", alias, re.ASCII)
    if major:
        prefix = [int(part) for part in major.groups() if part is not None]
        return _newest([v for v in found if list(versions.parse(v)[:len(prefix)]) == prefix]) or ""
    return None


def _asdf_defaults(home):
    """{asdf tool name: version} from ~/.tool-versions, the global defaults, or None when it cannot be read."""
    lines = _small_lines(os.path.join(home, ".tool-versions"))
    if lines is MISSING:
        return None
    out = {}
    for line in lines:
        words = [word for word in re.split(r"[ \t]+", line.split("#", 1)[0]) if word]
        if len(words) >= 2 and words[0] not in out:
            parsed = versions.parse(words[1])
            out[words[0]] = versions.text(parsed) if parsed else None
    return out


def _pyenv_default(home):
    """The version ~/.pyenv/version names, "" for the system Python, or None when it cannot be read."""
    lines = _small_lines(os.path.join(home, ".pyenv", "version"))
    if lines is MISSING:
        return None
    parsed = versions.parse(lines[0]) if lines and lines[0] else None
    return versions.text(parsed) if parsed else ("" if not lines or lines[0] in ("", "system") else None)


def _install(tool, name, version, manager, path, default):
    """One install found in a folder. default is the manager's default version, "" for none, None when unknown."""
    return {"tool": tool, "name": name, "version": version, "manager": manager, "path": path,
            "active": default is not None and version == default, "sure": default is not None, "fromDefault": True}


def path_owner(tool, which, realpath=os.path.realpath):
    """Which version manager gives you the tool on the scanner's PATH: nvm, asdf, pyenv, mise, or None.

    None also for a system or hand-installed program (/usr/bin/node): a shell
    that loads a version manager puts it before those, so such a program on
    this PATH says nothing about which default your shell runs.
    """
    path = which(tool.binary)
    if not isinstance(path, str) or not os.path.isabs(path):
        return None
    real = realpath(path)
    for manager, marker in (("nvm", "/.nvm/"), ("asdf", "/.asdf/"), ("pyenv", "/.pyenv/"), ("mise", "/mise/")):
        if marker in path or marker in real:
            return manager
    return "mise" if os.path.basename(real) == "mise" else None


def settle_defaults(installs, owners):
    """A manager's saved default counts as in use only when that manager gives you the tool.

    When PATH points at another manager, or mise says another version is in
    use, a leftover nvm alias or ~/.tool-versions line is only a maybe: the
    install is marked not sure, so it is a Warning with no command.
    """
    mise_active = {i["tool"] for i in installs if i["manager"] == "mise" and i["active"]}
    claims = {}
    for item in installs:
        if item.get("fromDefault") and item["active"]:
            claims.setdefault(item["tool"], set()).add(item["manager"])
    for item in installs:
        if not (item.get("fromDefault") and item["active"] and item["manager"] in ("nvm", "asdf", "pyenv")):
            continue
        owner = owners.get(item["tool"])
        # No manager on PATH: the one manager with a default wins, unless mise or a second manager says otherwise.
        alone = len(claims[item["tool"]]) == 1 and item["tool"] not in mise_active
        if owner == item["manager"] or (owner is None and alone):
            continue
        item["active"], item["sure"] = False, False
    return installs


def folder_installs(home, mise_listed):
    """Installs read from folder names only: nvm, asdf, pyenv, and mise's own folder when mise could not list them.

    Which one is the default comes from each manager's own settings file,
    read, never run: nvm's alias/default, ~/.tool-versions, ~/.pyenv/version.
    When that file cannot be read, the install is marked not sure, and no
    command to remove it is offered.
    """
    out = []
    nvm = _dir_versions(os.path.join(home, ".nvm", "versions", "node"), "v")
    default = _nvm_default(home, [version for version, _ in nvm]) if nvm else ""
    for version, path in nvm:
        out.append(_install("node", "node", version, "nvm", path, default))
    pyenv = _dir_versions(os.path.join(home, ".pyenv", "versions"))
    default = _pyenv_default(home) if pyenv else ""
    for version, path in pyenv:
        out.append(_install("python", "python", version, "pyenv", path, default))
    asdf = os.path.join(home, ".asdf", "installs")
    asdf_defaults = _asdf_defaults(home)
    for name, tool in sorted(BY_ASDF.items()):
        default = asdf_defaults.get(name, "") if asdf_defaults is not None else None
        for version, path in _dir_versions(os.path.join(asdf, name)):
            out.append(_install(tool.key, name, version, "asdf", path, default))
    if not mise_listed:
        installs = os.path.join(home, ".local", "share", "mise", "installs")
        for name, tool in sorted(BY_MISE.items()):
            if ":" in name:
                continue
            for version, path in _dir_versions(os.path.join(installs, name)):
                out.append(_install(tool.key, name, version, "mise", path, None))
    return out


MANAGED = (
    ("nvm", re.compile(r"/\.nvm/versions/node/v([^/]+)/bin/[^/]+", re.ASCII)),
    ("asdf", re.compile(r"/\.asdf/installs/[^/]+/([^/]+)/.+", re.ASCII)),
    ("pyenv", re.compile(r"/\.pyenv/versions/([^/]+)/bin/[^/]+", re.ASCII)),
    ("mise", re.compile(r"/mise/installs/[^/]+/([^/]+)/.+", re.ASCII)),
)


def _classify(tool, path, real):
    """(kind, manager, version) for a program found on PATH.

    kind is shim (a version manager's shim, never run), managed (inside a
    version manager's install folder: the folder name is the version), or
    plain (anything else: pacman is asked, then it may be read or run). A
    program whose real file is not named like the tool (volta-shim, a
    wrapper script) counts as a shim.
    """
    name = os.path.basename(real)
    if "/shims/" in path or "/shims/" in real or name in ("mise", "asdf", "pyenv", "rtx"):
        return "shim", None, None
    if tool.names is not None and not tool.names.fullmatch(name):
        return "shim", None, None
    for manager, pattern in MANAGED:
        match = pattern.search(real)
        if match:
            parsed = versions.parse(match.group(1))
            return "managed", manager, versions.text(parsed) if parsed else None
    return "plain", None, None


def _safe_to_run(real):
    """True for a regular, executable file that only root or this user owns and can change, in a folder the same holds for."""
    try:
        info = os.stat(real)
        folder = os.stat(os.path.dirname(real))
    except OSError:
        return False
    mine = (0, os.getuid())
    return (stat.S_ISREG(info.st_mode) and bool(info.st_mode & 0o111) and not info.st_mode & 0o022
            and info.st_uid in mine and folder.st_uid in mine and not folder.st_mode & 0o022)


def _version_file(tool, real):
    """The version in a file beside the install (Go's GOROOT/VERSION), read with a size cap, or None."""
    path = os.path.join(os.path.dirname(os.path.dirname(real)), tool.version_file)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(4096)
    except OSError:
        return None
    match = tool.pattern.fullmatch(first_line(text).strip(" "))
    parsed = versions.parse(match.group(1)) if match else None
    return versions.text(parsed) if parsed else None


def path_installs(run, home, which, realpath=os.path.realpath):
    """Installs found on PATH, each pacman-owned one marked, the rest read from their own version command."""
    found, plain = [], []
    for tool in TOOLS:
        path = which(tool.binary)
        if not isinstance(path, str) or not os.path.isabs(path) or not SAFE_PATH.fullmatch(path):
            continue
        real = realpath(path)
        if not SAFE_PATH.fullmatch(real):
            continue
        kind, manager, version = _classify(tool, path, real)
        if kind == "shim":
            continue
        if kind == "managed":
            if version:
                found.append({"tool": tool.key, "name": tool.mise[0], "version": version, "manager": manager,
                              "path": os.path.dirname(os.path.dirname(real)), "active": True})
            continue
        plain.append((tool, path, real))
    owners, asked = {}, False
    if plain:
        state, out = run_tool(run, home, "pacman", "-Qo", *sorted({real for _, _, real in plain}))
        # exit is pacman saying some paths have no owner; it still names the owned ones.
        asked = state in ("ok", "exit")
        owners = parse_owners(out) if asked else {}
    for tool, path, real in plain:
        owner = owners.get(real)
        if owner:
            parsed = versions.parse(versions.kernel_package_upstream(owner[1]) or "")
            found.append({"tool": tool.key, "name": tool.mise[0], "version": versions.text(parsed) if parsed else None,
                          "manager": "pacman", "package": owner[0], "path": real, "active": True})
            continue
        version = None
        if tool.npm:
            hit = osv.installed_version(real, tool.npm)
            parsed = versions.parse(hit[0]) if hit else None
            version = versions.text(parsed) if parsed else None
        elif tool.version_file:
            version = _version_file(tool, real)
        elif asked and _safe_to_run(real):
            # Only once pacman said it does not own it. The resolved file, so a symlink swapped after the checks cannot change what runs.
            state, out = run_tool(run, home, real, *tool.args)
            version = parse_version_output(tool, out) if state == "ok" else None
        found.append({"tool": tool.key, "name": tool.mise[0], "version": version, "manager": "path", "path": real,
                      "active": True})
    return found


def discover(run, home, which, cache_dir, realpath=os.path.realpath):
    """{state, installs, dropped}: every install found, before any upstream lookup. state is ok or mise-failed.

    mise is run only when its real file is named mise and passes the same
    checks as any other program; otherwise it counts as one that failed.
    """
    mise = which("mise")
    listed, dropped, state = [], 0, "ok"
    if isinstance(mise, str) and os.path.isabs(mise) and SAFE_PATH.fullmatch(mise):
        real = realpath(mise)
        safe = SAFE_PATH.fullmatch(real) and os.path.basename(real) == "mise" and _safe_to_run(real)
        status, out = "failed", ""
        if safe:
            try:
                with private_dirs(cache_dir) as private:
                    status, out = run_tool(run, home, real, "ls", "--json", private=private)
            except OSError:
                # No private folder for mise's state means mise does not run: it would write into the user's.
                status, out = "failed", ""
        if status == "ok":
            try:
                listed, dropped = parse_mise(out)
            except parse.ParseError:
                state = "mise-failed"
        elif status != "missing":
            state = "mise-failed"
    mise_ok = state == "ok" and isinstance(mise, str)
    owners = {tool.key: path_owner(tool, which, realpath) for tool in TOOLS}
    installs = settle_defaults(listed + folder_installs(home, mise_ok), owners) + path_installs(run, home, which)
    return {"state": state, "installs": installs, "dropped": dropped}


# ---- Upstream lookups


def _node_hits(version, advisories, releases):
    """(severe hits, other count, unreadable count, fixed) for one Node.js version against the security list."""
    hits, other, unreadable = [], 0, 0
    major = versions.parse(version)[0]
    for advisory in advisories or []:
        try:
            vulnerable = versions.parse_range(advisory["vulnerable"])
            patched = versions.parse_range(advisory["patched"]) if advisory["patched"] else None
            affected = versions.satisfies(version, vulnerable) and not (patched and versions.satisfies(version, patched))
        except ValueError:
            unreadable += 1
            continue
        if not affected:
            continue
        if advisory["severity"] not in SEVERE:
            other += 1
            continue
        fixed = versions.lowest_in(patched, major) if patched else None
        # A line that gets no more fixes: the fix is only on a newer line.
        newer = versions.lowest_above(patched, major) if patched and fixed is None else None
        for cve in advisory["cves"]:
            hits.append({"id": cve, "cve": cve, "severity": advisory["severity"], "score": None, "fixed": fixed or newer,
                         "newLine": newer is not None, "source": "Node.js security list"})
    return hits, other, unreadable, _first_release(version, hits, releases)


def _first_release(version, hits, releases):
    """The first release that fixes every hit: in this version's line, or on a newer line when this one gets no fix.

    It comes from the Node.js release list when that list has one, else from the fixes the advisories name.
    """
    if not hits or any(hit["fixed"] is None for hit in hits):
        return None
    needed = max((hit["fixed"] for hit in hits), key=lambda v: versions.key(versions.parse(v)))
    major = versions.parse(needed)[0]
    line = sorted((r for r in releases or [] if versions.parse(r)[0] == major and versions.compare(r, needed) >= 0),
                  key=lambda v: versions.key(versions.parse(v)))
    return line[0] if line else needed


def _osv_hits(feeds, ecosystem, name, version, ids):
    """(severe hits, other count, unreadable count, fixed) for one version from the OSV records for its ids.

    Feeds caps the requests a scan makes; a cached record costs none.
    """
    hits, other, unreadable, fixes = [], 0, 0, []
    for vid in ids:
        found, record = feeds.osv_record(vid, ecosystem, name)
        if not found:
            # Not read this scan (offline, or the request budget ran out): it may still be serious.
            unreadable += 1
            continue
        if record is None or record["withdrawn"]:
            continue
        affected, fixed = versions.osv_affected(version, record["affected"], ecosystem, name)
        if affected is None:
            unreadable += 1
            continue
        if not affected:
            continue
        severity, score, source = upstream.severity(record, feeds)
        if severity not in SEVERE:
            other += 1
            continue
        cves = record["aliases"] or []
        hits.append({"id": vid, "cve": cves[0] if cves else None, "severity": severity, "score": score,
                     "fixed": fixed, "source": "OSV" if source == "OSV" else f"OSV, severity from {source}"})
        fixes.append(fixed)
    fixed = None
    if hits and all(fixes):
        fixed = max(fixes, key=lambda v: versions.key(versions.parse(v)))
    return hits, other, unreadable, fixed


def _group(installs):
    """{(tool, version): [installs]}, active first, then mise, nvm, asdf, pyenv, PATH.

    pacman's copy of a version that another installer also has is left out:
    the Arch check covers it, and the finding is about the other copy.
    """
    order = {"mise": 0, "nvm": 1, "asdf": 2, "pyenv": 3, "path": 4, "pacman": 5}
    groups = {}
    for item in installs:
        if item["version"]:
            groups.setdefault((item["tool"], item["version"]), []).append(item)
    for key, items in groups.items():
        others = [i for i in items if i["manager"] != "pacman"]
        groups[key] = sorted(others or items, key=lambda i: (not i["active"], order.get(i["manager"], 9), i["path"] or ""))
    return groups


def check(discovered, feeds, arch_cves):
    """Every install with what the upstream lists say about it. Returns the runtimes fact for collect.py."""
    groups = _group(discovered["installs"])
    unknown_version = sum(1 for item in discovered["installs"] if not item["version"])
    advisories = releases = None
    complete = discovered["state"] == "ok" and not discovered["dropped"] and not unknown_version
    if any(BY_KEY[tool].feed == ("node",) and not versions.is_prerelease(v) for tool, v in groups
           if not all(i["manager"] == "pacman" for i in groups[(tool, v)])):
        found, advisories = feeds.node_advisories()
        _, releases = feeds.node_releases()
        complete = complete and found and advisories is not None
    osv_targets = sorted({(BY_KEY[tool].feed[1], BY_KEY[tool].feed[2], v) for tool, v in groups
                          if BY_KEY[tool].feed and BY_KEY[tool].feed[0] == "osv" and not versions.is_prerelease(v)
                          and not all(i["manager"] == "pacman" for i in groups[(tool, v)])})
    answers = feeds.osv_ids(osv_targets) if osv_targets else {}
    entries = []
    for (tool_key, version), items in sorted(groups.items()):
        tool = BY_KEY[tool_key]
        entry = {"tool": tool_key, "label": tool.label, "version": version, "installs": items,
                 "active": any(i["active"] for i in items), "status": "no-feed", "hits": [], "other": 0,
                 "unreadable": 0, "fixed": None, "newLine": False}
        if all(i["manager"] == "pacman" for i in items):
            entry["status"] = "arch"
        elif tool.feed and versions.is_prerelease(version):
            entry["status"] = "unknown"
        elif tool.feed == ("node",):
            if advisories is None:
                entry["status"] = "unknown"
            else:
                entry["hits"], entry["other"], entry["unreadable"], entry["fixed"] = _node_hits(version, advisories, releases)
                entry["status"] = "partial" if entry["unreadable"] else "checked"
        elif tool.feed:
            answer = answers.get((tool.feed[1], tool.feed[2], version))
            if answer is None:
                entry["status"] = "unknown"
                complete = False
            else:
                complete = complete and not answer["more"]
                entry["hits"], entry["other"], entry["unreadable"], entry["fixed"] = _osv_hits(
                    feeds, tool.feed[1], tool.feed[2], version, answer["ids"])
                entry["status"] = "partial" if entry["unreadable"] else "checked"
        # The Arch advisory check already reports these.
        entry["hits"] = [hit for hit in entry["hits"] if hit["cve"] not in arch_cves]
        entry["newLine"] = any(hit.get("newLine") for hit in entry["hits"])
        entries.append(entry)
    return {"state": discovered["state"], "entries": entries, "unknownVersions": unknown_version,
            "complete": complete and feeds.complete()}


def gather(run, home, which, feeds, arch_cves, cache_dir):
    """The runtimes fact for this scan. Never raises for a failed command or lookup.

    cache_dir is OmaKeel's cache folder; mise's private folders live there for the length of one run.
    """
    return dict(check(discover(run, home, which, cache_dir), feeds, arch_cves), home=home)


def off():
    return {"state": "off", "entries": [], "unknownVersions": 0, "complete": False, "home": ""}


# ---- Findings


def tilde(path, home):
    """path with the home folder shown as ~, and every control character removed."""
    if not isinstance(path, str):
        return ""
    if home and (path == home or path.startswith(home.rstrip("/") + "/")):
        path = "~" + path[len(home.rstrip("/")):]
    return upstream.clean_text(path, 300)


def _fix(entry, install):
    """The command to copy, or None. Only mise and nvm have one; OmaKeel never runs it."""
    fixed, version = entry["fixed"], entry["version"]
    manager, name = install["manager"], install.get("name") or entry["tool"]
    if not MISE_NAME.fullmatch(name) or not install.get("sure", True):
        return None
    if manager == "mise":
        if install["active"]:
            return f"mise use -g {name}@{fixed}" if fixed else None
        return f"mise uninstall {name}@{version}"
    if manager == "nvm":
        if install["active"]:
            return f"nvm install {fixed}" if fixed else None
        return f"nvm uninstall {version}"
    return None


def _where(entry, install, home, state):
    """The first proof line: what found this version, and where it lives."""
    path = tilde(install["path"], home)
    found = f"{entry['label']} {entry['version']}"
    if install["manager"] == "path":
        return f"{path} --version: {found}, {state}"
    if install["manager"] == "mise":
        return f"mise ls --json: {found} at {path}, {state}" if path else f"mise ls --json: {found}, {state}"
    return f"{install['manager']} folder {path}: {found}, {state}"


def findings(fact, kev_cves):
    """Finding specs for model.py: the mise notice, then one finding per tool version with a severe flaw."""
    home = fact.get("home") or ""
    out = []
    if fact["state"] == "mise-failed":
        out.append({"id": TOOL_ID, "category": "runtimes", "kind": "tool-mise-failed", "params": {}, "fix": None,
                    "reach": "none", "installed": None, "fixed": None, "candidates": [],
                    "proof": ["mise ls --json did not answer in a shape OmaKeel reads"]})
    kev = set(kev_cves or [])
    for entry in fact["entries"]:
        if not entry["hits"]:
            continue
        install = entry["installs"][0]
        hits = sorted(entry["hits"], key=lambda h: (-parse.SEVERITIES.index(h["severity"]), h["cve"] or h["id"]))
        cves = sorted({hit["cve"] for hit in hits if hit["cve"]})
        severity = hits[0]["severity"]
        active = entry["active"]
        sure = active or install.get("sure", True)
        state = "in use" if active else ("installed, not your default" if sure else
                                         "installed; OmaKeel could not tell whether it is your default")
        proof = [agents.redact(_where(entry, install, home, state))]
        for hit in hits[:MAX_PROOF_CVES]:
            score = f" (CVSS {hit['score']})" if hit["score"] is not None else ""
            name = hit["cve"] if hit["cve"] == hit["id"] or not hit["cve"] else f"{hit['id']} ({hit['cve']})"
            fix = f"fixed in {hit['fixed']}" if hit["fixed"] else "no fixed release in this line yet"
            proof.append(f"{hit['source']}: {name} {hit['severity']}{score}, {fix}")
        if len(hits) > MAX_PROOF_CVES:
            proof.append(f"and {len(hits) - MAX_PROOF_CVES} more")
        line = entry["version"].split(".")[0]
        if entry["fixed"] and entry["newLine"]:
            verdict = f"No fix is coming for the {line}.x line; first fixed release: {entry['fixed']}, on a newer line"
        elif entry["fixed"]:
            verdict = f"First fixed release: {entry['fixed']}"
        else:
            verdict = f"No fixed {entry['label']} release in the {line}.x line yet"
        out.append({
            "id": f"{PREFIX}{entry['tool']}:{entry['version']}", "category": "runtimes", "kind": "runtime-cve",
            "params": {"tool": entry["tool"], "label": entry["label"], "version": entry["version"],
                       "manager": install["manager"], "where": tilde(install["path"], home),
                       "name": install.get("name") or entry["tool"], "severity": severity, "cves": cves[:20],
                       "fixed": entry["fixed"], "newLine": entry["newLine"]},
            "fix": _fix(entry, install),
            "reach": "runtime-active" if active else ("runtime-installed" if sure else "runtime-unsure"),
            "installed": entry["version"], "fixed": entry["fixed"],
            "candidates": [install["path"]], "proof": proof + [verdict],
            "fields": {"severity": severity, "cves": cves, "kev": [c for c in cves if c in kev], "loaded": active,
                       "fixable": entry["fixed"] is not None,
                       "cveDetails": [{"id": c, "type": "upstream", "advisory": "", "fixed": entry["fixed"],
                                       "status": "Vulnerable"} for c in cves]},
        })
    return out


def summary(fact):
    """The developer tools the board's Machine scan card lists: tool, version, manager, in use, and whether it was checked."""
    rows = []
    for entry in fact["entries"][:40]:
        install = entry["installs"][0]
        rows.append({"tool": entry["tool"], "label": entry["label"], "version": entry["version"],
                     "manager": install["manager"], "active": entry["active"],
                     "sure": entry["active"] or install.get("sure", True), "status": entry["status"],
                     "flagged": bool(entry["hits"]), "other": entry["other"]})
    return {"tools": rows, "unknownVersions": fact["unknownVersions"], "complete": fact["complete"]}


def settled_prefixes(fact):
    if fact["state"] == "off":
        return []
    return [TOOL_ID] + ([PREFIX] if fact["complete"] else [])
