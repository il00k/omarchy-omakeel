"""Stale user apps (opt-in `stale_apps`): launchers whose program is gone, and old AppImages.

Read only. Launchers come from the user's own applications folder, and
AppImages from the folders the caller names. Nothing is executed: a program
is checked with a file-exists test or shutil.which, and an AppImage is only
stat'ed. Field codes (%u, %f and the rest) are dropped, never expanded.
"""

from __future__ import annotations

import os
import re
import shlex
import stat

MAX_ENTRIES = 50
MAX_LAUNCHERS = 500
MAX_DESKTOP_BYTES = 64 * 1024
APPIMAGE_AGE_DAYS = 365
DAY = 86400
FIELD_CODE = re.compile(r"%[fFuUdDnNickvm]")
ENV_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.DOTALL)
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value, limit=80):
    if not isinstance(value, str):
        return None
    cleaned = CONTROL.sub(" ", value).strip()
    return cleaned[:limit] if cleaned else None


def read_entry(text):
    """The keys of the [Desktop Entry] group only. The first value of a key wins."""
    keys, in_entry = {}, False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_entry = line == "[Desktop Entry]"
            continue
        if in_entry and "=" in line:
            key, _, value = line.partition("=")
            keys.setdefault(key.strip(), value.strip())
    return keys


def exec_program(value):
    """The program an Exec= line starts, with field codes dropped and a leading `env` skipped. None if unreadable."""
    try:
        tokens = shlex.split(value, posix=True)
    except ValueError:
        return None
    cleaned = []
    for token in tokens:
        token = FIELD_CODE.sub("", token.replace("%%", "\x01")).replace("\x01", "%")
        if token:
            cleaned.append(token)
    if cleaned and cleaned[0] == "env":
        cleaned = cleaned[1:]
        while cleaned and ENV_ASSIGN.fullmatch(cleaned[0]):
            cleaned = cleaned[1:]
    return cleaned[0] if cleaned else None


def resolves(program, which):
    """True if the program exists, False if it does not, None when OmaKeel cannot judge it (a relative path)."""
    if program.startswith("/"):
        return os.path.isfile(program)
    if "/" in program:
        return None
    return which(program) is not None


def _listing(directory):
    """(sorted names, complete). A missing folder is complete and empty; an unreadable one is not."""
    try:
        return sorted(os.listdir(directory)), True
    except FileNotFoundError:
        return [], True
    except OSError:
        return [], False


def _read_launcher(path):
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_DESKTOP_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(MAX_DESKTOP_BYTES)
    except OSError:
        return None


def _launchers(directory, which):
    names, complete = _listing(directory)
    desktops = [name for name in names if name.endswith(".desktop")]
    if len(desktops) > MAX_LAUNCHERS:
        desktops, complete = desktops[:MAX_LAUNCHERS], False
    entries = []
    for name in desktops:
        path = os.path.join(directory, name)
        text = _read_launcher(path)
        if text is None:
            complete = False
            continue
        keys = read_entry(text)
        if keys.get("Hidden") == "true" or keys.get("NoDisplay") == "true" or not keys.get("Exec"):
            continue
        program = exec_program(keys["Exec"])
        # Only a program that is definitely missing is stale. Unreadable or relative ones are left alone.
        if program is None or resolves(program, which) is not False:
            continue
        entries.append({
            "id": f"intel:stale:launcher:{name}", "kind": "launcher",
            "name": _clean(keys.get("Name")) or name[: -len(".desktop")],
            "program": os.path.basename(program), "path": path, "ageDays": None,
        })
    return entries, complete


def _appimages(directories, now):
    entries, complete = [], True
    for directory in directories:
        names, listed = _listing(directory)
        complete = complete and listed
        for name in names:
            if not name.lower().endswith(".appimage"):
                continue
            path = os.path.join(directory, name)
            try:
                info = os.stat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            age = int((now - info.st_mtime) // DAY)
            if age > APPIMAGE_AGE_DAYS:
                entries.append({
                    "id": f"intel:stale:appimage:{name}", "kind": "appimage",
                    "name": _clean(name[:-len(".AppImage")]) or name,
                    "program": None, "path": path, "ageDays": age,
                })
    return entries, complete


def gather(sources, which, now):
    """{'state': off|ok|partial, 'entries'} for this scan. ok means every folder was read in full."""
    launchers, launcher_complete = _launchers(sources.user_apps, which)
    appimages, appimage_complete = _appimages(sources.appimage_dirs, now)
    seen, entries = set(), []
    for entry in sorted(launchers + appimages, key=lambda e: e["id"]):
        if entry["id"] not in seen:
            seen.add(entry["id"])
            entries.append(entry)
    complete = launcher_complete and appimage_complete and len(entries) <= MAX_ENTRIES
    return {"state": "ok" if complete else "partial", "entries": entries[:MAX_ENTRIES]}
