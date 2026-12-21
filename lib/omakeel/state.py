"""Where OmaKeel keeps its files, and how it writes them safely.

Writes go to a temporary file in the same directory and are renamed into
place, so a reader never sees half a file. A crash leaves either the old file
or the new one. One lock serializes the scan and snooze commands, so only one
writer ever rotates latest.json into previous.json. A scan holds it for up to
two minutes, so a second, short lock covers each write to latest.json and
config.json. Saving the board size takes only that one and never waits for a
scan. A switch change takes both, so it returns after a scan that still uses
the old switches has ended.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import stat
import tempfile

APP = "omakeel"


def _xdg(env, variable, fallback):
    value = env.get(variable, "")
    if value and os.path.isabs(value):
        return value
    return os.path.join(env.get("HOME", os.path.expanduser("~")), fallback)


class Paths:
    """The directories and files for one user, derived from the environment."""

    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.state_dir = os.path.join(_xdg(env, "XDG_STATE_HOME", ".local/state"), APP)
        self.config_dir = os.path.join(_xdg(env, "XDG_CONFIG_HOME", ".config"), APP)
        self.cache_dir = os.path.join(_xdg(env, "XDG_CACHE_HOME", ".cache"), APP)
        home = env.get("HOME", "")
        self.home = home if home and os.path.isabs(home) else os.path.expanduser("~")

    @property
    def agents_baseline(self):
        return os.path.join(self.state_dir, "agents-baseline.json")

    @property
    def latest(self):
        return os.path.join(self.state_dir, "latest.json")

    @property
    def previous(self):
        return os.path.join(self.state_dir, "previous.json")

    @property
    def snoozes(self):
        return os.path.join(self.state_dir, "snoozes.json")

    @property
    def config(self):
        return os.path.join(self.config_dir, "config.json")

    @property
    def kev_cache(self):
        return os.path.join(self.cache_dir, "kev.json")


def read_json(path, default):
    """The parsed JSON at path, or default if the file is missing or unreadable."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def _config_int(text):
    # json raises ValueError for the whole file on an integer over 4300 digits.
    # No setting is that long, so only that one value is lost.
    return int(text) if len(text) <= 20 else None


def read_config(path):
    """The config as written, {} if there is no file, or None if it cannot be read as a JSON object."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle, parse_int=_config_int)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError):
        return None
    return raw if isinstance(raw, dict) else None


# The board and the bar widget never hold more than this much of latest.json.
# A real scan is tens of kilobytes. Model.js also rejects text over 16 MiB.
MAX_LATEST_BYTES = 4 * 1024 * 1024
READ_CHUNK = 256 * 1024


def read_latest_bounded(path, limit=MAX_LATEST_BYTES):
    """(status, data) for latest.json, reading at most limit + 1 bytes.

    status is "ok", "missing" or "refused". A file over the limit, a symlink,
    or anything that is not a regular file is refused without reading it.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return "missing", b""
    except OSError as exc:
        return ("missing" if exc.errno == errno.ENOENT else "refused"), b""
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return "refused", b""
        chunks = []
        total = 0
        while total <= limit:
            chunk = os.read(fd, min(READ_CHUNK, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            return "refused", b""
        return "ok", b"".join(chunks)
    except OSError:
        return "refused", b""
    finally:
        os.close(fd)


def write_json(path, data, limit=None):
    """Write JSON atomically: temp file in the same directory, then rename.

    With a limit, text over that many bytes is not written, and the file stays as it is.
    """
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    # json escapes everything outside ASCII, so one character is one byte.
    if limit is not None and len(text) > limit:
        return
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


SCAN_LOCK = ".lock"
# Taken inside the scan lock or on its own, never the other way round.
PUBLISH_LOCK = ".publish.lock"


@contextlib.contextmanager
def locked(state_dir, name=SCAN_LOCK):
    """Hold an exclusive lock on the state directory for the duration of the block."""
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, name), "a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
