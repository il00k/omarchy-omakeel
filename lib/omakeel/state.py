"""Where OmaKeel keeps its files, and how it writes them safely.

Writes go to a temporary file in the same directory and are renamed into
place, so a reader never sees half a file. A crash leaves either the old file
or the new one. One lock serializes the scan and snooze commands, so only one
writer ever rotates latest.json into previous.json.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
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


def write_json(path, data):
    """Write JSON atomically: temp file in the same directory, then rename."""
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def locked(state_dir):
    """Hold an exclusive lock on the state directory for the duration of the block."""
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, ".lock"), "a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
