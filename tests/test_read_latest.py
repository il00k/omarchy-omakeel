"""read-latest: the bounded reader the bar widget and the board use for latest.json."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import support  # noqa: F401  (sets the import path)
from omakeel import cli, state


class ReadLatestTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.env = {"HOME": self.dir.name, "XDG_STATE_HOME": os.path.join(self.dir.name, "state")}
        self.paths = state.Paths(self.env)
        os.makedirs(self.paths.state_dir)

    def run_read(self):
        env = dict(os.environ, **self.env)
        result = subprocess.run(
            [sys.executable, os.path.join(support.TESTS, "..", "bin", "omakeel-scan"), "read-latest"],
            capture_output=True, env=env, timeout=30, check=False,
        )
        return result.returncode, result.stdout, result.stderr.decode("utf-8", "replace")

    def write(self, data):
        with open(self.paths.latest, "wb") as handle:
            handle.write(data)

    def test_a_valid_file_is_printed_as_is(self):
        data = b'{"schema": 1, "findings": [], "summary": {}}\n'
        self.write(data)
        code, out, _ = self.run_read()
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(out, data)

    def test_a_missing_file_exits_3(self):
        code, out, _ = self.run_read()
        self.assertEqual(code, cli.EXIT_NO_SCAN)
        self.assertEqual(out, b"")

    def test_without_xdg_state_home_it_reads_the_home_state_folder(self):
        # The bar widget and the board fall back to ~/.local/state the same way.
        fallback = os.path.join(self.dir.name, ".local", "state", "omakeel", "latest.json")
        os.makedirs(os.path.dirname(fallback))
        with open(fallback, "wb") as handle:
            handle.write(b'{"schema": 1}')
        env = {k: v for k, v in os.environ.items() if k != "XDG_STATE_HOME"}
        env["HOME"] = self.dir.name
        result = subprocess.run(
            [sys.executable, os.path.join(support.TESTS, "..", "bin", "omakeel-scan"), "read-latest"],
            capture_output=True, env=env, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, cli.EXIT_OK)
        self.assertEqual(result.stdout, b'{"schema": 1}')

    def test_a_ten_megabyte_file_is_refused_without_being_read(self):
        self.write(b"x" * (10 * 1024 * 1024))
        code, out, err = self.run_read()
        with mock.patch.object(state.os, "read", side_effect=AssertionError("must not read")):
            self.assertEqual(state.read_latest_bounded(self.paths.latest), ("refused", b""))
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertEqual(out, b"")
        self.assertIn("too large", err)

    def test_the_limit_is_exact_and_a_growing_file_is_still_capped(self):
        limit = state.MAX_LATEST_BYTES
        self.write(b"y" * limit)
        self.assertEqual(state.read_latest_bounded(self.paths.latest)[0], "ok")
        self.write(b"y" * (limit + 1))
        self.assertEqual(state.read_latest_bounded(self.paths.latest), ("refused", b""))

    def test_a_symlink_or_a_fifo_is_refused(self):
        target = os.path.join(self.dir.name, "other.json")
        with open(target, "wb") as handle:
            handle.write(b"{}")
        os.symlink(target, self.paths.latest)
        self.assertEqual(self.run_read()[0], cli.EXIT_REFUSED)
        os.unlink(self.paths.latest)
        os.mkfifo(self.paths.latest)
        self.assertEqual(self.run_read()[0], cli.EXIT_REFUSED)


if __name__ == "__main__":
    unittest.main()
