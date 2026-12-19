"""Opt-in intelligence checks (OSV, CIRCL, KEV notifications, firmware, stale apps) and the prerequisite chooser.

Everything is offline. Commands, HTTP requests and notifications are fakes,
and every file OmaKeel writes goes to a temporary XDG directory. A switch that
is off must cause zero requests and zero commands.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest

import support  # noqa: F401  (sets the import path)
from omakeel import cli, collect, kev, model
from support import FakeRun

NOW = 1_800_000_000
DAY = 86400
NEW_SWITCHES = ("osv", "circl", "kev_notify", "firmware", "stale_apps")
FIREWALL_DROP = "ENABLED=yes\n"
DEFAULT_DROP = 'DEFAULT_INPUT_POLICY="DROP"\n'


class Harness:
    """A throwaway machine. Every fake records what it was asked to do."""

    def __init__(self, root):
        self.root = root
        self.home = os.path.join(root, "home")
        self.env = {
            "HOME": self.home,
            "XDG_STATE_HOME": os.path.join(root, "state"),
            "XDG_CONFIG_HOME": os.path.join(root, "config"),
            "XDG_CACHE_HOME": os.path.join(root, "cache"),
        }
        self.modules = os.path.join(root, "modules")
        self.proc = os.path.join(root, "proc")
        self.apps = os.path.join(self.home, ".local", "share", "applications")
        self.appimages = [os.path.join(self.home, "Applications"), os.path.join(self.home, ".local", "bin")]
        for folder in (self.modules, self.proc, self.home):
            os.makedirs(folder, exist_ok=True)
        self.ufw_conf = os.path.join(root, "ufw.conf")
        self.ufw_default = os.path.join(root, "ufw-default")
        self.write(self.ufw_conf, FIREWALL_DROP)
        self.write(self.ufw_default, DEFAULT_DROP)
        self.routes = {
            "arch-audit --json": (0, "[]", ""),
            "pacman -Q": (0, "", ""),
            "pacman -Ql": (0, "", ""),
            "pacman -Qmq": (0, "", ""),
            "checkupdates --nocolor": (2, "", ""),
            "ss -H": (0, "", ""),
            "docker ps": (1, "", "Cannot connect to the Docker daemon"),
        }
        self.tools = {}          # name -> path; anything missing is not on PATH
        self.http = {}           # url -> text, or an exception to raise
        self.kev_calls = []      # every KEV fetch
        self.requests = []       # (url, body) for every injected HTTP request
        self.runs = None

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def path(self, *parts):
        return os.path.join(self.env["XDG_STATE_HOME"], "omakeel", *parts)

    def deps(self):
        sources = collect.Sources(
            modules_dir=self.modules, ufw_conf=self.ufw_conf, ufw_default=self.ufw_default, proc_dir=self.proc,
            user_apps=self.apps, appimage_dirs=tuple(self.appimages),
        )
        run = FakeRun(self.routes)
        self.runs = run

        def fetch(url):
            self.kev_calls.append(url)
            raise OSError("offline")

        def request(url, body=None):
            self.requests.append((url, body))
            outcome = self.http.get(url, OSError("offline"))
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        def which(name):
            return self.tools.get(name)

        deps = collect.Deps(run=run, fetch=fetch, sources=sources, running="6.9.2-arch1-1",
                            which=which, request=request)
        return deps

    def invoke(self, *argv, now=NOW):
        deps = self.deps()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv), env=self.env, now=now, deps=deps)
        return code, out.getvalue(), err.getvalue()

    def document(self):
        with open(self.path("latest.json"), encoding="utf-8") as handle:
            return json.load(handle)

    def commands(self):
        return [" ".join(argv) for argv in self.runs.calls] if self.runs else []


class HarnessCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.machine = Harness(self.tmp.name)

    def set_switches(self, *names):
        for name in names:
            self.machine.invoke("config", "--set", f"{name}=on")

    def finding(self, finding_id, doc=None):
        return next(f for f in (doc or self.machine.document())["findings"] if f["id"] == finding_id)

    def ids(self, doc=None, prefix=""):
        return {f["id"] for f in (doc or self.machine.document())["findings"] if f["id"].startswith(prefix)}


class SwitchTests(HarnessCase):
    def test_every_intelligence_switch_defaults_to_off(self):
        for name in NEW_SWITCHES:
            self.assertIs(model.DEFAULT_CONFIG[name], False, name)
        self.assertEqual(model.normalize_config({}), model.DEFAULT_CONFIG)
        self.assertFalse(any(model.normalize_config({"osv": "yes", "firmware": 1}).get(n) for n in NEW_SWITCHES))

    def test_the_cli_accepts_each_new_switch_and_refuses_a_bad_value(self):
        for name in NEW_SWITCHES:
            code, out, _ = self.machine.invoke("config", "--set", f"{name}=on")
            self.assertEqual(code, 0, name)
            self.assertIs(json.loads(out)[name], True, name)
            code, out, _ = self.machine.invoke("config", "--set", f"{name}=off")
            self.assertIs(json.loads(out)[name], False, name)
        code, _, err = self.machine.invoke("config", "--set", "osv=maybe")
        self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
        self.assertIn("on or off", err)

    def test_the_default_scan_makes_no_intelligence_request_or_command(self):
        self.machine.tools = {"fwupdmgr": "/usr/bin/fwupdmgr", "notify-send": "/usr/bin/notify-send",
                              "arch-audit": "/usr/bin/arch-audit", "omarchy-notification-send": "/x/o"}
        self.machine.invoke("scan")
        self.assertEqual(self.machine.requests, [])
        commands = self.machine.commands()
        self.assertFalse([c for c in commands if c.startswith(("fwupdmgr", "notify-send", "omarchy-notification-send"))], commands)
        self.assertTrue(set(self.machine.kev_calls) <= {kev.KEV_URL}, self.machine.kev_calls)
        self.assertFalse(os.path.exists(self.machine.path("notified.json")))
        self.assertEqual(self.machine.document()["config"]["osv"], False)


class PrereqTests(HarnessCase):
    def rows(self):
        return {row["tool"]: row for row in self.machine.document()["prereqs"]}

    def test_with_only_the_default_checks_the_chooser_lists_the_host_and_port_tools(self):
        self.machine.invoke("scan")
        self.assertEqual(sorted(self.rows()), ["arch-audit", "checkupdates", "docker", "ss"])

    def test_a_row_names_the_feature_the_package_and_the_command_shown_never_run(self):
        self.machine.invoke("scan")
        self.assertEqual(self.rows()["checkupdates"], {
            "tool": "checkupdates", "feature": "verified fixes", "present": False,
            "package": "pacman-contrib", "command": "sudo pacman -Syu --needed pacman-contrib",
        })

    def test_the_firmware_and_notification_tools_appear_only_when_their_switch_is_on(self):
        self.set_switches("firmware")
        self.machine.invoke("scan")
        self.assertEqual(self.rows()["fwupdmgr"]["package"], "fwupd")
        self.assertNotIn("notify-send", self.rows())
        self.set_switches("kev_notify")
        self.machine.invoke("scan")
        self.assertEqual(
            {row["tool"]: row["package"] for row in self.machine.document()["prereqs"] if row["feature"] == "KEV notifications"},
            {"notify-send": "libnotify", "omarchy-notification-send": "omarchy"},
        )

    def test_presence_comes_from_the_path_lookup_and_nothing_is_executed(self):
        self.machine.invoke("scan")
        without = self.machine.commands()
        self.machine.tools = {name: f"/usr/bin/{name}" for name in ("arch-audit", "checkupdates", "ss", "docker")}
        self.machine.invoke("scan")
        self.assertTrue(self.rows()["arch-audit"]["present"])
        self.assertTrue(self.rows()["ss"]["present"])
        self.assertTrue(self.rows()["checkupdates"]["present"])
        self.assertEqual(self.machine.commands(), without)
        self.assertFalse([c for c in self.machine.commands() if c.startswith("sudo")])

    def test_a_switched_off_check_leaves_its_tool_out_of_the_chooser(self):
        self.machine.invoke("config", "--set", "host_cves=off", "--set", "exposure=off")
        self.machine.invoke("scan")
        self.assertEqual(self.machine.document()["prereqs"], [])


if __name__ == "__main__":
    unittest.main()
