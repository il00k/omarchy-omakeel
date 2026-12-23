"""End to end through main(): a scan, snoozes and switches against temp directories.

Commands and kernel and firewall files are fakes. Everything OmaKeel writes goes
to temporary XDG directories, so the real state is never touched.
"""

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
import unittest.mock

import support  # noqa: F401  (sets the import path)
from omakeel import cli, collect, model, snooze, state
from support import FakeRun, MISSING, QuietFeeds, fixture, no_tools

NOW = 1_800_000_000
FIREWALL_DOWN = "ENABLED=no\n"
FIREWALL_DROP = 'ENABLED=yes\n'
DEFAULT_DROP = 'DEFAULT_INPUT_POLICY="DROP"\n'


class Machine:
    """A throwaway machine: files for ufw, kernels and /proc, plus fake commands."""

    def __init__(self, root):
        self.root = root
        self.env = {
            "HOME": root,
            "XDG_STATE_HOME": os.path.join(root, "state"),
            "XDG_CONFIG_HOME": os.path.join(root, "config"),
            "XDG_CACHE_HOME": os.path.join(root, "cache"),
        }
        self.modules = os.path.join(root, "modules")
        self.proc = os.path.join(root, "proc")
        os.makedirs(self.modules)
        os.makedirs(self.proc)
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
        self.fetch_error = OSError("offline")

    def write(self, path, text):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def deps(self):
        sources = collect.Sources(
            modules_dir=self.modules, ufw_conf=self.ufw_conf, ufw_default=self.ufw_default, proc_dir=self.proc,
        )
        run = FakeRun(self.routes)

        def fetch(url):
            raise self.fetch_error

        return collect.Deps(run=run, fetch=fetch, sources=sources, running="6.9.2-arch1-1",
                            which=no_tools, machine=QuietFeeds()), run

    def invoke(self, *argv, now=NOW):
        deps, run = self.deps()
        self.last_run = run
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv), env=self.env, now=now, deps=deps)
        return code, out.getvalue(), err.getvalue()

    def document(self):
        with open(os.path.join(self.env["XDG_STATE_HOME"], "omakeel", "latest.json"), encoding="utf-8") as handle:
            return json.load(handle)

    def path(self, *parts):
        return os.path.join(self.env["XDG_STATE_HOME"], "omakeel", *parts)


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.machine = Machine(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def finding_ids(self, doc=None):
        return {f["id"] for f in (doc or self.machine.document())["findings"]}

    def finding(self, finding_id, doc=None):
        return next(f for f in (doc or self.machine.document())["findings"] if f["id"] == finding_id)


class ScanTests(CliTestCase):
    def test_a_first_scan_writes_latest_and_has_no_drift_yet(self):
        code, out, _ = self.machine.invoke("scan")
        self.assertEqual(code, 0)
        doc = self.machine.document()
        self.assertEqual(doc["scannedAt"], NOW)
        self.assertIsNone(doc["summary"]["drift"])
        self.assertFalse(os.path.exists(self.machine.path("previous.json")))

    def test_a_second_scan_keeps_the_old_document_and_reports_what_changed(self):
        self.machine.invoke("scan", now=NOW)
        self.machine.routes["ss -H"] = (0, fixture("ss.txt"), "")
        self.machine.invoke("scan", now=NOW + 60)
        doc = self.machine.document()
        self.assertIn("exposure:tcp:22", doc["drift"]["newIds"])
        self.assertEqual(doc["summary"]["drift"]["newCount"], len(doc["drift"]["newIds"]))
        with open(self.machine.path("previous.json"), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["scannedAt"], NOW)

    def test_scanning_an_unchanged_machine_twice_changes_nothing(self):
        self.machine.routes["ss -H"] = (0, fixture("ss.txt"), "")
        self.machine.invoke("scan", now=NOW)
        first = self.finding_ids()
        self.machine.invoke("scan", now=NOW + 60)
        doc = self.machine.document()
        self.assertEqual(self.finding_ids(doc), first)
        self.assertEqual((doc["drift"]["newIds"], doc["drift"]["resolvedIds"]), ([], []))

    def test_a_package_a_running_process_loads_is_urgent_after_the_scan(self):
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\nzlib 1.3-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\nzlib /usr/lib/libz.so.1\n", "")
        pid_dir = os.path.join(self.machine.proc, "4242")
        os.makedirs(pid_dir)
        self.machine.write(os.path.join(pid_dir, "maps"), "7f00-7f10 r-xp 0 08:01 1 /usr/lib/libssl.so.3\n")
        self.machine.invoke("scan")
        self.assertEqual(self.finding("pkg:openssl")["level"], "urgent")
        self.assertEqual(self.finding("pkg:zlib")["level"], "quiet")

    def test_an_arch_audit_failure_is_a_quiet_note_and_the_scan_still_completes(self):
        self.machine.routes["arch-audit --json"] = (1, "", "error: failed to fetch the security tracker")
        self.machine.routes["ss -H"] = (0, fixture("ss.txt"), "")
        code, _, _ = self.machine.invoke("scan")
        self.assertEqual(code, 0)
        note = self.finding("tool:arch-audit")
        self.assertEqual((note["kind"], note["level"]), ("tool-arch-audit-failed", "quiet"))
        self.assertIn("exposure:tcp:22", self.finding_ids())

    def test_arch_audit_not_installed_gives_the_install_hint_and_keeps_other_checks(self):
        self.machine.routes["arch-audit --json"] = MISSING
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        code, _, _ = self.machine.invoke("scan")
        self.assertEqual(code, 0)
        hint = self.finding("tool:arch-audit")
        self.assertEqual(hint["fix"], "sudo pacman -Syu --needed arch-audit")
        self.assertEqual(self.finding("firewall:ufw")["level"], "warning")

    def test_a_kernel_upgrade_is_urgent_until_the_machine_reboots(self):
        for version, base in (("6.9.2-arch1-1", "linux"), ("6.9.3-arch1-1", "linux")):
            directory = os.path.join(self.machine.modules, version)
            os.makedirs(directory)
            self.machine.write(os.path.join(directory, "pkgbase"), base + "\n")
        self.machine.invoke("scan")
        reboot = self.finding("kernel:reboot")
        self.assertEqual((reboot["level"], reboot["params"]["newest"]), ("urgent", "6.9.3-arch1-1"))
        self.assertEqual(reboot["fix"], "systemctl reboot")

    def test_a_corrupt_snooze_file_is_ignored_instead_of_breaking_the_scan(self):
        os.makedirs(self.machine.path(""), exist_ok=True)
        self.machine.write(self.machine.path("snoozes.json"), "{not json")
        code, _, _ = self.machine.invoke("scan")
        self.assertEqual(code, 0)


def docker_ps_verbatim(rows):
    """A docker ps that copies its --format template as is, escapes and all."""
    def run(argv):
        template = argv[argv.index("--format") + 1]
        lines = [template.replace("{{.Names}}", name).replace("{{.Ports}}", ports) for name, ports in rows]
        return 0, "".join(line + "\n" for line in lines), ""
    return run


class FirstScanTests(CliTestCase):
    """The bar widget and the board can both start the first scan; only one runs it."""

    def test_if_missing_scans_when_there_is_no_scan_yet(self):
        code, _, _ = self.machine.invoke("scan", "--if-missing")
        self.assertEqual(code, 0)
        self.assertEqual(self.machine.document()["scannedAt"], NOW)
        self.assertTrue(self.machine.last_run.calls)

    def test_if_missing_does_nothing_when_a_scan_exists(self):
        self.machine.invoke("scan", now=NOW)
        code, out, _ = self.machine.invoke("scan", "--if-missing", now=NOW + 60)
        self.assertEqual(code, 0)
        self.assertIn("already exists", out)
        self.assertEqual(self.machine.last_run.calls, [], "no check ran")
        self.assertEqual(self.machine.document()["scannedAt"], NOW)
        self.machine.invoke("scan", now=NOW + 120)
        self.assertEqual(self.machine.document()["scannedAt"], NOW + 120, "a plain scan still rescans")

    def test_if_missing_checks_for_the_file_after_it_holds_the_scan_lock(self):
        # The other surface's first scan holds the lock and writes latest.json;
        # this one waits, then finds the file and stops.
        state_dir = self.machine.path()
        os.makedirs(state_dir, exist_ok=True)
        result = {}
        with state.locked(state_dir):
            waiting = threading.Thread(target=lambda: result.update(
                code=self.machine.invoke("scan", "--if-missing", now=NOW + 60)[0]))
            waiting.start()
            waiting.join(0.3)
            self.assertTrue(waiting.is_alive(), "the second scan waits for the lock")
            state.write_json(self.machine.path("latest.json"), {"schema": 1, "scannedAt": NOW})
        waiting.join(10)
        self.assertEqual(result["code"], 0)
        self.assertEqual(self.machine.document()["scannedAt"], NOW)
        self.assertEqual(self.machine.last_run.calls, [])


class DockerScanTests(CliTestCase):
    def test_a_published_container_port_is_found_from_docker_ps_alone(self):
        self.machine.routes["docker ps"] = docker_ps_verbatim([
            ("web", "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp"),
            ("db", "5432/tcp"),
        ])
        self.machine.invoke("scan")
        web = self.finding("exposure:tcp:8080")
        self.assertEqual((web["kind"], web["level"]), ("exposure-docker", "urgent"))
        self.assertEqual(web["params"]["containers"], ["web"])
        self.assertNotIn("exposure:tcp:5432", self.finding_ids())

    def test_a_wide_published_range_is_one_urgent_range_finding(self):
        self.machine.routes["docker ps"] = docker_ps_verbatim([("game", "0.0.0.0:30000-40000->30000-40000/udp")])
        self.machine.invoke("scan")
        game = self.finding("exposure:udp:30000-40000")
        self.assertEqual((game["kind"], game["level"]), ("exposure-docker", "urgent"))
        self.assertEqual((game["params"]["port"], game["params"]["last"]), (30000, 40000))

    def test_docker_proxy_listeners_inside_a_wide_range_join_the_range_finding(self):
        self.machine.routes["docker ps"] = docker_ps_verbatim([("game", "0.0.0.0:30000-40000->30000-40000/udp")])
        proxies = "".join(
            f'udp UNCONN 0 0 0.0.0.0:{port} 0.0.0.0:* users:(("docker-proxy",pid=9,fd=4))\n' for port in range(30000, 30300)
        )
        self.machine.routes["ss -H"] = (0, proxies, "")
        self.machine.invoke("scan")
        exposures = [i for i in self.finding_ids() if i.startswith("exposure:")]
        self.assertEqual(exposures, ["exposure:udp:30000-40000"])

    def test_root_owned_proxies_without_a_process_name_join_the_range_finding(self):
        self.machine.routes["docker ps"] = docker_ps_verbatim([("game", "0.0.0.0:30000-40000->30000-40000/udp")])
        unnamed = "".join(f"udp UNCONN 0 0 0.0.0.0:{port} 0.0.0.0:*\n" for port in range(30000, 30300))
        self.machine.routes["ss -H"] = (0, unnamed, "")
        self.machine.invoke("scan")
        exposures = [i for i in self.finding_ids() if i.startswith("exposure:")]
        self.assertEqual(exposures, ["exposure:udp:30000-40000"])

    def test_a_named_program_inside_a_wide_range_is_still_its_own_finding(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.routes["docker ps"] = docker_ps_verbatim([("game", "0.0.0.0:30000-40000->30000-40000/udp")])
        self.machine.routes["ss -H"] = (0, 'udp UNCONN 0 0 [::]:35000 [::]:* users:(("syncthing",pid=7,fd=9))\n', "")
        self.machine.invoke("scan")
        own = self.finding("exposure:udp:35000")
        self.assertEqual((own["kind"], own["level"], own["params"]["processes"]), ("exposure-listener", "urgent", ["syncthing"]))
        self.assertIn("exposure:udp:30000-40000", self.finding_ids())


class LargeScanTests(CliTestCase):
    def test_every_urgent_finding_of_a_large_scan_is_written_with_its_count(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        lines = "".join(f"tcp LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:*\n" for port in range(20000, 20400))
        self.machine.routes["ss -H"] = (0, lines, "")
        self.machine.invoke("scan")
        doc = self.machine.document()
        urgent = [f for f in doc["findings"] if f["level"] == "urgent"]
        self.assertEqual(len(urgent), 400)
        self.assertEqual(doc["summary"]["urgent"], 400)


class SnoozeCommandTests(CliTestCase):
    def setUp(self):
        super().setUp()
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan", now=NOW)

    def test_a_seven_day_snooze_quiets_the_bar_and_can_be_undone(self):
        code, out, _ = self.machine.invoke("snooze", "firewall:ufw", "--days", "7", now=NOW + 1)
        self.assertEqual(code, 0)
        doc = self.machine.document()
        self.assertTrue(self.finding("firewall:ufw", doc)["snoozed"])
        self.assertEqual(self.finding("firewall:ufw", doc)["snoozeUntil"], NOW + 1 + 7 * 86400)
        self.assertFalse(doc["summary"]["barVisible"])
        self.assertEqual(doc["summary"]["snoozed"], 1)

        code, _, _ = self.machine.invoke("unsnooze", "firewall:ufw", now=NOW + 2)
        self.assertEqual(code, 0)
        self.assertTrue(self.machine.document()["summary"]["barVisible"])

    def test_a_snooze_expires_on_a_later_scan(self):
        self.machine.invoke("snooze", "firewall:ufw", "--days", "7", now=NOW + 1)
        self.machine.invoke("scan", now=NOW + 8 * 86400)
        doc = self.machine.document()
        self.assertFalse(self.finding("firewall:ufw", doc)["snoozed"])
        self.assertTrue(doc["summary"]["barVisible"])

    def test_snoozing_a_finding_that_does_not_exist_changes_nothing(self):
        before = self.machine.document()
        code, _, err = self.machine.invoke("snooze", "pkg:nope", "--days", "7")
        self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
        self.assertIn("No finding named pkg:nope", err)
        self.assertEqual(self.machine.document(), before)

    def test_snoozing_before_any_scan_says_to_scan_first(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        fresh = Machine(scratch.name)
        fresh.write(fresh.ufw_conf, FIREWALL_DOWN)
        code, _, err = fresh.invoke("snooze", "firewall:ufw", "--days", "7")
        self.assertEqual(code, cli.EXIT_NO_SCAN)
        self.assertIn("omakeel-scan scan", err)

    def test_the_stored_snooze_survives_a_second_scan_on_the_same_machine(self):
        self.machine.invoke("snooze", "firewall:ufw", "--days", "30", now=NOW + 1)
        self.machine.invoke("scan", now=NOW + 2)
        self.assertTrue(self.finding("firewall:ufw")["snoozed"])


class DismissCommandTests(CliTestCase):
    def setUp(self):
        super().setUp()
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.routes["ss -H"] = (0, fixture("ss.txt"), "")
        self.machine.invoke("scan", now=NOW)

    def test_a_dismissal_hides_a_warning_for_good_and_restore_brings_it_back(self):
        code, out, _ = self.machine.invoke("dismiss", "firewall:ufw", now=NOW + 1)
        self.assertEqual(code, 0)
        self.assertIn("[dismissed] firewall:ufw", out)
        self.assertIn("dismissed 1", out)
        finding = self.finding("firewall:ufw")
        self.assertEqual((finding["dismissed"], finding["snoozed"], finding["dismissedAt"]), (True, False, NOW + 1))
        self.assertEqual(self.machine.document()["summary"]["dismissed"], 1)
        with open(self.machine.path("snoozes.json"), encoding="utf-8") as handle:
            record = json.load(handle)["snoozes"]["firewall:ufw"]
        self.assertEqual((record["until"], record["days"]), (None, None))

        # A year of scans later it is still dismissed.
        self.machine.invoke("scan", now=NOW + 365 * 86400)
        self.assertTrue(self.finding("firewall:ufw")["dismissed"])

        code, out, _ = self.machine.invoke("unsnooze", "firewall:ufw", now=NOW + 365 * 86400 + 1)
        self.assertEqual(code, 0)
        self.assertIn("[warning] firewall:ufw", out)
        self.assertFalse(self.finding("firewall:ufw")["dismissed"])
        self.assertEqual(self.machine.document()["summary"]["dismissed"], 0)

    def test_an_urgent_finding_is_refused_and_nothing_changes(self):
        urgent = next(f for f in self.machine.document()["findings"] if f["level"] == "urgent")
        self.assertEqual((urgent["canDismiss"], urgent["dismissBlock"]), (False, "urgent"))
        before = self.machine.document()
        code, _, err = self.machine.invoke("dismiss", urgent["id"], now=NOW + 1)
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("Urgent findings can't be dismissed for good", err)
        self.assertEqual(self.machine.document(), before)
        self.assertFalse(os.path.exists(self.machine.path("snoozes.json")))

    def test_a_finding_that_does_not_exist_or_no_scan_yet_is_refused(self):
        code, _, err = self.machine.invoke("dismiss", "pkg:nope")
        self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
        self.assertIn("No finding named pkg:nope", err)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        code, _, err = Machine(scratch.name).invoke("dismiss", "firewall:ufw")
        self.assertEqual(code, cli.EXIT_NO_SCAN)
        self.assertIn("omakeel-scan scan", err)

    def test_a_dismissed_package_comes_back_once_a_running_program_loads_it(self):
        # Loading a package makes it urgent without changing its fingerprint.
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\n", "")
        self.machine.invoke("scan", now=NOW + 1)
        self.assertEqual(self.finding("pkg:openssl")["level"], "warning")
        self.assertEqual(self.machine.invoke("dismiss", "pkg:openssl", now=NOW + 2)[0], 0)
        pid_dir = os.path.join(self.machine.proc, "4242")
        os.makedirs(pid_dir)
        self.machine.write(os.path.join(pid_dir, "maps"), "7f00-7f10 r-xp 0 08:01 1 /usr/lib/libssl.so.3\n")
        self.machine.invoke("scan", now=NOW + 3)
        doc = self.machine.document()
        self.assertEqual(self.finding("pkg:openssl", doc)["level"], "urgent")
        self.assertFalse(self.finding("pkg:openssl", doc)["dismissed"])
        self.assertIn({"id": "pkg:openssl", "reason": "urgent"}, doc["summary"]["woke"])

    def test_a_dismiss_rescans_so_a_package_loaded_since_the_last_scan_is_not_hidden(self):
        # The last scan saw the package unloaded, so it was a warning and could be dismissed.
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\n", "")
        self.machine.invoke("scan", now=NOW + 1)
        self.assertEqual(self.finding("pkg:openssl")["canDismiss"], True)
        pid_dir = os.path.join(self.machine.proc, "4242")
        os.makedirs(pid_dir)
        self.machine.write(os.path.join(pid_dir, "maps"), "7f00-7f10 r-xp 0 08:01 1 /usr/lib/libssl.so.3\n")
        code, out, err = self.machine.invoke("dismiss", "pkg:openssl", now=NOW + 2)
        self.assertEqual(code, cli.EXIT_CHANGED)
        self.assertIn("so it was not dismissed", err)
        self.assertIn("[urgent] pkg:openssl", out)
        doc = self.machine.document()
        self.assertEqual(doc["scannedAt"], NOW + 2)
        self.assertFalse(self.finding("pkg:openssl", doc)["dismissed"])
        self.assertIn({"id": "pkg:openssl", "reason": "urgent"}, doc["summary"]["woke"])

    def test_a_dismiss_publishes_nothing_hidden_before_its_rescan_has_judged_it(self):
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\n", "")
        self.machine.invoke("scan", now=NOW + 1)
        before = self.machine.document()
        pid_dir = os.path.join(self.machine.proc, "4242")
        os.makedirs(pid_dir)
        self.machine.write(os.path.join(pid_dir, "maps"), "7f00-7f10 r-xp 0 08:01 1 /usr/lib/libssl.so.3\n")
        # What the bar and board could read while the rescan runs.
        published = []
        real_scan = cli._scan

        def watching_scan(*args, **kwargs):
            published.append(self.machine.document())
            return real_scan(*args, **kwargs)

        with unittest.mock.patch.object(cli, "_scan", watching_scan):
            code, _, _ = self.machine.invoke("dismiss", "pkg:openssl", now=NOW + 2)
        self.assertEqual(code, cli.EXIT_CHANGED)
        self.assertEqual(published, [before], "latest.json is untouched until the rescan publishes")
        after = self.machine.document()
        self.assertFalse(self.finding("pkg:openssl", after)["dismissed"])
        self.assertTrue(after["summary"]["barVisible"])
        self.assertEqual(after["summary"]["dismissed"], 0)

    def test_a_pending_dismissal_is_never_seen_by_another_change_before_its_rescan_agrees(self):
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\n", "")
        self.machine.invoke("scan", now=NOW + 1)
        other = next(f["id"] for f in self.machine.document()["findings"] if f["id"] != "pkg:openssl")
        pid_dir = os.path.join(self.machine.proc, "4242")
        os.makedirs(pid_dir)
        self.machine.write(os.path.join(pid_dir, "maps"), "7f00-7f10 r-xp 0 08:01 1 /usr/lib/libssl.so.3\n")
        seen = {}
        real_scan = cli._scan

        def scan_after_another_snooze(paths, *args, **kwargs):
            # Another change refreshes latest.json before the dismiss's rescan runs.
            cli._change_snooze(paths, NOW + 2, other, 7)
            seen["stored"] = snooze.parse_store(state.read_json(paths.snoozes, {}))
            seen["published"] = self.finding("pkg:openssl")
            return real_scan(paths, *args, **kwargs)

        with unittest.mock.patch.object(cli, "_scan", scan_after_another_snooze):
            code, _, _ = self.machine.invoke("dismiss", "pkg:openssl", now=NOW + 2)
        self.assertEqual(code, cli.EXIT_CHANGED)
        self.assertNotIn("pkg:openssl", seen["stored"])
        self.assertFalse(seen["published"]["dismissed"])
        self.assertNotIn("pkg:openssl", snooze.parse_store(state.read_json(self.machine.path("snoozes.json"), {})))
        self.assertFalse(self.finding("pkg:openssl")["dismissed"])

    def test_a_dismiss_from_the_board_is_refused_when_the_finding_changed_since_the_card(self):
        card = self.finding("firewall:ufw")
        code, out, err = self.machine.invoke("dismiss", "firewall:ufw", "--expect", "0" * 16, now=NOW + 1)
        self.assertEqual(code, cli.EXIT_CHANGED)
        self.assertIn("It changed since the board showed it", err)
        self.assertFalse(os.path.exists(self.machine.path("snoozes.json")))
        self.assertFalse(self.finding("firewall:ufw")["dismissed"])
        code, _, _ = self.machine.invoke("dismiss", "firewall:ufw", "--expect", card["fingerprint"], now=NOW + 2)
        self.assertEqual(code, 0)
        self.assertTrue(self.finding("firewall:ufw")["dismissed"])

    def test_a_check_that_cannot_run_cannot_be_dismissed_for_good(self):
        self.machine.routes["arch-audit --json"] = (1, "", "arch-audit broke")
        self.machine.invoke("scan", now=NOW + 1)
        gap = next(f for f in self.machine.document()["findings"] if f["kind"].startswith("tool-"))
        self.assertEqual((gap["canDismiss"], gap["dismissBlock"]), (False, "coverage"))
        code, _, err = self.machine.invoke("dismiss", gap["id"], now=NOW + 2)
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("A check that can't run can't be dismissed for good", err)
        # A dismissal written by hand ends on the next scan.
        record = {"until": None, "days": None, "created": NOW, "fingerprint": gap["fingerprint"],
                  "severity": gap["severity"], "fixed": gap["fixed"]}
        state.write_json(self.machine.path("snoozes.json"), {"version": 1, "snoozes": {gap["id"]: record}})
        self.machine.invoke("scan", now=NOW + 3)
        self.assertIn({"id": gap["id"], "reason": "cannot-dismiss"}, self.machine.document()["summary"]["woke"])

    def test_agents_pin_refuses_expect_without_finding(self):
        err = io.StringIO()
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(err):
            cli.main(["agents-pin", "--expect", "abc"], env=self.machine.env, now=NOW)
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--expect needs --finding", err.getvalue())

    def test_a_dismiss_whose_rescan_cannot_run_the_check_keeps_the_dismissal_and_says_so(self):
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\n", "")
        self.machine.invoke("scan", now=NOW + 1)
        self.assertEqual(self.finding("pkg:openssl")["level"], "warning")
        # arch-audit fails on the rescan the dismiss runs, so the package is not listed.
        self.machine.routes["arch-audit --json"] = (1, "", "arch-audit broke")
        code, _, err = self.machine.invoke("dismiss", "pkg:openssl", now=NOW + 2)
        self.assertEqual((code, err), (0, ""))
        with open(self.machine.path("snoozes.json"), encoding="utf-8") as handle:
            self.assertIn("pkg:openssl", json.load(handle)["snoozes"])
        # Once arch-audit works again, the package is still dismissed.
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.invoke("scan", now=NOW + 3)
        self.assertTrue(self.finding("pkg:openssl")["dismissed"])

    def test_a_dismiss_from_a_hand_edited_latest_json_is_undone_by_its_rescan(self):
        urgent = next(f for f in self.machine.document()["findings"] if f["level"] == "urgent")
        document = self.machine.document()
        for finding in document["findings"]:
            if finding["id"] == urgent["id"]:
                finding["level"] = "warning"
        state.write_json(self.machine.path("latest.json"), document)
        code, _, err = self.machine.invoke("dismiss", urgent["id"], now=NOW + 1)
        self.assertEqual(code, cli.EXIT_CHANGED)
        self.assertIn("so it was not dismissed", err)
        found = self.finding(urgent["id"])
        self.assertEqual((found["level"], found["dismissed"]), ("urgent", False))


OPENSSL_UNFIXED = json.dumps([{
    "name": "ASA-1", "packages": ["openssl"], "status": "Vulnerable", "type": "x",
    "severity": "High", "fixed": None, "issues": ["CVE-2026-0001"],
}])


class SnoozeSurvivesSkippedChecksTests(CliTestCase):
    def stored(self):
        with open(self.machine.path("snoozes.json"), encoding="utf-8") as handle:
            return set(json.load(handle)["snoozes"])

    def test_a_failed_arch_audit_keeps_the_package_snooze(self):
        self.machine.routes["arch-audit --json"] = (0, OPENSSL_UNFIXED, "")
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("snooze", "pkg:openssl", "--days", "30", now=NOW + 1)

        self.machine.routes["arch-audit --json"] = (1, "", "network unreachable")
        self.machine.invoke("scan", now=NOW + 2)
        self.assertIn("pkg:openssl", self.stored())

        self.machine.routes["arch-audit --json"] = (0, OPENSSL_UNFIXED, "")
        self.machine.invoke("scan", now=NOW + 3)
        self.assertTrue(self.finding("pkg:openssl")["snoozed"])

    def test_a_switched_off_category_keeps_its_snoozes(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("snooze", "firewall:ufw", "--days", "7", now=NOW + 1)

        self.machine.invoke("config", "--set", "exposure=off")
        self.machine.invoke("scan", now=NOW + 2)
        self.machine.invoke("config", "--set", "exposure=on")
        self.machine.invoke("scan", now=NOW + 3)
        self.assertTrue(self.finding("firewall:ufw")["snoozed"])

    def test_a_failed_port_listing_keeps_a_port_snooze(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.routes["ss -H"] = (0, "tcp LISTEN 0 128 0.0.0.0:9000 0.0.0.0:*\n", "")
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("snooze", "exposure:tcp:9000", "--days", "7", now=NOW + 1)

        self.machine.routes["ss -H"] = (1, "", "")
        self.machine.invoke("scan", now=NOW + 2)
        self.assertIn("exposure:tcp:9000", self.stored())

    def test_a_snooze_kept_through_a_failed_check_still_ends_on_time(self):
        self.machine.routes["arch-audit --json"] = (0, OPENSSL_UNFIXED, "")
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("snooze", "pkg:openssl", "--days", "7", now=NOW + 1)

        self.machine.routes["arch-audit --json"] = MISSING
        self.machine.invoke("scan", now=NOW + 8 * 86400)
        self.assertNotIn("pkg:openssl", self.stored())

    def test_a_finding_resolved_by_a_check_that_ran_drops_its_snooze(self):
        self.machine.routes["arch-audit --json"] = (0, OPENSSL_UNFIXED, "")
        self.machine.routes["docker ps"] = MISSING
        self.machine.routes["ss -H"] = (0, "tcp LISTEN 0 128 0.0.0.0:9000 0.0.0.0:*\n", "")
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("snooze", "pkg:openssl", "--days", "30", now=NOW + 1)
        self.machine.invoke("snooze", "exposure:tcp:9000", "--days", "30", now=NOW + 1)

        self.machine.routes["arch-audit --json"] = (0, "[]", "")
        self.machine.routes["ss -H"] = (0, "", "")
        self.machine.invoke("scan", now=NOW + 2)
        self.assertEqual(self.stored(), set())


class ConfigSwitchTests(CliTestCase):
    def test_switching_exposure_off_removes_those_findings_from_the_next_scan(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan", now=NOW)
        self.assertIn("firewall:ufw", self.finding_ids())

        code, out, _ = self.machine.invoke("config", "--set", "exposure=off")
        self.assertEqual(code, 0)
        self.assertFalse(json.loads(out)["exposure"])

        self.machine.invoke("scan", now=NOW + 60)
        self.assertNotIn("firewall:ufw", self.finding_ids())
        self.assertFalse(self.machine.document()["config"]["exposure"])

    def test_an_unknown_switch_or_value_is_refused(self):
        code, _, err = self.machine.invoke("config", "--set", "wifi=off")
        self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
        self.assertIn("Unknown switch", err)
        code, _, err = self.machine.invoke("config", "--set", "kernel=maybe")
        self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
        self.assertIn("on or off", err)


class BoardSizeTests(CliTestCase):
    """The size the user dragged the board to: saved in config.json, read by the board from latest.json."""

    def set(self, *assignments):
        return self.machine.invoke("config", *(part for item in assignments for part in ("--set", item)))

    def stored(self):
        with open(state.Paths(self.machine.env).config, encoding="utf-8") as handle:
            return json.load(handle)

    def size(self, config):
        return config.get("board_width"), config.get("board_height")

    def test_a_saved_size_reaches_the_board_without_a_scan(self):
        self.machine.invoke("scan", now=NOW)
        before = self.machine.document()
        code, out, _ = self.set("board_width=1200", "board_height=800")
        self.assertEqual(code, 0)
        self.assertEqual(self.size(json.loads(out)), (1200, 800))
        self.assertEqual(self.size(self.stored()), (1200, 800))
        self.assertEqual(self.machine.document(),
                         {**before, "config": {**before["config"], "board_width": 1200, "board_height": 800}})
        self.assertEqual(self.machine.last_run.calls, [])

    def test_saving_before_the_first_scan_writes_no_document_and_the_scan_picks_it_up(self):
        self.assertEqual(self.set("board_width=1200", "board_height=800")[0], 0)
        self.assertFalse(os.path.exists(state.Paths(self.machine.env).latest))
        self.machine.invoke("scan", now=NOW)
        self.assertEqual(self.size(self.machine.document()["config"]), (1200, 800))

    def test_a_later_scan_and_a_snooze_keep_the_size(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan", now=NOW)
        self.set("board_width=1200", "board_height=800")
        self.machine.invoke("snooze", "firewall:ufw", "--days", "7", now=NOW + 1)
        self.assertEqual(self.size(self.machine.document()["config"]), (1200, 800))
        self.machine.invoke("scan", now=NOW + 2)
        self.assertEqual(self.size(self.machine.document()["config"]), (1200, 800))

    def test_a_reset_clears_both_files(self):
        self.machine.invoke("scan", now=NOW)
        for reset in ("0", "auto", "default", "DEFAULT"):
            with self.subTest(value=reset):
                self.set("board_width=1200", "board_height=800")
                self.assertEqual(self.set(f"board_width={reset}", f"board_height={reset}")[0], 0)
                self.assertEqual(self.size(self.stored()), (None, None))
                self.assertEqual(self.size(self.machine.document()["config"]), (None, None))

    def test_an_invalid_size_is_refused_and_changes_nothing(self):
        self.machine.invoke("scan", now=NOW)
        self.set("board_width=1200", "board_height=800")
        before = self.stored(), self.machine.document()
        for bad in ("", "wide", "-5", "+900", "900.5", "9e2", "0x10", " 900", "900\n", "1_000", "\u0669\u0660\u0660",
                    "true", "on", "nan", "inf", "16385", "9" * 5000):
            with self.subTest(value=bad[:12]):
                code, _, err = self.set("board_height=900", f"board_width={bad}")
                self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
                self.assertIn("board_width must be a whole number", err)
                self.assertEqual((self.stored(), self.machine.document()), before)

    def test_expanded_reaches_the_board_without_a_scan_and_a_later_scan_keeps_it(self):
        self.machine.invoke("scan", now=NOW)
        self.set("board_width=1200", "board_height=800")
        self.assertEqual(self.set("board_expanded=on")[0], 0)
        self.assertEqual(self.machine.last_run.calls, [])
        self.assertIs(self.stored()["board_expanded"], True)
        self.assertIs(self.machine.document()["config"]["board_expanded"], True)
        self.machine.invoke("scan", now=NOW + 1)
        config = self.machine.document()["config"]
        self.assertIs(config["board_expanded"], True)
        self.assertEqual(self.size(config), (1200, 800))

    def test_restore_clears_expanded_and_keeps_the_size(self):
        self.machine.invoke("scan", now=NOW)
        self.set("board_width=1200", "board_expanded=on")
        self.assertEqual(self.set("board_expanded=off")[0], 0)
        self.assertNotIn("board_expanded", self.stored())
        self.assertNotIn("board_expanded", self.machine.document()["config"])
        self.assertEqual(self.stored()["board_width"], 1200)

    def test_a_bad_expanded_value_is_refused_and_changes_nothing(self):
        self.config_text('{"agents": false, "osv": true, "board_width": 1200}')
        before = self.stored()
        for bad in ("", "maybe", "2", "null", "1200"):
            with self.subTest(value=bad):
                code, _, err = self.set(f"board_expanded={bad}")
                self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
                self.assertIn("on or off", err)
                self.assertEqual(self.stored(), before)

    def test_expanded_never_resets_the_switches(self):
        self.config_text('{"agents": false, "osv": true, "board_expanded": "yes", "later": 1}')
        self.set("board_expanded=on")
        self.assertEqual(self.stored(), {"agents": False, "osv": True, "board_expanded": True, "later": 1})
        path = self.config_text('{"agents": false, ')
        self.assertNotEqual(self.set("board_expanded=on")[0], 0)
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), '{"agents": false, ')

    def test_a_switch_and_a_size_do_not_drop_each_other(self):
        self.set("board_width=1200", "board_height=800")
        self.set("exposure=off")
        self.assertEqual(self.size(self.stored()), (1200, 800))
        self.set("board_width=1300")
        self.assertEqual(self.size(self.stored()), (1300, 800))
        self.assertFalse(self.stored()["exposure"])

    def test_a_switch_reaches_latest_json_only_with_its_scan(self):
        self.machine.invoke("scan", now=NOW)
        self.set("exposure=off", "board_width=1200")
        config = self.machine.document()["config"]
        self.assertTrue(config["exposure"])
        self.assertEqual(config["board_width"], 1200)

    def test_a_size_saved_while_a_scan_runs_does_not_wait_and_is_not_lost(self):
        self.machine.invoke("scan", now=NOW)
        saved = []

        def during(_config, now, paths, deps, collect_facts=collect.collect_facts):
            facts = collect_facts(_config, now, paths, deps)
            worker = threading.Thread(target=cli._config_set, args=(paths, ["board_width=1200", "board_height=800"]), daemon=True)
            worker.start()
            worker.join(10)
            saved.append((worker.is_alive(), self.size(self.machine.document()["config"])))
            return facts

        with unittest.mock.patch.object(collect, "collect_facts", during):
            self.machine.invoke("scan", now=NOW + 60)
        self.assertEqual(saved, [(False, (1200, 800))])
        self.assertEqual(self.machine.document()["scannedAt"], NOW + 60)
        self.assertEqual(self.size(self.machine.document()["config"]), (1200, 800))

    def test_a_switch_change_returns_only_after_a_running_scan_with_the_old_switches_ends(self):
        for assignments in (["osv=off"], ["board_width=1200", "osv=off"]):
            with self.subTest(assignments=assignments):
                self.set("osv=on")
                order = []
                workers = []

                def change(paths, wanted=assignments):
                    cli._config_set(paths, wanted)
                    order.append("switched")

                def during(config, now, paths, deps, collect_facts=collect.collect_facts):
                    worker = threading.Thread(target=change, args=(paths,), daemon=True)
                    workers.append(worker)
                    worker.start()
                    worker.join(0.3)
                    order.append(("scanning", config["osv"], self.stored()["osv"]))
                    return collect_facts({**config, "osv": False}, now, paths, deps)

                with unittest.mock.patch.object(collect, "collect_facts", during):
                    self.machine.invoke("scan", now=NOW)
                workers[0].join(10)
                self.assertEqual(order, [("scanning", True, True), "switched"])
                self.assertFalse(self.stored()["osv"])

    def config_text(self, text):
        path = state.Paths(self.machine.env).config
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.machine.write(path, text)
        return path

    def test_a_size_is_not_saved_over_a_config_that_cannot_be_read(self):
        self.machine.invoke("scan", now=NOW)
        before = self.machine.document()
        for text in ("", '{"agents": false, ', "[]", '"agents"', "[" * 100000):
            with self.subTest(text=text[:20]):
                path = self.config_text(text)
                code, _, err = self.set("board_width=1200", "board_height=800")
                self.assertNotEqual(code, 0)
                self.assertIn("board size was not saved", err)
                with open(path, encoding="utf-8") as handle:
                    self.assertEqual(handle.read(), text)
                self.assertEqual(self.machine.document(), before)

    def test_one_oversized_number_does_not_cost_the_other_settings(self):
        self.config_text('{"agents": false, "osv": true, "board_width": ' + "9" * 5000 + "}")
        config = json.loads(self.machine.invoke("config")[1])
        self.assertEqual((config["agents"], config["osv"]), (False, True))
        self.assertEqual(self.set("board_width=1200", "board_height=800")[0], 0)
        self.assertEqual(self.stored(), {"agents": False, "osv": True, "board_width": 1200, "board_height": 800})

    def test_a_size_leaves_every_other_key_as_it_was_written(self):
        self.config_text('{"agents": false, "osv": "yes", "later": [1]}')
        self.set("board_width=1200")
        self.assertEqual(self.stored(), {"agents": False, "osv": "yes", "later": [1], "board_width": 1200})
        self.set("board_width=default")
        self.assertEqual(self.stored(), {"agents": False, "osv": "yes", "later": [1]})

    def pad_document(self, size):
        """Grow latest.json to exactly size bytes, in the form the scanner writes."""
        path = state.Paths(self.machine.env).latest
        document = dict(self.machine.document(), pad="")
        state.write_json(path, document)
        document["pad"] = "x" * (size - os.path.getsize(path))
        state.write_json(path, document)
        self.assertEqual(os.path.getsize(path), size)
        return path

    def test_a_size_never_pushes_latest_json_over_what_the_board_can_read(self):
        self.machine.invoke("scan", now=NOW)
        added = len(',\n    "board_width": 1200')
        for spare, published in ((added - 1, None), (added, 1200)):
            with self.subTest(spare=spare):
                path = self.pad_document(state.MAX_LATEST_BYTES - spare)
                self.assertEqual(self.set("board_width=1200")[0], 0)
                self.assertEqual(self.stored()["board_width"], 1200)
                self.assertEqual(state.read_latest_bounded(path)[0], "ok")
                self.assertEqual(self.machine.document()["config"].get("board_width"), published)

    def test_a_later_scan_or_snooze_leaves_out_a_size_that_alone_makes_latest_json_unreadable(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        paths = state.Paths(self.machine.env)

        def scan(pad, now):
            def padded(*args, evaluate=model.evaluate):
                document, kept = evaluate(*args)
                return dict(document, pad="x" * pad), kept
            with unittest.mock.patch.object(model, "evaluate", padded):
                self.machine.invoke("scan", now=now)
            return os.path.getsize(paths.latest)

        # The second scan has the drift of a first one, so its bare size is settled here.
        scan(0, NOW)
        bare = scan(0, NOW + 1)
        self.set("board_width=1200", "board_height=800")
        added = scan(0, NOW + 2) - bare
        self.assertGreater(added, 0)
        for spare, published in ((1, (None, None)), (added - 1, (None, None)), (added, (1200, 800))):
            with self.subTest(spare=spare):
                size = scan(state.MAX_LATEST_BYTES - bare - spare, NOW + 3)
                self.assertLessEqual(size, state.MAX_LATEST_BYTES)
                self.assertEqual(state.read_latest_bounded(paths.latest)[0], "ok")
                self.assertEqual(self.size(self.machine.document()["config"]), published)
                self.assertEqual(self.size(self.stored()), (1200, 800))

        # The last scan fits exactly with the size, and a snooze makes the document longer.
        self.machine.invoke("snooze", "firewall:ufw", "--days", "7", now=NOW + 4)
        self.assertEqual(self.size(self.machine.document()["config"]), (None, None))
        self.assertEqual(state.read_latest_bounded(paths.latest)[0], "ok")

    def strict(self, path):
        def refuse(token):
            raise AssertionError(f"{token} is not JSON")
        with open(path, encoding="utf-8") as handle:
            return json.load(handle, parse_constant=refuse)

    def test_a_number_json_cannot_hold_is_never_written_back(self):
        for bad in ("1e999", "-1e999", "NaN", "Infinity", "-Infinity"):
            with self.subTest(value=bad):
                path = self.config_text('{"kernel": false, "board_height": ' + bad + ', "later": ' + bad + "}")
                self.assertEqual(self.set("board_width=960")[0], 0)
                self.assertEqual(self.strict(path), {"kernel": False, "board_width": 960, "later": None})

    def test_a_number_json_cannot_hold_in_latest_json_is_not_written_back_either(self):
        self.machine.invoke("scan", now=NOW)
        path = state.Paths(self.machine.env).latest
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.machine.write(path, text.replace("{", '{"later": 1e999,', 1))
        self.set("board_width=960")
        document = self.strict(path)
        self.assertEqual((document["later"], document["config"]["board_width"]), (None, 960))

    def test_a_size_keeps_every_integer_python_can_read(self):
        for digits in (21, 4300):
            number = int("9" * digits)
            self.config_text('{"later": ' + str(number) + "}")
            self.set("board_width=960")
            self.assertEqual(self.stored(), {"later": number, "board_width": 960})

    def test_a_latest_json_the_board_refuses_is_left_alone(self):
        self.machine.invoke("scan", now=NOW)
        path = state.Paths(self.machine.env).latest
        target = path + ".real"
        os.rename(path, target)
        os.symlink(target, path)
        self.assertEqual(self.set("board_width=1200")[0], 0)
        self.assertTrue(os.path.islink(path))
        self.assertNotIn("board_width", self.machine.document()["config"])
        self.assertEqual(self.stored()["board_width"], 1200)

    def test_saving_the_same_size_again_does_not_rewrite_latest_json(self):
        self.machine.invoke("scan", now=NOW)
        self.set("board_width=1200")
        path = state.Paths(self.machine.env).latest
        before = os.stat(path).st_ino
        self.set("board_width=1200")
        self.assertEqual(os.stat(path).st_ino, before)


class DisplaySettingTests(CliTestCase):
    """The look the user picked for colorblind or low-vision use: saved in config.json, read from latest.json."""

    def set(self, *assignments):
        return self.machine.invoke("config", *(part for item in assignments for part in ("--set", item)))

    def stored(self):
        with open(state.Paths(self.machine.env).config, encoding="utf-8") as handle:
            return json.load(handle)

    def config_text(self, text):
        path = state.Paths(self.machine.env).config
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.machine.write(path, text)
        return path

    def test_a_palette_reaches_the_board_and_the_bar_without_a_scan(self):
        self.machine.invoke("scan", now=NOW)
        before = self.machine.document()
        code, out, _ = self.set("palette=colorblind")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["palette"], "colorblind")
        self.assertEqual(self.stored(), {"palette": "colorblind"})
        self.assertEqual(self.machine.document(), {**before, "config": {**before["config"], "palette": "colorblind"}})
        self.assertEqual(self.machine.last_run.calls, [])

    def test_every_choice_is_saved_in_any_case_and_default_removes_it_from_both_files(self):
        self.machine.invoke("scan", now=NOW)
        for key, choices in model.DISPLAY_CHOICES.items():
            for choice in choices[1:]:
                with self.subTest(key=key, value=choice):
                    self.assertEqual(self.set(f"{key}={choice.upper()}")[0], 0)
                    self.assertEqual(self.stored()[key], choice)
                    self.assertEqual(self.machine.document()["config"][key], choice)
                    for reset in ("default", "DEFAULT", choices[0]):
                        self.set(f"{key}={choice}")
                        self.assertEqual(self.set(f"{key}={reset}")[0], 0)
                        self.assertNotIn(key, self.stored())
                        self.assertNotIn(key, self.machine.document()["config"])

    def test_config_prints_every_display_setting_with_its_default(self):
        _, out, _ = self.machine.invoke("config")
        self.assertEqual({key: json.loads(out)[key] for key in model.DISPLAY_CHOICES},
                         {"palette": "theme", "text_size": "normal", "borders": "normal"})
        self.set("text_size=large", "borders=strong")
        _, out, _ = self.machine.invoke("config")
        self.assertEqual({key: json.loads(out)[key] for key in model.DISPLAY_CHOICES},
                         {"palette": "theme", "text_size": "large", "borders": "strong"})

    def test_a_bad_value_is_refused_with_the_choices_and_nothing_is_written(self):
        self.machine.invoke("scan", now=NOW)
        self.set("palette=contrast", "board_width=1200")
        before = self.stored(), self.machine.document()
        for key, value in (("palette", "rainbow"), ("palette", ""), ("palette", "colour-blind"), ("text_size", "huge"),
                           ("text_size", "1.25"), ("borders", "on"), ("palette", "x" * 5000), ("palette", "contrast\n")):
            with self.subTest(key=key, value=value[:12]):
                code, _, err = self.set("board_width=900", f"{key}={value}")
                self.assertEqual(code, cli.EXIT_UNKNOWN_FINDING)
                self.assertIn(f"{key} must be one of: " + ", ".join(model.DISPLAY_CHOICES[key]), err)
                self.assertEqual((self.stored(), self.machine.document()), before)

    def test_hostile_stored_values_are_dropped_and_read_as_the_default(self):
        hostile = {"palette": 42, "text_size": "x" * 100_000, "borders": {"strong": True}}
        self.config_text(json.dumps({**hostile, "agents": False, "later": [1]}))
        _, out, _ = self.machine.invoke("config")
        printed = json.loads(out)
        self.assertEqual({key: printed[key] for key in model.DISPLAY_CHOICES},
                         {"palette": "theme", "text_size": "normal", "borders": "normal"})
        self.machine.invoke("scan", now=NOW)
        self.assertFalse(set(model.DISPLAY_CHOICES) & set(self.machine.document()["config"]))
        # A view setting keeps the other keys as written and drops only the bad display values.
        self.set("palette=COLORBLIND")
        self.assertEqual(self.stored(), {"agents": False, "later": [1], "palette": "colorblind"})

    def test_a_later_scan_and_a_snooze_keep_the_display_settings(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan", now=NOW)
        self.set("palette=contrast", "text_size=large", "borders=strong")
        wanted = {"palette": "contrast", "text_size": "large", "borders": "strong"}
        self.machine.invoke("snooze", "firewall:ufw", "--days", "7", now=NOW + 1)
        self.assertEqual({k: self.machine.document()["config"].get(k) for k in wanted}, wanted)
        self.machine.invoke("scan", now=NOW + 2)
        self.assertEqual({k: self.machine.document()["config"].get(k) for k in wanted}, wanted)

    def test_a_display_setting_saved_while_a_scan_runs_does_not_wait_for_the_scan_lock(self):
        self.machine.invoke("scan", now=NOW)
        saved = []

        def during(_config, now, paths, deps, collect_facts=collect.collect_facts):
            facts = collect_facts(_config, now, paths, deps)
            worker = threading.Thread(target=cli._config_set, args=(paths, ["palette=colorblind"]), daemon=True)
            worker.start()
            worker.join(10)
            saved.append((worker.is_alive(), self.machine.document()["config"].get("palette")))
            return facts

        with unittest.mock.patch.object(collect, "collect_facts", during):
            self.machine.invoke("scan", now=NOW + 60)
        self.assertEqual(saved, [(False, "colorblind")])
        self.assertEqual(self.machine.document()["scannedAt"], NOW + 60)
        self.assertEqual(self.machine.document()["config"]["palette"], "colorblind")

    def test_a_display_setting_is_not_saved_over_a_config_that_cannot_be_read(self):
        for text in ("", '{"agents": false, ', "[]"):
            with self.subTest(text=text[:20]):
                path = self.config_text(text)
                code, _, err = self.set("palette=contrast")
                self.assertNotEqual(code, 0)
                self.assertIn("display setting was not saved", err)
                with open(path, encoding="utf-8") as handle:
                    self.assertEqual(handle.read(), text)


class StatusTests(CliTestCase):
    def test_status_before_any_scan_says_so(self):
        code, _, err = self.machine.invoke("status")
        self.assertEqual(code, cli.EXIT_NO_SCAN)
        self.assertIn("No scan yet", err)


class EvidenceScanTests(CliTestCase):
    """The board's inputs written to latest.json: CVE details, a mirror fix check, evidence, and posture."""

    def arch_openssl(self):
        self.machine.routes["arch-audit --json"] = (0, fixture("arch-audit.json"), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\nzlib 1.3-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\nopenssl /usr/bin/openssl\n", "")

    def test_each_cve_finding_carries_its_advisory_type_and_id_at_the_top_level(self):
        self.arch_openssl()
        self.machine.invoke("scan")
        openssl = self.finding("pkg:openssl")
        self.assertIn({"id": "CVE-2026-0001", "type": "Denial of Service", "advisory": "ASA-202601-1",
                       "fixed": "3.4.1-1", "status": "Vulnerable"}, openssl["cveDetails"])
        self.assertNotIn("cveDetails", openssl["params"])

    def test_a_fix_on_the_mirror_is_available_now_with_the_omarchy_update_command(self):
        self.arch_openssl()
        self.machine.routes["checkupdates --nocolor"] = (0, "openssl 3.4.0-1 -> 3.4.2-1\n", "")
        self.machine.invoke("scan")
        openssl = self.finding("pkg:openssl")
        self.assertEqual(openssl["fixCheck"], {"state": "available", "mirrorVersion": "3.4.2-1", "fixedVersion": "3.4.1-1", "reason": None})
        self.assertEqual(openssl["fix"], "omarchy update")

    def test_no_pending_update_means_the_fix_is_not_on_the_mirror_yet(self):
        self.arch_openssl()
        self.machine.routes["checkupdates --nocolor"] = (2, "", "")
        self.machine.invoke("scan")
        self.assertEqual(self.finding("pkg:openssl")["fixCheck"]["state"], "pending")

    def test_an_offline_mirror_is_reported_as_unverified(self):
        self.arch_openssl()
        self.machine.routes["checkupdates --nocolor"] = (1, "", "==> ERROR: Cannot fetch updates\n")
        self.machine.invoke("scan")
        check = self.finding("pkg:openssl")["fixCheck"]
        self.assertEqual((check["state"], check["reason"]), ("unverified", "failed"))
        self.assertIn("checkupdates: ==> ERROR: Cannot fetch updates", self.finding("pkg:openssl")["evidence"]["proof"])

    def test_without_pacman_contrib_the_mirror_is_unverified(self):
        self.arch_openssl()
        self.machine.routes["checkupdates --nocolor"] = MISSING
        self.machine.invoke("scan")
        self.assertEqual(self.finding("pkg:openssl")["fixCheck"]["reason"], "missing")

    def test_a_foreign_package_gets_no_update_command(self):
        self.arch_openssl()
        self.machine.routes["pacman -Qmq"] = (0, "openssl\nyay-bin\n", "")
        self.machine.invoke("scan")
        openssl = self.finding("pkg:openssl")
        self.assertEqual(openssl["fixCheck"]["state"], "not-in-repos")
        self.assertIsNone(openssl["fix"])

    def test_the_fix_check_never_uses_sudo_or_the_stale_sync_database(self):
        self.arch_openssl()
        self.machine.invoke("scan")
        commands = [" ".join(argv) for argv in self.machine.last_run.calls]
        self.assertIn("checkupdates --nocolor", commands)
        self.assertFalse([c for c in commands if c.startswith("sudo") or c.startswith("pacman -S")], commands)

    def test_the_mapped_library_and_its_program_folder_are_cited_for_a_loaded_package(self):
        self.arch_openssl()
        libssl = os.path.join(self.tmp.name, "libssl.so.3")
        self.machine.write(libssl, "")
        self.machine.routes["pacman -Ql"] = (0, f"openssl {libssl}\n", "")
        pid_dir = os.path.join(self.machine.proc, "4242")
        os.makedirs(pid_dir)
        self.machine.write(os.path.join(pid_dir, "maps"), f"7f00-7f10 r-xp 0 08:01 1 {libssl}\n")
        self.machine.invoke("scan")
        openssl = self.finding("pkg:openssl")
        self.assertTrue(openssl["loaded"])
        self.assertEqual(openssl["evidence"]["paths"][0], libssl)
        self.assertIn(f"mapped: {libssl}", openssl["evidence"]["proof"].split("\n"))
        self.assertIn("pacman -Q: openssl 3.4.0-1", openssl["evidence"]["proof"].split("\n"))
        self.assertEqual(openssl["evidence"]["openKind"], "folder")
        self.assertEqual(openssl["evidence"]["openPath"], self.tmp.name)

    def test_only_plain_text_files_are_text_after_resolving_symlinks(self):
        root = self.tmp.name

        def make(name, mode=0o644):
            path = os.path.join(root, name)
            self.machine.write(path, "x")
            os.chmod(path, mode)
            return path

        conf, script, launcher, library = make("a.conf"), make("run.conf", 0o755), make("app.desktop"), make("libx.so.1")
        link = os.path.join(root, "link.conf")
        os.symlink(script, link)
        good_link = os.path.join(root, "good.conf")
        os.symlink(conf, good_link)
        found, real = collect.kinds([conf, script, launcher, library, link, good_link, root, "/proc/version"])
        self.assertEqual(found[conf], "text")
        self.assertEqual(found[good_link], "text")
        for path in (script, launcher, library, link):
            self.assertEqual(found[path], "file", path)
        self.assertEqual(found[root], "dir")
        self.assertEqual(real[link], script)
        self.assertNotEqual(found.get("/proc/version"), "text")

    def test_processes_whose_maps_cannot_be_read_are_counted_as_hidden(self):
        readable = os.path.join(self.machine.proc, "10")
        hidden = os.path.join(self.machine.proc, "11")
        os.makedirs(readable)
        os.makedirs(os.path.join(hidden, "maps"))
        self.machine.write(os.path.join(readable, "maps"), "")
        _, count = collect.mapped_paths(self.machine.proc)
        self.assertEqual(count, 1)

    def test_the_firewall_proof_quotes_the_config_file_exactly(self):
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan")
        ufw = self.finding("firewall:ufw")
        self.assertEqual(ufw["evidence"]["proof"].split("\n")[0], "ENABLED=no")
        self.assertEqual(ufw["evidence"]["openPath"], self.machine.ufw_conf)
        self.assertEqual(ufw["evidence"]["openKind"], "file")

    def test_a_pending_kernel_cites_both_versions_and_its_modules_folder(self):
        for version in ("6.9.2-arch1-1", "6.9.3-arch1-1"):
            directory = os.path.join(self.machine.modules, version)
            os.makedirs(directory)
            self.machine.write(os.path.join(directory, "pkgbase"), "linux\n")
        self.machine.invoke("scan")
        reboot = self.finding("kernel:reboot")
        self.assertEqual(reboot["evidence"]["openPath"], os.path.join(self.machine.modules, "6.9.3-arch1-1"))
        self.assertEqual(reboot["evidence"]["openKind"], "folder")
        self.assertEqual(reboot["evidence"]["proof"].split("\n"), ["running kernel: 6.9.2-arch1-1", "newest installed: 6.9.3-arch1-1"])

    def test_the_document_has_a_posture_for_the_strip_and_every_finding_has_evidence(self):
        self.arch_openssl()
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan")
        doc = self.machine.document()
        self.assertEqual(doc["schema"], 1)
        self.assertEqual(doc["posture"]["firewall"], {"state": "inactive", "policy": "DROP"})
        self.assertEqual(doc["posture"]["kernel"]["newest"], None)
        for finding in doc["findings"]:
            self.assertEqual(set(finding["evidence"]), {"paths", "openPath", "openKind", "proof"}, finding["id"])

    def test_a_new_evidence_field_does_not_wake_a_snooze(self):
        self.arch_openssl()
        self.machine.write(self.machine.ufw_conf, FIREWALL_DOWN)
        self.machine.invoke("scan", now=NOW)
        before = self.finding("pkg:openssl")["fingerprint"]
        self.machine.routes["checkupdates --nocolor"] = (0, "openssl 3.4.0-1 -> 3.4.2-1\n", "")
        self.machine.invoke("scan", now=NOW + 60)
        self.assertEqual(self.finding("pkg:openssl")["fingerprint"], before)


class OpenCheckTests(CliTestCase):
    """open-check re-judges a path on disk at click time, whatever latest.json claims."""

    def make(self, name, mode=0o644):
        path = os.path.join(self.tmp.name, name)
        self.machine.write(path, "x")
        os.chmod(path, mode)
        return path

    def link(self, name, target):
        path = os.path.join(self.tmp.name, name)
        os.symlink(target, path)
        return path

    def check(self, path):
        code, out, _ = self.machine.invoke("open-check", "--", path)
        return code, (json.loads(out) if out else None)

    def test_a_folder_and_a_plain_text_file_come_back_resolved(self):
        conf = self.make("ufw.conf")
        self.assertEqual(self.check(conf), (0, {"openPath": conf, "openKind": "file"}))
        self.assertEqual(self.check(self.tmp.name), (0, {"openPath": self.tmp.name, "openKind": "folder"}))
        folder_link = self.link("dir-link", self.tmp.name)
        self.assertEqual(self.check(folder_link)[1]["openPath"], self.tmp.name)

    def test_a_program_is_refused_even_when_the_document_calls_it_a_folder(self):
        for program in ("/usr/bin/bash", "/bin/sh"):
            if os.path.exists(program):
                self.assertEqual(self.check(program), (cli.EXIT_REFUSED, None), program)

    def test_symlinks_to_launchers_and_libraries_are_refused(self):
        launcher = self.make("app.desktop")
        library = self.make("libx.so.1")
        for name, target in (("notes.conf", launcher), ("settings.json", library)):
            self.assertEqual(self.check(self.link(name, target)), (cli.EXIT_REFUSED, None), name)

    def test_an_executable_config_file_is_refused(self):
        self.assertEqual(self.check(self.make("hook.conf", 0o755)), (cli.EXIT_REFUSED, None))

    def test_an_executable_file_under_etc_is_refused(self):
        found = None
        for folder, _, names in os.walk("/etc"):
            for name in names:
                path = os.path.join(folder, name)
                if os.path.isfile(path) and not os.path.islink(path) and os.access(path, os.X_OK):
                    found = path
                    break
            if found:
                break
        if found is None:
            self.skipTest("no executable file under /etc on this machine")
        self.assertEqual(self.check(found), (cli.EXIT_REFUSED, None), found)

    def test_kernel_trees_are_refused_however_the_path_is_written(self):
        for path in ("/proc/version", "//proc/version", "/./proc/version", "//sys", "//dev", "/proc"):
            self.assertEqual(self.check(path), (cli.EXIT_REFUSED, None), path)

    def test_open_check_writes_no_state(self):
        self.check(self.make("a.conf"))
        self.assertFalse(os.path.exists(self.machine.path("latest.json")))


if __name__ == "__main__":
    unittest.main()
