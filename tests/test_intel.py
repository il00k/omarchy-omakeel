"""Opt-in intelligence checks (OSV, CIRCL, KEV notifications, firmware, stale apps) and the prerequisite chooser.

Everything is offline. Commands, HTTP requests and notifications are fakes,
and every file OmaKeel writes goes to a temporary XDG directory. A switch that
is off must cause zero requests and zero commands.
"""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import time
import unittest

import support  # noqa: F401  (sets the import path)
from omakeel import circl, cli, collect, firmware, kev, model, osv, parse, stale, web
from support import FakeRun, QuietFeeds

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
            if callable(outcome):
                outcome = outcome(url, body)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        def which(name):
            return self.tools.get(name)

        deps = collect.Deps(run=run, fetch=fetch, sources=sources, running="6.9.2-arch1-1",
                            which=which, request=request, machine=QuietFeeds())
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
            "tool": "checkupdates", "feature": "host_cves", "label": "verified fixes", "present": False,
            "needed": True, "package": "pacman-contrib", "command": "sudo pacman -Syu --needed pacman-contrib",
        })

    def test_the_firmware_and_notification_tools_appear_only_when_their_switch_is_on(self):
        self.set_switches("firmware")
        self.machine.invoke("scan")
        self.assertEqual(self.rows()["fwupdmgr"]["package"], "fwupd")
        self.assertNotIn("notify-send", self.rows())
        self.set_switches("kev_notify")
        self.machine.invoke("scan")
        self.assertEqual(
            {row["tool"]: row["package"] for row in self.machine.document()["prereqs"] if row["feature"] == "kev_notify"},
            {"notify-send": "libnotify", "omarchy-notification-send": "omarchy"},
        )

    def test_either_notification_tool_covers_the_other(self):
        self.set_switches("kev_notify")
        self.machine.invoke("scan")
        self.assertTrue(self.rows()["notify-send"]["needed"])
        self.assertTrue(self.rows()["omarchy-notification-send"]["needed"])
        for tool, other in (("omarchy-notification-send", "notify-send"), ("notify-send", "omarchy-notification-send")):
            self.machine.tools = {tool: f"/usr/bin/{tool}"}
            self.machine.invoke("scan")
            self.assertTrue(self.rows()[tool]["present"])
            self.assertFalse(self.rows()[other]["present"])
            self.assertFalse(self.rows()[other]["needed"], f"{tool} covers {other}")

    def test_a_tool_with_no_alternative_is_needed_whenever_it_is_missing(self):
        self.machine.tools = {"ss": "/usr/bin/ss"}
        self.machine.invoke("scan")
        self.assertTrue(self.rows()["docker"]["needed"])
        self.assertFalse(self.rows()["ss"]["needed"])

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


def osv_batch(answers):
    """A querybatch answer: answers maps a package name to the advisory ids OSV returns for it."""
    def respond(url, body):
        results = [{"vulns": [{"id": vid} for vid in answers.get(q["package"]["name"], [])]} for q in body["queries"]]
        return json.dumps({"results": results})
    return respond


def osv_detail(fixed_by_id):
    """An advisory answer with one affected package and an optional fixed event."""
    def respond(url, body):
        vid = url.rsplit("/", 1)[1]
        version = fixed_by_id.get(vid)
        events = [{"introduced": "0"}] + ([{"fixed": version}] if version else [])
        affected = [{"package": {"ecosystem": "npm", "name": "@anthropic-ai/claude-code"}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]
        return json.dumps({"id": vid, "affected": affected})
    return respond


class OsvParseTests(unittest.TestCase):
    def test_a_batch_keeps_malicious_and_advisory_ids_per_query_in_order(self):
        text = json.dumps({"results": [{"vulns": [{"id": "MAL-2026-7"}, {"id": "GHSA-abcd-efgh-ijkl"}]}, {}]})
        self.assertEqual(osv.parse_batch(text, 2), ([["GHSA-abcd-efgh-ijkl", "MAL-2026-7"], []], False))

    def test_an_empty_results_list_with_no_queries_is_accepted(self):
        self.assertEqual(osv.parse_batch('{"results": []}', 0), ([], False))

    def test_a_next_page_token_is_reported_as_an_incomplete_answer(self):
        text = json.dumps({"results": [{"vulns": [], "next_page_token": "x"}]})
        self.assertEqual(osv.parse_batch(text, 1), ([[]], True))

    def test_malformed_batch_answers_are_refused(self):
        bad = [
            "not json", "[]", '{"results": {}}', '{"results": [{"vulns": null}]}',
            '{"results": [{"vulns": "x"}]}', '{"results": [5]}',
            '{"results": [{"vulns": [{"id": "../../etc"}]}]}',
            '{"results": [{"vulns": [{"id": 7}]}]}',
        ]
        for text in bad:
            with self.assertRaises((parse.ParseError, ValueError), msg=text):
                osv.parse_batch(text, 1)

    def test_a_batch_whose_result_count_does_not_match_the_queries_is_refused(self):
        with self.assertRaises(parse.ParseError):
            osv.parse_batch('{"results": [{}, {}]}', 1)

    def test_an_oversized_batch_answer_is_refused_before_it_is_parsed(self):
        with self.assertRaises(parse.ParseError):
            osv.parse_batch(" " * (osv.MAX_RESPONSE + 1), 0)

    def test_the_fixed_version_of_an_advisory_is_read_for_its_package(self):
        text = json.dumps({"affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]}]})
        self.assertEqual(osv.parse_vuln(text), {"npm:left-pad": "1.2.0"})

    def test_a_withdrawn_advisory_and_a_bad_shape_give_no_fix(self):
        self.assertEqual(osv.parse_vuln('{"withdrawn": "2026-01-01", "affected": []}'), {})
        with self.assertRaises(parse.ParseError):
            osv.parse_vuln("[]")
        with self.assertRaises(parse.ParseError):
            osv.parse_vuln("x" * (osv.MAX_RESPONSE + 1))

    def test_only_valid_package_names_and_versions_become_targets(self):
        targets, dropped = osv.mcp_targets({"packages": [
            {"ecosystem": "npm", "name": "@scope/tool", "version": "1.0.0", "path": "/opt/x/package.json"},
            {"ecosystem": "npm", "name": "../evil", "version": "1.0.0"},
            {"ecosystem": "Go", "name": "x", "version": "1"},
            {"ecosystem": "PyPI", "name": "mcp-thing", "version": "2.0\n"},
            "not a dict",
        ]})
        self.assertEqual([t["name"] for t in targets], ["@scope/tool"])
        self.assertEqual(dropped, 4)

    def test_a_missing_agents_fact_means_no_mcp_packages(self):
        self.assertEqual(osv.mcp_targets(None), ([], 0))
        self.assertEqual(osv.mcp_targets({}), ([], 0))


class OsvLookupTests(HarnessCase):
    def install_cli(self, binary, package, version, decoy=False):
        """A fake npm install: <bin>/<binary> links to dist/cli.js, with the package.json at the package root.

        decoy adds a bundled package.json under dist/ with another name, which the walk must skip.
        """
        base = os.path.join(self.tmp.name, "npm", "lib", "node_modules", *package.split("/"))
        dist = os.path.join(base, "dist")
        self.machine.write(os.path.join(base, "package.json"), json.dumps({"name": package, "version": version}))
        self.machine.write(os.path.join(dist, "cli.js"), "// not executed\n")
        if decoy:
            self.machine.write(os.path.join(dist, "package.json"), json.dumps({"name": "bundled-helper", "version": "9.9.9"}))
        link_dir = os.path.join(self.tmp.name, "npm", "bin")
        os.makedirs(link_dir, exist_ok=True)
        link = os.path.join(link_dir, binary)
        os.symlink(os.path.join(dist, "cli.js"), link)
        self.machine.tools[binary] = link
        return base

    def stored_snoozes(self):
        with open(self.machine.path("snoozes.json"), encoding="utf-8") as handle:
            return set(json.load(handle)["snoozes"])

    def test_the_installed_version_is_read_from_the_nearest_matching_package_json(self):
        base = self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5", decoy=True)
        real = os.path.realpath(os.path.join(base, "dist", "cli.js"))
        self.assertEqual(osv.installed_version(real, "@anthropic-ai/claude-code"), ("1.0.5", base))
        self.assertIsNone(osv.installed_version(real, "@openai/codex"))

    def test_a_cli_on_path_is_queried_by_name_and_version_only(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.machine.http[osv.BATCH_URL] = osv_batch({})
        self.set_switches("osv")
        self.machine.invoke("scan")
        url, body = self.machine.requests[0]
        self.assertEqual(url, osv.BATCH_URL)
        self.assertEqual(body, {"queries": [{"package": {"name": "@anthropic-ai/claude-code", "ecosystem": "npm"}, "version": "1.0.5"}]})
        self.assertNotIn(self.machine.home, json.dumps(body))

    def test_a_malicious_package_is_urgent_with_a_stable_id(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.machine.http[osv.BATCH_URL] = osv_batch({"@anthropic-ai/claude-code": ["MAL-2026-0001"]})
        self.set_switches("osv")
        self.machine.invoke("scan")
        finding = self.finding("intel:osv:npm:@anthropic-ai/claude-code:MAL-2026-0001")
        self.assertEqual((finding["kind"], finding["level"], finding["installed"]), ("osv-malicious", "urgent", "1.0.5"))
        self.assertEqual(finding["params"], {"ecosystem": "npm", "package": "@anthropic-ai/claude-code", "version": "1.0.5", "id": "MAL-2026-0001"})
        self.assertEqual(finding["evidence"]["openKind"], "file")
        self.assertTrue(finding["evidence"]["openPath"].endswith("package.json"))

    def test_an_advisory_with_a_fixed_version_is_a_warning_and_one_without_is_quiet(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.machine.http[osv.BATCH_URL] = osv_batch({"@anthropic-ai/claude-code": ["GHSA-fixed-0000-0001", "PYSEC-2026-1"]})
        self.machine.http[osv.VULN_URL + "GHSA-fixed-0000-0001"] = osv_detail({"GHSA-fixed-0000-0001": "1.0.6"})
        self.machine.http[osv.VULN_URL + "PYSEC-2026-1"] = osv_detail({})
        self.set_switches("osv")
        self.machine.invoke("scan")
        fixed = self.finding("intel:osv:npm:@anthropic-ai/claude-code:GHSA-fixed-0000-0001")
        self.assertEqual((fixed["kind"], fixed["level"], fixed["fixed"]), ("osv-advisory", "warning", "1.0.6"))
        unfixed = self.finding("intel:osv:npm:@anthropic-ai/claude-code:PYSEC-2026-1")
        self.assertEqual((unfixed["level"], unfixed["fixed"]), ("quiet", ""))

    def test_an_advisory_whose_detail_cannot_be_read_is_a_warning_with_an_unknown_fix(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.machine.http[osv.BATCH_URL] = osv_batch({"@anthropic-ai/claude-code": ["GHSA-bad-0000-0001"]})
        self.machine.http[osv.VULN_URL + "GHSA-bad-0000-0001"] = "not json"
        self.set_switches("osv")
        self.machine.invoke("scan")
        unknown = self.finding("intel:osv:npm:@anthropic-ai/claude-code:GHSA-bad-0000-0001")
        self.assertEqual((unknown["level"], unknown["fixed"]), ("warning", None))
        self.assertIn("could not read the fixed version", unknown["evidence"]["proof"])

    def test_a_failed_detail_fetch_reports_the_lookup_incomplete(self):
        def request(url, body):
            if url == osv.BATCH_URL:
                return osv_batch({"pkg": ["GHSA-a", "GHSA-b"]})(url, body)
            raise OSError("timed out")
        target = [{"ecosystem": "npm", "name": "pkg", "version": "1.0.0", "source": "mcp", "path": "/x"}]
        result = osv.check(target, os.path.join(self.tmp.name, "osv.json"), NOW, request)
        self.assertEqual(result["state"], "ok")
        self.assertFalse(result["complete"])
        self.assertEqual([h["fixed"] for h in result["hits"]], [None, None])

    def test_more_advisories_than_the_detail_cap_leave_the_rest_unknown_and_the_lookup_incomplete(self):
        ids = [f"GHSA-{n:04d}" for n in range(osv.MAX_DETAILS + 2)]
        def request(url, body):
            if url == osv.BATCH_URL:
                return osv_batch({"@anthropic-ai/claude-code": ids})(url, body)
            return osv_detail({})(url, body)
        target = [{"ecosystem": "npm", "name": "@anthropic-ai/claude-code", "version": "1.0.0", "source": "mcp", "path": "/x"}]
        result = osv.check(target, os.path.join(self.tmp.name, "osv.json"), NOW, request)
        fixed = [h["fixed"] for h in result["hits"]]
        self.assertEqual(fixed.count(""), osv.MAX_DETAILS, "checked advisories say no fix is listed")
        self.assertEqual(fixed.count(None), 2, "advisories past the cap stay unknown")
        self.assertFalse(result["complete"])

    def test_every_detail_read_keeps_the_lookup_complete(self):
        target = [{"ecosystem": "npm", "name": "@anthropic-ai/claude-code", "version": "1.0.0", "source": "mcp", "path": "/x"}]
        def request(url, body):
            if url == osv.BATCH_URL:
                return osv_batch({"@anthropic-ai/claude-code": ["GHSA-ok"]})(url, body)
            return osv_detail({"GHSA-ok": "1.0.1"})(url, body)
        result = osv.check(target, os.path.join(self.tmp.name, "osv.json"), NOW, request)
        self.assertTrue(result["complete"])
        self.assertEqual(result["hits"][0]["fixed"], "1.0.1")

    def test_an_advisory_gets_its_detail_fetched_once_and_then_read_from_cache(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.machine.http[osv.BATCH_URL] = osv_batch({"@anthropic-ai/claude-code": ["GHSA-once-0000-0001"]})
        self.machine.http[osv.VULN_URL + "GHSA-once-0000-0001"] = osv_detail({"GHSA-once-0000-0001": "1.0.6"})
        self.set_switches("osv")
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("scan", now=NOW + DAY // 2)
        urls = [url for url, _ in self.machine.requests]
        self.assertEqual(urls.count(osv.BATCH_URL), 1)
        self.assertEqual(urls.count(osv.VULN_URL + "GHSA-once-0000-0001"), 1)
        self.machine.invoke("scan", now=NOW + DAY + 1)
        self.assertEqual(sum(1 for url, _ in self.machine.requests if url == osv.BATCH_URL), 2)

    def test_an_unreachable_osv_is_one_quiet_notice_and_the_rest_of_the_scan_runs(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.machine.write(self.machine.ufw_conf, "ENABLED=no\n")
        self.set_switches("osv")
        code, _, _ = self.machine.invoke("scan")
        self.assertEqual(code, 0)
        notice = self.finding("tool:osv")
        self.assertEqual((notice["kind"], notice["level"]), ("tool-osv-unavailable", "quiet"))
        self.assertFalse([i for i in self.ids() if i.startswith("intel:osv:")])
        self.assertIn("firewall:ufw", self.ids())

    def test_a_malformed_or_oversized_answer_is_the_same_quiet_notice(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.set_switches("osv")
        for answer in ('{"results": 3}', " " * (osv.MAX_RESPONSE + 1)):
            self.machine.http[osv.BATCH_URL] = answer
            self.machine.invoke("scan", now=NOW + len(answer))
            self.assertEqual(self.finding("tool:osv")["kind"], "tool-osv-unavailable")

    def test_a_network_error_is_not_cached_so_the_next_scan_retries(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        self.set_switches("osv")
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("scan", now=NOW + 60)
        self.assertEqual(sum(1 for url, _ in self.machine.requests if url == osv.BATCH_URL), 2)

    def test_no_targets_means_no_request_at_all(self):
        self.set_switches("osv")
        self.machine.invoke("scan")
        self.assertEqual(self.machine.requests, [])
        self.assertEqual(self.ids(prefix="intel:osv:"), set())

    def test_more_targets_than_the_cap_are_cut_and_the_check_is_not_settled(self):
        agents = {"packages": [{"ecosystem": "PyPI", "name": f"mcp-{n}", "version": "1.0"} for n in range(osv.MAX_QUERIES + 3)]}
        result = osv.gather(agents, lambda name: None, os.path.join(self.tmp.name, "osv.json"), NOW, osv_batch({}))
        self.assertEqual(result["state"], "ok")
        self.assertFalse(result["complete"])
        self.assertEqual(result["targets"], osv.MAX_QUERIES + 3)

    def test_a_check_that_ran_fully_drops_a_stale_osv_snooze_and_a_failed_one_keeps_it(self):
        self.install_cli("claude", "@anthropic-ai/claude-code", "1.0.5")
        finding_id = "intel:osv:npm:@anthropic-ai/claude-code:MAL-2026-0002"
        self.set_switches("osv")
        self.machine.http[osv.BATCH_URL] = osv_batch({"@anthropic-ai/claude-code": ["MAL-2026-0002"]})
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("snooze", finding_id, "--days", "7", now=NOW + 1)

        # A complete answer with no advisory: the snooze has nothing left to hide, so it is dropped.
        self.machine.http[osv.BATCH_URL] = osv_batch({})
        self.machine.invoke("scan", now=NOW + DAY + 10)
        self.assertNotIn(finding_id, self.stored_snoozes())

        # Malicious again, snoozed again; then OSV fails, and the snooze must survive the failed check.
        self.machine.http[osv.BATCH_URL] = osv_batch({"@anthropic-ai/claude-code": ["MAL-2026-0002"]})
        self.machine.invoke("scan", now=NOW + 2 * DAY + 10)
        self.machine.invoke("snooze", finding_id, "--days", "7", now=NOW + 2 * DAY + 11)
        self.machine.http[osv.BATCH_URL] = '{"results": 3}'
        self.machine.invoke("scan", now=NOW + 3 * DAY + 20)
        self.assertIn(finding_id, self.stored_snoozes())
        self.assertEqual(self.finding("tool:osv")["kind"], "tool-osv-unavailable")


CIRCL_RECORD = json.dumps({
    "cveMetadata": {"cveId": "CVE-2026-0001", "datePublished": "2026-01-02T03:04:05Z"},
    "containers": {"cna": {
        "descriptions": [
            {"lang": "fr", "value": "Texte francais"},
            {"lang": "en", "value": "<p>Heap   overflow</p> in\nparser. " + "x" * 400},
        ],
        "metrics": [{"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH"}}],
    }},
})


def arch_advisory(cves, package="openssl", fixed="3.4.1-1"):
    """An arch-audit advisory with the given CVE ids, as the scanner reads it."""
    return json.dumps([{
        "name": "ASA-TEST", "packages": [package], "status": "Vulnerable", "type": "x",
        "severity": "High", "fixed": fixed, "issues": list(cves),
    }])


class CirclParseTests(unittest.TestCase):
    def test_only_exact_cve_ids_are_candidates_and_kev_listed_ones_come_first(self):
        advisories = [{"issues": ["CVE-2026-0009", "CVE-2026-0001", "CVE-2026-1/../x", "cve-2026-0002",
                                  "CVE-2026-0003\n", "CVE-2026-٠٠٠٠", "ASA-TEST"]}]
        self.assertEqual(circl.candidates(advisories, ["CVE-2026-0009"]), ["CVE-2026-0009", "CVE-2026-0001"])

    def test_at_most_ten_cves_are_asked_for_per_scan(self):
        advisories = [{"issues": [f"CVE-2026-{n:04d}" for n in range(1, 15)]}]
        self.assertEqual(len(circl.candidates(advisories, [])), circl.MAX_CVES)

    def test_a_record_gives_cvss_a_plain_english_summary_and_the_date(self):
        record = circl.parse_cve(CIRCL_RECORD)
        self.assertEqual(record["cvss"], 8.8)
        self.assertEqual(record["published"], "2026-01-02T03:04:05Z")
        self.assertTrue(record["summary"].startswith("Heap overflow in parser. xxx"))
        self.assertEqual(len(record["summary"]), circl.SUMMARY_CHARS)
        self.assertNotIn("<", record["summary"])

    def test_a_summary_full_of_unclosed_angle_brackets_is_read_in_linear_time(self):
        # From each "<" with no ">" after it the tag pattern read to the end,
        # so a long run of them cost quadratic time.
        record = json.dumps({"summary": "<b>Heap</b> overflow " + "<" * 300_000})
        started = time.perf_counter()
        summary = circl.parse_cve(record)["summary"]
        self.assertLess(time.perf_counter() - started, 1.0)
        self.assertTrue(summary.startswith("Heap overflow <<<"))

    def test_a_record_without_scores_keeps_null_and_an_out_of_range_score_is_refused(self):
        self.assertIsNone(circl.parse_cve('{"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 11}}]}}}')["cvss"])
        legacy = '{"impact": {"baseMetricV2": {"cvssV2": {"baseScore": 5.0}}}}'
        self.assertEqual(circl.parse_cve(legacy)["cvss"], 5.0)
        self.assertIsNone(circl.parse_cve('{"containers": {}}')["published"])

    def test_a_non_object_or_oversized_record_is_refused(self):
        with self.assertRaises(parse.ParseError):
            circl.parse_cve("[]")
        with self.assertRaises(parse.ParseError):
            circl.parse_cve("x" * (circl.MAX_RESPONSE + 1))


class CirclLookupTests(HarnessCase):
    def scan_with(self, cves, now=NOW):
        self.machine.routes["arch-audit --json"] = (0, arch_advisory(cves), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\n", "")
        self.machine.routes["pacman -Ql"] = (0, "openssl /usr/lib/libssl.so.3\n", "")
        self.machine.invoke("scan", now=now)

    def circl_requests(self):
        return [url for url, _ in self.machine.requests if url.startswith(circl.URL)]

    def test_switched_off_circl_makes_no_request(self):
        self.scan_with(["CVE-2026-0001"])
        self.assertEqual(self.circl_requests(), [])

    def test_a_cve_finding_is_enriched_and_no_other_field_changes(self):
        self.scan_with(["CVE-2026-0001"])
        before = self.finding("pkg:openssl")
        self.machine.http[circl.URL + "CVE-2026-0001"] = CIRCL_RECORD
        self.set_switches("circl")
        self.scan_with(["CVE-2026-0001"], now=NOW + 1)
        after = self.finding("pkg:openssl")
        self.assertEqual(after["cveDetails"][0]["circl"]["cvss"], 8.8)
        stripped = [{k: v for k, v in d.items() if k != "circl"} for d in after["cveDetails"]]
        self.assertEqual(stripped, before["cveDetails"])
        for key in ("fingerprint", "level", "fix", "fixed", "installed", "fixCheck", "evidence", "params"):
            self.assertEqual(after[key], before[key], key)

    def test_a_bad_cve_id_is_never_requested(self):
        self.set_switches("circl")
        self.scan_with(["CVE-2026-1/../secret", "cve-2026-0001", "CVE-2026-0002"])
        self.assertEqual(self.circl_requests(), [circl.URL + "CVE-2026-0002"])

    def test_a_missing_record_is_not_an_error_and_a_failure_is_one_quiet_notice(self):
        self.set_switches("circl")
        self.machine.http[circl.URL + "CVE-2026-0001"] = web.NotFound("missing")
        self.machine.http[circl.URL + "CVE-2026-0002"] = OSError("offline")
        self.scan_with(["CVE-2026-0001", "CVE-2026-0002"])
        self.assertEqual(self.finding("tool:circl")["kind"], "tool-circl-unavailable")
        self.assertEqual(self.finding("tool:circl")["level"], "quiet")
        self.assertEqual(len(self.circl_requests()), 2)

    def test_answers_are_cached_for_a_day(self):
        self.set_switches("circl")
        self.machine.http[circl.URL + "CVE-2026-0001"] = CIRCL_RECORD
        self.scan_with(["CVE-2026-0001"], now=NOW)
        self.scan_with(["CVE-2026-0001"], now=NOW + DAY // 2)
        self.assertEqual(len(self.circl_requests()), 1)
        self.scan_with(["CVE-2026-0001"], now=NOW + DAY + 1)
        self.assertEqual(len(self.circl_requests()), 2)

    def test_no_more_than_ten_requests_go_out_in_one_scan(self):
        self.set_switches("circl")
        cves = [f"CVE-2026-{n:04d}" for n in range(1, 15)]
        for cve in cves:
            self.machine.http[circl.URL + cve] = CIRCL_RECORD
        self.scan_with(cves)
        self.assertEqual(len(self.circl_requests()), circl.MAX_CVES)


class KevNotifyTests(HarnessCase):
    def setUp(self):
        super().setUp()
        self.machine.routes["arch-audit --json"] = (0, arch_advisory(["CVE-2026-0001", "CVE-2026-0002"]), "")
        self.machine.routes["pacman -Q"] = (0, "openssl 3.4.0-1\n", "")
        self.machine.tools = {"notify-send": "/usr/bin/notify-send"}
        self.set_kev(["CVE-2026-0001"])
        self.set_switches("kev_notify")

    def set_kev(self, cves, fetched=NOW):
        self.machine.write(os.path.join(self.machine.env["XDG_CACHE_HOME"], "omakeel", "kev.json"),
                           json.dumps({"fetched_at": fetched, "cves": sorted(cves)}))

    def sent(self):
        return [argv for argv in self.machine.runs.calls if argv[0] in ("notify-send", "omarchy-notification-send")]

    def notified(self):
        with open(self.machine.path("notified.json"), encoding="utf-8") as handle:
            return json.load(handle)["notified"]

    def test_the_first_scan_notifies_once_and_the_second_does_not(self):
        self.machine.invoke("scan", now=NOW)
        self.assertEqual(len(self.sent()), 1)
        body = self.sent()[0][-1]
        self.assertIn("openssl", body)
        self.assertIn("CVE-2026-0001", body)
        self.assertEqual(self.notified(), {"CVE-2026-0001": NOW})
        self.machine.invoke("scan", now=NOW + 60)
        self.assertEqual(self.sent(), [])

    def test_a_new_cve_on_the_exploited_list_notifies_once_more_and_only_for_itself(self):
        self.machine.invoke("scan", now=NOW)
        self.set_kev(["CVE-2026-0001", "CVE-2026-0002"], fetched=NOW + 120)
        self.machine.invoke("scan", now=NOW + 120)
        self.assertEqual(len(self.sent()), 1)
        body = self.sent()[0][-1]
        self.assertIn("CVE-2026-0002", body)
        self.assertNotIn("CVE-2026-0001", body)
        self.assertEqual(set(self.notified()), {"CVE-2026-0001", "CVE-2026-0002"})

    def test_the_notification_is_argv_only_and_carries_no_local_path(self):
        self.machine.invoke("scan", now=NOW)
        argv = self.sent()[0]
        self.assertIsInstance(argv, list)
        self.assertEqual(argv[0], "notify-send")
        self.assertNotIn(self.machine.home, " ".join(argv))
        self.assertNotIn(argv[0], ("sh", "bash", "/bin/sh"))

    def test_the_omarchy_sender_is_preferred_when_it_is_installed(self):
        self.machine.tools["omarchy-notification-send"] = "/usr/share/omarchy/bin/omarchy-notification-send"
        self.machine.invoke("scan", now=NOW)
        self.assertEqual(self.sent()[0][0], "omarchy-notification-send")

    def test_with_no_notification_tool_there_is_a_quiet_notice_and_nothing_is_marked(self):
        self.machine.tools = {}
        self.machine.invoke("scan", now=NOW)
        notice = self.finding("tool:notify")
        self.assertEqual((notice["kind"], notice["level"]), ("tool-notify-missing", "quiet"))
        self.assertEqual(self.sent(), [])
        self.assertFalse(os.path.exists(self.machine.path("notified.json")))
        self.machine.tools = {"notify-send": "/usr/bin/notify-send"}
        self.machine.invoke("scan", now=NOW + 60)
        self.assertEqual(len(self.sent()), 1)

    def test_a_failed_send_is_not_marked_so_the_next_scan_retries(self):
        self.machine.routes["notify-send"] = (1, "", "no bus")
        self.machine.invoke("scan", now=NOW)
        self.assertFalse(os.path.exists(self.machine.path("notified.json")))
        del self.machine.routes["notify-send"]
        self.machine.invoke("scan", now=NOW + 60)
        self.assertEqual(len(self.sent()), 1)

    def test_a_snoozed_package_is_not_notified(self):
        self.machine.invoke("config", "--set", "kev_notify=off")
        self.machine.invoke("scan", now=NOW)
        self.machine.invoke("snooze", "pkg:openssl", "--days", "30", now=NOW + 1)
        self.set_switches("kev_notify")
        self.machine.invoke("scan", now=NOW + 2)
        self.assertTrue(self.finding("pkg:openssl")["snoozed"])
        self.assertEqual(self.sent(), [])

    def test_with_the_switch_off_nothing_is_sent(self):
        self.machine.invoke("config", "--set", "kev_notify=off")
        self.machine.invoke("scan", now=NOW)
        self.assertEqual(self.sent(), [])
        self.assertFalse(os.path.exists(self.machine.path("notified.json")))


FWUPD_JSON = json.dumps({"Devices": [
    {"Name": "ThinkPad X1 Embedded", "DeviceId": "abc123", "Serial": "SN-998877", "Version": "0.1.14",
     "Releases": [{"Version": "0.1.18", "Summary": "fix"}]},
    {"Name": "Nothing to install", "Version": "1.2", "Releases": []},
    {"Name": "Bad\x07Name", "Version": None, "Releases": [{"Version": "2.0"}]},
]})


class FirmwareParseTests(unittest.TestCase):
    def test_only_devices_with_a_release_are_kept_with_name_versions_and_no_ids(self):
        found = firmware.parse_updates(FWUPD_JSON)
        self.assertEqual(found, [
            {"device": "ThinkPad X1 Embedded", "version": "0.1.14", "release": "0.1.18"},
            {"device": "Bad Name", "version": None, "release": "2.0"},
        ])

    def test_an_empty_or_missing_device_list_means_no_updates(self):
        self.assertEqual(firmware.parse_updates('{"Devices": []}'), [])
        self.assertEqual(firmware.parse_updates("{}"), [])

    def test_a_non_object_or_non_list_answer_is_refused(self):
        for text in ("[]", '{"Devices": {}}', "not json"):
            with self.assertRaises((parse.ParseError, ValueError), msg=text):
                firmware.parse_updates(text)

    def test_the_gather_states_cover_missing_failed_timed_out_and_nothing_to_do(self):
        def run_with(outcome):
            return FakeRun({"fwupdmgr get-updates": outcome})

        self.assertEqual(firmware.gather(lambda name: None, run_with((0, FWUPD_JSON, ""))),
                         {"state": "missing", "error": "", "devices": []})
        self.assertEqual(firmware.gather(lambda name: "/usr/bin/fwupdmgr", run_with(FileNotFoundError))["state"], "missing")
        failed = firmware.gather(lambda name: "/usr/bin/fwupdmgr", run_with((1, "", "Failed to connect\nsecond line\n")))
        self.assertEqual((failed["state"], failed["error"]), ("failed", "Failed to connect"))
        timed = firmware.gather(lambda name: "/usr/bin/fwupdmgr", run_with(subprocess.TimeoutExpired("fwupdmgr", 60)))
        self.assertEqual(timed["state"], "failed")
        nothing = firmware.gather(lambda name: "/usr/bin/fwupdmgr", run_with((2, "", "No updates available\n")))
        self.assertEqual(nothing, {"state": "ok", "error": "", "devices": []})
        garbled = firmware.gather(lambda name: "/usr/bin/fwupdmgr", run_with((0, "garbage", "")))
        self.assertEqual((garbled["state"], garbled["error"]), ("failed", "unreadable output"))


class FirmwareScanTests(HarnessCase):
    def test_each_device_with_an_update_is_a_warning_and_no_serial_or_id_is_stored(self):
        self.machine.tools = {"fwupdmgr": "/usr/bin/fwupdmgr"}
        self.machine.routes["fwupdmgr get-updates"] = (0, FWUPD_JSON, "")
        self.set_switches("firmware")
        self.machine.invoke("scan")
        device = self.finding("intel:firmware:thinkpad-x1-embedded")
        self.assertEqual((device["kind"], device["level"]), ("firmware-update", "warning"))
        self.assertEqual(device["params"], {"device": "ThinkPad X1 Embedded", "version": "0.1.14", "release": "0.1.18"})
        raw = json.dumps(self.machine.document())
        self.assertNotIn("SN-998877", raw)
        self.assertNotIn("abc123", raw)
        self.assertEqual([c for c in self.machine.commands() if "fwupdmgr" in c], ["fwupdmgr get-updates --json"])

    def test_a_missing_fwupdmgr_is_a_quiet_install_hint_and_nothing_is_run(self):
        self.set_switches("firmware")
        self.machine.invoke("scan")
        hint = self.finding("tool:fwupd")
        self.assertEqual((hint["kind"], hint["level"], hint["fix"]), ("tool-fwupd-missing", "quiet", "sudo pacman -Syu --needed fwupd"))
        self.assertFalse([c for c in self.machine.commands() if "fwupdmgr" in c])

    def test_a_failed_fwupdmgr_is_a_quiet_notice_with_its_first_stderr_line(self):
        self.machine.tools = {"fwupdmgr": "/usr/bin/fwupdmgr"}
        self.machine.routes["fwupdmgr get-updates"] = (1, "", "daemon not running\nmore\n")
        self.set_switches("firmware")
        self.machine.invoke("scan")
        notice = self.finding("tool:fwupd")
        self.assertEqual((notice["kind"], notice["level"], notice["params"]), ("tool-fwupd-failed", "quiet", {"error": "daemon not running"}))

    def test_a_device_that_is_updated_away_drops_its_snooze_on_a_complete_check(self):
        self.machine.tools = {"fwupdmgr": "/usr/bin/fwupdmgr"}
        self.machine.routes["fwupdmgr get-updates"] = (0, FWUPD_JSON, "")
        self.set_switches("firmware")
        self.machine.invoke("scan", now=NOW)
        finding_id = "intel:firmware:thinkpad-x1-embedded"
        self.machine.invoke("snooze", finding_id, "--days", "7", now=NOW + 1)
        self.machine.routes["fwupdmgr get-updates"] = (0, '{"Devices": []}', "")
        self.machine.invoke("scan", now=NOW + 2)
        with open(self.machine.path("snoozes.json"), encoding="utf-8") as handle:
            self.assertNotIn(finding_id, json.load(handle)["snoozes"])


def desktop(name="App", exec_line=None, extra=""):
    lines = ["[Desktop Entry]", "Type=Application", f"Name={name}"]
    if exec_line is not None:
        lines.append(f"Exec={exec_line}")
    return "\n".join(lines + ([extra] if extra else [])) + "\n"


class StaleParseTests(unittest.TestCase):
    def test_only_the_desktop_entry_group_is_read(self):
        text = "[Desktop Action New]\nExec=/bad\n[Desktop Entry]\nName=Real\nExec=/usr/bin/real %U\n"
        keys = stale.read_entry(text)
        self.assertEqual((keys["Name"], keys["Exec"]), ("Real", "/usr/bin/real %U"))

    def test_the_program_is_read_with_field_codes_dropped_and_env_skipped(self):
        self.assertEqual(stale.exec_program("/usr/bin/app --file=%f %U"), "/usr/bin/app")
        self.assertEqual(stale.exec_program("env FOO=1 BAR=2 gone-prog --x"), "gone-prog")
        self.assertEqual(stale.exec_program("100%% tool"), "100%")
        self.assertIsNone(stale.exec_program('"unbalanced quote'))
        self.assertIsNone(stale.exec_program("%u"))


class StaleScanTests(HarnessCase):
    def setUp(self):
        super().setUp()
        self.real = os.path.join(self.tmp.name, "bin", "present-app")
        self.machine.write(self.real, "#!/bin/sh\n")
        os.chmod(self.real, 0o755)
        self.machine.tools = {"present-cmd": "/usr/bin/present-cmd"}
        self.set_switches("stale_apps")

    def launcher(self, name, text):
        self.machine.write(os.path.join(self.machine.apps, name), text)

    def stale_ids(self):
        return {f["id"] for f in self.machine.document()["findings"] if f["kind"] == "stale-app"}

    def test_a_launcher_whose_program_is_gone_is_a_quiet_stale_app(self):
        self.launcher("gone.desktop", desktop("Old Tool", "/opt/nowhere/old-tool --flag %f"))
        self.machine.invoke("scan")
        finding = self.finding("intel:stale:launcher:gone.desktop")
        self.assertEqual((finding["kind"], finding["level"], finding["category"]), ("stale-app", "quiet", "apps"))
        self.assertEqual(finding["params"], {"name": "Old Tool", "program": "old-tool"})
        self.assertEqual((finding["evidence"]["openPath"], finding["evidence"]["openKind"]), (self.machine.apps, "folder"))

    def test_programs_that_exist_or_are_on_path_are_not_stale(self):
        self.launcher("ok-abs.desktop", desktop("Fine", self.real + " %U"))
        self.launcher("ok-path.desktop", desktop("Fine too", "present-cmd"))
        self.machine.invoke("scan")
        self.assertEqual(self.stale_ids(), set())

    def test_relative_paths_hidden_and_nodisplay_launchers_and_bad_entries_are_left_alone(self):
        self.launcher("hidden.desktop", desktop("H", "/opt/nowhere/h", extra="Hidden=true"))
        self.launcher("nodisplay.desktop", desktop("N", "/opt/nowhere/n", extra="NoDisplay=true"))
        self.launcher("relative.desktop", desktop("R", "./local/thing"))
        self.launcher("noexec.desktop", "[Desktop Entry]\nName=No exec\n")
        self.launcher("broken.desktop", desktop("B", '"unterminated'))
        self.machine.invoke("scan")
        self.assertEqual(self.stale_ids(), set())

    def test_an_env_wrapper_is_judged_by_the_program_it_starts(self):
        self.launcher("wrapped.desktop", desktop("Wrapped", "env MODE=x gone-prog"))
        self.machine.invoke("scan")
        self.assertEqual(self.finding("intel:stale:launcher:wrapped.desktop")["params"]["program"], "gone-prog")

    def test_an_old_appimage_is_listed_and_a_recent_one_is_not(self):
        old = os.path.join(self.machine.home, "Applications", "Old-1.0.AppImage")
        fresh = os.path.join(self.machine.home, ".local", "bin", "Fresh.AppImage")
        self.machine.write(old, "x")
        self.machine.write(fresh, "x")
        os.utime(old, (NOW - 400 * DAY, NOW - 400 * DAY))
        os.utime(fresh, (NOW - 10 * DAY, NOW - 10 * DAY))
        self.machine.invoke("scan", now=NOW)
        finding = self.finding("intel:stale:appimage:Old-1.0.AppImage")
        self.assertEqual((finding["kind"], finding["level"]), ("stale-app", "quiet"))
        self.assertEqual(finding["params"], {"name": "Old-1.0", "kind": "appimage", "age_days": 400})
        self.assertNotIn("intel:stale:appimage:Fresh.AppImage", self.ids())

    def test_no_program_is_run_and_no_appimage_is_executed(self):
        self.launcher("gone.desktop", desktop("Gone", "/opt/nowhere/gone-prog"))
        self.machine.invoke("scan")
        self.assertFalse([c for c in self.machine.commands() if "gone-prog" in c or "nowhere" in c])

    def stored_snoozes(self):
        with open(self.machine.path("snoozes.json"), encoding="utf-8") as handle:
            return set(json.load(handle)["snoozes"])

    def test_more_than_fifty_entries_are_cut_to_fifty_and_a_partial_check_keeps_its_snoozes(self):
        for n in range(55):
            self.launcher(f"gone-{n:02d}.desktop", desktop(f"App {n}", f"/opt/nowhere/app-{n}"))
        self.machine.invoke("scan", now=NOW)
        self.assertEqual(len(self.stale_ids()), stale.MAX_ENTRIES)
        self.machine.invoke("snooze", "intel:stale:launcher:gone-00.desktop", "--days", "7", now=NOW + 1)

        # Still over the cap, so the list is partial: a finding that is no longer listed keeps its snooze.
        os.remove(os.path.join(self.machine.apps, "gone-00.desktop"))
        self.machine.invoke("scan", now=NOW + 2)
        self.assertIn("intel:stale:launcher:gone-00.desktop", self.stored_snoozes())

        # Nothing is left to list, and the whole folder was read: the snooze has nothing to hide and is dropped.
        for n in range(1, 55):
            os.remove(os.path.join(self.machine.apps, f"gone-{n:02d}.desktop"))
        self.machine.invoke("scan", now=NOW + 3)
        self.assertNotIn("intel:stale:launcher:gone-00.desktop", self.stored_snoozes())

    def test_with_the_switch_off_nothing_is_listed(self):
        self.machine.invoke("config", "--set", "stale_apps=off")
        self.launcher("gone.desktop", desktop("Gone", "/opt/nowhere/gone-prog"))
        self.machine.invoke("scan")
        self.assertEqual(self.stale_ids(), set())


if __name__ == "__main__":
    unittest.main()
