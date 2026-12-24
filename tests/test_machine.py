"""The machine scan: developer tools (runtimes.py), the kernel (kernel.py) and their upstream lists (upstream.py).

Every test runs offline. Commands go to support.FakeRun, upstream lists to
FakeFeeds, and every folder (HOME, /proc, /usr/lib/modules, the cache) is a
temporary one, so the host's own mise, pacman, kernel and network are never
touched.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest

import support  # noqa: F401  (sets the import path)

from omakeel import collect, kernel, model, parse, runtimes, snooze, state, upstream, versions, web
from support import FakeRun, fixture
from test_cli import Machine, NOW

DAY = 86400
HOSTILE_BREAKS = ["\u2028", "\u2029", "\u0085", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e"]


def machine_fixture(name):
    return fixture(os.path.join("machine", name))


class FakeFeeds:
    """Stands in for collect.fetch_machine. Each URL answers from a table; unknown ones are a 404.

    A value that is an exception is raised. kernel_ids and the runtime batch
    answer from their tables, keyed by the version asked for.
    """

    def __init__(self):
        self.urls = []
        self.bodies = []
        self.timeouts = []
        self.down = None
        self.pages = {}
        self.records = {}
        self.batch = {}
        self.node_security = machine_fixture("node-security.json")
        self.node_releases = machine_fixture("node-releases.json")
        self.circl = {}

    def __call__(self, url, body=None, timeout=None):
        self.urls.append(url)
        self.bodies.append(body)
        self.timeouts.append(timeout)
        if self.down is not None:
            raise self.down
        if url == upstream.NODE_SECURITY:
            return self.answer(self.node_security)
        if url == upstream.NODE_RELEASES:
            return self.answer(self.node_releases)
        if url == upstream.OSV_BATCH:
            queries = body["queries"]
            if len(queries) == 1 and queries[0]["package"]["ecosystem"] == "Linux":
                pages = self.pages.get(queries[0]["version"], [[]])
                index = int(queries[0].get("page_token", "0"))
                result = {"vulns": [{"id": vid} for vid in pages[index]]}
                if index + 1 < len(pages):
                    result["next_page_token"] = str(index + 1)
                return json.dumps({"results": [result]})
            results = []
            for query in queries:
                ids = self.batch.get((query["package"]["ecosystem"], query["package"]["name"], query["version"]), [])
                results.append({"vulns": [{"id": vid} for vid in ids]} if ids else {})
            return json.dumps({"results": results})
        if url.startswith(upstream.OSV_VULN):
            return self.answer(self.records.get(url[len(upstream.OSV_VULN):], web.NotFound(url)))
        if url.startswith(upstream.CIRCL_CVE):
            return self.answer(self.circl.get(url[len(upstream.CIRCL_CVE):], web.NotFound(url)))
        raise AssertionError(f"unexpected URL {url}")

    @staticmethod
    def answer(value):
        if isinstance(value, BaseException):
            raise value
        return value


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, mode)


class MachineBox(Machine):
    """A throwaway machine for whole scans: test_cli's Machine, plus developer tools, a kernel and upstream lists."""

    def __init__(self, root):
        super().__init__(root)
        self.home = self.env["HOME"]
        self.feeds = FakeFeeds()
        self.tools = {}
        self.release = "7.3.10-4-omarchy"
        write(os.path.join(self.proc, "sys", "kernel", "osrelease"), self.release + "\n")
        write(os.path.join(self.proc, "modules"), "snd_hda_intel 61440 3 - Live 0x0\nnf_tables 380928 1 - Live 0x0\n")
        self.kernel_dir(self.release, "linux-omarchy")
        self.routes["pacman -Q"] = (0, "linux-omarchy 1:7.3.10-4\n", "")
        self.routes["pacman -Qo"] = (1, "", "error: No package owns these files\n")

    def kernel_dir(self, release, pkgbase):
        folder = os.path.join(self.modules, release)
        write(os.path.join(folder, "pkgbase"), pkgbase + "\n")
        write(os.path.join(folder, "vmlinuz"), "")
        write(os.path.join(folder, "modules.builtin"), "kernel/fs/ext4/ext4.ko\nkernel/crypto/aes_generic.ko\n")
        return folder

    def mise(self, text=None):
        """mise on PATH, as a real program file in a folder only this user can change, answering text."""
        self.mise_path = os.path.join(self.root, "usr", "bin", "mise")
        if not os.path.exists(self.mise_path):
            write(self.mise_path, "", 0o755)
            os.chmod(os.path.dirname(self.mise_path), 0o755)
        self.tools["mise"] = self.mise_path
        self.routes[f"{self.mise_path} ls"] = (0, (text or machine_fixture("mise-ls.json")).replace("@HOME@", self.home), "")

    def dirty_wrap(self):
        """The real-world kernel case: Dirty Wrap (CVE-2026-145930, kTLS, High) on 7.3.10."""
        self.feeds.pages["7.3.10"] = [["CVE-2026-145930"]]
        self.feeds.records["CVE-2026-145930"] = machine_fixture("osv-kernel-dirty-wrap.json")

    def deps(self):
        sources = collect.Sources(modules_dir=self.modules, ufw_conf=self.ufw_conf, ufw_default=self.ufw_default,
                                  proc_dir=self.proc)
        run = FakeRun(self.routes)

        def fetch(url):
            raise self.fetch_error

        deps = collect.Deps(run=run, fetch=fetch, sources=sources, running=self.release, which=self.tools.get,
                            machine=self.feeds)
        return deps, run

    def scan(self, now=NOW):
        code, _, err = self.invoke("scan", now=now)
        assert code == 0, err
        return self.document()


class BoxTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.box = MachineBox(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self, doc, prefix):
        return sorted(f["id"] for f in doc["findings"] if f["id"].startswith(prefix))

    def finding(self, doc, finding_id):
        return support.find(doc, finding_id)


# ---- The command allowlist and the scrubbed runner


class CommandGuardTests(unittest.TestCase):
    def test_each_read_only_command_is_allowed(self):
        allowed = [
            ("/usr/bin/mise", "ls", "--json"),
            ("/home/me/.local/bin/mise", "ls", "--json"),
            ("/usr/local/bin/node", "--version"),
            ("/opt/bun/bin/bun", "--version"),
            ("/usr/local/bin/python3", "--version"),
            ("pacman", "-Qo", "/usr/bin/node", "/usr/bin/python3"),
            ("pacman", "-Q", "linux", "linux-omarchy"),
        ]
        for words in allowed:
            with self.subTest(words=words):
                self.assertEqual(runtimes.command(*words), list(words))

    def test_every_other_command_is_refused(self):
        refused = [
            ("sudo", "pacman", "-Q", "linux"),
            ("sh", "-c", "node --version"),
            ("/bin/sh", "-c", "id"),
            ("/usr/bin/mise", "exec", "--", "node"),
            ("/usr/bin/mise", "install", "node@26"),
            ("/usr/bin/mise", "ls"),
            ("/usr/bin/mise", "ls", "--json", "--current"),
            ("/usr/bin/mise", "use", "-g", "node@26.15.1"),
            ("/usr/bin/node", "-e", "process.exit(0)"),
            ("/usr/bin/node", "--version", "--require=/tmp/x.js"),
            ("/usr/bin/node", "script.js"),
            ("/usr/bin/go", "run", "main.go"),
            ("/usr/local/go/bin/go", "version"),
            ("/home/me/.volta/bin/volta-shim", "--version"),
            ("/usr/bin/go", "--version"),
            ("/usr/bin/python3", "-c", "print(1)"),
            ("node", "--version"),
            ("./node", "--version"),
            ("bin/mise", "ls", "--json"),
            ("/tmp/../usr/bin/node", "--version"),
            ("/usr/bin/evil", "--version"),
            ("/usr/bin/node;id", "--version"),
            ("/usr/bin/node\n", "--version"),
            ("/usr/bin/no de", "--version"),
            ("pacman", "-S", "linux"),
            ("pacman", "-Syu"),
            ("pacman", "-Qo"),
            ("pacman", "-Qo", "--root=/tmp", "/usr/bin/node"),
            ("pacman", "-Qo", "relative/path"),
            ("pacman", "-Qo", "/usr/bin/../../etc/shadow"),
            ("pacman", "-Q", "linux", "nodejs"),
            ("pacman", "-Q", "linux", "linux"),
            ("pacman", "-Q"),
            ("uname", "-a"),
            ("/usr/bin/curl", "--version"),
            (),
            ("/usr/bin/node", 7),
            ("/usr/bin/node", ""),
            ("/usr/bin/node", "--version\x00"),
        ]
        for words in refused:
            with self.subTest(words=words):
                with self.assertRaises(runtimes.Refused):
                    runtimes.command(*words)

    def test_a_refused_command_never_reaches_the_runner(self):
        run = FakeRun({})
        with self.assertRaises(runtimes.Refused):
            runtimes.run_tool(run, "/home/me", "/usr/bin/node", "-e", "1")
        self.assertEqual(run.calls, [])

    def test_commands_run_from_the_root_folder_with_a_scrubbed_environment(self):
        run = FakeRun({"/usr/bin/node --version": (0, "v26.13.1\n", "")})
        hostile = {"NODE_OPTIONS": "--require /tmp/evil.js", "GITHUB_TOKEN": "ghp_secret", "PATH": "/tmp/evil:/usr/bin",
                   "LD_PRELOAD": "/tmp/evil.so", "MISE_DATA_DIR": "/data/mise", "XDG_DATA_HOME": "relative/not-kept",
                   "MISE_CONFIG_DIR": "/cfg\nINJECT=1"}
        old = dict(os.environ)
        os.environ.update(hostile)
        try:
            self.assertEqual(runtimes.run_tool(run, "/home/me", "/usr/bin/node", "--version"), ("ok", "v26.13.1\n"))
        finally:
            os.environ.clear()
            os.environ.update(old)
        options = run.options[0]
        self.assertEqual(options["cwd"], "/")
        env = options["env"]
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(env["HOME"], "/home/me")
        self.assertEqual(env["MISE_DATA_DIR"], "/data/mise")
        for name in ("NODE_OPTIONS", "GITHUB_TOKEN", "LD_PRELOAD", "XDG_DATA_HOME", "MISE_CONFIG_DIR"):
            self.assertNotIn(name, env)
        self.assertNotIn("secret", json.dumps(env))

    def test_a_missing_timed_out_or_flooding_command_is_a_state_not_an_error(self):
        cases = {"missing": support.MISSING, "failed": support.TIMED_OUT("node", 8)}
        for expected, outcome in cases.items():
            run = FakeRun({"/usr/bin/node --version": outcome})
            self.assertEqual(runtimes.run_tool(run, "/h", "/usr/bin/node", "--version")[0], expected)
        flood = FakeRun({"/usr/bin/node --version": (0, "x" * (runtimes.MAX_OUTPUT + 1), "")})
        self.assertEqual(runtimes.run_tool(flood, "/h", "/usr/bin/node", "--version"), ("failed", ""))

    def test_the_real_runner_honours_cwd_and_env(self):
        code, out, _ = collect.run_command(["/usr/bin/env"], 5, cwd="/", env={"ONLY": "this"})
        self.assertEqual((code, out), (0, "ONLY=this\n"))
        code, out, _ = collect.run_command(["/bin/pwd"], 5, cwd="/", env={})
        self.assertEqual(out, "/\n")


# ---- Parsers for what local tools print


class ParserTests(unittest.TestCase):
    def test_each_tools_version_line(self):
        cases = [
            ("node", "v26.13.1\n", "26.13.1"),
            ("bun", "1.2.3\n", "1.2.3"),
            ("python", "Python 3.13.1\n", "3.13.1"),
            ("deno", "deno 2.1.4 (stable, release, x86_64-unknown-linux-gnu)\nv8 13.0\ntypescript 5.6.2\n", "2.1.4"),
            ("ruby", "ruby 3.4.1 (2024-12-25 revision 48d4efcb85) +PRISM [x86_64-linux]\n", "3.4.1"),
            ("node", "v26.13.1\r\n", "26.13.1"),
        ]
        for key, text, version in cases:
            with self.subTest(key=key, text=text):
                self.assertEqual(runtimes.parse_version_output(runtimes.BY_KEY[key], text), version)

    def test_unexpected_version_output_is_not_a_version(self):
        cases = [
            ("node", ""), ("node", "26.13.1\n"), ("node", "v26.x\n"), ("node", "Welcome to Node.js\n"),
            ("node", "v26.13.1 extra\n"), ("python", "Python 3.14.0rc1\n"),
            ("node", "v99999999999.1.1\n"), ("node", "v26.13.1" + "x" * runtimes.MAX_VERSION_OUTPUT),
            ("python", "Python ３.１３.１\n"),
        ]
        for key, text in cases:
            with self.subTest(key=key, text=text):
                self.assertIsNone(runtimes.parse_version_output(runtimes.BY_KEY[key], text))

    def test_unicode_line_breaks_never_split_or_forge_a_record(self):
        # str.splitlines() would cut each of these into two records. Only "\n" ends one,
        # so the second half never becomes a record of its own, and the first is not a clean value.
        for mark in HOSTILE_BREAKS:
            with self.subTest(mark=repr(mark)):
                self.assertIsNone(runtimes.parse_version_output(runtimes.BY_KEY["node"], f"v26.13.1{mark}v1.0.0\n"))
                owners = runtimes.parse_owners(f"/usr/bin/node is owned by nodejs 26.1.0-1{mark}/usr/bin/go is owned by go 2:1.26.1-1\n")
                self.assertEqual(owners, {})
                self.assertEqual(kernel.parse_modules(f"tls 155648 0 - Live 0x0{mark}nf_tables 1 0 - Live 0x0\n"), {"tls"})
                self.assertEqual(parse.lines(f"a{mark}b\nc\r\n"), [f"a{mark}b", "c", ""])
                listed, _ = runtimes.parse_mise(json.dumps({"node": [{"version": f"26.13.1{mark}26.15.1", "installed": True}]}))
                self.assertEqual(listed, [])
        self.assertEqual(runtimes.parse_version_output(runtimes.BY_KEY["node"], "v26.13.1\r\nv1.0.0\n"), "26.13.1")

    def test_mise_listing_keeps_installed_known_tools_with_plain_versions(self):
        text = machine_fixture("mise-ls.json").replace("@HOME@", "/home/me")
        listed, dropped = runtimes.parse_mise(text)
        found = {(i["tool"], i["version"], i["active"]) for i in listed}
        self.assertEqual(found, {("node", "26.13.1", True), ("node", "26.15.1", False), ("pnpm", "10.30.3", False),
                                 ("go", "1.26.12", True)})
        self.assertEqual(dropped, 1, "python ref:main is not a version OmaKeel checks")
        node = next(i for i in listed if i["version"] == "26.13.1")
        self.assertEqual(node["path"], "/home/me/.local/share/mise/installs/node/26.13.1")
        self.assertEqual(node["manager"], "mise")

    def test_an_empty_mise_listing_is_nothing(self):
        self.assertEqual(runtimes.parse_mise("{}"), ([], 0))

    def test_mise_output_in_another_shape_is_refused(self):
        for junk in ["", "not json", "[]", '{"node": {"version": "1.0.0"}}', '{"node": ["x"]}', "[" * 100000,
                     "{" + '"a": 1,' * 10 + "}", None, '{"node": [' + "{}," * 10 + "{}]" + "x"]:
            with self.subTest(junk=str(junk)[:40]):
                with self.assertRaises(parse.ParseError):
                    runtimes.parse_mise(junk)
        with self.assertRaises(parse.ParseError):
            runtimes.parse_mise('{"node": []}' + " " * (runtimes.MAX_OUTPUT + 1))

    def test_hostile_mise_values_are_dropped_or_cleaned(self):
        hostile = {
            "node": [
                {"version": "26.13.1; rm -rf ~", "install_path": "/x", "installed": True, "active": True},
                {"version": "26.13.1\u2028", "install_path": "/x", "installed": True, "active": True},
                {"version": "26.14.0", "install_path": "/tmp/../etc\nINJECT", "installed": True, "active": "yes"},
                {"version": "26.15.0", "install_path": "relative/path", "installed": True, "active": False},
                {"version": ["26.15.1"], "installed": True},
            ],
            "node; id": [{"version": "1.0.0", "installed": True}],
        }
        listed, dropped = runtimes.parse_mise(json.dumps(hostile))
        self.assertEqual(dropped, 3)
        self.assertEqual([(i["version"], i["path"], i["active"]) for i in listed],
                         [("26.14.0", None, False), ("26.15.0", None, False)])

    def test_a_huge_mise_listing_is_capped(self):
        many = {"node": [{"version": f"1.0.{n}", "installed": True, "active": False} for n in range(500)]}
        listed, _ = runtimes.parse_mise(json.dumps(many))
        self.assertEqual(len(listed), runtimes.MAX_MISE_ENTRIES)

    def test_proc_modules_and_modules_builtin(self):
        self.assertEqual(kernel.parse_modules("tls 155648 0 - Live 0x0\nnf_tables 380928 1 - Live 0x0\n"), {"tls", "nf_tables"})
        self.assertEqual(kernel.parse_modules(""), set())
        self.assertIsNone(kernel.parse_modules("tls 1 0\n<script> 1 0\n"))
        self.assertIsNone(kernel.parse_modules(None))
        self.assertEqual(kernel.parse_builtin("kernel/net/tls/tls.ko\nkernel/drivers/x/snd-hda.ko\njunk\n../../x.ko\n"),
                         {"tls", "snd_hda"})


# ---- Upstream lists: parsing, cache, offline


class FeedParserTests(unittest.TestCase):
    def test_the_node_security_list(self):
        entries = upstream.parse_node_security(machine_fixture("node-security.json"))
        by_cve = {e["cves"][0]: e for e in entries}
        self.assertEqual(by_cve["CVE-2026-143945"]["severity"], "Critical")
        self.assertEqual(by_cve["CVE-2026-143945"]["patched"], "^22.23.9 || ^24.22.6 || ^26.15.1")
        self.assertNotIn("", by_cve, "an entry with no CVE id is left out")
        self.assertEqual(len(entries), 5)

    def test_the_node_release_list_drops_prereleases_and_junk(self):
        releases = upstream.parse_node_releases(machine_fixture("node-releases.json"))
        self.assertEqual(releases, ["26.15.1", "26.15.0", "26.14.0", "26.13.1", "24.22.6", "22.23.9"])

    def test_osv_records_keep_this_packages_ranges_and_a_score(self):
        record = upstream.parse_osv_record(machine_fixture("osv-kernel-dirty-wrap.json"), "Linux", "Kernel")
        self.assertEqual(record["id"], "CVE-2026-145930")
        self.assertEqual(record["aliases"], ["CVE-2026-145930"])
        self.assertEqual(record["score"], 7.8)
        self.assertEqual(len(record["affected"]), 1, "the git-only entry has no package and is left out")
        self.assertIn("Dirty Wrap", record["summary"])
        ghsa = upstream.parse_osv_record(machine_fixture("osv-pnpm.json"), "npm", "pnpm")
        self.assertEqual((ghsa["label"], ghsa["aliases"]), ("High", ["CVE-2026-50016"]))

    def test_malformed_and_oversized_answers_raise_parse_errors(self):
        readers = [upstream.parse_node_security, upstream.parse_node_releases, upstream.parse_page,
                   lambda text: upstream.parse_osv_record(text, "Linux", "Kernel")]
        for read in readers:
            for junk in ["", "not json", "[" * 200000, " " * (upstream.MAX_RESPONSE + 1), "42"]:
                with self.subTest(read=read, junk=junk[:20]):
                    with self.assertRaises(ValueError):
                        read(junk)
        with self.assertRaises(parse.ParseError):
            upstream.parse_page('{"results": [{"vulns": [{"id": "../../etc"}]}]}')
        with self.assertRaises(parse.ParseError):
            upstream.parse_page('{"results": [{"vulns": [], "next_page_token": "a\\nb"}]}')

    def test_summaries_lose_control_characters_and_line_breaks(self):
        self.assertEqual(upstream.clean_text("net/tls:\u2028fix\x1b[31m red\x00\n"), "net/tls: fix [31m red")


class FeedsCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "machine.json")
        self.fake = FakeFeeds()

    def tearDown(self):
        self.tmp.cleanup()

    def feeds(self, now=NOW, **kw):
        return upstream.Feeds(self.path, now, self.fake, **kw)

    def test_a_fresh_answer_is_used_without_a_request(self):
        first = self.feeds()
        found, data = first.node_advisories()
        self.assertTrue(found)
        first.save()
        self.assertEqual(len(self.fake.urls), 1)
        again = self.feeds(NOW + DAY - 1)
        self.assertEqual(again.node_advisories(), (True, data))
        self.assertEqual(len(self.fake.urls), 1, "a warm cache sends nothing")
        self.assertIsNone(again.notice())

    def test_after_a_day_it_asks_again(self):
        first = self.feeds()
        first.node_advisories()
        first.save()
        self.feeds(NOW + DAY).node_advisories()
        self.assertEqual(len(self.fake.urls), 2)

    def test_offline_with_a_saved_answer_uses_it_and_says_from_when(self):
        first = self.feeds()
        first.node_advisories()
        first.save()
        self.fake.down = OSError("offline")
        later = self.feeds(NOW + 3 * DAY)
        found, data = later.node_advisories()
        self.assertTrue(found)
        self.assertTrue(data)
        self.assertEqual(later.notice(), "stale")
        self.assertEqual(later.saved_at, NOW)
        self.assertTrue(later.complete())

    def test_offline_with_nothing_saved_is_unavailable_and_stops_asking(self):
        self.fake.down = OSError("offline")
        feeds = self.feeds()
        self.assertEqual(feeds.node_advisories(), (False, None))
        self.assertEqual(feeds.node_releases(), (False, None))
        self.assertEqual(len(self.fake.urls), 1, "the first failure stops every other request")
        self.assertEqual(feeds.notice(), "unavailable")
        self.assertFalse(feeds.complete())

    def test_an_answer_in_the_wrong_shape_counts_as_the_list_being_down(self):
        self.fake.node_security = "<html>maintenance</html>"
        feeds = self.feeds()
        self.assertEqual(feeds.node_advisories(), (False, None))
        self.assertEqual(feeds.notice(), "unavailable")

    def test_saved_answers_older_than_thirty_days_are_dropped(self):
        first = self.feeds()
        first.node_advisories()
        first.save()
        self.fake.down = OSError("offline")
        later = self.feeds(NOW + 31 * DAY)
        self.assertEqual(later.node_advisories(), (False, None))

    def test_the_request_budget_caps_a_scan(self):
        feeds = self.feeds(max_requests=1)
        feeds.node_advisories()
        self.assertEqual(feeds.node_releases(), (False, None))
        self.assertEqual(len(self.fake.urls), 1)
        self.assertFalse(feeds.complete())
        self.assertIsNone(feeds.notice(), "running out of budget is not being offline")

    def test_the_deadline_caps_a_scan(self):
        ticks = iter([0, 0, upstream.DEADLINE_SECONDS + 1, upstream.DEADLINE_SECONDS + 2])
        feeds = upstream.Feeds(self.path, NOW, self.fake, clock=lambda: next(ticks))
        feeds.node_advisories()
        self.assertEqual(feeds.node_releases(), (False, None))
        self.assertEqual(len(self.fake.urls), 1)

    def test_the_cache_is_pruned_to_its_cap(self):
        feeds = self.feeds()
        for n in range(upstream.MAX_CACHE_ENTRIES + 50):
            feeds._store(f"k{n:04}", n)
        feeds.save()
        with open(self.path, encoding="utf-8") as handle:
            self.assertEqual(len(json.load(handle)["entries"]), upstream.MAX_CACHE_ENTRIES)

    def test_a_hostile_cache_file_is_read_as_empty(self):
        for text in ["not json", "[]", '{"entries": []}', '{"entries": {"node:security": {"fetched_at": "x"}}}',
                     '{"entries": {"node:security": {"fetched_at": true, "data": []}}}']:
            with self.subTest(text=text):
                with open(self.path, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.fake.urls.clear()
                self.feeds().node_advisories()
                self.assertEqual(len(self.fake.urls), 1)

    def test_kernel_pages_are_followed_and_capped(self):
        self.fake.pages["7.3.10"] = [["CVE-2026-1"], [], ["CVE-2026-2"]]
        answer = self.feeds().osv_paged_ids("Linux", "Kernel", "7.3.10")
        self.assertEqual(answer, {"ids": ["CVE-2026-1", "CVE-2026-2"], "more": False})
        self.assertEqual(self.fake.timeouts[0], upstream.PAGE_TIMEOUT)
        self.fake.urls.clear()
        self.fake.pages["6.0.0"] = [["CVE-2026-%d" % n] for n in range(1, 10)]
        answer = self.feeds().osv_paged_ids("Linux", "Kernel", "6.0.0")
        self.assertEqual(len(self.fake.urls), upstream.MAX_PAGES)
        self.assertTrue(answer["more"])


# ---- Developer tools: discovery and the real Node.js case


class RuntimeDiscoveryTests(BoxTestCase):
    def test_the_real_case_node_26_13_1_from_mise_is_urgent_for_cve_2026_143945(self):
        self.box.mise()
        doc = self.box.scan()
        finding = self.finding(doc, "runtime:node:26.13.1")
        self.assertEqual(finding["kind"], "runtime-cve")
        self.assertEqual(finding["level"], "urgent")
        self.assertEqual(finding["reach"], "runtime-active")
        self.assertEqual(finding["cves"], ["CVE-2026-143945"])
        self.assertEqual(finding["severity"], "Critical")
        self.assertEqual(finding["installed"], "26.13.1")
        self.assertEqual(finding["fixed"], "26.15.1")
        self.assertEqual(finding["fix"], "mise use -g node@26.15.1")
        proof = finding["evidence"]["proof"]
        self.assertIn("mise ls --json: Node.js 26.13.1 at ~/.local/share/mise/installs/node/26.13.1, in use", proof)
        self.assertIn("Node.js security list: CVE-2026-143945 Critical, fixed in 26.15.1", proof)
        self.assertIn("First fixed release: 26.15.1", proof)
        self.assertNotIn(self.box.home, proof, "the home folder is shown as ~")
        self.assertNotIn("CVE-2026-100001", finding["cves"], "an issue fixed in 26.12.1 does not affect 26.13.1")
        self.assertNotIn("CVE-2026-100002", finding["cves"], "a Medium issue is not a finding")
        self.assertNotIn("runtime:node:26.15.1", self.ids(doc, "runtime:"), "26.15.1 is the fix")

    def test_26_15_0_is_flagged_and_26_15_1_is_not(self):
        for version, flagged in (("26.13.1", True), ("26.15.0", True), ("26.15.1", False)):
            with self.subTest(version=version):
                listing = {"node": [{"version": version, "install_path": f"{self.box.home}/n/{version}",
                                     "installed": True, "active": True}]}
                self.box.mise(json.dumps(listing))
                doc = self.box.scan()
                self.assertEqual(self.ids(doc, "runtime:"), [f"runtime:node:{version}"] if flagged else [])

    def test_an_old_version_installed_but_not_in_use_is_one_step_less_urgent(self):
        listing = {"node": [
            {"version": "26.15.1", "install_path": f"{self.box.home}/m/26.15.1", "installed": True, "active": True},
            {"version": "26.13.1", "install_path": f"{self.box.home}/m/26.13.1", "installed": True, "active": False},
        ]}
        self.box.mise(json.dumps(listing))
        doc = self.box.scan()
        self.assertEqual(self.ids(doc, "runtime:"), ["runtime:node:26.13.1"])
        finding = self.finding(doc, "runtime:node:26.13.1")
        self.assertEqual((finding["level"], finding["reach"]), ("warning", "runtime-installed"))
        self.assertEqual(finding["fix"], "mise uninstall node@26.13.1")
        self.assertIn("installed, not your default", finding["evidence"]["proof"])
        self.assertTrue(finding["canDismiss"])

    def test_mise_runs_once_with_the_fixed_argv_from_the_root_folder(self):
        self.box.mise()
        self.box.scan()
        calls = [(c, o) for c, o in zip(self.box.last_run.calls, self.box.last_run.options) if c[0] == self.box.mise_path]
        self.assertEqual([c for c, _ in calls], [[self.box.mise_path, "ls", "--json"]])
        self.assertEqual(calls[0][1]["cwd"], "/")

    def test_mise_gets_private_state_cache_and_tmp_folders_inside_omakeels_cache(self):
        self.box.mise()
        old = dict(os.environ)
        os.environ.update({"XDG_STATE_HOME": "/home/me/.local/state", "XDG_CACHE_HOME": "/home/me/.cache",
                           "MISE_CACHE_DIR": "/home/me/.cache/mise", "MISE_STATE_DIR": "/home/me/.local/state/mise"})
        try:
            self.box.scan()
        finally:
            os.environ.clear()
            os.environ.update(old)
        env = next(o["env"] for c, o in zip(self.box.last_run.calls, self.box.last_run.options) if c[0] == self.box.mise_path)
        cache = os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel")
        for name in ("MISE_STATE_DIR", "MISE_CACHE_DIR", "MISE_TMP_DIR", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            self.assertTrue(env[name].startswith(cache + os.sep), f"{name} is {env[name]}")
        self.assertEqual((env["MISE_OFFLINE"], env["MISE_AUTO_INSTALL"], env["MISE_NOT_FOUND_AUTO_INSTALL"]), ("1", "0", "0"))
        self.assertEqual([n for n in os.listdir(cache) if n.startswith("mise-")], [], "the private folder is removed after the run")

    def test_an_older_mise_that_only_knows_xdg_still_writes_inside_omakeels_cache(self):
        self.box.mise()
        listing = machine_fixture("mise-ls.json").replace("@HOME@", self.box.home)
        seen = []

        def old_mise(argv):
            env = self.box.last_run.options[-1]["env"]
            for root, sub in ((env.get("XDG_STATE_HOME"), "mise"), (env.get("XDG_CACHE_HOME"), "mise")):
                folder = os.path.join(root or os.path.join(env["HOME"], ".local", "state"), sub)
                seen.append(folder)
            return 0, listing, ""
        self.box.routes[f"{self.box.mise_path} ls"] = old_mise
        self.box.scan()
        cache = os.path.realpath(os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel"))
        for folder in seen:
            self.assertTrue(os.path.realpath(folder).startswith(cache + os.sep), folder)

    def test_a_mise_that_writes_its_state_never_writes_into_home(self):
        self.box.mise()
        listing = machine_fixture("mise-ls.json").replace("@HOME@", self.box.home)
        seen = []

        def mise_like(argv):
            env = self.box.last_run.options[-1]["env"]
            # Like real mise: state goes to MISE_STATE_DIR, else XDG_STATE_HOME/mise, else ~/.local/state/mise.
            state_dir = env.get("MISE_STATE_DIR") or os.path.join(env.get("XDG_STATE_HOME") or os.path.join(env["HOME"], ".local", "state"), "mise")
            cache_dir = env.get("MISE_CACHE_DIR") or os.path.join(env.get("XDG_CACHE_HOME") or os.path.join(env["HOME"], ".cache"), "mise")
            for folder in (os.path.join(state_dir, "tracked-configs"), os.path.join(state_dir, "incomplete-installs"), cache_dir):
                # Never write outside this test's folder, whatever the code under test passes.
                if not os.path.realpath(folder).startswith(os.path.realpath(self.tmp.name) + os.sep):
                    seen.append(folder)
                    return 0, listing, ""
                os.makedirs(folder, exist_ok=True)
                seen.append(folder)
            write(os.path.join(state_dir, "tracked-configs", "abc"), "x")
            return 0, listing, ""
        self.box.routes[f"{self.box.mise_path} ls"] = mise_like
        doc = self.box.scan()
        self.assertTrue(seen)
        for folder in seen:
            self.assertTrue(os.path.realpath(folder).startswith(os.path.realpath(self.tmp.name) + os.sep),
                            f"mise was pointed outside OmaKeel's folders: {folder}")
        self.assertFalse(os.path.exists(os.path.join(self.box.home, ".local", "state", "mise")))
        self.assertFalse(os.path.exists(os.path.join(self.box.home, ".cache", "mise")))
        for folder in seen:
            self.assertFalse(os.path.exists(folder), f"{folder} is cleaned up")
        self.assertIn("runtime:node:26.13.1", self.ids(doc, "runtime:"), "the inventory is still read")

    @unittest.skipUnless(shutil.which("mise"), "needs mise installed")
    def test_the_real_mise_writes_nothing_outside_the_private_folder(self):
        home = os.path.join(self.tmp.name, "realhome")
        install = os.path.join(home, ".local", "share", "mise", "installs", "node", "26.13.1", "bin")
        write(os.path.join(install, "node"), "", 0o755)
        write(os.path.join(home, ".config", "mise", "config.toml"), '[tools]\nnode = "26.13.1"\n')
        cache = os.path.join(self.tmp.name, "omakeel-cache")
        before = ReadOnlyTests.snapshot(home)
        old = dict(os.environ)
        for name in ("MISE_DATA_DIR", "MISE_CONFIG_DIR", "MISE_GLOBAL_CONFIG_FILE", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
            os.environ.pop(name, None)
        try:
            with runtimes.private_dirs(cache) as private:
                state_name, out = runtimes.run_tool(collect.run_command, home, os.path.realpath(shutil.which("mise")),
                                                    "ls", "--json", private=private)
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual(state_name, "ok", out[:200])
        self.assertEqual(ReadOnlyTests.snapshot(home), before, "real mise wrote into HOME")
        listed, _ = runtimes.parse_mise(out)
        self.assertEqual([(i["tool"], i["version"], i["active"]) for i in listed], [("node", "26.13.1", True)])
        self.assertEqual(os.listdir(cache), [], "the private folder is removed")

    def test_shims_are_never_run_and_mise_install_folders_are_read_by_name(self):
        self.box.mise()
        shims = os.path.join(self.box.home, ".local", "share", "mise", "shims")
        write(os.path.join(shims, "node"), "#!/bin/sh\necho pwned\n", 0o755)
        self.box.tools["node"] = os.path.join(shims, "node")
        self.box.tools["go"] = os.path.join(self.box.home, ".local", "share", "mise", "installs", "go", "1.26.12", "bin", "go")
        self.box.scan()
        ran = [c[0] for c in self.box.last_run.calls]
        self.assertNotIn(self.box.tools["node"], ran)
        self.assertNotIn(self.box.tools["go"], ran)

    def test_a_program_pacman_owns_is_left_to_the_arch_check_and_never_run(self):
        self.box.tools["node"] = "/usr/bin/node"
        self.box.routes["pacman -Qo"] = (0, "/usr/bin/node is owned by nodejs 26.13.1-1\n", "")
        doc = self.box.scan()
        self.assertEqual(self.ids(doc, "runtime:"), [], "pacman's nodejs is the Arch advisory check's job")
        self.assertNotIn("/usr/bin/node", [c[0] for c in self.box.last_run.calls])
        tools = doc["machine"]["runtimes"]["tools"]
        self.assertEqual([(t["tool"], t["manager"], t["status"]) for t in tools], [("node", "pacman", "arch")])

    def test_a_plain_program_on_path_is_asked_its_version(self):
        program = os.path.join(self.tmp.name, "opt", "node", "bin", "node")
        write(program, "", 0o755)
        self.box.tools["node"] = program
        self.box.routes[f"{program} --version"] = (0, "v26.13.1\n", "")
        doc = self.box.scan()
        finding = self.finding(doc, "runtime:node:26.13.1")
        self.assertIn("~/opt/node/bin/node --version: Node.js 26.13.1, in use", finding["evidence"]["proof"])
        self.assertIsNone(finding["fix"], "OmaKeel does not know how a hand-installed Node.js was installed")
        self.assertEqual(finding["level"], "urgent")

    def test_a_program_others_can_change_is_never_run(self):
        program = os.path.join(self.tmp.name, "shared", "node")
        write(program, "", 0o777)
        os.chmod(os.path.dirname(program), 0o777)
        self.box.tools["node"] = program
        doc = self.box.scan()
        self.assertNotIn(program, [c[0] for c in self.box.last_run.calls])
        self.assertEqual(doc["machine"]["runtimes"]["unknownVersions"], 1)
        self.assertFalse(doc["machine"]["runtimes"]["complete"])

    def test_a_relative_path_lookup_is_skipped(self):
        self.box.tools["node"] = "node_modules/.bin/node"
        self.box.scan()
        self.assertFalse(any(c[0].endswith("node") for c in self.box.last_run.calls))

    def test_version_manager_folders_are_read_by_name_and_aliases_skipped(self):
        nvm = os.path.join(self.box.home, ".nvm", "versions", "node")
        os.makedirs(os.path.join(nvm, "v26.13.1"))
        os.symlink(os.path.join(nvm, "v26.13.1"), os.path.join(nvm, "v26.99.0"))
        os.makedirs(os.path.join(self.box.home, ".asdf", "installs", "nodejs", "26.15.0"))
        os.makedirs(os.path.join(self.box.home, ".pyenv", "versions", "3.12.1"))
        os.makedirs(os.path.join(self.box.home, ".pyenv", "versions", "system-junk"))
        doc = self.box.scan()
        self.assertEqual(self.ids(doc, "runtime:"), ["runtime:node:26.13.1", "runtime:node:26.15.0"])
        nvm_finding = self.finding(doc, "runtime:node:26.13.1")
        self.assertEqual((nvm_finding["params"]["manager"], nvm_finding["fix"]), ("nvm", "nvm uninstall 26.13.1"))
        tools = {(t["tool"], t["version"], t["manager"]) for t in doc["machine"]["runtimes"]["tools"]}
        self.assertIn(("python", "3.12.1", "pyenv"), tools)
        self.assertFalse(any("nvm" in c[0] or "pyenv" in c[0] for c in self.box.last_run.calls))

    def test_go_and_pnpm_are_checked_through_osv(self):
        self.box.mise()
        self.box.feeds.batch[("Go", "stdlib", "1.26.12")] = ["GO-2026-4401"]
        self.box.feeds.batch[("npm", "pnpm", "10.30.3")] = ["GHSA-hwx4-2j3j-g496"]
        self.box.feeds.records["GO-2026-4401"] = machine_fixture("osv-go-stdlib.json")
        self.box.feeds.records["GHSA-hwx4-2j3j-g496"] = machine_fixture("osv-pnpm.json")
        self.box.feeds.circl["CVE-2026-61001"] = json.dumps({"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 7.5}}]}}})
        doc = self.box.scan()
        go = self.finding(doc, "runtime:go:1.26.12")
        self.assertEqual((go["severity"], go["fixed"], go["fix"], go["level"]), ("High", "1.26.13", "mise use -g go@1.26.13", "urgent"))
        self.assertIn("OSV, severity from CIRCL: GO-2026-4401 (CVE-2026-61001) High (CVSS 7.5), fixed in 1.26.13",
                      go["evidence"]["proof"])
        pnpm = self.finding(doc, "runtime:pnpm:10.30.3")
        self.assertEqual((pnpm["level"], pnpm["cves"]), ("warning", ["CVE-2026-50016"]))

    def test_a_mise_that_fails_is_one_quiet_note_and_its_folders_are_still_read(self):
        self.box.mise()
        self.box.routes[f"{self.box.mise_path} ls"] = (0, "not json", "")
        os.makedirs(os.path.join(self.box.home, ".local", "share", "mise", "installs", "node", "26.13.1"))
        doc = self.box.scan()
        note = self.finding(doc, "tool:mise")
        self.assertEqual((note["kind"], note["level"], note["canDismiss"], note["dismissBlock"]),
                         ("tool-mise-failed", "quiet", False, "coverage"))
        self.assertEqual(self.finding(doc, "runtime:node:26.13.1")["level"], "warning", "not known to be in use")

    def test_go_is_never_run_and_its_version_is_read_from_its_install(self):
        goroot = os.path.join(self.tmp.name, "opt", "go")
        write(os.path.join(goroot, "bin", "go"), "", 0o755)
        write(os.path.join(goroot, "VERSION"), "go1.26.12\ntime 2026-12-01T00:00:00Z\n")
        self.box.tools["go"] = os.path.join(goroot, "bin", "go")
        doc = self.box.scan()
        self.assertNotIn(self.box.tools["go"], [c[0] for c in self.box.last_run.calls])
        rows = {(t["tool"], t["version"], t["manager"]) for t in doc["machine"]["runtimes"]["tools"]}
        self.assertIn(("go", "1.26.12", "path"), rows)

    def test_a_shim_that_is_not_named_like_the_tool_is_never_run(self):
        volta = os.path.join(self.box.home, ".volta", "bin")
        write(os.path.join(volta, "volta-shim"), "", 0o755)
        os.symlink(os.path.join(volta, "volta-shim"), os.path.join(volta, "node"))
        self.box.tools["node"] = os.path.join(volta, "node")
        self.box.scan()
        self.assertFalse(any("volta" in c[0] for c in self.box.last_run.calls))

    def test_the_resolved_program_is_run_not_the_path_link(self):
        real = os.path.join(self.tmp.name, "opt", "node-26", "bin", "node")
        write(real, "", 0o755)
        link = os.path.join(self.tmp.name, "links", "node")
        os.makedirs(os.path.dirname(link))
        os.symlink(real, link)
        self.box.tools["node"] = link
        self.box.routes[f"{real} --version"] = (0, "v26.13.1\n", "")
        self.box.scan()
        ran = [c[0] for c in self.box.last_run.calls if c[0].endswith("node")]
        self.assertEqual(ran, [real])

    def test_a_program_in_a_group_writable_folder_is_never_run(self):
        program = os.path.join(self.tmp.name, "group", "node")
        write(program, "", 0o755)
        os.chmod(os.path.dirname(program), 0o775)
        self.box.tools["node"] = program
        self.box.scan()
        self.assertNotIn(program, [c[0] for c in self.box.last_run.calls])

    def test_a_mise_others_can_change_is_never_run(self):
        self.box.mise()
        os.chmod(self.box.mise_path, 0o777)
        doc = self.box.scan()
        self.assertNotIn(self.box.mise_path, [c[0] for c in self.box.last_run.calls])
        self.assertEqual(self.finding(doc, "tool:mise")["kind"], "tool-mise-failed")

    def test_pacmans_copy_of_the_same_version_is_left_out_of_the_finding(self):
        self.box.mise()
        self.box.tools["node"] = "/usr/bin/node"
        self.box.routes["pacman -Qo"] = (0, "/usr/bin/node is owned by nodejs 26.13.1-1\n", "")
        finding = self.finding(self.box.scan(), "runtime:node:26.13.1")
        self.assertEqual(finding["params"]["manager"], "mise")
        self.assertNotIn("/usr/bin/node", finding["evidence"]["proof"])

    def test_a_line_that_gets_no_more_fixes_points_to_the_fix_on_a_newer_line(self):
        self.box.feeds.node_security = json.dumps({"1": {"cve": ["CVE-2026-160001"], "vulnerable": "18.x || 20.x || 22.x",
                                                         "patched": "^20.18.2 || ^22.23.9", "severity": "critical"}})
        self.box.feeds.node_releases = json.dumps([{"version": "v20.18.3"}, {"version": "v20.18.2"}, {"version": "v22.23.9"}])
        listing = {"node": [{"version": "18.20.0", "install_path": f"{self.box.home}/n/18", "installed": True, "active": True}]}
        self.box.mise(json.dumps(listing))
        finding = self.finding(self.box.scan(), "runtime:node:18.20.0")
        self.assertEqual((finding["fixed"], finding["level"], finding["fix"]), ("20.18.2", "urgent", "mise use -g node@20.18.2"))
        self.assertTrue(finding["params"]["newLine"])
        self.assertIn("No fix is coming for the 18.x line", finding["evidence"]["proof"])

    def test_a_missing_node_list_is_a_failure_that_keeps_snoozes(self):
        self.box.mise()
        self.box.scan()
        self.assertEqual(self.box.invoke("snooze", "runtime:node:26.13.1", "--days", "30")[0], 0)
        os.remove(os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel", upstream.CACHE_FILE))
        self.box.feeds.node_security = web.NotFound(upstream.NODE_SECURITY)
        doc = self.box.scan(NOW + 60)
        self.assertEqual(self.finding(doc, "tool:machine-feeds")["kind"], "tool-machine-feeds-unavailable")
        self.assertFalse(doc["machine"]["runtimes"]["complete"])
        with open(self.box.path("snoozes.json"), encoding="utf-8") as handle:
            self.assertIn("runtime:node:26.13.1", json.load(handle)["snoozes"])

    def test_a_saved_release_list_with_junk_is_cleaned_not_a_crash(self):
        self.box.mise()
        self.box.scan()
        cache = os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel", upstream.CACHE_FILE)
        with open(cache, encoding="utf-8") as handle:
            data = json.load(handle)
        data["entries"]["node:releases"]["data"] = ["26.15.1", "junk", 7, None, "26.x"]
        state.write_json(cache, data)
        finding = self.finding(self.box.scan(NOW + 60), "runtime:node:26.13.1")
        self.assertEqual(finding["fixed"], "26.15.1")

    def nvm(self, alias, *found):
        nvm = os.path.join(self.box.home, ".nvm")
        for version in found:
            os.makedirs(os.path.join(nvm, "versions", "node", "v" + version))
        write(os.path.join(nvm, "alias", "default"), alias + "\n")

    def test_nvm_asdf_and_pyenv_defaults_are_read_from_their_settings_files(self):
        self.nvm("26", "26.13.1", "26.12.0")
        doc = self.box.scan()
        nvm_finding = self.finding(doc, "runtime:node:26.13.1")
        self.assertEqual((nvm_finding["reach"], nvm_finding["level"], nvm_finding["fix"]),
                         ("runtime-active", "urgent", "nvm install 26.15.1"), "nvm's default 26 is 26.13.1, the newest 26")
        self.assertEqual(self.finding(doc, "runtime:node:26.12.0")["reach"], "runtime-installed")

    def test_asdfs_global_default_is_read_from_tool_versions(self):
        os.makedirs(os.path.join(self.box.home, ".asdf", "installs", "nodejs", "26.15.0"))
        write(os.path.join(self.box.home, ".tool-versions"), "nodejs 26.15.0 # mine\npython 3.12.1\n")
        self.assertEqual(self.finding(self.box.scan(), "runtime:node:26.15.0")["reach"], "runtime-active")

    def test_a_partial_nvm_alias_picks_the_newest_matching_version(self):
        self.nvm("26.13", "26.13.0", "26.13.1")
        doc = self.box.scan()
        self.assertEqual(self.finding(doc, "runtime:node:26.13.1")["reach"], "runtime-active")
        self.assertEqual(self.finding(doc, "runtime:node:26.13.0")["reach"], "runtime-installed")

    def test_a_system_program_on_path_does_not_demote_a_managers_default(self):
        self.nvm("26", "26.13.1")
        self.box.tools["node"] = "/usr/bin/node"
        self.box.routes["pacman -Qo"] = (0, "/usr/bin/node is owned by nodejs 26.1.0-1\n", "")
        self.assertEqual(self.finding(self.box.scan(), "runtime:node:26.13.1")["reach"], "runtime-active")

    def test_an_exact_prerelease_nvm_default_stays_exact(self):
        self.nvm("v27.0.0-rc.1", "27.0.0-rc.1", "26.13.1")
        doc = self.box.scan()
        rows = {(t["version"], t["active"]) for t in doc["machine"]["runtimes"]["tools"]}
        self.assertIn(("27.0.0-rc.1", True), rows)
        self.assertEqual(self.finding(doc, "runtime:node:26.13.1")["reach"], "runtime-installed")

    def test_a_leftover_default_of_another_manager_is_unsure_not_in_use(self):
        self.nvm("26", "26.13.1")
        self.box.mise(json.dumps({"node": [{"version": "26.15.1", "install_path": f"{self.box.home}/m/26.15.1",
                                            "installed": True, "active": True}]}))
        finding = self.finding(self.box.scan(), "runtime:node:26.13.1")
        self.assertEqual((finding["reach"], finding["level"], finding["fix"]), ("runtime-unsure", "warning", None))

    def test_the_manager_on_path_keeps_its_default_and_the_other_is_unsure(self):
        self.nvm("26", "26.13.1")
        os.makedirs(os.path.join(self.box.home, ".asdf", "installs", "nodejs", "26.15.0"))
        write(os.path.join(self.box.home, ".tool-versions"), "nodejs 26.15.0\n")
        shim = os.path.join(self.box.home, ".asdf", "shims", "node")
        write(shim, "#!/bin/sh\n", 0o755)
        self.box.tools["node"] = shim
        doc = self.box.scan()
        self.assertEqual(self.finding(doc, "runtime:node:26.15.0")["reach"], "runtime-active")
        self.assertEqual(self.finding(doc, "runtime:node:26.13.1")["reach"], "runtime-unsure")
        self.assertNotIn(shim, [c[0] for c in self.box.last_run.calls])

    def test_an_alias_omakeel_cannot_resolve_is_unsure_and_offers_no_removal(self):
        nvm = os.path.join(self.box.home, ".nvm")
        os.makedirs(os.path.join(nvm, "versions", "node", "v26.13.1"))
        write(os.path.join(nvm, "alias", "default"), "lts/*\n")
        finding = self.finding(self.box.scan(), "runtime:node:26.13.1")
        self.assertEqual((finding["reach"], finding["level"], finding["fix"]), ("runtime-unsure", "warning", None))
        self.assertIn("could not tell whether it is your default", finding["evidence"]["proof"])

    def test_mises_folder_read_without_mise_is_unsure(self):
        os.makedirs(os.path.join(self.box.home, ".local", "share", "mise", "installs", "node", "26.13.1"))
        finding = self.finding(self.box.scan(), "runtime:node:26.13.1")
        self.assertEqual((finding["reach"], finding["fix"]), ("runtime-unsure", None))

    def test_when_pacman_cannot_be_asked_no_program_on_path_is_run(self):
        program = os.path.join(self.tmp.name, "opt", "node", "bin", "node")
        write(program, "", 0o755)
        self.box.tools["node"] = program
        self.box.routes["pacman -Qo"] = support.TIMED_OUT("pacman", 8)
        doc = self.box.scan()
        self.assertNotIn(program, [c[0] for c in self.box.last_run.calls])
        self.assertEqual(doc["machine"]["runtimes"]["unknownVersions"], 1)

    def test_records_that_could_not_be_read_make_a_tool_partial_not_clean(self):
        self.box.mise()
        self.box.feeds.batch[("npm", "pnpm", "10.30.3")] = ["GHSA-hwx4-2j3j-g496"]
        self.box.feeds.records["GHSA-hwx4-2j3j-g496"] = OSError("offline")
        doc = self.box.scan()
        rows = {(t["tool"], t["version"]): t for t in doc["machine"]["runtimes"]["tools"]}
        self.assertEqual(rows[("pnpm", "10.30.3")]["status"], "partial")
        self.assertFalse(doc["machine"]["runtimes"]["complete"])

    def test_the_exploited_list_still_counts_with_host_cves_off(self):
        self.box.dirty_wrap()
        state.write_json(os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel", "kev.json"),
                         {"fetched_at": NOW, "cves": ["CVE-2026-145930"]})
        self.box.invoke("config", "--set", "host_cves=off")
        finding = self.finding(self.box.scan(NOW + 60), "kernel-cve:CVE-2026-145930")
        self.assertEqual((finding["level"], finding["kev"]), ("urgent", ["CVE-2026-145930"]))

    def test_no_mise_and_no_tools_is_silent(self):
        doc = self.box.scan()
        self.assertEqual([f["id"] for f in doc["findings"] if f["category"] in ("runtimes", "kernel")], [])
        self.assertEqual(doc["machine"]["runtimes"]["tools"], [])
        self.assertTrue(doc["machine"]["runtimes"]["complete"])

    def test_a_tool_the_arch_check_already_reports_is_not_reported_twice(self):
        self.box.mise()
        self.box.routes["arch-audit --json"] = (0, json.dumps([{
            "name": "ASA-TEST", "packages": ["nodejs"], "status": "Vulnerable", "severity": "Critical",
            "type": "arbitrary code execution", "fixed": None, "issues": ["CVE-2026-143945"]}]), "")
        doc = self.box.scan()
        self.assertNotIn("runtime:node:26.13.1", self.ids(doc, "runtime:"))


# ---- The kernel and the real Dirty Wrap case


class KernelTests(BoxTestCase):
    def test_the_real_case_dirty_wrap_with_tls_not_loaded_is_not_exposed_right_now(self):
        self.box.dirty_wrap()
        doc = self.box.scan()
        finding = self.finding(doc, "kernel-cve:CVE-2026-145930")
        self.assertEqual(finding["kind"], "kernel-cve")
        self.assertEqual(finding["reach"], "exposure-not-loaded")
        self.assertEqual((finding["severity"], finding["level"]), ("High", "quiet"))
        self.assertEqual((finding["installed"], finding["fixed"], finding["fix"]), ("7.3.10", "7.3.11", "omarchy update"))
        proof = finding["evidence"]["proof"]
        self.assertIn("/proc/sys/kernel/osrelease: 7.3.10-4-omarchy (upstream Linux 7.3.10)", proof)
        self.assertIn("OSV (Linux kernel): CVE-2026-145930 affects 7.3.10, fixed in 7.3.11", proof)
        self.assertIn("Severity: High (CVSS 7.8, from OSV)", proof)
        self.assertIn("/proc/modules: tls is not loaded right now", proof)
        self.assertTrue(finding["canDismiss"])
        self.assertEqual(doc["machine"]["kernel"]["upstream"], "7.3.10")

    def test_dirty_wrap_with_tls_loaded_is_active_exposure_and_urgent(self):
        self.box.dirty_wrap()
        write(os.path.join(self.box.proc, "modules"), "tls 155648 0 - Live 0x0\nnf_tables 380928 1 - Live 0x0\n")
        doc = self.box.scan()
        finding = self.finding(doc, "kernel-cve:CVE-2026-145930")
        self.assertEqual((finding["reach"], finding["level"]), ("exposure-active", "urgent"))
        self.assertIn("/proc/modules: tls is loaded right now", finding["evidence"]["proof"])
        self.assertEqual((finding["canDismiss"], finding["dismissBlock"]), (False, "urgent"),
                         "an urgent, active exposure can be acknowledged but not dismissed as expected")

    def test_dirty_wrap_with_tls_built_in_is_active_exposure(self):
        self.box.dirty_wrap()
        write(os.path.join(self.box.modules, self.box.release, "modules.builtin"), "kernel/net/tls/tls.ko\n")
        finding = self.finding(self.box.scan(), "kernel-cve:CVE-2026-145930")
        self.assertEqual(finding["reach"], "exposure-active")
        self.assertIn("tls is built into the kernel", finding["evidence"]["proof"])

    def test_a_newer_fixed_kernel_installed_but_not_running_is_reboot_needed(self):
        self.box.dirty_wrap()
        self.box.routes["pacman -Q"] = (0, "linux-omarchy 1:7.3.11-1\n", "")
        doc = self.box.scan()
        finding = self.finding(doc, "kernel-cve:CVE-2026-145930")
        self.assertEqual((finding["reach"], finding["level"], finding["fix"]), ("exposure-reboot", "warning", "systemctl reboot"))
        self.assertIn("pacman -Q: linux-omarchy 1:7.3.11-1 is installed, not running yet (7.3.11)", finding["evidence"]["proof"])
        self.assertEqual(doc["machine"]["kernel"]["installed"], "7.3.11")

    def test_a_newer_modules_folder_counts_as_an_installed_kernel(self):
        self.box.dirty_wrap()
        self.box.kernel_dir("7.3.12-1-omarchy", "linux-omarchy")
        finding = self.finding(self.box.scan(), "kernel-cve:CVE-2026-145930")
        self.assertEqual(finding["reach"], "exposure-reboot")

    def test_a_newer_kernel_that_still_has_the_flaw_is_not_called_a_fix(self):
        self.box.dirty_wrap()
        self.box.routes["pacman -Q"] = (0, "linux-omarchy 1:7.3.10-5\nlinux-lts 6.12.5-1\n", "")
        self.assertEqual(self.finding(self.box.scan(), "kernel-cve:CVE-2026-145930")["reach"], "exposure-not-loaded")

    def test_another_kernel_package_is_not_the_running_one(self):
        self.box.dirty_wrap()
        self.box.routes["pacman -Q"] = (1, "linux-omarchy 1:7.3.10-4\nlinux 7.4.1.arch1-1\n", "error: package 'linux-lts' was not found\n")
        self.assertEqual(self.finding(self.box.scan(), "kernel-cve:CVE-2026-145930")["reach"], "exposure-not-loaded")

    def test_unknown_subsystem_and_unscored_records_use_circl_and_say_exposure_unknown(self):
        self.box.feeds.pages["7.3.10"] = [["CVE-2026-150002"]]
        self.box.feeds.records["CVE-2026-150002"] = machine_fixture("osv-kernel-unscored.json")
        self.box.feeds.circl["CVE-2026-150002"] = machine_fixture("circl-critical.json")
        finding = self.finding(self.box.scan(), "kernel-cve:CVE-2026-150002")
        self.assertEqual((finding["reach"], finding["severity"], finding["level"]), ("exposure-unknown", "Critical", "warning"))
        self.assertIn("Severity: Critical (CVSS 9.1, from CIRCL)", finding["evidence"]["proof"])

    def test_ranges_omakeel_cannot_read_are_not_flagged_and_are_counted(self):
        self.box.feeds.pages["7.3.10"] = [["CVE-2026-150001"]]
        self.box.feeds.records["CVE-2026-150001"] = machine_fixture("osv-kernel-git-only.json")
        doc = self.box.scan()
        self.assertEqual(self.ids(doc, "kernel-cve:"), [])

    def test_a_flaw_the_arch_check_lists_is_left_to_it(self):
        self.box.dirty_wrap()
        self.box.routes["arch-audit --json"] = (0, json.dumps([{
            "name": "ASA-TEST", "packages": ["linux"], "status": "Vulnerable", "severity": "High",
            "type": "privilege escalation", "fixed": None, "issues": ["CVE-2026-145930"]}]), "")
        self.assertEqual(self.ids(self.box.scan(), "kernel-cve:"), [])

    def test_a_kev_listed_kernel_flaw_is_urgent_even_when_not_loaded(self):
        self.box.dirty_wrap()
        kev = {"fetched_at": NOW, "cves": ["CVE-2026-145930"]}
        state.write_json(os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel", "kev.json"), kev)
        finding = self.finding(self.box.scan(), "kernel-cve:CVE-2026-145930")
        self.assertEqual((finding["level"], finding["kev"]), ("urgent", ["CVE-2026-145930"]))

    def test_with_no_modules_builtin_to_read_a_module_not_loaded_is_exposure_unknown(self):
        self.box.dirty_wrap()
        os.remove(os.path.join(self.box.modules, self.box.release, "modules.builtin"))
        self.assertEqual(self.finding(self.box.scan(), "kernel-cve:CVE-2026-145930")["reach"], "exposure-unknown")

    def test_a_newer_kernel_of_another_kind_is_never_a_pending_reboot(self):
        self.box.dirty_wrap()
        os.remove(os.path.join(self.box.modules, self.box.release, "pkgbase"))
        self.box.kernel_dir("7.4.2-1", "linux")
        self.box.routes["pacman -Q"] = (0, "linux-omarchy 1:7.3.10-4\nlinux 7.4.2.arch1-1\n", "")
        doc = self.box.scan()
        self.assertNotEqual(self.finding(doc, "kernel-cve:CVE-2026-145930")["reach"], "exposure-reboot")
        self.assertIsNone(doc["machine"]["kernel"]["installed"])

    def test_an_unreadable_proc_modules_is_exposure_unknown(self):
        self.box.dirty_wrap()
        write(os.path.join(self.box.proc, "modules"), "tls 1 0\n\u2028bad line\n")
        self.assertEqual(self.finding(self.box.scan(), "kernel-cve:CVE-2026-145930")["reach"], "exposure-unknown")

    def test_a_kernel_name_omakeel_cannot_read_skips_the_lookup(self):
        self.box.dirty_wrap()
        write(os.path.join(self.box.proc, "sys", "kernel", "osrelease"), "weird kernel\n")
        doc = self.box.scan()
        self.assertEqual(self.ids(doc, "kernel-cve:"), [])
        self.assertEqual(doc["machine"]["kernel"]["state"], "unknown-version")
        self.assertNotIn(upstream.OSV_BATCH, self.box.feeds.urls)

    def test_the_osv_query_carries_only_the_kernel_version(self):
        self.box.dirty_wrap()
        self.box.scan()
        batches = [b for url, b in zip(self.box.feeds.urls, self.box.feeds.bodies) if url == upstream.OSV_BATCH]
        self.assertEqual(batches, [{"queries": [{"package": {"ecosystem": "Linux", "name": "Kernel"}, "version": "7.3.10"}]}])


# ---- The whole scan: cache, offline, switches, snoozes and dismissals


class ScanIntegrationTests(BoxTestCase):
    def test_a_rescan_with_a_warm_cache_sends_nothing(self):
        self.box.mise()
        self.box.dirty_wrap()
        first = self.box.scan()
        self.assertGreater(len(self.box.feeds.urls), 0)
        self.box.feeds.urls.clear()
        second = self.box.scan(NOW + 600)
        self.assertEqual(self.box.feeds.urls, [], "a warm cache makes no request")
        self.assertEqual(self.ids(first, "runtime:") + self.ids(first, "kernel-cve:"),
                         self.ids(second, "runtime:") + self.ids(second, "kernel-cve:"))

    def test_fingerprints_stay_the_same_across_scans(self):
        self.box.mise()
        self.box.dirty_wrap()
        first = {f["id"]: f["fingerprint"] for f in self.box.scan()["findings"]}
        write(os.path.join(self.box.proc, "modules"), "tls 155648 0 - Live 0x0\n")
        second = {f["id"]: f["fingerprint"] for f in self.box.scan(NOW + 2 * DAY)["findings"]}
        for finding_id in ("runtime:node:26.13.1", "kernel-cve:CVE-2026-145930"):
            self.assertEqual(first[finding_id], second[finding_id], "loading a module or a fresh lookup never changes identity")

    def test_offline_with_no_saved_answers_is_one_quiet_note_and_no_false_alarm(self):
        self.box.mise()
        self.box.feeds.down = OSError("Network is unreachable")
        doc = self.box.scan()
        machine_findings = [f for f in doc["findings"] if f["category"] in ("runtimes", "kernel")]
        self.assertEqual([(f["id"], f["kind"], f["level"]) for f in machine_findings],
                         [("tool:machine-feeds", "tool-machine-feeds-unavailable", "quiet")])
        self.assertEqual(len(self.box.feeds.urls), 1, "the first failure stops the rest")
        self.assertFalse(doc["summary"]["barVisible"])

    def test_offline_with_saved_answers_keeps_the_findings_and_says_when_they_are_from(self):
        self.box.mise()
        self.box.dirty_wrap()
        self.box.scan()
        self.box.feeds.down = OSError("offline")
        doc = self.box.scan(NOW + 2 * DAY)
        self.assertIn("runtime:node:26.13.1", self.ids(doc, "runtime:"))
        self.assertIn("kernel-cve:CVE-2026-145930", self.ids(doc, "kernel-cve:"))
        note = self.finding(doc, "tool:machine-feeds")
        self.assertEqual((note["kind"], note["params"]["savedAt"]), ("tool-machine-feeds-stale", NOW))
        self.assertEqual(doc["machine"]["feeds"], {"state": "stale", "savedAt": NOW, "answered": True})

    def test_a_snooze_survives_a_scan_where_the_lists_are_down(self):
        self.box.mise()
        self.box.scan()
        code, _, _ = self.box.invoke("snooze", "runtime:node:26.13.1", "--days", "7")
        self.assertEqual(code, 0)
        with open(self.box.path("snoozes.json"), encoding="utf-8") as handle:
            self.assertIn("runtime:node:26.13.1", json.load(handle)["snoozes"])
        os.remove(os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel", upstream.CACHE_FILE))
        self.box.feeds.down = OSError("offline")
        self.box.scan(NOW + 60)
        with open(self.box.path("snoozes.json"), encoding="utf-8") as handle:
            self.assertIn("runtime:node:26.13.1", json.load(handle)["snoozes"], "a check that could not run proves nothing")

    def test_a_dismissed_not_loaded_flaw_wakes_when_its_module_loads(self):
        self.box.dirty_wrap()
        doc = self.box.scan()
        finding = self.finding(doc, "kernel-cve:CVE-2026-145930")
        code, _, err = self.box.invoke("dismiss", finding["id"], "--expect", finding["fingerprint"])
        self.assertEqual(code, 0, err)
        self.assertTrue(self.finding(self.box.document(), finding["id"])["dismissed"])
        write(os.path.join(self.box.proc, "modules"), "tls 155648 0 - Live 0x0\n")
        doc = self.box.scan(NOW + 60)
        self.assertFalse(self.finding(doc, finding["id"])["dismissed"])
        self.assertIn({"id": finding["id"], "reason": "urgent"}, doc["summary"]["woke"])

    def test_a_new_flaw_shows_as_new_in_drift(self):
        self.box.scan()
        self.box.dirty_wrap()
        os.remove(os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel", upstream.CACHE_FILE))
        doc = self.box.scan(NOW + 60)
        self.assertIn("kernel-cve:CVE-2026-145930", doc["drift"]["newIds"])
        self.assertTrue(self.finding(doc, "kernel-cve:CVE-2026-145930")["new"])

    def test_both_switches_off_run_nothing_and_send_nothing(self):
        self.box.mise()
        self.box.dirty_wrap()
        for assignment in ("runtimes=off", "kernel_cves=off"):
            code, _, err = self.box.invoke("config", "--set", assignment)
            self.assertEqual(code, 0, err)
        self.box.feeds.urls.clear()
        doc = self.box.scan(NOW + 60)
        self.assertEqual(self.box.feeds.urls, [])
        ran = [c for c in self.box.last_run.calls if c[0] == self.box.mise_path or c[:2] in (["pacman", "-Qo"],)]
        self.assertEqual(ran, [])
        self.assertEqual(self.ids(doc, "runtime:") + self.ids(doc, "kernel-cve:"), [])
        self.assertEqual((doc["config"]["runtimes"], doc["config"]["kernel_cves"]), (False, False))
        self.assertEqual((doc["machine"]["runtimes"], doc["machine"]["kernel"]), (None, None))

    def test_each_switch_is_on_by_default_and_turns_back_on(self):
        self.assertTrue(model.DEFAULT_CONFIG["runtimes"])
        self.assertTrue(model.DEFAULT_CONFIG["kernel_cves"])
        self.box.mise()
        self.box.invoke("config", "--set", "runtimes=off")
        self.assertEqual(self.ids(self.box.scan(), "runtime:"), [])
        self.box.invoke("config", "--set", "runtimes=on")
        self.assertIn("runtime:node:26.13.1", self.ids(self.box.scan(NOW + 60), "runtime:"))

    def test_config_shows_both_switches(self):
        code, out, _ = self.box.invoke("config")
        self.assertEqual(code, 0)
        self.assertIn("runtimes", out)
        self.assertIn("kernel_cves", out)

    def test_the_bar_counts_only_urgent_and_warning_machine_findings(self):
        self.box.dirty_wrap()
        doc = self.box.scan()
        self.assertEqual(self.finding(doc, "kernel-cve:CVE-2026-145930")["level"], "quiet")
        self.assertFalse(doc["summary"]["barVisible"])
        self.box.mise()
        self.assertTrue(self.box.scan(NOW + 60)["summary"]["barVisible"])

    def test_the_document_never_echoes_the_environment_or_a_token(self):
        self.box.mise()
        self.box.dirty_wrap()
        old = dict(os.environ)
        os.environ["NODE_OPTIONS"] = "--require /tmp/evil.js"
        os.environ["GITHUB_TOKEN"] = "ghp_" + "A" * 36
        try:
            doc = self.box.scan()
        finally:
            os.environ.clear()
            os.environ.update(old)
        text = json.dumps(doc)
        self.assertNotIn("ghp_", text)
        self.assertNotIn("evil.js", text)
        for options in self.box.last_run.options:
            if "env" in options:
                self.assertNotIn("GITHUB_TOKEN", options["env"])

    def test_a_token_shaped_install_path_is_redacted_in_proof(self):
        token = "ghp_" + "B" * 36
        listing = {"node": [{"version": "26.13.1", "install_path": f"{self.box.home}/{token}/26.13.1",
                             "installed": True, "active": True}]}
        self.box.mise(json.dumps(listing))
        finding = self.finding(self.box.scan(), "runtime:node:26.13.1")
        self.assertNotIn(token, finding["evidence"]["proof"])

    def test_the_machine_summary_names_what_was_checked(self):
        self.box.mise()
        self.box.dirty_wrap()
        machine = self.box.scan()["machine"]
        self.assertEqual(machine["kernel"]["release"], "7.3.10-4-omarchy")
        self.assertEqual((machine["kernel"]["listed"], machine["kernel"]["flagged"]), (1, 1))
        rows = {(t["tool"], t["version"]): t for t in machine["runtimes"]["tools"]}
        self.assertEqual(rows[("node", "26.13.1")]["status"], "partial", "one Node.js advisory has a range OmaKeel cannot read")
        self.assertTrue(rows[("node", "26.13.1")]["flagged"])
        self.assertFalse(rows[("node", "26.15.1")]["flagged"])
        self.assertEqual(machine["feeds"]["state"], "fresh")


class LevelTests(unittest.TestCase):
    def level(self, kind, **fields):
        base = {"kind": kind, "kev": [], "loaded": False, "fixable": True, "reach": "none", "severity": "High",
                "params": {}, "new": False}
        base.update(fields)
        return model.level_of(base)

    def test_developer_tool_levels(self):
        self.assertEqual(self.level("runtime-cve", loaded=True), "urgent")
        self.assertEqual(self.level("runtime-cve", loaded=False), "warning")
        self.assertEqual(self.level("runtime-cve", fixable=False, loaded=True), "quiet")
        self.assertEqual(self.level("runtime-cve", fixable=False, kev=["CVE-1"], loaded=True), "urgent")
        self.assertEqual(self.level("runtime-cve", fixable=False, kev=["CVE-1"]), "warning")

    def test_kernel_levels_by_exposure(self):
        self.assertEqual(self.level("kernel-cve", reach="exposure-active"), "urgent")
        self.assertEqual(self.level("kernel-cve", reach="exposure-active", fixable=False), "warning")
        self.assertEqual(self.level("kernel-cve", reach="exposure-not-loaded"), "quiet")
        self.assertEqual(self.level("kernel-cve", reach="exposure-unknown"), "quiet")
        self.assertEqual(self.level("kernel-cve", reach="exposure-unknown", severity="Critical"), "warning")
        self.assertEqual(self.level("kernel-cve", reach="exposure-reboot", kev=["CVE-1"]), "warning")
        self.assertEqual(self.level("kernel-cve", reach="exposure-not-loaded", kev=["CVE-1"]), "urgent")

    def test_dismissal_follows_the_one_rule(self):
        for kind, level, block in (("kernel-cve", "urgent", "urgent"), ("kernel-cve", "quiet", None),
                                   ("runtime-cve", "warning", None), ("tool-machine-feeds-stale", "quiet", "coverage"),
                                   ("tool-mise-failed", "quiet", "coverage")):
            with self.subTest(kind=kind, level=level):
                self.assertEqual(snooze.dismiss_refusal({"kind": kind, "level": level}), block)


class ReadOnlyTests(BoxTestCase):
    def test_a_scan_writes_only_under_the_omakeel_folders(self):
        self.box.mise()
        self.box.dirty_wrap()
        before = self.snapshot(self.box.home, skip=("state", "config", "cache"))
        modules = self.snapshot(self.box.modules)
        proc = self.snapshot(self.box.proc)
        self.box.scan()
        self.assertEqual(self.snapshot(self.box.home, skip=("state", "config", "cache")), before)
        self.assertEqual(self.snapshot(self.box.modules), modules)
        self.assertEqual(self.snapshot(self.box.proc), proc)
        self.assertTrue(os.path.exists(os.path.join(self.box.env["XDG_CACHE_HOME"], "omakeel", upstream.CACHE_FILE)))

    def test_no_command_is_run_with_sudo_or_a_shell(self):
        self.box.mise()
        self.box.dirty_wrap()
        self.box.scan()
        for argv in self.box.last_run.calls:
            self.assertNotIn(argv[0], ("sudo", "sh", "bash", "/bin/sh", "doas", "pkexec"))
            if argv[0] in (self.box.mise_path, "pacman") or argv[0].endswith(("node", "python3")):
                runtimes.command(*argv)

    @staticmethod
    def snapshot(root, skip=()):
        out = {}
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not (folder == root and d in skip)]
            for name in files:
                path = os.path.join(folder, name)
                info = os.lstat(path)
                out[path] = (info.st_size, info.st_mtime_ns, stat.S_IMODE(info.st_mode))
        return out


if __name__ == "__main__":
    unittest.main()
