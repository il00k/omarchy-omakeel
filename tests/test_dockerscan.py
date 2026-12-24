"""The opt-in deep Docker scan: Trivy image reports, the risky-settings check, the cache, and their findings.

Nothing here runs Docker or Trivy or touches the network. FakeDocker (from
test_docker.py) answers the docker CLI and plants keys in every container's
environment and command line; FakeTrivy answers `trivy version`, the
database download and `trivy image` from tests/fixtures/trivy-image.json,
which plants a password in every field OmaKeel must drop (Match, Code, Lines,
the image's environment, a misconfiguration's message). A planted value
showing up anywhere fails the test.
"""

import ast
import dataclasses
import json
import os
import re
import stat
import subprocess
import sys
import unittest
from unittest import mock

import support  # noqa: F401  (sets the import path)
from omakeel import cli, collect, docker, dockerscan, model, parse
from test_docker import SECRET, SECRETS, DockerCase, FakeDocker, container_id, go_json, image_id, stamp
from test_intel import DAY, NOW

LIB = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib", "omakeel")
# A password Trivy would print in Match and Code.Lines. Not shaped like any provider key, so only dropping it hides it.
PLANTED = "hunter2-" + "planted-value-" + "x9"
# A key-shaped name for a file inside an image, which redaction must hide.
KEY = SECRET


def report(image, planted=PLANTED, key=KEY):
    return (support.fixture("trivy-image.json").replace("@@IMAGE_HEX@@", image.split(":", 1)[1])
            .replace("@@SECRET@@", planted).replace("@@KEY@@", key))


def real_report(image, vulns=(), misconfigs=()):
    """A report in the exact shape real Trivy 0.77 writes for an image: one os-pkgs entry, and the image's own
    config entry. Rows get the Status Trivy gives them, and an empty list is left out, as Trivy leaves it out."""
    os_pkgs = {"Target": f"{image} (debian 13.8)", "Class": "os-pkgs", "Type": "debian"}
    if vulns:
        os_pkgs["Vulnerabilities"] = [dict({"Status": "fixed" if row.get("FixedVersion") else "affected"}, **row)
                                      for row in vulns]
    config = {"Target": image, "Class": "config", "Type": "dockerfile", "MisconfSummary": {"Successes": 20, "Failures": len(misconfigs)}}
    if misconfigs:
        config["Misconfigurations"] = list(misconfigs)
    return json.dumps({"SchemaVersion": 2, "ArtifactName": image, "ArtifactType": "container_image",
                       "Results": [os_pkgs, config]})


def empty_report(image):
    """A clean image as real Trivy 0.77 reports it: an os-pkgs entry with no holes, and the image config entry."""
    return real_report(image)


def short(image):
    return image.split(":", 1)[1][:12]


class HostDocker(FakeDocker):
    """FakeDocker that also renders docker.HOST_FORMAT, exactly that template and nothing else."""

    def _container_field(self, c, action):
        if action == "__self__":
            return c
        return super()._container_field(c, action)

    def _render(self, fmt, field):
        if fmt != docker.HOST_FORMAT:
            return super()._render(fmt, field)
        c = field("__self__")
        return go_json([c["id"], "/" + c["name"], c["reference"], c.get("privileged", False),
                        c.get("network", "bridge"), [list(m) for m in c.get("mounts", [])]])


class FakeTrivy:
    """trivy version, trivy image --download-db-only and trivy image, from canned answers."""

    def __init__(self):
        self.calls = []
        self.reports = {}               # image id -> report text, an exception, or (code, out, err)
        self.downloaded_at = NOW - 3600  # None: no database on disk yet
        self.java = False               # whether Trivy's Java data is on disk
        self.download = (0, "", "")     # what --download-db-only does
        self.clock = None               # a FakeClock that each image scan moves forward

    def __call__(self, argv):
        self.calls.append(list(argv))
        if argv[1] == "version":
            db = {"Version": 2, "UpdatedAt": stamp(self.downloaded_at - 3600),
                  "DownloadedAt": stamp(self.downloaded_at)} if self.downloaded_at else None
            java = {"DownloadedAt": stamp(NOW - DAY)} if self.java else None
            return 0, json.dumps({"Version": "0.77.0", "VulnerabilityDB": db, "JavaDB": java}), ""
        if "--download-db-only" in argv:
            if isinstance(self.download, BaseException):
                raise self.download
            if self.download[0] == 0:
                self.downloaded_at = NOW
            return self.download
        if self.clock:
            self.clock.now += self.clock.step
        outcome = self.reports.get(argv[-1], None)
        if outcome is None:
            return 0, empty_report(argv[-1]), ""
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome if isinstance(outcome, tuple) else (0, outcome, "")

    def scans(self):
        return [argv for argv in self.calls if argv[1] == "image" and "--download-db-only" not in argv]

    def downloads(self):
        return [argv for argv in self.calls if "--download-db-only" in argv]


class FakeClock:
    def __init__(self, step=0):
        self.now = 1000.0
        self.step = step

    def __call__(self):
        return self.now


class DeepCase(DockerCase):
    def setUp(self):
        super().setUp()
        self.docker = HostDocker()
        self.machine.routes["docker container"] = self.docker
        self.machine.routes["docker image"] = self.docker
        self.trivy = FakeTrivy()
        self.machine.routes["trivy version"] = self.trivy
        self.machine.routes["trivy image"] = self.trivy
        self.machine.tools["trivy"] = "/usr/bin/trivy"
        self.clock = FakeClock()
        self.trivy.clock = self.clock
        hub_deps, clock = self.machine.deps, self.clock
        self.machine.deps = lambda: dataclasses.replace(hub_deps(), clock=clock)

    def turn_on(self):
        code, _, err = self.machine.invoke("config", "--set", "docker_deep=on")
        self.assertEqual(code, 0, err)

    def deep(self, doc=None):
        doc = doc or self.machine.document()
        prefixes = dockerscan.IMAGE_PREFIXES + dockerscan.HOST_PREFIXES + (dockerscan.SCAN_FAILED_PREFIX,)
        return {f["id"]: f for f in doc["findings"]
                if f["id"].startswith(prefixes) or f["id"] in dockerscan.NOTICE_IDS}

    def cache_path(self):
        return os.path.join(self.machine.env["XDG_CACHE_HOME"], "omakeel", dockerscan.CACHE_FILE)

    def write_kev(self, *cves):
        path = os.path.join(self.machine.env["XDG_CACHE_HOME"], "omakeel", "kev.json")
        self.machine.write(path, json.dumps({"fetched_at": NOW, "cves": list(cves)}))

    def shop(self, n=1, running=True, local=False, **container):
        """An image named shop:latest whose report is the fixture, with a container web running it."""
        image = self.docker.image(n, ["shop:latest"] if n == 1 else [f"shop{n}:latest"],
                                  digests=[] if local else None)
        self.trivy.reports[image] = report(image)
        if running:
            self.docker.container(n, "web" if n == 1 else f"web{n}", image, "shop:latest" if n == 1 else f"shop{n}")
            self.docker.containers[-1].update(container)
        return image


# ---- the switch


class SwitchTests(DeepCase):
    def test_the_switch_is_off_by_default_and_the_cli_turns_it_on_and_off(self):
        self.assertIs(model.DEFAULT_CONFIG["docker_deep"], False)
        for value, expected in (("on", True), ("off", False)):
            code, out, _ = self.machine.invoke("config", "--set", f"docker_deep={value}")
            self.assertEqual((code, json.loads(out)["docker_deep"]), (0, expected))
        code, _, err = self.machine.invoke("config", "--set", "docker_deep=maybe")
        self.assertNotEqual(code, 0)
        self.assertIn("on or off", err)

    def test_off_it_runs_no_trivy_and_no_risky_settings_inspect_and_writes_no_cache(self):
        self.shop(privileged=True, network="host", mounts=[("/var/run/docker.sock", "/var/run/docker.sock")])
        doc = self.scan()
        self.assertEqual(self.trivy.calls, [])
        self.assertFalse([a for a in self.docker_commands() if docker.HOST_FORMAT in a])
        self.assertEqual(self.deep(doc), {})
        self.assertEqual(doc["dockerDeep"]["state"], "off")
        self.assertFalse(os.path.exists(self.cache_path()))
        self.assertNotIn("trivy", {row["tool"] for row in doc["prereqs"]})

    def test_on_with_the_docker_check_off_it_runs_nothing(self):
        self.shop(privileged=True)
        self.turn_on()
        self.machine.invoke("config", "--set", "docker=off")
        doc = self.scan()
        self.assertEqual(self.trivy.calls, [])
        # Only the ports check's own `docker ps` runs.
        self.assertEqual([a[1] for a in self.docker_commands()], ["ps"])
        self.assertEqual((self.deep(doc), doc["dockerDeep"]["state"]), ({}, "no-docker"))

    def test_on_while_docker_cannot_be_read_it_runs_nothing_more(self):
        self.shop()
        self.turn_on()
        self.docker.fail = (1, "", "permission denied while trying to connect to the Docker daemon socket\n")
        doc = self.scan()
        self.assertEqual(self.trivy.calls, [])
        # Fails closed: Docker answered but refused, so the deep scan could not run, and the bar must not say clear.
        self.assertEqual(doc["dockerDeep"]["state"], "blocked")
        notice = self.deep(doc)[dockerscan.BLOCKED_ID]
        self.assertEqual((notice["kind"], notice["level"], notice["dismissBlock"]), ("tool-docker-deep-blocked", "quiet", "coverage"))

    def test_docker_not_running_is_silent_like_the_posture_check(self):
        self.shop()
        self.turn_on()
        self.docker.fail = (1, "", "Cannot connect to the Docker daemon. Is the docker daemon running?\n")
        doc = self.scan()
        self.assertEqual((doc["dockerDeep"]["state"], self.deep(doc)), ("no-docker", {}))


# ---- Trivy missing


class MissingTrivyTests(DeepCase):
    def test_without_trivy_one_quiet_note_says_how_to_install_it_and_the_risky_settings_still_work(self):
        del self.machine.tools["trivy"]
        self.shop(privileged=True)
        self.turn_on()
        doc = self.scan()
        found = self.deep(doc)
        self.assertEqual(self.trivy.calls, [])
        note = found[dockerscan.TRIVY_ID]
        self.assertEqual((note["kind"], note["level"], note["fix"]),
                         ("tool-trivy-missing", "quiet", "sudo pacman -Syu --needed trivy"))
        self.assertEqual((note["canDismiss"], note["dismissBlock"]), (False, "coverage"))
        self.assertIn("docker:privileged:web", found)
        self.assertFalse([f for f in found if f.startswith(dockerscan.IMAGE_PREFIXES)])
        row = next(r for r in doc["prereqs"] if r["tool"] == "trivy")
        self.assertEqual((row["present"], row["feature"], row["command"]),
                         (False, "docker_deep", "sudo pacman -Syu --needed trivy"))
        self.assertEqual(doc["dockerDeep"]["trivy"], "missing")
        self.assertFalse(os.path.exists(self.cache_path()))


# ---- what an image report becomes


class ImageTests(DeepCase):
    def test_known_security_holes_become_one_card_per_image_with_each_cve_listed(self):
        image = self.shop()
        self.turn_on()
        found = self.deep(self.scan())
        vulns = found[f"docker:vuln:{short(image)}"]
        self.assertEqual((vulns["kind"], vulns["category"], vulns["severity"]), ("docker-image-vulns", "docker", "Critical"))
        self.assertEqual(vulns["cves"], ["CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333", "CVE-2026-5555"])
        p = vulns["params"]
        # The duplicate is counted once, the GHSA id counted but never linked, and the hostile row's fixed version,
        # unsafe to show, still counts as a fix.
        self.assertEqual((p["critical"], p["high"], p["fixable"], p["total"]), (1, 4, 4, 5))
        self.assertEqual((p["image"], p["imageId"], p["local"]), ("shop:latest", short(image), False))
        details = {d["id"]: d for d in vulns["cveDetails"]}
        self.assertEqual(details["CVE-2026-1111"], {"id": "CVE-2026-1111", "type": "unknown", "advisory": "openssl 3.5.1-1",
                                                    "fixed": "3.5.1-2", "status": "Critical"})
        self.assertEqual(details["CVE-2026-3333"]["fixed"], "1.3.1, 1.4.0")
        self.assertIsNone(details["CVE-2026-2222"]["fixed"])
        self.assertEqual((vulns["reach"], vulns["loaded"], vulns["fixable"]), ("container", True, True))
        self.assertEqual(vulns["fix"], "docker pull shop:latest")
        self.assertEqual(vulns["level"], "warning")

    def test_hostile_package_names_and_versions_never_reach_the_document(self):
        self.shop()
        self.turn_on()
        text = json.dumps(self.scan())
        for hostile in ("rm -rf", "$(id)", "`id`", "bad name"):
            self.assertNotIn(hostile, text)

    def test_scoring_puts_known_exploited_and_running_first(self):
        cases = (
            ({"running": True, "kev": True}, "urgent"),
            ({"running": False, "kev": True}, "warning"),
            ({"running": True, "kev": False}, "warning"),
            ({"running": False, "kev": False}, "quiet"),
        )
        for case, level in cases:
            with self.subTest(case):
                self.setUp()
                if case["kev"]:
                    self.write_kev("CVE-2026-1111")
                image = self.shop(running=case["running"])
                self.turn_on()
                vulns = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
                self.assertEqual(vulns["level"], level)
                self.assertEqual(vulns["kev"], ["CVE-2026-1111"] if case["kev"] else [])

    def test_only_unfixed_holes_stay_quiet_even_when_running(self):
        image = self.shop()
        self.trivy.reports[image] = real_report(image, [
            {"VulnerabilityID": "CVE-2026-7777", "PkgName": "libx", "InstalledVersion": "1", "Severity": "CRITICAL"}])
        self.turn_on()
        vulns = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((vulns["level"], vulns["fixable"], vulns["fix"]), ("quiet", False, None))

    def test_the_kev_list_is_read_even_when_the_host_cve_check_is_off(self):
        self.write_kev("CVE-2026-1111")
        image = self.shop()
        self.turn_on()
        self.machine.invoke("config", "--set", "host_cves=off")
        vulns = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((vulns["kev"], vulns["level"]), (["CVE-2026-1111"], "urgent"))

    def test_an_image_built_on_this_computer_offers_no_pull(self):
        image = self.shop(local=True)
        self.turn_on()
        vulns = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((vulns["fix"], vulns["params"]["local"]), (None, True))

    def test_the_same_cve_in_two_images_gives_two_cards_that_never_share_an_id(self):
        first, second = self.shop(1), self.shop(2)
        self.turn_on()
        doc = self.scan()
        found = self.deep(doc)
        ids = [f"docker:vuln:{short(first)}", f"docker:vuln:{short(second)}"]
        self.assertTrue(all(i in found for i in ids))
        self.assertNotEqual(*ids)
        self.assertEqual(len({f["id"] for f in doc["findings"]}), len(doc["findings"]))
        for i in ids:
            self.assertIn("CVE-2026-1111", found[i]["cves"])
        # Removing one image resolves only its own cards.
        del self.docker.images[second]
        self.docker.containers = [c for c in self.docker.containers if c["image"] != second]
        doc = self.scan(now=NOW + 60)
        self.assertIn(ids[1], doc["drift"]["resolvedIds"])
        self.assertNotIn(ids[0], doc["drift"]["resolvedIds"])
        self.assertIn(ids[0], self.deep(doc))

    def test_root_and_other_build_settings_get_plain_quiet_cards_from_the_image_only(self):
        image = self.shop()
        self.turn_on()
        found = self.deep(self.scan())
        root = found[f"docker:root:{short(image)}"]
        self.assertEqual((root["kind"], root["level"]), ("docker-image-root", "quiet"))
        other = found[f"docker:misconfig:{short(image)}"]
        # The MEDIUM one is dropped, and an example Dockerfile shipped inside the image is never counted.
        self.assertEqual((other["params"]["checks"], other["level"]), (["DS-0029"], "quiet"))
        self.assertNotIn("usr/share/doc", json.dumps(found))

    def test_files_that_look_like_keys_are_named_by_path_and_rule_only(self):
        image = self.shop()
        self.turn_on()
        found = self.deep(self.scan())
        secret = found[f"docker:secret:{short(image)}"]
        self.assertEqual((secret["kind"], secret["level"], secret["severity"]), ("docker-image-secret", "warning", "Critical"))
        self.assertEqual(secret["params"]["count"], 2)
        self.assertIn("/app/config/.env", secret["params"]["files"])
        self.assertEqual(secret["params"]["rules"], ["aws-secret-access-key", "private-key"])
        self.assertIn("a file OmaKeel will not name", secret["evidence"]["proof"])
        self.assertTrue(secret["canDismiss"])


# ---- secrets never kept


class RedactionTests(DeepCase):
    def test_a_planted_password_appears_nowhere_omakeel_writes_or_prints(self):
        image = self.shop(privileged=True, mounts=[("/var/run/docker.sock", "/var/run/docker.sock")])
        self.turn_on()
        code, scan_out, scan_err = self.machine.invoke("scan")
        self.assertEqual(code, 0, scan_err)
        _, status, status_err = self.machine.invoke("status", "--json")
        parsed = dockerscan.parse_report(report(image), image)
        with open(self.cache_path(), encoding="utf-8") as handle:
            cache = handle.read()
        doc = self.machine.document()
        outputs = {
            "parsed": json.dumps(parsed), "cache": cache, "document": json.dumps(doc),
            "board view": json.dumps(doc["dockerDeep"]), "status": status, "logs": scan_out + scan_err + status_err,
            "commands": json.dumps(self.machine.runs.calls),
        }
        for where, text in outputs.items():
            for planted in (PLANTED, KEY, KEY.lower()) + SECRETS:
                self.assertNotIn(planted, text, where)
            self.assertNotIn("SHOP_API_KEY", text, where)
            self.assertNotIn("BEGIN PRIVATE KEY", text, where)

    def test_parsed_secrets_keep_only_the_allowlisted_fields(self):
        image = image_id(1)
        parsed = dockerscan.parse_report(report(image), image)
        self.assertEqual({key for s in parsed["secrets"] for key in s}, {"path", "rule", "category", "severity"})
        self.assertEqual(parsed["secrets"][0], {"path": "/app/config/.env", "rule": "aws-secret-access-key",
                                                "category": "AWS", "severity": "Critical"})
        self.assertEqual(parsed["secrets"][1]["path"], "")
        self.assertEqual({key for v in parsed["vulns"] for key in v}, {"id", "pkg", "installed", "fixed", "severity"})
        self.assertEqual(set(parsed), {"vulns", "vulnCount", "cves", "critical", "fixable", "holes", "secrets",
                                       "secretCount", "misconfigs"})

    def test_an_error_from_trivy_never_carries_its_output_into_the_document(self):
        image = self.shop()
        self.trivy.reports[image] = (1, "", f"FATAL secret {PLANTED} in layer")
        self.turn_on()
        text = json.dumps(self.scan())
        self.assertNotIn(PLANTED, text)
        self.assertIn(f"tool:docker-scan:{short(image)}", text)


# ---- failures, limits and the time budget


class FailureTests(DeepCase):
    def failed(self, outcome):
        image = self.shop()
        other = self.shop(2)
        self.trivy.reports[image] = outcome
        self.turn_on()
        found = self.deep(self.scan())
        return found, image, other

    def test_a_timeout_garbage_huge_or_hostile_json_is_one_could_not_scan_row_for_that_image_only(self):
        outcomes = {
            "timed-out": subprocess.TimeoutExpired(["trivy"], 240),
            "error": OSError("boom"),
            "unreadable": "this is not json",
            "busy": (1, "", "FATAL unable to initialize fanal cache: cache may be in use by another process: timeout"),
            "space": (1, "", "FATAL failed to copy: write /tmp/trivy-1/cached-file-2: disk quota exceeded"),
            "too-much-output": "x" * (dockerscan.MAX_TRIVY_OUTPUT + 1),
        }
        nested = "[" * 100000 + "]" * 100000
        for reason, outcome in list(outcomes.items()) + [("unreadable", nested), ("unreadable", '{"Results": NaN}'),
                                                          ("unreadable", '{"Results": {"a": 1}}'),
                                                          ("unreadable", "[1, 2]")]:
            with self.subTest(reason):
                self.setUp()
                found, image, other = self.failed(outcome)
                row = found[f"tool:docker-scan:{short(image)}"]
                self.assertEqual((row["kind"], row["level"], row["params"]["reason"]),
                                 ("tool-docker-scan-failed", "quiet", reason))
                self.assertEqual((row["canDismiss"], row["dismissBlock"]), (False, "coverage"))
                self.assertFalse([f for f in found if f.startswith(dockerscan.IMAGE_PREFIXES) and short(image) in f])
                self.assertIn(f"docker:vuln:{short(other)}", found)

    def test_a_failed_image_is_never_called_all_clear_and_keeps_its_snooze(self):
        image = self.shop()
        self.turn_on()
        self.scan()
        vuln_id = f"docker:vuln:{short(image)}"
        code, _, err = self.machine.invoke("snooze", vuln_id, "--days", "7")
        self.assertEqual(code, 0, err)
        os.unlink(self.cache_path())
        self.trivy.reports[image] = subprocess.TimeoutExpired(["trivy"], 240)
        doc = self.scan(now=NOW + 60)
        self.assertNotIn(vuln_id, self.deep(doc))
        self.assertNotIn(vuln_id, doc["drift"]["newIds"])
        self.assertIn(vuln_id, self.stored_snoozes())
        self.assertEqual(doc["dockerDeep"]["failed"], 1)

    def test_an_image_that_failed_is_not_read_again_the_same_day_so_the_others_get_the_time(self):
        image = self.shop()
        self.trivy.reports[image] = (1, "", "FATAL write /tmp/x: disk quota exceeded")
        self.turn_on()
        self.scan()
        self.trivy.calls.clear()
        doc = self.scan(now=NOW + 60)
        self.assertEqual(self.trivy.calls, [])
        self.assertEqual(self.deep(doc)[f"tool:docker-scan:{short(image)}"]["params"]["reason"], "space")
        self.trivy.reports[image] = report(image)
        doc = self.scan(now=NOW + DAY)
        self.assertIn(f"docker:vuln:{short(image)}", self.deep(doc))

    def test_a_busy_trivy_is_tried_again_on_the_next_scan(self):
        image = self.shop()
        self.trivy.reports[image] = (1, "", "cache may be in use by another process")
        self.turn_on()
        self.scan()
        self.trivy.reports[image] = report(image)
        self.assertIn(f"docker:vuln:{short(image)}", self.deep(self.scan(now=NOW + 60)))

    def test_an_image_cut_short_by_the_scan_s_time_waits_and_is_not_called_failed(self):
        first, second = self.shop(1), self.shop(2)
        self.clock.step = dockerscan.BUDGET_SECONDS - dockerscan.MIN_IMAGE_SECONDS - 10
        self.trivy.reports[first] = subprocess.TimeoutExpired(["trivy"], 40)
        self.turn_on()
        doc = self.scan()
        found = self.deep(doc)
        self.assertNotIn(f"tool:docker-scan:{short(first)}", found)
        self.assertEqual(doc["dockerDeep"]["pending"], 1)
        self.assertIn(f"docker:vuln:{short(second)}", found)

    def test_trivy_ending_on_its_own_timeout_inside_a_shortened_run_waits_and_is_not_kept(self):
        # Trivy's --timeout is 5s inside OmaKeel's, so it exits non-zero first instead of being killed.
        first, second = self.shop(1), self.shop(2)
        self.clock.step = dockerscan.BUDGET_SECONDS - dockerscan.MIN_IMAGE_SECONDS - 10
        self.trivy.reports[first] = (1, "", "FATAL image scan error: context deadline exceeded")
        self.turn_on()
        doc = self.scan()
        self.assertNotIn(f"tool:docker-scan:{short(first)}", self.deep(doc))
        self.assertEqual(doc["dockerDeep"]["pending"], 1)
        with open(self.cache_path(), encoding="utf-8") as handle:
            self.assertNotIn(first, json.load(handle)["images"])
        # The next scan reads it with the full time.
        self.clock.step = 0
        self.trivy.reports[first] = report(first)
        self.trivy.calls.clear()
        doc = self.scan(now=NOW + 60)
        self.assertEqual([a[-1] for a in self.trivy.scans()], [first])
        self.assertIn(f"docker:vuln:{short(first)}", self.deep(doc))

    def test_any_failure_in_a_shortened_run_is_shown_but_never_kept_for_the_day(self):
        first, second = self.shop(1), self.shop(2)
        self.clock.step = dockerscan.BUDGET_SECONDS - dockerscan.MIN_IMAGE_SECONDS - 10
        self.trivy.reports[first] = (1, "", "FATAL something else")
        self.trivy.reports[second] = (1, "", "FATAL something else")
        self.turn_on()
        doc = self.scan()
        failed = [i for i in (first, second) if f"tool:docker-scan:{short(i)}" in self.deep(doc)]
        self.assertEqual(len(failed), 2)
        with open(self.cache_path(), encoding="utf-8") as handle:
            kept = json.load(handle)["images"]
        # The first image had the full time, so its failure is kept; the shortened one is not.
        read_first = self.trivy.scans()[0][-1]
        self.assertEqual(set(kept), {read_first})

    def test_trivy_s_own_timeout_message_is_called_timed_out(self):
        ok, reason, _ = dockerscan._run(lambda argv, timeout: (1, "", "context deadline exceeded"), ["trivy"], 240)
        self.assertEqual((ok, reason), (False, "timed-out"))

    def test_images_that_do_not_fit_the_time_budget_wait_for_the_next_scan(self):
        self.clock.step = 200
        images = [self.shop(n) for n in (1, 2, 3, 4)]
        self.turn_on()
        doc = self.scan()
        read = {a[-1] for a in self.trivy.scans()}
        self.assertEqual(len(read), 2)
        pending = self.deep(doc)[dockerscan.PENDING_ID]
        self.assertEqual((pending["kind"], pending["level"], pending["params"]), ("tool-docker-scan-pending", "quiet", {"count": 2}))
        self.assertEqual(doc["dockerDeep"]["pending"], 2)
        # The next scan reads only the two that waited.
        self.trivy.calls.clear()
        doc = self.scan(now=NOW + 60)
        self.assertEqual({a[-1] for a in self.trivy.scans()}, set(images) - read)
        self.assertNotIn(dockerscan.PENDING_ID, self.deep(doc))
        self.assertTrue(all(f"docker:vuln:{short(i)}" in self.deep(doc) for i in images))

    def test_images_that_waited_prove_nothing_and_the_ones_read_prove_only_themselves(self):
        self.clock.step = 200
        images = [self.shop(n) for n in (1, 2, 3)]
        facts = collect.collect_facts(model.normalize_config({"docker_deep": True}), NOW,
                                      collect.state.Paths(self.machine.env), self.machine.deps())
        settled = model.settled(facts)
        read = [a[-1] for a in self.trivy.scans()]
        self.assertEqual(len(read), 2)
        self.assertNotIn(dockerscan.VULN_PREFIX, settled)
        for image in images:
            self.assertEqual(f"docker:vuln:{short(image)}" in settled, image in read)

    def test_every_command_carries_a_timeout_inside_the_budget(self):
        seen = []
        self.shop()
        self.turn_on()

        def record(argv, timeout, **_):
            seen.append((argv[0], timeout))
            return self.machine.routes["trivy image" if argv[:2] == ["trivy", "image"] else
                                       "trivy version" if argv[0] == "trivy" else
                                       "docker container" if argv[1:2] == ["container"] else
                                       "docker image" if argv[1:2] == ["image"] else "docker ps"](argv) \
                if argv[0] in ("trivy", "docker") and argv[1:2] != ["ps"] else (0, "", "")
        deps = dataclasses.replace(self.machine.deps(), run=record)
        collect.collect_facts(model.normalize_config({"docker_deep": True}), NOW, collect.state.Paths(self.machine.env), deps)
        trivy = [t for name, t in seen if name == "trivy"]
        self.assertTrue(trivy)
        self.assertTrue(all(0 < t <= dockerscan.BUDGET_SECONDS for t in trivy), trivy)


# ---- the cache and the vulnerability data


class CacheTests(DeepCase):
    def test_a_second_scan_the_same_day_reads_no_image_and_runs_no_trivy(self):
        self.shop()
        self.turn_on()
        first = self.deep(self.scan())
        self.trivy.calls.clear()
        second = self.deep(self.scan(now=NOW + 3600))
        self.assertEqual(self.trivy.calls, [])
        self.assertEqual(first.keys(), second.keys())
        self.assertEqual(self.machine.document()["dockerDeep"]["db"], "fresh")

    def test_the_cache_is_private_versioned_and_keyed_by_image_id(self):
        image = self.shop()
        self.turn_on()
        self.scan()
        mode = stat.S_IMODE(os.stat(self.cache_path()).st_mode)
        self.assertEqual(mode, 0o600)
        with open(self.cache_path(), encoding="utf-8") as handle:
            cache = json.load(handle)
        self.assertEqual(cache["schema"], dockerscan.CACHE_SCHEMA)
        self.assertEqual(list(cache["images"]), [image])

    def test_after_a_day_or_for_a_new_copy_of_the_image_it_scans_again(self):
        image = self.shop()
        self.turn_on()
        self.scan()
        self.trivy.calls.clear()
        self.scan(now=NOW + DAY)
        self.assertEqual([a[-1] for a in self.trivy.scans()], [image])
        # The tag moves to a new copy: only that one is read.
        self.trivy.calls.clear()
        newer = self.docker.image(9, ["shop:latest"])
        self.docker.images[image]["tags"] = []
        self.docker.containers[0]["image"] = newer
        self.trivy.reports[newer] = report(newer)
        doc = self.scan(now=NOW + DAY + 60)
        self.assertEqual([a[-1] for a in self.trivy.scans()], [newer])
        self.assertIn(f"docker:vuln:{short(newer)}", self.deep(doc))

    def test_a_corrupt_old_or_tampered_cache_is_ignored_and_never_trusted(self):
        image = self.shop()
        self.turn_on()
        tampered = {"schema": dockerscan.CACHE_SCHEMA, "images": {image: {"scannedAt": NOW, "report": {
            "vulns": [{"id": "CVE-2026-9999", "pkg": "x; rm -rf ~", "installed": PLANTED + " $(id)", "fixed": "", "severity": "Critical",
                       "Match": PLANTED}],
            "vulnCount": 1, "secrets": [{"path": "/x", "rule": "r", "category": "c", "severity": "High", "Match": PLANTED,
                                         "Code": {"Lines": [PLANTED]}}],
            "secretCount": 1, "misconfigs": []}}}}
        for content in ("not json{", json.dumps({"schema": 0, "images": {}}), json.dumps([1]), json.dumps(tampered),
                        json.dumps({"schema": dockerscan.CACHE_SCHEMA, "images": {"../../etc": {}}, "dbAttemptAt": "x"})):
            with self.subTest(content[:30]):
                self.machine.write(self.cache_path(), content)
                text = json.dumps(self.scan())
                self.assertNotIn(PLANTED, text)
                self.assertNotIn("rm -rf", text)
                self.assertNotIn("$(id)", text)

    def test_a_cache_file_that_is_a_symlink_is_never_followed(self):
        self.shop()
        self.turn_on()
        target = os.path.join(self.machine.root, "elsewhere.json")
        self.machine.write(target, json.dumps({"schema": dockerscan.CACHE_SCHEMA, "images": {}}))
        os.makedirs(os.path.dirname(self.cache_path()), exist_ok=True)
        os.symlink(target, self.cache_path())
        self.scan()
        self.assertTrue(self.trivy.scans())
        self.assertFalse(os.path.islink(self.cache_path()))

    def test_without_trivy_s_java_data_java_archives_are_skipped_and_the_rest_is_still_read(self):
        self.shop()
        self.turn_on()
        doc = self.scan()
        argv = self.trivy.scans()[0]
        skipped = [argv[i + 1] for i, word in enumerate(argv) if word == "--skip-files"]
        self.assertEqual(skipped, ["**/*.jar", "**/*.war", "**/*.ear", "**/*.par"])
        self.assertLess(argv.index("--skip-files"), argv.index("--"))
        self.assertEqual(self.trivy.downloads(), [])
        self.assertFalse([a for a in self.trivy.calls if "--download-java-db-only" in a])
        self.assertIs(doc["dockerDeep"]["java"], False)
        # A scan served from the cache still knows.
        self.assertIs(self.scan(now=NOW + 60)["dockerDeep"]["java"], False)

    def test_with_trivy_s_java_data_java_archives_are_read(self):
        self.trivy.java = True
        self.shop()
        self.turn_on()
        doc = self.scan()
        self.assertNotIn("--skip-files", self.trivy.scans()[0])
        self.assertIs(doc["dockerDeep"]["java"], True)
        self.assertIs(self.scan(now=NOW + 60)["dockerDeep"]["java"], True)

    def test_fresh_data_is_not_downloaded_again(self):
        self.shop()
        self.turn_on()
        self.scan()
        self.assertEqual(self.trivy.downloads(), [])
        self.assertTrue(all("--skip-db-update" in a for a in self.trivy.scans()))

    def test_every_trivy_call_in_a_scan_carries_config_dev_null(self):
        self.trivy.downloaded_at = NOW - 2 * DAY
        self.shop()
        self.turn_on()
        self.scan()
        kinds = {("db" if "--download-db-only" in a else a[1]) for a in self.trivy.calls}
        self.assertEqual(kinds, {"version", "db", "image"})
        for argv in self.trivy.calls:
            self.assertEqual(argv[argv.index("--config") + 1], "/dev/null", argv)

    def test_old_data_is_refreshed_once_a_day_before_any_image_is_read(self):
        self.trivy.downloaded_at = NOW - 2 * DAY
        self.shop()
        self.turn_on()
        doc = self.scan()
        self.assertEqual(len(self.trivy.downloads()), 1)
        kinds = [a[1] if "--download-db-only" not in a else "db" for a in self.trivy.calls]
        self.assertEqual(kinds, ["version", "db", "image"])
        self.assertEqual(doc["dockerDeep"]["db"], "fresh")

    def test_offline_with_old_data_it_scans_with_that_data_and_says_so_plainly(self):
        self.trivy.downloaded_at = NOW - 3 * DAY
        self.trivy.download = (1, "", "FATAL failed to download vulnerability DB: dial tcp: no such host")
        image = self.shop()
        self.turn_on()
        doc = self.scan()
        note = self.deep(doc)[dockerscan.DB_ID]
        self.assertEqual((note["kind"], note["level"]), ("tool-trivy-db-stale", "quiet"))
        self.assertIn(f"docker:vuln:{short(image)}", self.deep(doc))
        # It does not try the download again until a day has passed.
        os.unlink(self.cache_path())
        self.machine.write(self.cache_path(), json.dumps({"schema": dockerscan.CACHE_SCHEMA, "dbAttemptAt": NOW, "images": {}}))
        self.trivy.calls.clear()
        self.scan(now=NOW + 3600)
        self.assertEqual(self.trivy.downloads(), [])
        self.assertTrue(self.trivy.scans())

    def test_with_no_data_at_all_and_no_network_no_image_is_read_and_one_note_says_why(self):
        self.trivy.downloaded_at = None
        self.trivy.download = subprocess.TimeoutExpired(["trivy"], 240)
        self.shop(privileged=True)
        self.turn_on()
        doc = self.scan()
        found = self.deep(doc)
        self.assertEqual(found[dockerscan.DB_ID]["kind"], "tool-trivy-db-failed")
        self.assertEqual(self.trivy.scans(), [])
        self.assertIn("docker:privileged:web", found)
        self.assertNotIn(dockerscan.VULN_PREFIX, " ".join(found))


# ---- running containers' risky settings


class HostTests(DeepCase):
    def test_privileged_host_network_and_the_docker_socket_are_each_their_own_card(self):
        self.shop(privileged=True, network="host", mounts=[("/var/run/docker.sock", "/var/run/docker.sock"),
                                                            ("/home/alice/site", "/srv")])
        self.turn_on()
        found = self.deep(self.scan())
        expected = {"docker:privileged:web": ("docker-privileged", "warning"),
                    "docker:socket:web": ("docker-socket", "warning"),
                    "docker:hostnet:web": ("docker-host-network", "quiet")}
        for finding_id, (kind, level) in expected.items():
            self.assertEqual((found[finding_id]["kind"], found[finding_id]["level"]), (kind, level))
            self.assertEqual(found[finding_id]["params"], {"container": "web", "image": "shop:latest"})
            self.assertIsNone(found[finding_id]["fix"])

    def test_every_way_the_socket_is_shared_is_caught_and_ordinary_folders_are_not(self):
        shared = [("/run/docker.sock", "/var/run/docker.sock"), ("/var/run/docker.sock", "/tmp/d.sock"),
                  ("/run/user/1000/docker.sock", "/run/docker.sock"), ("/var/run", "/host/run"), ("/run", "/x"),
                  ("/", "/host"), ("/srv/data", "/var/run/docker.sock")]
        for mount in shared:
            with self.subTest(mount):
                self.setUp()
                self.shop(mounts=[mount])
                self.turn_on()
                self.assertIn("docker:socket:web", self.deep(self.scan()))
        for mount in (("/home/alice/site", "/srv"), ("/var/lib/docker/volumes/x/_data", "/data"), ("/run/media", "/m")):
            with self.subTest(mount):
                self.setUp()
                self.shop(mounts=[mount])
                self.turn_on()
                self.assertNotIn("docker:socket:web", self.deep(self.scan()))

    def test_an_ordinary_container_has_no_risky_setting_card(self):
        self.shop(network="bridge")
        self.turn_on()
        self.assertFalse([f for f in self.deep(self.scan()) if f.startswith(dockerscan.HOST_PREFIXES)])

    def test_the_risky_settings_check_reads_only_its_own_fields_never_the_environment(self):
        self.shop(privileged=True)
        self.turn_on()
        self.scan()
        host = [a for a in self.docker_commands() if docker.HOST_FORMAT in a]
        self.assertEqual(len(host), 1)
        self.assertEqual(docker.command(*host[0][1:]), host[0])
        text = json.dumps(self.machine.document())
        for planted in SECRETS + ("ANTHROPIC_API_KEY", "--password", "API_TOKEN"):
            self.assertNotIn(planted, text)

    def test_the_template_names_only_the_allowed_fields(self):
        fields = set(re.findall(r"(\$m)?(\.[A-Za-z.]+)", docker.HOST_FORMAT))
        named = {(m or "") + f for m, f in fields}
        self.assertEqual(named, {".Id", ".Name", ".Config.Image", ".HostConfig.Privileged", ".HostConfig.NetworkMode",
                                 ".Mounts", "$m.Source", "$m.Destination"})
        for forbidden in (".Config.Env", "{{json .}}", "{{json . }}", "{{.}}", ".Env", ".Cmd", ".Args", ".Labels",
                          "json .HostConfig}}", "json .Mounts}}", ".HostConfig.Binds"):
            self.assertNotIn(forbidden, docker.HOST_FORMAT)

    def test_a_failed_inspect_is_one_quiet_note_and_keeps_snoozes(self):
        self.shop(privileged=True)
        self.turn_on()
        self.scan()
        self.machine.invoke("snooze", "docker:privileged:web", "--days", "7")
        real = self.docker

        def failing(argv):
            if docker.HOST_FORMAT in argv:
                return 0, "garbage\n", ""
            return real(argv)
        self.machine.routes["docker container"] = failing
        doc = self.scan(now=NOW + 60)
        note = self.deep(doc)[dockerscan.HOST_FAILED_ID]
        self.assertEqual((note["kind"], note["level"]), ("tool-docker-host-failed", "quiet"))
        self.assertIn("docker:privileged:web", self.stored_snoozes())

    def test_host_lines_end_only_at_a_newline(self):
        line = go_json([container_id(1), "/web", "nginx", True, "host\x85" + container_id(2), []])
        found = dockerscan.parse_host(line + "\n" + go_json([container_id(3), "/db", "x", False, "bridge", []]) + "\r\n")
        self.assertEqual([(c["name"], c["privileged"], c["network"]) for c in found],
                         [("web", True, ""), ("db", False, "bridge")])
        with self.assertRaises(parse.ParseError):
            dockerscan.parse_host("garbage\n")


# ---- pin, dismiss, snooze and drift


class LifecycleTests(DeepCase):
    def test_a_warning_can_be_dismissed_as_expected_and_stays_dismissed_while_cached(self):
        self.shop(privileged=True)
        self.turn_on()
        warnings = self.scan()["summary"]["warning"]
        code, _, err = self.machine.invoke("dismiss", "docker:privileged:web")
        self.assertEqual(code, 0, err)
        doc = self.scan(now=NOW + 60)
        self.assertTrue(self.deep(doc)["docker:privileged:web"]["dismissed"])
        self.assertEqual((doc["summary"]["warning"], doc["summary"]["dismissed"]), (warnings - 1, 1))

    def test_an_urgent_card_and_a_coverage_note_cannot_be_dismissed(self):
        self.write_kev("CVE-2026-1111")
        image = self.shop()
        self.trivy.reports[self.shop(2)] = "garbage"
        self.turn_on()
        self.scan()
        for finding_id in (f"docker:vuln:{short(image)}", f"tool:docker-scan:{short(image_id(2))}"):
            code, _, _ = self.machine.invoke("dismiss", finding_id)
            self.assertEqual(code, cli.EXIT_REFUSED, finding_id)

    def test_a_new_card_is_drift_and_a_removed_container_resolves_its_cards(self):
        self.turn_on()
        self.scan()
        self.shop(privileged=True)
        doc = self.scan(now=NOW + 60)
        self.assertIn("docker:privileged:web", doc["drift"]["newIds"])
        self.docker.containers.clear()
        doc = self.scan(now=NOW + 120)
        self.assertIn("docker:privileged:web", doc["drift"]["resolvedIds"])

    def test_a_snooze_wakes_when_a_new_security_hole_is_listed(self):
        image = self.shop()
        self.turn_on()
        self.scan()
        vuln_id = f"docker:vuln:{short(image)}"
        self.machine.invoke("snooze", vuln_id, "--days", "30")
        self.assertTrue(self.deep(self.scan(now=NOW + 60))[vuln_id]["snoozed"])
        os.unlink(self.cache_path())
        self.trivy.reports[image] = report(image).replace("CVE-2026-2222", "CVE-2026-8888")
        doc = self.scan(now=NOW + 120)
        self.assertFalse(self.deep(doc)[vuln_id]["snoozed"])
        self.assertIn(vuln_id, [w["id"] for w in doc["summary"]["woke"]])

    def test_a_container_stopping_never_changes_the_image_fingerprint(self):
        image = self.shop()
        self.turn_on()
        before = self.deep(self.scan())[f"docker:vuln:{short(image)}"]["fingerprint"]
        self.docker.containers[0]["running"] = False
        after = self.deep(self.scan(now=NOW + 60))[f"docker:vuln:{short(image)}"]
        self.assertEqual((after["fingerprint"], after["loaded"]), (before, False))


# ---- the board's summary


class ViewTests(DeepCase):
    def test_the_board_card_gets_counts_and_times_and_nothing_else(self):
        self.shop(privileged=True)
        self.shop(2, running=False)
        self.turn_on()
        view = self.scan()["dockerDeep"]
        self.assertEqual(view, {
            "state": "ok", "scannedAt": NOW, "trivy": "ok", "db": "fresh", "dbUpdatedAt": NOW - 7200,
            "images": 2, "read": 2, "pending": 0, "failed": 0, "lastRead": NOW, "withVulns": 2, "withSecrets": 2,
            "kev": 0, "containers": 1, "risky": 1, "hostNetwork": 0, "host": "ok", "hostComplete": True, "hostUnchecked": 0, "imagesUnread": 0,
            "java": False, "over": 0,
            "kevStatus": "unavailable",
        })


# ---- review findings (Cursor Bugbot on #41)


class ReviewTests(DeepCase):
    def test_images_past_the_cap_are_counted_as_not_checked_and_prove_nothing(self):
        images = [self.shop(n, running=False) for n in (1, 2, 3)]
        self.turn_on()
        with mock.patch.object(dockerscan, "MAX_IMAGES", 2):
            doc = self.scan()
        self.assertEqual((doc["dockerDeep"]["images"], doc["dockerDeep"]["over"]), (2, 1))
        self.assertEqual(len(self.trivy.scans()), 2)
        self.assertTrue(any(f"docker:vuln:{short(i)}" in self.deep(doc) for i in images))

    def test_a_scan_served_from_the_cache_still_says_the_data_is_older(self):
        self.trivy.downloaded_at = NOW - 3 * DAY
        self.trivy.download = (1, "", "offline")
        self.shop()
        self.turn_on()
        self.scan()
        self.trivy.calls.clear()
        doc = self.scan(now=NOW + 60)
        self.assertEqual(self.trivy.calls, [])
        self.assertEqual(doc["dockerDeep"]["db"], "stale")
        self.assertEqual(self.deep(doc)[dockerscan.DB_ID]["kind"], "tool-trivy-db-stale")

    def test_a_known_exploited_cve_past_the_detail_cap_is_still_urgent_and_listed(self):
        self.write_kev("CVE-2026-3333")
        image = self.shop()
        self.turn_on()
        with mock.patch.object(dockerscan, "MAX_VULNS", 1):
            vulns = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((vulns["level"], vulns["kev"]), ("urgent", ["CVE-2026-3333"]))
        self.assertIn("CVE-2026-3333", [d["id"] for d in vulns["cveDetails"]])
        self.assertIn("CVE-2026-3333", vulns["cves"])

    def test_the_pull_names_the_tag_the_running_container_uses(self):
        image = self.docker.image(1, ["shop:old", "shop:2"])
        self.trivy.reports[image] = report(image)
        self.docker.container(1, "web", image, "shop:2")
        self.turn_on()
        vulns = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        # The title names the image itself; the pull names the tag the running container started from.
        self.assertEqual((vulns["fix"], vulns["params"]["image"]), ("docker pull shop:2", "shop:old"))

    def test_a_container_pinned_to_one_copy_gets_no_pull(self):
        image = self.docker.image(1, ["shop:latest"])
        self.trivy.reports[image] = report(image)
        self.docker.container(1, "web", image, "shop@" + image)
        self.turn_on()
        vulns = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((vulns["fix"], vulns["pinned"]), (None, True))
        self.assertNotIn("pinned", vulns["params"])

    def test_a_running_container_that_could_not_be_read_means_no_all_clear(self):
        # Too many mounts to read: that container is left out, the others are still checked.
        self.shop(1, mounts=[(f"/srv/{n}", f"/m/{n}") for n in range(dockerscan.MAX_MOUNTS + 1)], privileged=True)
        self.shop(2)
        self.turn_on()
        doc = self.scan()
        view = doc["dockerDeep"]
        self.assertEqual((view["hostComplete"], view["hostUnchecked"], view["containers"]), (False, 1, 1))
        self.assertNotIn("docker:privileged:web", self.deep(doc))
        # Proves nothing: a snooze on a risky-settings card under it is kept.
        self.assertNotIn(dockerscan.PRIVILEGED_PREFIX, model.settled(self.facts_now()))

    def test_a_privileged_container_with_a_name_too_long_to_read_is_counted_never_all_clear(self):
        # Docker allows names past the 128 characters OmaKeel reads, so that container is left out.
        self.shop(1)
        image = self.docker.image(2, ["tools:latest"])
        self.docker.container(2, "x" * 129, image, "tools:latest")
        self.docker.containers[-1].update(privileged=True, mounts=[("/var/run/docker.sock", "/var/run/docker.sock")])
        self.turn_on()
        view = self.scan()["dockerDeep"]
        self.assertEqual((view["hostComplete"], view["hostUnchecked"], view["containers"]), (False, 1, 1))
        self.assertNotIn(dockerscan.PRIVILEGED_PREFIX, model.settled(self.facts_now()))

    def test_running_containers_past_the_cap_are_counted_never_all_clear(self):
        for n in (1, 2, 3):
            self.shop(n)
        self.turn_on()
        with mock.patch.object(docker, "MAX_CONTAINERS", 2):
            view = self.scan()["dockerDeep"]
        self.assertEqual((view["hostComplete"], view["hostUnchecked"], view["containers"]), (False, 1, 2))

    def test_stopped_containers_past_the_cap_never_make_the_running_check_incomplete(self):
        image = self.shop(1)
        for n in range(2, 6):
            self.docker.container(n, f"old{n}", image, "shop:latest", running=False)
        self.turn_on()
        with mock.patch.object(docker, "MAX_CONTAINERS", 2):
            doc = self.scan()
        view = doc["dockerDeep"]
        self.assertEqual((view["hostComplete"], view["hostUnchecked"], view["containers"]), (True, 0, 1))

    def test_when_every_running_container_is_read_the_check_is_complete(self):
        self.shop(1)
        self.shop(2)
        self.turn_on()
        view = self.scan()["dockerDeep"]
        self.assertEqual((view["hostComplete"], view["hostUnchecked"], view["containers"]), (True, 0, 2))

    def test_an_incomplete_check_is_a_quiet_notice_and_never_resolves_the_cards_it_could_not_see(self):
        # First scan: the privileged container with docker.sock is read, and its cards show.
        self.shop(1)
        self.shop(2, privileged=True, mounts=[("/var/run/docker.sock", "/var/run/docker.sock")])
        self.turn_on()
        first = self.deep(self.scan())
        self.assertIn("docker:privileged:web2", first)
        # Next scan it has too many mounts to read: no all clear, and nothing is called resolved.
        self.docker.containers[-1]["mounts"] = [(f"/srv/{n}", f"/m/{n}") for n in range(dockerscan.MAX_MOUNTS + 1)]
        doc = self.scan(now=NOW + 60)
        notice = self.deep(doc)[dockerscan.HOST_PARTIAL_ID]
        self.assertEqual((notice["kind"], notice["level"], notice["params"]), ("tool-docker-host-partial", "quiet", {"count": 1}))
        self.assertEqual((notice["canDismiss"], notice["dismissBlock"]), (False, "coverage"))
        for gone in ("docker:privileged:web2", "docker:socket:web2"):
            self.assertNotIn(gone, self.deep(doc))
            self.assertNotIn(gone, doc["drift"]["resolvedIds"])
        # Read again with the socket really gone: the notice goes and the privileged card is back.
        self.docker.containers[-1]["mounts"] = []
        found = self.deep(self.scan(now=NOW + 120))
        self.assertNotIn(dockerscan.HOST_PARTIAL_ID, found)
        self.assertIn("docker:privileged:web2", found)
        self.assertNotIn("docker:socket:web2", found)

    def test_an_image_not_read_this_scan_never_resolves_its_cards(self):
        image = self.shop()
        self.turn_on()
        self.assertIn(f"docker:vuln:{short(image)}", self.deep(self.scan()))
        os.unlink(self.cache_path())
        self.trivy.reports[image] = (1, "", "FATAL broken")
        doc = self.scan(now=NOW + 60)
        self.assertNotIn(f"docker:vuln:{short(image)}", doc["drift"]["resolvedIds"])
        self.assertIn(f"tool:docker-scan:{short(image)}", self.deep(doc))

    def test_a_kev_cve_is_matched_even_after_thousands_of_other_ids(self):
        self.write_kev("CVE-2099-99999")
        image = self.shop()
        vulns = [{"VulnerabilityID": f"CVE-2026-{n:05d}", "PkgName": "libx", "InstalledVersion": "1", "Severity": "HIGH"}
                 for n in range(1500)]
        vulns.append({"VulnerabilityID": "CVE-2099-99999", "PkgName": "liby", "InstalledVersion": "1", "Severity": "HIGH"})
        self.trivy.reports[image] = real_report(image, vulns)
        self.turn_on()
        card = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((card["level"], card["kev"]), ("urgent", ["CVE-2099-99999"]))
        self.assertEqual(card["cves"][0], "CVE-2099-99999")
        self.assertEqual(len(card["cves"]), dockerscan.MAX_SHOWN_CVES)
        self.assertEqual(card["params"]["total"], 1501)

    def test_a_could_not_check_notice_is_resolved_only_once_its_image_is_read(self):
        image = self.shop()
        self.trivy.reports[image] = (1, "", "FATAL broken")
        self.turn_on()
        self.scan()
        notice = f"tool:docker-scan:{short(image)}"
        # Next scan the image only waits (budget): the notice goes, but it is not resolved.
        self.clock.step = 0
        with mock.patch.object(dockerscan, "BUDGET_SECONDS", 0):
            doc = self.scan(now=NOW + DAY)
        self.assertNotIn(notice, self.deep(doc))
        self.assertNotIn(notice, doc["drift"]["resolvedIds"])

    def test_a_could_not_check_notice_is_resolved_when_its_image_is_read(self):
        image = self.shop()
        self.trivy.reports[image] = (1, "", "FATAL broken")
        self.turn_on()
        self.scan()
        self.trivy.reports[image] = report(image)
        doc = self.scan(now=NOW + DAY)
        self.assertIn(f"tool:docker-scan:{short(image)}", doc["drift"]["resolvedIds"])

    def test_a_partial_container_notice_is_not_resolved_by_a_failed_inspect(self):
        self.shop(1)
        self.shop(2, mounts=[(f"/srv/{n}", f"/m/{n}") for n in range(dockerscan.MAX_MOUNTS + 1)])
        self.turn_on()
        self.assertIn(dockerscan.HOST_PARTIAL_ID, self.deep(self.scan()))
        real = self.docker
        self.machine.routes["docker container"] = lambda argv: (0, "garbage\n", "") if docker.HOST_FORMAT in argv else real(argv)
        doc = self.scan(now=NOW + 60)
        self.assertNotIn(dockerscan.HOST_PARTIAL_ID, doc["drift"]["resolvedIds"])

    def test_images_past_the_cap_are_a_quiet_coverage_notice(self):
        for n in (1, 2, 3):
            self.shop(n, running=False)
        self.turn_on()
        with mock.patch.object(dockerscan, "MAX_IMAGES", 2):
            notice = self.deep(self.scan())[dockerscan.OVER_ID]
        self.assertEqual((notice["kind"], notice["level"], notice["params"]), ("tool-docker-scan-over", "quiet", {"count": 1, "max": 2}))
        self.assertEqual(notice["dismissBlock"], "coverage")

    def test_the_cap_and_exploited_list_notices_are_resolved_only_with_proof(self):
        for n in (1, 2, 3):
            self.shop(n, running=False)
        self.turn_on()
        self.machine.invoke("config", "--set", "host_cves=off")
        with mock.patch.object(dockerscan, "MAX_IMAGES", 2):
            first = self.deep(self.scan())
        self.assertTrue({dockerscan.OVER_ID, dockerscan.KEV_ID} <= set(first))
        # Docker stops answering: the deep scan cannot run, so neither gap is proven closed.
        self.docker.fail = (1, "", "Cannot connect to the Docker daemon. Is the docker daemon running?\n")
        doc = self.scan(now=NOW + 60)
        self.assertNotIn(dockerscan.OVER_ID, doc["drift"]["resolvedIds"])
        self.assertNotIn(dockerscan.KEV_ID, doc["drift"]["resolvedIds"])

    def test_the_cap_and_exploited_list_notices_are_resolved_once_checked_again(self):
        for n in (1, 2, 3):
            self.shop(n, running=False)
        self.turn_on()
        self.machine.invoke("config", "--set", "host_cves=off")
        with mock.patch.object(dockerscan, "MAX_IMAGES", 2):
            self.scan()
        self.write_kev("CVE-2026-1111")
        doc = self.scan(now=NOW + 60)
        self.assertIn(dockerscan.OVER_ID, doc["drift"]["resolvedIds"])
        self.assertIn(dockerscan.KEV_ID, doc["drift"]["resolvedIds"])

    def test_a_missing_exploited_list_is_a_notice_only_when_host_cves_is_off(self):
        self.shop()
        self.turn_on()
        # Host CVEs on: its own "CISA's exploited list is not available" notice already says it.
        self.assertNotIn(dockerscan.KEV_ID, self.deep(self.scan()))
        self.machine.invoke("config", "--set", "host_cves=off")
        notice = self.deep(self.scan(now=NOW + 60))[dockerscan.KEV_ID]
        self.assertEqual((notice["kind"], notice["level"]), ("tool-docker-kev-unavailable", "quiet"))
        self.write_kev("CVE-2026-1111")
        self.assertNotIn(dockerscan.KEV_ID, self.deep(self.scan(now=NOW + 120)))

    def test_a_cve_change_past_the_listed_ones_still_wakes_a_dismissal(self):
        image = self.shop(running=False)

        def body(last):
            vulns = [{"VulnerabilityID": f"CVE-2026-{n:05d}", "PkgName": "libx", "InstalledVersion": "1",
                      "Severity": "HIGH"} for n in range(dockerscan.MAX_SHOWN_CVES)]
            vulns.append({"VulnerabilityID": last, "PkgName": "liby", "InstalledVersion": "1", "Severity": "HIGH"})
            return real_report(image, vulns)
        self.trivy.reports[image] = body("CVE-2099-00001")
        self.turn_on()
        vuln_id = f"docker:vuln:{short(image)}"
        before = self.deep(self.scan())[vuln_id]
        code, _, err = self.machine.invoke("dismiss", vuln_id)
        self.assertEqual(code, 0, err)
        os.unlink(self.cache_path())
        self.trivy.reports[image] = body("CVE-2099-00002")
        after = self.deep(self.scan(now=NOW + 60))[vuln_id]
        self.assertEqual(before["cves"], after["cves"], "the listed ids are the same")
        self.assertNotEqual(before["fingerprint"], after["fingerprint"])
        self.assertFalse(after["dismissed"])

    def facts_now(self):
        return collect.collect_facts(model.normalize_config({"docker_deep": True}), NOW,
                                     collect.state.Paths(self.machine.env), self.machine.deps())

    def test_a_container_starting_or_stopping_never_wakes_a_snooze_on_its_unchanged_image(self):
        image = self.docker.image(1, ["shop:latest"])
        self.trivy.reports[image] = report(image)
        self.docker.container(1, "web", image, "shop@" + image)
        self.turn_on()
        ids = [f"{prefix}{short(image)}" for prefix in dockerscan.IMAGE_PREFIXES]
        before = {i: c["fingerprint"] for i, c in self.deep(self.scan()).items() if i in ids}
        self.assertEqual(len(before), 4)
        for finding_id in before:
            self.machine.invoke("snooze", finding_id, "--days", "30")
        # The pinned container stops; the image is the same copy.
        self.docker.containers[0]["running"] = False
        after = self.deep(self.scan(now=NOW + 60))
        self.assertEqual({i: after[i]["fingerprint"] for i in before}, before)
        self.assertTrue(all(after[i]["snoozed"] for i in before))
        # A different container starts it by its tag: still the same fingerprints.
        self.docker.container(2, "web2", image, "shop:latest")
        after = self.deep(self.scan(now=NOW + 120))
        self.assertEqual({i: after[i]["fingerprint"] for i in before}, before)

    def test_a_cached_report_read_without_java_data_still_says_java_was_skipped(self):
        first, second = self.shop(1), self.shop(2)
        self.turn_on()
        self.assertIs(self.scan()["dockerDeep"]["java"], False)
        # Java data arrives; one image is read again with it, the other is still the cached one without it.
        self.trivy.java = True
        with open(self.cache_path(), encoding="utf-8") as handle:
            cache = json.load(handle)
        del cache["images"][second]
        self.machine.write(self.cache_path(), json.dumps(cache))
        doc = self.scan(now=NOW + 60)
        self.assertIs(doc["dockerDeep"]["java"], False)
        # Once every report in use was read with it, the card stops saying so.
        os.unlink(self.cache_path())
        self.assertIs(self.scan(now=NOW + 120)["dockerDeep"]["java"], True)

    def test_host_networking_is_not_counted_as_power_over_the_computer(self):
        self.shop(network="host")
        self.turn_on()
        view = self.scan()["dockerDeep"]
        self.assertEqual((view["risky"], view["hostNetwork"]), (0, 1))

    def test_a_cache_too_big_to_read_back_drops_its_oldest_reports(self):
        cache = {"dbAttemptAt": None, "java": False, "db": "fresh", "dbUpdatedAt": None, "images": {
            image_id(n): {"scannedAt": NOW - n, "report": cached_report(50)}
            for n in range(1, 6)}}
        path = self.cache_path()
        limit = 3 * len(dockerscan.state.encode_json(cached_report(50))) + 400
        with mock.patch.object(dockerscan.state, "MAX_LATEST_BYTES", limit):
            dockerscan._write_cache(path, cache)
            self.assertLessEqual(os.path.getsize(path), limit)
            kept = dockerscan._read_cache(path, NOW)["images"]
        self.assertTrue(kept)
        self.assertIn(image_id(1), kept)
        self.assertNotIn(image_id(5), kept)

    def test_without_the_exploited_list_the_board_says_so(self):
        self.shop()
        self.turn_on()
        self.machine.invoke("config", "--set", "host_cves=off")
        self.assertEqual(self.scan()["dockerDeep"]["kevStatus"], "unavailable")
        self.write_kev("CVE-2026-1111")
        self.assertEqual(self.scan(now=NOW + 60)["dockerDeep"]["kevStatus"], "fresh")


# ---- round 4: fail closed everywhere (reviews of #41)


def trivy_report(image, vulns):
    return real_report(image, vulns)


def high(cve, fixed=""):
    row = {"VulnerabilityID": cve, "PkgName": "libx", "InstalledVersion": "1", "Severity": "HIGH"}
    if fixed:
        row["FixedVersion"] = fixed
    return row


def cached_report(n):
    """A consistent cached report of n High holes, as parse_report writes one."""
    vulns = [{"id": f"CVE-2026-{c:05d}", "pkg": "libx", "installed": "1", "fixed": "", "severity": "High"}
             for c in range(n)]
    return {"vulns": vulns, "vulnCount": n, "critical": 0, "fixable": 0, "holes": "0" * 16,
            "cves": [v["id"] for v in vulns], "secrets": [], "secretCount": 0, "misconfigs": []}


def model_words(card):
    """The card's params and kind, which the board's words come from."""
    return json.dumps([card["kind"], card["params"], card["fixable"]])


class FailClosedTests(DeepCase):
    def test_a_kev_cve_after_twenty_thousand_others_is_still_urgent_and_in_the_fingerprint(self):
        self.write_kev("CVE-2099-99999")
        image = self.shop()
        many = [high(f"CVE-2020-{n:05d}") for n in range(20000)]
        self.trivy.reports[image] = trivy_report(image, many + [high("CVE-2099-99999")])
        self.turn_on()
        card = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((card["level"], card["kev"], card["cves"][0]), ("urgent", ["CVE-2099-99999"], "CVE-2099-99999"))
        # The fingerprint covers every id: the same report without the late id has another one.
        other = dockerscan.parse_report(trivy_report(image, many), image)
        self.assertNotIn("CVE-2099-99999", other["cves"])
        self.assertEqual(len(dockerscan.parse_report(trivy_report(image, many + [high("CVE-2099-99999")]), image)["cves"]), 20001)

    def test_a_fixable_hole_past_the_listed_ones_still_makes_a_running_image_a_warning(self):
        image = self.shop()
        unfixed = [dict(high(f"CVE-2026-{n:05d}"), Severity="CRITICAL") for n in range(dockerscan.MAX_VULNS)]
        self.trivy.reports[image] = trivy_report(image, unfixed + [high("CVE-2026-99999", fixed="2")])
        self.turn_on()
        card = self.deep(self.scan())[f"docker:vuln:{short(image)}"]
        self.assertEqual((card["level"], card["fixable"], card["params"]["fixable"]), ("warning", True, 1))
        self.assertEqual(card["params"]["high"], 1)

    def test_only_fixable_hole_outside_the_listed_ones_is_counted_and_a_change_to_it_wakes_a_dismissal(self):
        image = self.shop()
        unfixed = [dict(high(f"CVE-2026-{n:05d}"), Severity="CRITICAL") for n in range(160)]
        self.trivy.reports[image] = trivy_report(image, unfixed + [high("CVE-2026-99999", fixed="9")])
        self.turn_on()
        vuln_id = f"docker:vuln:{short(image)}"
        card = self.deep(self.scan())[vuln_id]
        self.assertEqual((card["level"], card["params"]["fixable"], card["params"]["total"]), ("warning", 1, 161))
        self.assertNotIn("none of them has a fixed version", model_words(card))
        code, _, err = self.machine.invoke("dismiss", vuln_id)
        self.assertEqual(code, 0, err)
        # Only that hidden hole's fixed version changes: same counts, same listed ids, still a new fingerprint.
        os.unlink(self.cache_path())
        self.trivy.reports[image] = trivy_report(image, unfixed + [high("CVE-2026-99999", fixed="10")])
        after = self.deep(self.scan(now=NOW + 60))[vuln_id]
        self.assertEqual((after["params"]["fixable"], after["cves"]), (1, card["cves"]))
        self.assertNotEqual(after["fingerprint"], card["fingerprint"])
        self.assertFalse(after["dismissed"])

    def test_an_image_docker_did_not_describe_is_a_gap_never_all_clear(self):
        dirty = self.shop(1)
        clean = self.shop(2, running=False)
        self.trivy.reports[clean] = empty_report(clean)
        real = self.docker

        def skip_dirty(argv):
            code, out, err = real(argv)
            if argv[1:3] == ["image", "inspect"]:
                out = "".join(("garbage\n" if line.startswith(dirty) else line + "\n") for line in out.split("\n") if line)
            return code, out, err
        self.machine.routes["docker image"] = skip_dirty
        self.turn_on()
        doc = self.scan()
        notice = self.deep(doc)[dockerscan.UNREAD_IMAGES_ID]
        self.assertEqual((notice["kind"], notice["params"], notice["dismissBlock"]), ("tool-docker-images-unread", {"count": 1}, "coverage"))
        self.assertEqual(doc["dockerDeep"]["imagesUnread"], 1)
        self.assertNotIn(dockerscan.VULN_PREFIX, model.settled(collect.collect_facts(
            model.normalize_config({"docker_deep": True}), NOW, collect.state.Paths(self.machine.env), self.machine.deps())))

    def test_docker_refusing_after_a_scan_with_warnings_is_a_gap_and_resolves_nothing(self):
        image = self.shop(privileged=True)
        self.turn_on()
        before = set(self.deep(self.scan()))
        self.assertIn("docker:privileged:web", before)
        self.docker.fail = (1, "", "permission denied while trying to connect to the Docker daemon socket\n")
        doc = self.scan(now=NOW + 60)
        self.assertIn(dockerscan.BLOCKED_ID, self.deep(doc))
        for card in before:
            if card.startswith(dockerscan.IMAGE_PREFIXES + dockerscan.HOST_PREFIXES):
                self.assertNotIn(card, doc["drift"]["resolvedIds"], card)
        self.assertIn(f"docker:vuln:{short(image)}", before)

    def test_a_mount_that_cannot_be_read_makes_the_container_not_read(self):
        line = go_json([container_id(1), "/web", "nginx", False, "bridge", [["/srv", "/srv"], [None, "/var/run/docker.sock"]]])
        good = go_json([container_id(2), "/db", "x", False, "bridge", []])
        self.assertEqual([c["name"] for c in dockerscan.parse_host(line + "\n" + good + "\n")], ["db"])

    def test_an_undescribed_leftover_image_no_one_uses_is_not_counted(self):
        self.shop(1)
        leftover = self.docker.image(7, [], size=10)
        real = self.docker

        def skip_leftover(argv):
            code, out, err = real(argv)
            if argv[1:3] == ["image", "inspect"]:
                out = "".join(("garbage\n" if line.startswith(leftover) else line + "\n") for line in out.split("\n") if line)
            return code, out, err
        self.machine.routes["docker image"] = skip_leftover
        self.turn_on()
        doc = self.scan()
        self.assertEqual(doc["dockerDeep"]["imagesUnread"], 0)
        self.assertNotIn(dockerscan.UNREAD_IMAGES_ID, self.deep(doc))

    def test_a_huge_report_is_dropped_from_the_cache_before_any_other(self):
        small = {"scannedAt": NOW - 5, "report": {"vulns": [], "vulnCount": 0, "critical": 0, "fixable": 0,
                                                 "holes": "0" * 16, "cves": [], "secrets": [], "secretCount": 0,
                                                 "misconfigs": []}}
        huge = {"scannedAt": NOW, "report": dict(small["report"], cves=[f"CVE-2026-{n:06d}" for n in range(300)])}
        cache = {"dbAttemptAt": None, "java": False, "db": "fresh", "dbUpdatedAt": None,
                 "images": {image_id(1): small, image_id(2): huge, image_id(3): dict(small, scannedAt=NOW - 9)}}
        with mock.patch.object(dockerscan.state, "MAX_LATEST_BYTES", 2000):
            dockerscan._write_cache(self.cache_path(), cache)
            kept = dockerscan._read_cache(self.cache_path(), NOW)["images"]
        self.assertEqual(sorted(kept), [image_id(1), image_id(3)])

    def test_a_cache_entry_whose_counts_rows_and_ids_disagree_is_a_miss(self):
        good = cached_report(2)
        self.assertIsNotNone(dockerscan._report_from_cache(good))
        secret = {"path": "/app/.env", "rule": "aws-secret-access-key", "category": "AWS", "severity": "Critical"}
        self.assertIsNotNone(dockerscan._report_from_cache(dict(good, secrets=[secret], secretCount=1)))
        hollow = {"vulns": [], "vulnCount": 2, "critical": 0, "fixable": 0, "holes": "0" * 16,
                  "cves": ["CVE-2026-00000"], "secrets": [], "secretCount": 2, "misconfigs": []}
        bad_shapes = {
            "hollow: counts with no rows": hollow,
            "more critical than holes": dict(good, critical=3),
            "more fixable than holes": dict(good, fixable=5),
            "fewer critical than the rows show": dict(good, vulns=[dict(good["vulns"][0], severity="Critical"),
                                                                   good["vulns"][1]], critical=0),
            "an id with no row while every hole is listed": dict(good, cves=good["cves"] + ["CVE-2099-99999"]),
            "a row whose id is missing from the ids": dict(good, cves=good["cves"][:1]),
            "a row OmaKeel cannot read": dict(good, vulns=good["vulns"][:1] + [{"id": "x y", "severity": "High"}]),
            "secrets counted with no rows": dict(good, secretCount=1),
            "a secret row it cannot read": dict(good, secrets=[{"path": "/x", "severity": "Low"}], secretCount=1),
            "ids out of order": dict(good, cves=list(reversed(good["cves"]))),
        }
        for why, entry in bad_shapes.items():
            self.assertIsNone(dockerscan._report_from_cache(entry), why)

    def test_a_hollow_cache_entry_planted_after_a_real_scan_is_read_again_and_resolves_nothing(self):
        image = self.shop()
        self.turn_on()
        before = set(self.deep(self.scan()))
        with open(self.cache_path(), encoding="utf-8") as handle:
            cache = json.load(handle)
        cache["images"][image]["report"].update(vulns=[], secrets=[], misconfigs=[])
        self.machine.write(self.cache_path(), json.dumps(cache))
        self.trivy.calls.clear()
        doc = self.scan(now=NOW + 60)
        self.assertTrue(self.trivy.scans(), "the hollow entry is a cache miss, so the image is read again")
        self.assertEqual(before & {i for i in before if i.startswith(dockerscan.IMAGE_PREFIXES)},
                         {i for i in self.deep(doc) if i.startswith(dockerscan.IMAGE_PREFIXES)})
        self.assertFalse(set(doc["drift"]["resolvedIds"]) & before)

    def test_an_empty_or_foreign_report_is_never_a_clean_read(self):
        image = self.shop()
        self.turn_on()
        for text in ("{}", json.dumps({"Results": None}), json.dumps({"SchemaVersion": 2, "Results": []}),
                     json.dumps({"SchemaVersion": 2, "ArtifactName": image_id(9), "Results": []}),
                     json.dumps({"SchemaVersion": 1, "ArtifactName": image, "Results": []})):
            with self.subTest(text[:40]):
                with self.assertRaises(parse.ParseError):
                    dockerscan.parse_report(text, image)
        self.trivy.reports[image] = (0, "{}", "")
        doc = self.scan()
        self.assertEqual(self.deep(doc)[f"tool:docker-scan:{short(image)}"]["params"]["reason"], "unreadable")
        self.assertEqual(doc["dockerDeep"]["read"], 0)

    def test_a_real_clean_report_is_clean_and_every_malformed_shape_is_could_not_check(self):
        image = image_id(1)
        clean = json.loads(empty_report(image))
        self.assertEqual(dockerscan.parse_report(json.dumps(clean), image)["vulnCount"], 0)
        self.assertEqual(dockerscan.parse_report(json.dumps(dict(clean, ArtifactName="shop:latest",
                                                                 Metadata={"ImageID": image})), image)["vulnCount"], 0)
        os_pkgs = clean["Results"][0]
        malformed = {
            "no Results at all": {"SchemaVersion": 2, "ArtifactName": image},
            "an empty Results list": dict(clean, Results=[]),
            "a null entry": dict(clean, Results=[None]),
            "an empty entry": dict(clean, Results=[{}]),
            "an entry with no target": dict(clean, Results=[{"Class": "os-pkgs"}]),
            "Vulnerabilities as an object": dict(clean, Results=[dict(os_pkgs, Vulnerabilities={"a": 1})]),
            "Vulnerabilities as a string": dict(clean, Results=[dict(os_pkgs, Vulnerabilities="CVE-2026-1111")]),
            "a null vulnerability": dict(clean, Results=[dict(os_pkgs, Vulnerabilities=[None])]),
            "Secrets as an object": dict(clean, Results=[dict(os_pkgs, Secrets={"a": 1})]),
            "Misconfigurations as a string": dict(clean, Results=[dict(os_pkgs, Misconfigurations="DS-0002")]),
            "a serious hole with a bad id": dict(clean, Results=[dict(os_pkgs, Vulnerabilities=[
                {"VulnerabilityID": "not an id!", "PkgName": "x", "InstalledVersion": "1", "Severity": "CRITICAL"}])]),
        }
        for why, data in malformed.items():
            with self.subTest(why):
                with self.assertRaises(parse.ParseError):
                    dockerscan.parse_report(json.dumps(data), image)
        # And in a scan: could not check, never read and clean.
        shop = self.shop()
        self.trivy.reports[shop] = json.dumps(malformed["an empty entry"] | {"ArtifactName": shop})
        self.turn_on()
        doc = self.scan()
        self.assertEqual((doc["dockerDeep"]["read"], doc["dockerDeep"]["failed"]), (0, 1))

    def test_a_container_line_with_a_network_mode_that_is_not_text_is_not_read(self):
        bad = go_json([container_id(1), "/web", "nginx", False, None, []])
        good = go_json([container_id(2), "/db", "x", False, "host", []])
        found = dockerscan.parse_host(bad + "\n" + good + "\n")
        self.assertEqual([(c["name"], c["hostNetwork"]) for c in found], [("db", True)])

    def test_a_failed_inspect_keeps_a_snooze_on_the_not_all_checked_notice(self):
        self.shop(1)
        self.shop(2, mounts=[(f"/srv/{n}", f"/m/{n}") for n in range(dockerscan.MAX_MOUNTS + 1)])
        self.turn_on()
        self.assertIn(dockerscan.HOST_PARTIAL_ID, self.deep(self.scan()))
        self.machine.invoke("snooze", dockerscan.HOST_PARTIAL_ID, "--days", "7")
        real = self.docker
        self.machine.routes["docker container"] = lambda argv: (0, "garbage\n", "") if docker.HOST_FORMAT in argv else real(argv)
        self.scan(now=NOW + 60)
        self.assertIn(dockerscan.HOST_PARTIAL_ID, self.stored_snoozes())

    def test_no_notice_id_is_a_prefix_of_another_or_of_a_card_id(self):
        ids = list(dockerscan.NOTICE_IDS) + [dockerscan.SCAN_FAILED_PREFIX + "0" * 12]
        cards = [p + "x" for p in dockerscan.IMAGE_PREFIXES + dockerscan.HOST_PREFIXES]
        for a in ids:
            for b in ids + cards:
                if a != b:
                    self.assertFalse(b.startswith(a), (a, b))

    def test_trivy_missing_never_settles_the_vulnerability_data_notice(self):
        self.trivy.downloaded_at = None
        self.trivy.download = (1, "", "offline")
        self.shop()
        self.turn_on()
        self.assertIn(dockerscan.DB_ID, self.deep(self.scan()))
        self.machine.invoke("snooze", dockerscan.DB_ID, "--days", "7")
        del self.machine.tools["trivy"]
        doc = self.scan(now=NOW + 60)
        self.assertNotIn(dockerscan.DB_ID, doc["drift"]["resolvedIds"])
        self.assertIn(dockerscan.DB_ID, self.stored_snoozes())


# ---- round 6: a report is read only in the exact shape real Trivy 0.77 writes


def malformed_shapes(image):
    """Every malformed report found in review, and variants, each as (why, report dict)."""
    clean = json.loads(real_report(image, [high("CVE-2026-0001", fixed="2")],
                                   [{"Type": "Dockerfile Security Check", "ID": "DS-0002", "Title": "root",
                                     "Severity": "HIGH", "Status": "FAIL"}]))
    os_pkgs, config = clean["Results"]
    vuln, misconfig = os_pkgs["Vulnerabilities"][0], config["Misconfigurations"][0]
    secret_result = {"Target": "/app/.env", "Class": "secret",
                     "Secrets": [{"RuleID": "aws-secret-access-key", "Category": "AWS", "Title": "AWS", "Severity": "CRITICAL"}]}
    secret = secret_result["Secrets"][0]

    def results(*entries):
        return dict(clean, Results=list(entries))

    def with_vuln(**change):
        return results(dict(os_pkgs, Vulnerabilities=[{k: v for k, v in dict(vuln, **change).items() if v is not ...}]), config)

    def with_misconfig(**change):
        return results(os_pkgs, dict(config, Misconfigurations=[{k: v for k, v in dict(misconfig, **change).items() if v is not ...}]))

    def with_secret(**change):
        return results(os_pkgs, config, dict(secret_result, Secrets=[{k: v for k, v in dict(secret, **change).items() if v is not ...}]))
    return {
        "{}": {},
        "Results null": dict(clean, Results=None),
        "no Results": {k: v for k, v in clean.items() if k != "Results"},
        "Results empty": results(),
        "only another image's config": results(dict(config, Target=image_id(9))),
        "no image config entry": results(os_pkgs),
        "two image config entries": results(os_pkgs, config, config),
        "a partial report: config with no class": results(os_pkgs, {k: v for k, v in config.items() if k != "Class"}),
        "a null entry": results(None, config),
        "an empty entry": results({}, config),
        "an entry with no target": results({k: v for k, v in os_pkgs.items() if k != "Target"}, config),
        "an unknown class": results(dict(os_pkgs, Class="license"), config),
        "an unknown field": results(dict(os_pkgs, Licenses=[{"Name": "MIT"}]), config),
        "MisconfSummary not an object": results(os_pkgs, dict(config, MisconfSummary=[1])),
        "another artifact type": dict(clean, ArtifactType="filesystem"),
        "schema 1": dict(clean, SchemaVersion=1),
        "another image": dict(clean, ArtifactName=image_id(9)),
        "Vulnerabilities null": results(dict(os_pkgs, Vulnerabilities=None), config),
        "Vulnerabilities empty": results(dict(os_pkgs, Vulnerabilities=[]), config),
        "Vulnerabilities an object": results(dict(os_pkgs, Vulnerabilities={"a": 1}), config),
        "Vulnerabilities text": results(dict(os_pkgs, Vulnerabilities="CVE-2026-1111"), config),
        "a null hole": results(dict(os_pkgs, Vulnerabilities=[None]), config),
        "Secrets null": results(os_pkgs, config, dict(secret_result, Secrets=None)),
        "Misconfigurations null": results(os_pkgs, dict(config, Misconfigurations=None)),
        "Misconfigurations text": results(os_pkgs, dict(config, Misconfigurations="DS-0002")),
        "hole severity Critical, not CRITICAL": with_vuln(Severity="Critical"),
        "hole severity LOW, not asked for": with_vuln(Severity="LOW"),
        "hole severity missing": with_vuln(Severity=...),
        "hole severity a number": with_vuln(Severity=4),
        "hole id unreadable": with_vuln(VulnerabilityID="not an id!"),
        "hole id missing": with_vuln(VulnerabilityID=...),
        "hole package not text": with_vuln(PkgName=7),
        "hole version missing": with_vuln(InstalledVersion=...),
        "hole fixed version not text": with_vuln(FixedVersion=["2"]),
        "hole status unknown to Trivy": with_vuln(Status="patched"),
        "hole status missing": with_vuln(Status=...),
        "hole fixed version empty": with_vuln(FixedVersion=""),
        "hole status fixed with no version": with_vuln(FixedVersion=..., Status="fixed"),
        "misconfig id unreadable": with_misconfig(ID="!!!"),
        "misconfig status fail, lower case": with_misconfig(Status="fail"),
        "misconfig status PASS": with_misconfig(Status="PASS"),
        "misconfig severity High": with_misconfig(Severity="High"),
        "misconfig severity MEDIUM": with_misconfig(Severity="MEDIUM"),
        "misconfig title missing": with_misconfig(Title=...),
        "misconfig unreadable in an example file": results(os_pkgs, config, dict(config, Target="usr/share/x/Dockerfile",
                                                                                 Misconfigurations=[dict(misconfig, ID="!!!")])),
        "secret severity critical, lower case": with_secret(Severity="critical"),
        "secret rule missing": with_secret(RuleID=...),
        "secret rule unreadable": with_secret(RuleID="no spaces allowed"),
        "secret title missing": with_secret(Title=...),
        "secret category not text": with_secret(Category=None),
        "secret entry with Secrets empty": results(os_pkgs, config, dict(secret_result, Secrets=[])),
        "secret entry with Secrets text": results(os_pkgs, config, dict(secret_result, Secrets="aws")),
    }


class StrictReportTests(DeepCase):
    def test_the_real_clean_and_finding_shapes_are_read(self):
        image = image_id(1)
        for text in (real_report(image), real_report(image, [high("CVE-2026-0001")]),
                     json.dumps(dict(json.loads(real_report(image)), Results=[{"Target": image, "Class": "config",
                                                                                "Type": "dockerfile", "MisconfSummary": {}}]))):
            dockerscan.parse_report(text, image)
        go_binary = json.loads(real_report(image))
        go_binary["Results"][0] = {"Target": "usr/bin/collector", "Class": "lang-pkgs", "Type": "gobinary"}
        self.assertEqual(dockerscan.parse_report(json.dumps(go_binary), image)["vulnCount"], 0)
        self.assertEqual(dockerscan.parse_report(support.fixture("trivy-image.json").replace("@@IMAGE_HEX@@", image[7:]),
                                                 image)["vulnCount"], 5)

    def test_a_secret_entry_left_with_no_secrets_after_the_severity_filter_is_a_clean_file(self):
        # Real Trivy 0.77 (recipesage api images): a file whose only secret hits were Low keeps its entry, with
        # Target and Class and no Secrets key, once --severity HIGH,CRITICAL has removed them.
        image = image_id(1)
        data = json.loads(real_report(image, [high("CVE-2026-0001", fixed="2")]))
        data["Results"].append({"Target": "/app/node_modules/stripe/README.md", "Class": "secret"})
        report = dockerscan.parse_report(json.dumps(data), image)
        self.assertEqual((report["vulnCount"], report["secretCount"], report["fixable"]), (1, 0, 1))

    def test_a_real_trivy_report_with_low_only_secret_entries_is_read_in_full(self):
        # tests/fixtures/trivy-recipesage-api.json is real Trivy 0.77 output for the public image
        # julianpoy/recipesage-selfhost:api-v4.1.0, redacted to the fields OmaKeel reads and 12 holes per entry.
        # Three of its secret entries had only Low hits, so they are left with no Secrets key.
        real = json.loads(support.fixture("trivy-recipesage-api.json"))
        stubs = [r for r in real["Results"] if r["Class"] == "secret"]
        self.assertEqual([sorted(r) for r in stubs], [["Class", "Target"]] * 3)
        report = dockerscan.parse_report(json.dumps(real), real["ArtifactName"])
        self.assertEqual(report["secretCount"], 0)
        self.assertGreater(report["vulnCount"], 0)
        # In a scan: read, its holes shown, never "could not check".
        image = self.shop()
        text = json.dumps(real).replace(real["ArtifactName"], image)
        self.trivy.reports[image] = text
        self.turn_on()
        doc = self.scan()
        self.assertIn(f"docker:vuln:{short(image)}", self.deep(doc))
        self.assertNotIn(f"tool:docker-scan:{short(image)}", self.deep(doc))
        self.assertEqual((doc["dockerDeep"]["read"], doc["dockerDeep"]["failed"]), (1, 0))

    def test_every_malformed_shape_is_could_not_check_in_the_parser(self):
        image = image_id(1)
        for why, data in malformed_shapes(image).items():
            with self.subTest(why):
                with self.assertRaises(parse.ParseError):
                    dockerscan.parse_report(json.dumps(data), image)

    def test_every_malformed_shape_is_a_failed_image_in_a_scan_never_read_or_cached(self):
        image = self.shop()
        self.turn_on()
        for n, (why, data) in enumerate(malformed_shapes(image).items()):
            with self.subTest(why):
                if os.path.exists(self.cache_path()):
                    os.unlink(self.cache_path())
                self.trivy.reports[image] = (0, json.dumps(data), "")
                doc = self.scan(now=NOW + n * 60)
                self.assertEqual((doc["dockerDeep"]["read"], doc["dockerDeep"]["failed"]), (0, 1))
                self.assertIn(f"tool:docker-scan:{short(image)}", self.deep(doc))
                with open(self.cache_path(), encoding="utf-8") as handle:
                    entry = json.load(handle)["images"].get(image, {})
                self.assertNotIn("report", entry)

    def test_fuzzed_reports_either_fail_or_keep_every_deciding_fact(self):
        import random
        rng = random.Random(41)
        image = image_id(1)
        base = json.loads(support.fixture("trivy-image.json").replace("@@IMAGE_HEX@@", image[7:]))

        def facts(report):
            return (report["vulnCount"], report["critical"], report["fixable"], report["cves"], report["holes"],
                    report["secretCount"], [m["id"] for m in report["misconfigs"]])
        expected = facts(dockerscan.parse_report(json.dumps(base), image))
        # Fields that only change the words on a card, never a count, an id or a level.
        display_only = {"Title", "Description", "Message", "Resolution", "PrimaryURL", "References", "Namespace",
                        "Query", "CauseMetadata", "Code", "Match", "Layer", "StartLine", "EndLine", "PkgID",
                        "DataSource", "Fingerprint", "Type", "MisconfSummary", "Metadata", "CreatedAt", "ReportID",
                        "ArtifactID", "Trivy", "PkgName", "InstalledVersion", "Category"}
        junk = [None, 0, -1, True, "", "x", [], {}, [None], {"a": None}, "CRITICAL", "Critical", "FAIL", 1.5]

        def mutate(node, depth=0):
            """Damage one random place. Returns (key changed, new value), or (None, None) for a list item."""
            if isinstance(node, dict) and node:
                key = rng.choice(sorted(node))
                if depth > 4 or not isinstance(node[key], (dict, list)) or rng.random() < 0.4:
                    # Values are damaged, never removed: a removed optional list is how Trivy writes "none"
                    # (the table test covers every required key going missing).
                    node[key] = rng.choice(junk)
                    return key, node[key]
                inner = mutate(node[key], depth + 1)
                return inner if inner[0] else (key, ...)
            if isinstance(node, list) and node:
                i = rng.randrange(len(node))
                if depth > 4 or not isinstance(node[i], (dict, list)) or rng.random() < 0.3:
                    node[i] = rng.choice(junk)
                    return None, None
                return mutate(node[i], depth + 1)
            return None, None
        # A new value that is itself well formed (an id, a severity OmaKeel asked for) is a different finding, not damage.
        ids = {"VulnerabilityID": dockerscan.VULN_ID, "ID": dockerscan.CHECK_ID, "RuleID": dockerscan.RULE,
               "Severity": re.compile("HIGH|CRITICAL"), "FixedVersion": re.compile(r".*\S.*")}
        survived = 0
        for _ in range(600):
            data = json.loads(json.dumps(base))
            key, value = mutate(data)
            try:
                report = dockerscan.parse_report(json.dumps(data), image)
            except parse.ParseError:
                continue
            survived += 1
            if key in ids and isinstance(value, str) and ids[key].fullmatch(value):
                continue
            if key not in display_only:
                self.assertEqual(facts(report), expected, f"damage to {key} changed a deciding fact")
        self.assertGreater(survived, 0, "the fuzz reached display-only fields too")

    def test_a_snoozed_could_not_check_notice_is_kept_until_its_image_is_read(self):
        image = self.shop()
        self.trivy.reports[image] = (1, "", "cache may be in use by another process")
        self.turn_on()
        self.scan()
        notice = f"tool:docker-scan:{short(image)}"
        code, _, err = self.machine.invoke("snooze", notice, "--days", "7")
        self.assertEqual(code, 0, err)
        # Next scan Trivy is gone: the image is not read, so the snooze stays.
        del self.machine.tools["trivy"]
        self.scan(now=NOW + 60)
        self.assertIn(notice, self.stored_snoozes())
        # Read for real: the notice is gone and so is its snooze.
        self.machine.tools["trivy"] = "/usr/bin/trivy"
        self.trivy.reports[image] = report(image)
        self.scan(now=NOW + 120)
        self.assertNotIn(notice, self.stored_snoozes())


# ---- the commands themselves


class CommandTests(unittest.TestCase):
    def test_a_scan_reads_only_docker_s_copy_without_licenses_and_with_the_id_after_double_dash(self):
        argv = dockerscan.scan_command(image_id(1), 240)
        self.assertEqual(argv[:2], ["trivy", "image"])
        self.assertEqual(argv[-2:], ["--", image_id(1)])
        self.assertEqual(argv[argv.index("--image-src") + 1], "docker")
        self.assertEqual(argv[argv.index("--scanners") + 1], "vuln,secret,misconfig")
        self.assertEqual(argv[argv.index("--severity") + 1], "HIGH,CRITICAL")
        self.assertEqual(argv[argv.index("--config") + 1], "/dev/null")
        for flag in ("--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan",
                     "--disable-telemetry", "--skip-version-check", "--list-all-pkgs=false"):
            self.assertIn(flag, argv)
        self.assertNotIn("license", " ".join(argv))
        # No ignore file and no secret rules from the working folder (the home folder, for the daily timer).
        self.assertIn("--ignorefile=", argv)
        self.assertIn("--secret-config=", argv)
        self.assertLess(argv.index("--secret-config="), argv.index("--"))
        self.assertTrue(all(isinstance(word, str) for word in argv))

    def test_every_trivy_command_ignores_a_stray_trivy_yaml(self):
        commands = [dockerscan.scan_command(image_id(1), 240), dockerscan.scan_command(image_id(1), 240, java=True),
                    dockerscan.db_command(240), dockerscan.VERSION_COMMAND]
        self.assertEqual(len(dockerscan.TRIVY_COMMANDS), 3)
        for argv in commands:
            self.assertEqual(argv[0], "trivy")
            at = argv.index("--config")
            self.assertEqual(argv[at + 1], "/dev/null", argv)
        # Nothing else in the module builds a trivy argv.
        with open(os.path.join(LIB, "dockerscan.py"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().count('["trivy", '), 3)

    def test_anything_but_a_full_image_id_is_refused(self):
        for bad in ("-v/:/host", "a;b", "$(x)", "`x`", image_id(1) + "\n", "nginx:latest", "--server=x", "",
                    "sha256:" + "a" * 63, None, 7, image_id(1) + " --license"):
            with self.subTest(bad):
                with self.assertRaises(dockerscan.Refused):
                    dockerscan.scan_command(bad, 240)

    def test_the_host_format_passes_the_one_docker_guard_and_nothing_near_it_does(self):
        cid = container_id(1)
        self.assertEqual(docker.command("container", "inspect", "--format", docker.HOST_FORMAT, cid)[-1], cid)
        for words in (("image", "inspect", "--format", docker.HOST_FORMAT, image_id(1)),
                      ("container", "inspect", "--format", docker.HOST_FORMAT.replace(".Mounts", ".Config.Env"), cid),
                      ("container", "inspect", "--format", docker.HOST_FORMAT + " ", cid),
                      ("container", "inspect", "--format", docker.HOST_FORMAT, "-v/:/host")):
            with self.assertRaises(docker.Refused, msg=words):
                docker.command(*words)

    def calls(self, name):
        """(callee name, keyword names) for every call in one lib/omakeel module."""
        with open(os.path.join(LIB, name), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        out = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                callee = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                out.append((callee, {k.arg: k.value for k in node.keywords}))
        return out

    def test_no_code_path_uses_splitlines_on_docker_or_trivy_output_or_a_shell(self):
        for name in ("dockerscan.py", "docker.py", "dockerhub.py"):
            self.assertNotIn("splitlines", [callee for callee, _ in self.calls(name)], name)
        for name in sorted(n for n in os.listdir(LIB) if n.endswith(".py")):
            for callee, keywords in self.calls(name):
                self.assertNotIn(callee, ("system", "popen", "getoutput", "getstatusoutput"), name)
                shell = keywords.get("shell")
                self.assertTrue(shell is None or (isinstance(shell, ast.Constant) and shell.value is False), name)

    def test_trivy_settings_from_the_environment_never_reach_the_command(self):
        code = "import os, sys; sys.stdout.write(','.join(sorted(k for k in os.environ if k.startswith('TRIVY_'))))"
        with mock.patch.dict(os.environ, {"TRIVY_SERVER": "http://evil.invalid", "TRIVY_SCANNERS": "license"}):
            status, out, _ = collect.run_command([sys.executable, "-c", code], 10)
        self.assertEqual((status, out), (0, ""))

    def test_version_output_gives_the_database_times_and_odd_output_gives_none(self):
        text = json.dumps({"VulnerabilityDB": {"UpdatedAt": "2026-12-22T19:13:42.899523926Z",
                                               "DownloadedAt": "2026-12-23T01:13:29.802548856Z"}})
        db = dockerscan.parse_db(text)
        self.assertEqual(db["downloadedAt"] - db["updatedAt"], 5 * 3600 + 59 * 60 + 47)
        for odd in ("", "garbage", "[]", json.dumps({"VulnerabilityDB": None}), json.dumps({"VulnerabilityDB": {"DownloadedAt": 5}})):
            self.assertEqual(dockerscan.parse_db(odd), {"downloadedAt": None, "updatedAt": None, "java": False})
        java = json.dumps({"VulnerabilityDB": {}, "JavaDB": {"DownloadedAt": "2026-12-23T01:13:29Z"}})
        self.assertIs(dockerscan.parse_db(java)["java"], True)


if __name__ == "__main__":
    unittest.main()
