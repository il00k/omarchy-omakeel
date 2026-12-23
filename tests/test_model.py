"""Blast-radius scoring: which facts make a finding urgent, a warning, or quiet."""

import unittest

import support  # noqa: F401  (sets the import path)
from omakeel import model
from support import advisory, facts, find, listener

URGENT, WARNING, QUIET = "urgent", "warning", "quiet"


def level(**overrides):
    """Build the facts, score them, and return {finding id: level}."""
    findings = model.evaluate(facts(**overrides), None, {}, 1_000_000)[0]["findings"]
    return {f["id"]: f["level"] for f in findings}


class CveScoringTests(unittest.TestCase):
    def cve(self, severity, fixed, loaded=False, cves=("CVE-2026-1",), kev=(), status="Vulnerable"):
        adv = advisory("openssl", severity, cves, fixed=fixed, status=status)
        installed = {"openssl": "3.4.0-1"}
        kev_cves = list(kev)
        return level(
            arch_audit={"state": "ok", "advisories": [adv], "error": ""},
            installed=installed,
            loaded=["openssl"] if loaded else [],
            kev={"status": "fresh", "cves": kev_cves, "fetchedAt": 1},
        )["pkg:openssl"]

    def test_a_kev_listed_cve_is_urgent_even_without_a_fix(self):
        self.assertEqual(self.cve("Medium", None, kev=["CVE-2026-1"]), URGENT)

    def test_a_high_severity_fixable_package_a_process_loads_is_urgent(self):
        self.assertEqual(self.cve("High", "3.4.1-1", loaded=True), URGENT)

    def test_a_high_severity_fixable_package_nothing_loads_is_a_warning(self):
        self.assertEqual(self.cve("High", "3.4.1-1", loaded=False), WARNING)

    def test_a_critical_fixable_package_is_treated_like_high(self):
        self.assertEqual(self.cve("Critical", "3.4.1-1", loaded=False), WARNING)

    def test_an_unpatched_high_severity_cve_stays_quiet(self):
        self.assertEqual(self.cve("High", None, loaded=True), QUIET)

    def test_a_low_or_medium_fixable_cve_stays_quiet_even_when_loaded(self):
        self.assertEqual(self.cve("Medium", "3.4.1-1", loaded=True), QUIET)
        self.assertEqual(self.cve("Low", "3.4.1-1", loaded=True), QUIET)

    def test_a_package_in_testing_has_no_pacman_fix_yet(self):
        self.assertEqual(self.cve("High", "3.4.1-1", loaded=True, status="Testing"), QUIET)

    def test_one_unpatched_advisory_makes_the_whole_package_unfixable(self):
        advisories = [
            advisory("openssl", "High", ["CVE-2026-1"], fixed="3.4.1-1"),
            advisory("openssl", "High", ["CVE-2026-2"], fixed=None),
        ]
        result = model.evaluate(
            facts(arch_audit={"state": "ok", "advisories": advisories, "error": ""}, installed={"openssl": "3.4.0-1"}),
            None, {}, 1,
        )[0]
        self.assertEqual(find(result, "pkg:openssl")["level"], QUIET)
        self.assertIsNone(find(result, "pkg:openssl")["fixed"])

    def test_the_fix_version_is_the_newest_among_advisories(self):
        advisories = [
            advisory("openssl", "High", ["CVE-2026-1"], fixed="3.4.1-1"),
            advisory("openssl", "High", ["CVE-2026-2"], fixed="3.4.10-1"),
        ]
        result = model.evaluate(
            facts(arch_audit={"state": "ok", "advisories": advisories, "error": ""}, installed={"openssl": "3.4.0-1"}),
            None, {}, 1,
        )[0]
        self.assertEqual(find(result, "pkg:openssl")["fixed"], "3.4.10-1")


class KernelScoringTests(unittest.TestCase):
    def test_a_newer_installed_kernel_is_urgent(self):
        status = model.kernel_status("6.9.2-arch1-1", {"6.9.2-arch1-1": "linux", "6.9.3-arch1-1": "linux"})
        self.assertEqual(level(kernel=status)["kernel:reboot"], URGENT)

    def test_the_running_kernel_is_the_newest_gives_no_finding(self):
        status = model.kernel_status("6.9.3-arch1-1", {"6.9.3-arch1-1": "linux", "6.9.2-arch1-1": "linux"})
        self.assertNotIn("kernel:reboot", level(kernel=status))

    def test_a_kernel_from_another_pkgbase_is_not_a_reboot_for_this_one(self):
        status = model.kernel_status("6.9.2-arch1-1", {"6.9.2-arch1-1": "linux", "6.12.1-arch1-1": "linux-lts"})
        self.assertEqual(status["newest"], None)

    def test_when_pacman_has_removed_the_running_kernel_directory_the_newest_one_still_counts(self):
        status = model.kernel_status("6.9.2-arch1-1", {"6.9.3-arch1-1": "linux"})
        self.assertEqual(status["newest"], "6.9.3-arch1-1")


class FirewallAndExposureScoringTests(unittest.TestCase):
    def test_ufw_turned_off_is_a_warning(self):
        self.assertEqual(level(firewall={"state": "inactive", "policy": None})["firewall:ufw"], WARNING)

    def test_ufw_not_installed_is_a_warning(self):
        self.assertEqual(level(firewall={"state": "missing", "policy": None})["firewall:ufw"], WARNING)

    def test_a_wildcard_listener_with_no_firewall_is_urgent(self):
        result = level(firewall={"state": "inactive", "policy": None}, listeners=[listener("0.0.0.0", 22, process="sshd")])
        self.assertEqual(result["exposure:tcp:22"], URGENT)

    def test_a_wildcard_listener_behind_a_dropping_firewall_is_quiet(self):
        self.assertEqual(level(listeners=[listener("0.0.0.0", 22)])["exposure:tcp:22"], QUIET)

    def test_a_wildcard_listener_that_appears_after_the_last_scan_is_a_warning_when_blocked(self):
        previous = model.evaluate(facts(listeners=[]), None, {}, 1)[0]
        result = model.evaluate(facts(listeners=[listener("0.0.0.0", 22)]), previous, {}, 2)[0]
        self.assertEqual(find(result, "exposure:tcp:22")["level"], WARNING)

    def test_a_dropping_firewall_with_default_allow_is_not_blocking(self):
        result = level(firewall={"state": "active", "policy": "ALLOW"}, listeners=[listener("::", 9000)])
        self.assertEqual(result["exposure:tcp:9000"], URGENT)

    def test_a_docker_publication_on_all_interfaces_is_urgent_even_behind_ufw(self):
        published = [{"container": "api", "proto": "tcp", "address": "0.0.0.0", "port": 3001, "last": 3001}]
        self.assertEqual(level(docker=published)["exposure:tcp:3001"], URGENT)

    def test_docker_proxy_and_docker_ps_for_one_port_make_a_single_finding(self):
        result = model.evaluate(facts(
            listeners=[listener("0.0.0.0", 8080, process="docker-proxy"), listener("::", 8080, process="docker-proxy")],
            docker=[{"container": "api", "proto": "tcp", "address": "0.0.0.0", "port": 8080, "last": 8080}],
        ), None, {}, 1)[0]["findings"]
        ids = [f["id"] for f in result if f["id"] == "exposure:tcp:8080"]
        self.assertEqual(len(ids), 1)
        finding = [f for f in result if f["id"] == "exposure:tcp:8080"][0]
        self.assertEqual((finding["kind"], finding["level"]), ("exposure-docker", URGENT))
        self.assertEqual(finding["params"]["containers"], ["api"])

    def test_loopback_and_tailscale_binds_are_never_exposure(self):
        found = model.build_findings(facts(
            listeners=[
                listener("127.0.0.1", 3000),
                listener("::1", 631),
                listener("100.65.61.101", 443),
            ],
            docker=[{"container": "pg", "proto": "tcp", "address": "127.0.0.1", "port": 5432, "last": 5432}],
        ))
        self.assertEqual([f for f in found if f["category"] == "exposure"], [])

    def test_bind_classes_follow_the_exclusion_list(self):
        self.assertEqual(model.bind_class("0.0.0.0"), "wildcard")
        self.assertEqual(model.bind_class("::"), "wildcard")
        self.assertEqual(model.bind_class("*"), "wildcard")
        self.assertEqual(model.bind_class("127.0.0.1"), "loopback")
        self.assertEqual(model.bind_class("::1"), "loopback")
        self.assertEqual(model.bind_class("100.64.0.1"), "tailscale")
        self.assertEqual(model.bind_class("100.127.255.254"), "tailscale")
        self.assertEqual(model.bind_class("100.128.0.1"), "other")
        self.assertEqual(model.bind_class("192.168.1.5"), "other")


class MissingToolFallbackTests(unittest.TestCase):
    def test_missing_arch_audit_is_a_quiet_install_hint_and_nothing_turns_red(self):
        result = model.evaluate(facts(
            arch_audit={"state": "missing", "advisories": [], "error": ""},
            listeners=[listener("0.0.0.0", 22)],
            firewall={"state": "inactive", "policy": None},
        ), None, {}, 1)[0]
        hint = find(result, "tool:arch-audit")
        self.assertEqual((hint["level"], hint["fix"]), (QUIET, "sudo pacman -Syu --needed arch-audit"))
        self.assertEqual(result["summary"]["urgent"], 1)
        self.assertNotIn("pkg:openssl", {f["id"] for f in result["findings"]})

    def test_missing_arch_audit_does_not_stop_kernel_ufw_ss_or_docker_checks(self):
        status = model.kernel_status("6.9.2-arch1-1", {"6.9.3-arch1-1": "linux"})
        result = model.evaluate(facts(
            arch_audit={"state": "missing", "advisories": [], "error": ""},
            kernel=status,
            firewall={"state": "inactive", "policy": None},
            listeners=[listener("0.0.0.0", 9100)],
            docker=[{"container": "api", "proto": "tcp", "address": "0.0.0.0", "port": 3001, "last": 3001}],
        ), None, {}, 1)[0]
        ids = {f["id"] for f in result["findings"]}
        self.assertTrue({"kernel:reboot", "firewall:ufw", "exposure:tcp:9100", "exposure:tcp:3001"} <= ids)

    def test_a_kev_feed_that_cannot_be_read_is_a_quiet_note_not_a_failure(self):
        result = model.evaluate(facts(kev={"status": "unavailable", "cves": [], "fetchedAt": None}), None, {}, 1)[0]
        self.assertEqual(find(result, "tool:kev")["level"], QUIET)


class DriftTests(unittest.TestCase):
    def test_the_first_scan_has_no_drift_to_report(self):
        marked, drift = model.mark_drift([{"id": "a"}], None, None)
        self.assertIsNone(drift)
        self.assertEqual([f["new"] for f in marked], [False])

    def test_new_and_resolved_findings_are_counted_against_the_last_scan(self):
        findings = [{"id": "b"}, {"id": "c"}, {"id": "d"}]
        marked, drift = model.mark_drift(findings, {"a", "b"}, 100)
        self.assertEqual(drift["newIds"], ["c", "d"])
        self.assertEqual(drift["resolvedIds"], ["a"])
        self.assertEqual([f["new"] for f in marked], [False, True, True])

    def test_the_summary_reports_drift_counts_for_the_panel(self):
        doc = model.evaluate(facts(listeners=[listener("0.0.0.0", 22)]), None, {}, 1)[0]
        later = model.evaluate(facts(listeners=[listener("0.0.0.0", 80)]), doc, {}, 2)[0]
        self.assertEqual(later["summary"]["drift"], {"previousAt": 1, "newCount": 1, "resolvedCount": 1})


class SummaryTests(unittest.TestCase):
    def test_quiet_findings_alone_keep_the_bar_hidden(self):
        result = model.evaluate(facts(
            arch_audit={"state": "ok", "advisories": [advisory("zlib", "High", ["CVE-2026-1"], fixed=None)], "error": ""},
            installed={"zlib": "1.3-1"},
        ), None, {}, 1)[0]
        self.assertEqual(result["summary"]["quiet"], 1)
        self.assertFalse(result["summary"]["barVisible"])

    def test_a_warning_or_urgent_finding_shows_the_bar(self):
        result = model.evaluate(facts(firewall={"state": "inactive", "policy": None}), None, {}, 1)[0]
        self.assertTrue(result["summary"]["barVisible"])

    def test_snoozed_findings_do_not_count_toward_the_bar(self):
        from omakeel import snooze
        doc = model.evaluate(facts(firewall={"state": "inactive", "policy": None}), None, {}, 1)[0]
        record = snooze.make(find(doc, "firewall:ufw"), 7, 1)
        refreshed, _ = model.refresh(doc, {"firewall:ufw": record}, 2)
        self.assertFalse(refreshed["summary"]["barVisible"])
        self.assertEqual(refreshed["summary"]["snoozed"], 1)

    def test_config_switches_off_whole_categories(self):
        found = model.build_findings(facts(
            config={"host_cves": False, "kernel": False, "exposure": True},
            firewall={"state": "inactive", "policy": None},
            kernel=model.kernel_status("6.9.2-arch1-1", {"6.9.3-arch1-1": "linux"}),
        ))
        self.assertEqual([f["category"] for f in found], ["exposure"])

    def test_normalize_config_takes_only_real_booleans(self):
        self.assertEqual(
            model.normalize_config({"host_cves": False, "kernel": "no", "exposure": 0}),
            {**model.DEFAULT_CONFIG, "host_cves": False, "kernel": True, "exposure": True},
        )

    def test_normalize_config_keeps_a_board_size_in_range(self):
        for size in (1, 640, model.MAX_BOARD_SIZE):
            self.assertEqual(
                model.normalize_config({"board_width": size, "board_height": 700}),
                {**model.DEFAULT_CONFIG, "board_width": size, "board_height": 700},
            )

    def test_normalize_config_keeps_board_expanded_only_when_it_is_true(self):
        self.assertIs(model.normalize_config({"board_expanded": True})["board_expanded"], True)
        for off in (False, None, "on", "true", 1, 1.0, [True], {}):
            with self.subTest(value=off):
                self.assertEqual(model.normalize_config({"board_expanded": off}), model.DEFAULT_CONFIG)

    def test_normalize_config_drops_a_board_size_that_is_not_a_whole_number_in_range(self):
        for bad in ("900", 0, -1, 900.0, 900.5, True, False, None, float("nan"), float("inf"),
                    model.MAX_BOARD_SIZE + 1, 10 ** 400, [900], {}):
            with self.subTest(value=bad):
                self.assertEqual(
                    model.normalize_config({"board_width": bad, "board_height": 700}),
                    {**model.DEFAULT_CONFIG, "board_height": 700},
                )

    def test_normalize_config_keeps_a_display_choice_only_when_it_is_not_the_default(self):
        for key, choices in model.DISPLAY_CHOICES.items():
            for choice in choices[1:]:
                with self.subTest(key=key, value=choice):
                    self.assertEqual(model.normalize_config({key: choice}), {**model.DEFAULT_CONFIG, key: choice})
            with self.subTest(key=key, value=choices[0]):
                self.assertEqual(model.normalize_config({key: choices[0]}), model.DEFAULT_CONFIG)

    def test_normalize_config_drops_a_hostile_display_value(self):
        for bad in (None, "", "COLORBLIND", " colorblind", "colorblind\n", "default", 42, True, 1.25,
                    ["colorblind"], {"palette": "colorblind"}, {}, "x" * 100_000):
            for key in model.DISPLAY_CHOICES:
                with self.subTest(key=key, value=repr(bad)[:20]):
                    self.assertEqual(model.normalize_config({key: bad, "kernel": False}),
                                     {**model.DEFAULT_CONFIG, "kernel": False})

    def test_display_settings_fill_in_every_default(self):
        self.assertEqual(model.display_settings(None), {"palette": "theme", "text_size": "normal", "borders": "normal"})
        self.assertEqual(model.display_settings({"palette": "contrast", "borders": "loud"}),
                         {"palette": "contrast", "text_size": "normal", "borders": "normal"})

    def test_with_view_settings_replaces_the_view_and_keeps_the_switches_of_the_scan(self):
        document = {"config": {"kernel": False, "palette": "contrast", "board_width": 900}, "findings": []}
        viewed = model.with_view_settings(document, {"kernel": True, "palette": "colorblind", "text_size": "large"})
        self.assertEqual(viewed["config"], {"kernel": False, "palette": "colorblind", "text_size": "large"})
        self.assertEqual(model.with_view_settings(document, {})["config"], {"kernel": False})


if __name__ == "__main__":
    unittest.main()
