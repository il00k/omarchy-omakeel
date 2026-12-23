"""Expiring snoozes with early wake-up, and the cached KEV feed with offline fallback."""

import json
import os
import tempfile
import unittest

import support  # noqa: F401  (sets the import path)
from omakeel import kev, model, snooze
from support import advisory, facts, find, fixture, listener

DAY = snooze.DAY
NOW = 1_800_000_000
CHECKED = ("pkg:",)


def scanned(installed_fixed="3.4.1-1", severity="High", now=NOW, **overrides):
    adv = advisory("openssl", severity, ["CVE-2026-1"], fixed=installed_fixed)
    base = facts(**{
        "arch_audit": {"state": "ok", "advisories": [adv], "error": ""},
        "installed": {"openssl": "3.4.0-1"},
        "loaded": ["openssl"],
        **overrides,
    })
    return model.evaluate(base, None, {}, now)[0]


def osv_advisory(fixed):
    """An intel OSV advisory with the given fixed value: a version, "" (none listed) or None (not read)."""
    finding = {
        "id": "intel:osv:npm:left:GHSA-0001", "category": "intel", "kind": "osv-advisory", "severity": None,
        "installed": "1.0.0", "fixed": fixed, "cves": [], "kev": [], "blocked": False,
        "params": {"package": "left", "version": "1.0.0"}, "snoozed": False,
    }
    return dict(finding, fingerprint=model._fingerprint(finding))


class OsvFixStateSnoozeTests(unittest.TestCase):
    def snooze_of(self, fixed):
        return {"intel:osv:npm:left:GHSA-0001": snooze.make(osv_advisory(fixed), 30, NOW)}

    def test_an_unfixed_advisory_whose_detail_cannot_be_read_keeps_its_snooze(self):
        records = self.snooze_of("")
        result, _, woke = snooze.apply([osv_advisory(None)], records, NOW + DAY, ("intel:osv:",))
        self.assertTrue(result[0]["snoozed"])
        self.assertEqual(woke, [])

    def test_an_unknown_fix_that_resolves_to_no_fix_keeps_its_snooze(self):
        records = self.snooze_of(None)
        result, _, woke = snooze.apply([osv_advisory("")], records, NOW + DAY, ("intel:osv:",))
        self.assertTrue(result[0]["snoozed"])
        self.assertEqual(woke, [])

    def test_an_unfixed_advisory_that_gains_a_fixed_version_wakes_its_snooze(self):
        records = self.snooze_of("")
        result, _, woke = snooze.apply([osv_advisory("1.0.1")], records, NOW + DAY, ("intel:osv:",))
        self.assertFalse(result[0]["snoozed"])
        self.assertEqual(woke, [{"id": "intel:osv:npm:left:GHSA-0001", "reason": "fix-available"}])

    def test_an_unknown_fix_that_resolves_to_a_fixed_version_wakes_its_snooze(self):
        records = self.snooze_of(None)
        result, _, woke = snooze.apply([osv_advisory("1.2.3")], records, NOW + DAY, ("intel:osv:",))
        self.assertFalse(result[0]["snoozed"])
        self.assertEqual(woke, [{"id": "intel:osv:npm:left:GHSA-0001", "reason": "fix-available"}])


class SnoozeTests(unittest.TestCase):
    def test_a_seven_day_snooze_hides_the_finding_until_it_expires(self):
        doc = scanned(installed_fixed=None)
        records = {"pkg:openssl": snooze.make(find(doc, "pkg:openssl"), 7, NOW)}
        before, kept, woke = snooze.apply(doc["findings"], records, NOW + 6 * DAY, CHECKED)
        self.assertTrue(find(before, "pkg:openssl")["snoozed"])
        self.assertEqual(woke, [])

        after, kept, woke = snooze.apply(doc["findings"], records, NOW + 7 * DAY, CHECKED)
        self.assertFalse(find(after, "pkg:openssl")["snoozed"])
        self.assertEqual(woke, [{"id": "pkg:openssl", "reason": "expired"}])
        self.assertEqual(kept, {})

    def test_a_thirty_day_snooze_survives_a_rescan_that_changes_nothing(self):
        first = scanned(installed_fixed=None)
        records = {"pkg:openssl": snooze.make(find(first, "pkg:openssl"), 30, NOW)}
        again, kept, woke = snooze.apply(scanned(installed_fixed=None, now=NOW + DAY)["findings"], records, NOW + DAY, CHECKED)
        self.assertTrue(find(again, "pkg:openssl")["snoozed"])
        self.assertEqual(woke, [])

    def test_a_fix_becoming_available_wakes_the_snooze_early(self):
        unpatched = scanned(installed_fixed=None)
        records = {"pkg:openssl": snooze.make(find(unpatched, "pkg:openssl"), 30, NOW)}
        patched = scanned(installed_fixed="3.4.1-1", now=NOW + DAY)
        result, kept, woke = snooze.apply(patched["findings"], records, NOW + DAY, CHECKED)
        self.assertFalse(find(result, "pkg:openssl")["snoozed"])
        self.assertEqual(woke, [{"id": "pkg:openssl", "reason": "fix-available"}])

    def test_a_severity_change_wakes_the_snooze_early(self):
        high = scanned(installed_fixed=None, severity="High")
        records = {"pkg:openssl": snooze.make(find(high, "pkg:openssl"), 30, NOW)}
        critical = scanned(installed_fixed=None, severity="Critical", now=NOW + DAY)
        _, _, woke = snooze.apply(critical["findings"], records, NOW + DAY, CHECKED)
        self.assertEqual(woke, [{"id": "pkg:openssl", "reason": "severity-changed"}])

    def test_a_finding_that_disappears_takes_its_snooze_with_it_without_a_wake_note(self):
        doc = scanned(installed_fixed=None)
        records = {"pkg:openssl": snooze.make(find(doc, "pkg:openssl"), 30, NOW)}
        result, kept, woke = snooze.apply([], records, NOW + 1, CHECKED)
        self.assertEqual((result, kept, woke), ([], {}, []))

    def test_only_seven_or_thirty_days_are_offered(self):
        doc = scanned(installed_fixed=None)
        with self.assertRaises(ValueError):
            snooze.make(find(doc, "pkg:openssl"), 14, NOW)

    def test_a_snooze_on_a_finding_without_severity_survives_a_save_and_reload(self):
        doc = model.evaluate(facts(firewall={"state": "inactive", "policy": None}), None, {}, NOW)[0]
        records = {"firewall:ufw": snooze.make(find(doc, "firewall:ufw"), 7, NOW)}
        reloaded = snooze.parse_store(json.loads(json.dumps(snooze.dump_store(records))))
        self.assertEqual(reloaded, records)

    def test_a_snooze_store_drops_entries_it_cannot_trust(self):
        raw = {"snoozes": {
            "pkg:good": {"until": 5, "days": 7, "created": 1, "fingerprint": "ab", "severity": "High", "fixed": None},
            "pkg:bad-until": {"until": "soon", "days": 7, "created": 1, "fingerprint": "ab", "severity": "High", "fixed": None},
            "pkg:bad-fp": {"until": 5, "days": 7, "created": 1, "fingerprint": 9, "severity": "High", "fixed": None},
        }}
        self.assertEqual(list(snooze.parse_store(raw)), ["pkg:good"])
        self.assertEqual(snooze.parse_store("not a store"), {})


def ports(*processes, now=NOW):
    """A scan with one listener on TCP 9000 behind a firewall that drops it, by each process named."""
    found = [listener("0.0.0.0", 9000, process=name) for name in processes]
    return model.evaluate(facts(listeners=found), None, {}, now)[0]


def agent_finding(kind, level="warning"):
    finding = {
        "id": f"agent:{kind}:/home/u/.claude.json", "category": "ai-agents", "kind": kind, "severity": "Medium",
        "installed": None, "fixed": None, "cves": [], "kev": [], "blocked": False, "level": level,
        "params": {"path": "/home/u/.claude.json"}, "snoozed": False,
    }
    return dict(finding, fingerprint=model._fingerprint(finding))


def dismissal_of(finding):
    """A dismissal record for any finding, as a hand-edited snoozes.json could hold."""
    return snooze._record(finding, None, None, NOW)


class DismissTests(unittest.TestCase):
    def test_a_dismissal_hides_a_finding_with_no_end_date(self):
        doc = ports("caddy")
        records = {"exposure:tcp:9000": snooze.make_dismiss(find(doc, "exposure:tcp:9000"), NOW)}
        later = NOW + 400 * DAY
        result, kept, woke = snooze.apply(ports("caddy", now=later)["findings"], records, later, ("exposure:",))
        finding = find(result, "exposure:tcp:9000")
        self.assertEqual((finding["dismissed"], finding["snoozed"]), (True, False))
        self.assertEqual((finding["dismissedAt"], finding["snoozeUntil"]), (NOW, None))
        self.assertEqual((kept, woke), (records, []))

    def test_a_new_process_on_a_dismissed_port_brings_it_back(self):
        records = {"exposure:tcp:9000": snooze.make_dismiss(find(ports("caddy"), "exposure:tcp:9000"), NOW)}
        result, kept, woke = snooze.apply(ports("caddy", "nc")["findings"], records, NOW + DAY, ("exposure:",))
        self.assertFalse(find(result, "exposure:tcp:9000")["dismissed"])
        self.assertEqual((kept, woke), ({}, [{"id": "exposure:tcp:9000", "reason": "changed"}]))

    def test_a_new_installed_version_brings_a_dismissed_package_back(self):
        def package(version):
            adv = advisory("openssl", "Low", ["CVE-2026-1"])
            return model.evaluate(facts(arch_audit={"state": "ok", "advisories": [adv], "error": ""},
                                        installed={"openssl": version}), None, {}, NOW)[0]
        records = {"pkg:openssl": snooze.make_dismiss(find(package("3.4.0-1"), "pkg:openssl"), NOW)}
        held, _, woke = snooze.apply(package("3.4.0-1")["findings"], records, NOW + DAY, CHECKED)
        self.assertEqual((find(held, "pkg:openssl")["dismissed"], woke), (True, []))
        result, _, woke = snooze.apply(package("3.4.0-2")["findings"], records, NOW + DAY, CHECKED)
        self.assertFalse(find(result, "pkg:openssl")["dismissed"])
        self.assertEqual(woke, [{"id": "pkg:openssl", "reason": "changed"}])

    def test_a_dismissed_finding_that_becomes_urgent_comes_back(self):
        # Loading a package changes its level but not its fingerprint.
        idle = scanned(loaded=[])
        self.assertEqual(find(idle, "pkg:openssl")["level"], "warning")
        records = {"pkg:openssl": snooze.make_dismiss(find(idle, "pkg:openssl"), NOW)}
        loaded = scanned(now=NOW + DAY)
        self.assertEqual(find(loaded, "pkg:openssl")["fingerprint"], find(idle, "pkg:openssl")["fingerprint"])
        result, kept, woke = snooze.apply(loaded["findings"], records, NOW + DAY, CHECKED)
        self.assertFalse(find(result, "pkg:openssl")["dismissed"])
        self.assertEqual((kept, woke), ({}, [{"id": "pkg:openssl", "reason": "urgent"}]))

    def test_secrets_drift_and_urgent_findings_are_refused(self):
        for kind in ("agent-plaintext-secret", "agent-credential-perms"):
            self.assertEqual(snooze.dismiss_refusal(agent_finding(kind)), "secret", kind)
        for kind in ("agent-mcp-drift", "agent-skill-drift", "agent-config-drift"):
            self.assertEqual(snooze.dismiss_refusal(agent_finding(kind)), "drift", kind)
        self.assertEqual(snooze.dismiss_refusal(agent_finding("agent-base-url", level="urgent")), "urgent")
        self.assertIsNone(snooze.dismiss_refusal(agent_finding("agent-risky-flag")))
        for finding in (agent_finding("agent-plaintext-secret"), agent_finding("agent-skill-drift"),
                        find(scanned(), "pkg:openssl")):
            with self.assertRaises(ValueError):
                snooze.make_dismiss(finding, NOW)

    def test_a_hand_written_dismissal_of_a_secret_or_drift_ends_at_once(self):
        for kind in ("agent-plaintext-secret", "agent-credential-perms", "agent-mcp-drift", "agent-config-drift"):
            finding = agent_finding(kind)
            records = {finding["id"]: dismissal_of(finding)}
            result, kept, woke = snooze.apply([finding], records, NOW + DAY, ("agent:",))
            self.assertFalse(result[0]["dismissed"], kind)
            self.assertEqual((kept, woke), ({}, [{"id": finding["id"], "reason": "cannot-dismiss"}]), kind)
        # A timed snooze on a secret is still allowed.
        secret = agent_finding("agent-plaintext-secret")
        result, _, woke = snooze.apply([secret], {secret["id"]: snooze.make(secret, 7, NOW)}, NOW + DAY, ("agent:",))
        self.assertEqual((result[0]["snoozed"], woke), (True, []))

    def test_a_dismissal_whose_check_did_not_run_is_kept_and_one_proved_gone_is_dropped(self):
        records = {"exposure:tcp:9000": snooze.make_dismiss(find(ports("caddy"), "exposure:tcp:9000"), NOW)}
        _, kept, woke = snooze.apply([], records, NOW + 400 * DAY, ("pkg:",))
        self.assertEqual((kept, woke), (records, []))
        _, kept, woke = snooze.apply([], records, NOW + DAY, ("exposure:",))
        self.assertEqual((kept, woke), ({}, []))

    def test_a_dismissal_survives_a_save_and_reload(self):
        records = {"exposure:tcp:9000": snooze.make_dismiss(find(ports("caddy"), "exposure:tcp:9000"), NOW)}
        self.assertEqual(snooze.parse_store(json.loads(json.dumps(snooze.dump_store(records)))), records)
        self.assertEqual((records["exposure:tcp:9000"]["until"], records["exposure:tcp:9000"]["days"]), (None, None))

    def test_mixed_or_corrupt_dismissals_are_dropped(self):
        good = {"created": 1, "fingerprint": "ab", "severity": None, "fixed": None}
        raw = {"snoozes": {
            "a:dismissed": dict(good, until=None, days=None),
            "a:timed": dict(good, until=5, days=7),
            "a:no-until": dict(good, until=None, days=7),
            "a:no-days": dict(good, until=5, days=None),
            "a:missing": dict(good),
            "a:bool": dict(good, until=True, days=7),
            "a:bool-created": dict(good, until=None, days=None, created=False),
            "a:string": dict(good, until="never", days=None),
            "a:float": dict(good, until=5.0, days=7),
        }}
        self.assertEqual(sorted(snooze.parse_store(raw)), ["a:dismissed", "a:timed"])

    def test_dismissed_findings_count_on_their_own_and_never_light_the_bar(self):
        doc = ports("caddy")
        finding = find(doc, "exposure:tcp:9000")
        records = {finding["id"]: snooze.make_dismiss(finding, NOW)}
        refreshed, _ = model.refresh(doc, records, NOW + 1)
        summary = refreshed["summary"]
        self.assertEqual((summary["dismissed"], summary["snoozed"], summary["quiet"]), (1, 0, doc["summary"]["quiet"] - 1))
        self.assertFalse(summary["barVisible"])
        self.assertTrue(find(refreshed, "exposure:tcp:9000")["dismissed"])

    def test_each_finding_says_whether_it_can_be_dismissed_or_pinned(self):
        doc = scanned()
        package = find(doc, "pkg:openssl")
        self.assertEqual((package["canDismiss"], package["dismissBlock"], package["canPin"]), (False, "urgent", False))
        listening = find(ports("caddy"), "exposure:tcp:9000")
        self.assertEqual((listening["canDismiss"], listening["dismissBlock"], listening["canPin"]), (True, None, False))
        marked = model.mark_actions([agent_finding("agent-mcp-drift"), agent_finding("agent-plaintext-secret")])
        self.assertEqual([(f["canDismiss"], f["dismissBlock"], f["canPin"]) for f in marked],
                         [(False, "drift", True), (False, "secret", False)])
        # None of them is part of the fingerprint, and neither is the fix text.
        for extra in ({"canDismiss": True}, {"dismissBlock": "x"}, {"canPin": True}, {"fixText": "press Pin"}):
            self.assertEqual(model._fingerprint(dict(package, **extra)), package["fingerprint"])


class KevTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cache = os.path.join(self.dir.name, "kev.json")
        self.feed = fixture("kev.json")

    def tearDown(self):
        self.dir.cleanup()

    def fetch_counting(self, text=None, error=None):
        calls = []

        def fetch(url):
            calls.append(url)
            if error is not None:
                raise error
            return text if text is not None else self.feed

        return fetch, calls

    def test_a_fresh_feed_is_fetched_once_then_served_from_cache_within_the_ttl(self):
        fetch, calls = self.fetch_counting()
        first = kev.load(self.cache, NOW, fetch)
        second = kev.load(self.cache, NOW + 3600, fetch)
        self.assertEqual((first.status, second.status), ("fresh", "fresh"))
        self.assertEqual(len(calls), 1)
        self.assertIn("CVE-2026-0002", second.cves)

    def test_a_cache_older_than_the_ttl_is_refreshed(self):
        fetch, calls = self.fetch_counting()
        kev.load(self.cache, NOW, fetch)
        kev.load(self.cache, NOW + kev.TTL_SECONDS, fetch)
        self.assertEqual(len(calls), 2)

    def test_when_the_network_is_down_the_last_good_list_is_used_and_marked_stale(self):
        online, _ = self.fetch_counting()
        kev.load(self.cache, NOW, online)
        offline, _ = self.fetch_counting(error=OSError("no route"))
        result = kev.load(self.cache, NOW + 3 * kev.TTL_SECONDS, offline)
        self.assertEqual(result.status, "stale")
        self.assertEqual(result.fetched_at, NOW)
        self.assertIn("CVE-2026-0002", result.cves)

    def test_with_no_cache_and_no_network_nothing_is_matched_and_the_scan_goes_on(self):
        offline, _ = self.fetch_counting(error=OSError("no route"))
        result = kev.load(self.cache, NOW, offline)
        self.assertEqual((result.status, result.cves), ("unavailable", frozenset()))

    def test_a_feed_that_is_not_kev_counts_as_a_failed_fetch(self):
        garbage, _ = self.fetch_counting(text='{"hello": "world"}')
        self.assertEqual(kev.load(self.cache, NOW, garbage).status, "unavailable")

    def test_a_kev_listed_cve_in_arch_audit_makes_the_package_urgent(self):
        online, _ = self.fetch_counting()
        feed = kev.load(self.cache, NOW, online)
        adv = advisory("openssl", "Medium", ["CVE-2026-0002"], fixed=None)
        doc = model.evaluate(facts(
            arch_audit={"state": "ok", "advisories": [adv], "error": ""},
            installed={"openssl": "3.4.0-1"},
            kev=feed.as_facts(),
        ), None, {}, NOW)[0]
        openssl = find(doc, "pkg:openssl")
        self.assertEqual((openssl["level"], openssl["kev"]), ("urgent", ["CVE-2026-0002"]))

    def test_a_stale_feed_still_matches_the_cached_cves(self):
        online, _ = self.fetch_counting()
        kev.load(self.cache, NOW, online)
        offline, _ = self.fetch_counting(error=OSError("no route"))
        stale = kev.load(self.cache, NOW + 9 * kev.TTL_SECONDS, offline)
        adv = advisory("openssl", "Medium", ["CVE-2025-99999"], fixed=None)
        doc = model.evaluate(facts(
            arch_audit={"state": "ok", "advisories": [adv], "error": ""},
            installed={"openssl": "3.4.0-1"},
            kev=stale.as_facts(),
        ), None, {}, NOW)[0]
        self.assertEqual(find(doc, "pkg:openssl")["level"], "urgent")


if __name__ == "__main__":
    unittest.main()
