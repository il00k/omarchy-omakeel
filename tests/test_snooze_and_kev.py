"""Expiring snoozes with early wake-up, and the cached KEV feed with offline fallback."""

import json
import os
import tempfile
import unittest

import support  # noqa: F401  (sets the import path)
from omakeel import kev, model, snooze
from support import advisory, facts, find, fixture

DAY = snooze.DAY
NOW = 1_800_000_000
CHECKED = ("pkg:",)


def scanned(installed_fixed="3.4.1-1", severity="High", now=NOW, **overrides):
    adv = advisory("openssl", severity, ["CVE-2026-1"], fixed=installed_fixed)
    base = facts(
        arch_audit={"state": "ok", "advisories": [adv], "error": ""},
        installed={"openssl": "3.4.0-1"},
        loaded=["openssl"],
        **overrides,
    )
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
