"""Version numbers, ranges, OSV affected lists and CVSS scores for the machine scan (lib/omakeel/versions.py)."""

from __future__ import annotations

import unittest

import support  # noqa: F401  (sets the import path)

from omakeel import versions


class CompareTests(unittest.TestCase):
    def test_versions_order_by_their_numbers_not_their_text(self):
        ordered = ["1.9.0", "1.10.0", "2.0.0-alpha", "2.0.0-alpha.1", "2.0.0-alpha.beta", "2.0.0-beta.2",
                   "2.0.0-beta.11", "2.0.0-rc.1", "2.0.0", "26.13.1", "26.15.0", "26.15.1"]
        for left, right in zip(ordered, ordered[1:]):
            with self.subTest(left=left, right=right):
                self.assertEqual(versions.compare(left, right), -1)
                self.assertEqual(versions.compare(right, left), 1)

    def test_a_leading_v_a_missing_patch_and_build_data_do_not_change_a_version(self):
        self.assertEqual(versions.compare("v26.13.1", "26.13.1"), 0)
        self.assertEqual(versions.compare("1.22", "1.22.0"), 0)
        self.assertEqual(versions.compare("1.2.3+build.7", "1.2.3"), 0)

    def test_anything_that_is_not_an_exact_version_is_refused(self):
        for junk in ["26.x", "26", "latest", "lts", "", " 26.1.0", "26.1.0 ", "26.1.0\n", "26.1.0\u2028",
                     "1.2.3.4", "01.2.3", "1.2.3-", "-1.2.3", "1..2", "1.2.3;rm -rf /", None, 26, ["1.2.3"],
                     "9999999999.1.1", "1.99999999999999999999.1", "1." + "1" * 70]:
            with self.subTest(junk=junk):
                self.assertIsNone(versions.parse(junk))
        with self.assertRaises(ValueError):
            versions.compare("26.x", "26.1.0")

    def test_the_largest_allowed_numbers_still_compare(self):
        self.assertEqual(versions.compare("999999999.0.0", "999999998.999999999.999999999"), 1)


class KernelReleaseTests(unittest.TestCase):
    def test_distribution_suffixes_are_dropped(self):
        cases = {
            "7.3.10-4-omarchy": "7.3.10",
            "6.12.5-arch1-1": "6.12.5",
            "6.6.30-1-lts": "6.6.30",
            "6.13.0-rc1-1-mainline": "6.13.0-rc1",
            "7.3": "7.3.0",
            "6.12.5-zen1-1-zen": "6.12.5",
        }
        for release, upstream in cases.items():
            with self.subTest(release=release):
                self.assertEqual(versions.kernel_upstream(release), upstream)

    def test_garbage_kernel_names_are_refused(self):
        for junk in ["", "linux", "7", "7.x.1", "7.3.10 -4", "7.3.10-4-omarchy\n", "7.3.10;id", "a7.3.10",
                     "7.3.10-" + "a" * 200, None, "７.３.１０"]:
            with self.subTest(junk=junk):
                self.assertIsNone(versions.kernel_upstream(junk))

    def test_pacman_kernel_versions_lose_their_epoch_and_release(self):
        cases = {"1:7.3.10-4": "7.3.10", "6.12.5.arch1-1": "6.12.5", "6.13rc1-1": "6.13.0-rc1", "7.3.11.1-1": "7.3.11"}
        for version, upstream in cases.items():
            with self.subTest(version=version):
                self.assertEqual(versions.kernel_package_upstream(version), upstream)
        self.assertIsNone(versions.kernel_package_upstream("garbage"))


class RangeTests(unittest.TestCase):
    def check(self, text_range, inside, outside):
        parsed = versions.parse_range(text_range)
        for version in inside:
            with self.subTest(range=text_range, version=version):
                self.assertTrue(versions.satisfies(version, parsed))
        for version in outside:
            with self.subTest(range=text_range, version=version):
                self.assertFalse(versions.satisfies(version, parsed))

    def test_x_ranges_cover_a_whole_line(self):
        self.check("22.x || 24.x || 26.x", ["22.0.0", "24.9.9", "26.13.1"], ["23.0.0", "27.0.0", "21.99.0"])
        self.check("26.1.x", ["26.1.0", "26.1.9"], ["26.2.0", "26.0.9"])
        self.check("*", ["0.0.1", "99.0.0"], [])

    def test_caret_and_tilde_ranges(self):
        self.check("^26.15.1", ["26.15.1", "26.99.0"], ["26.15.0", "27.0.0"])
        self.check("^0.2.3", ["0.2.3", "0.2.9"], ["0.3.0"])
        self.check("^0.0.3", ["0.0.3"], ["0.0.4"])
        self.check("~1.2.3", ["1.2.3", "1.2.9"], ["1.3.0"])
        self.check("~1", ["1.0.0", "1.9.9"], ["2.0.0"])

    def test_comparators_hyphens_and_spaces_after_an_operator(self):
        self.check(">=26.0.0 <26.15.1", ["26.0.0", "26.15.0"], ["26.15.1", "25.9.9"])
        self.check(">= 26.0.0 < 26.15.1", ["26.13.1"], ["26.15.1"])
        self.check("<4.9.0 || >=6.0.0 <6.14.0", ["4.8.7", "6.13.9"], ["4.9.0", "6.14.0", "5.0.0"])
        self.check("1.2.3 - 2.3.4", ["1.2.3", "2.3.4"], ["2.3.5", "1.2.2"])
        self.check(">1.2", ["1.3.0"], ["1.2.9"])
        self.check("<=1.2", ["1.2.9"], ["1.3.0"])

    def test_a_range_omarkeel_cannot_read_raises_rather_than_guessing(self):
        for junk in ["~>26.0", "26.x nonsense", "> ", "1.x.3", "^1.2-beta", "26.13.1\x00", "a" * 600, None,
                     "", "||", "1.0.0 ||", "|| 1.0.0", ">=1.0.0\u2028<2.0.0", ">=1.0.0\u00a0<2.0.0"]:
            with self.subTest(junk=junk):
                with self.assertRaises(versions.RangeError):
                    versions.parse_range(junk)

    def test_the_lowest_fix_in_one_major_line(self):
        patched = versions.parse_range("^22.23.9 || ^24.22.6 || ^26.15.1")
        self.assertEqual(versions.lowest_in(patched, 26), "26.15.1")
        self.assertEqual(versions.lowest_in(patched, 22), "22.23.9")
        self.assertIsNone(versions.lowest_in(patched, 18))
        self.assertEqual(versions.lowest_above(patched, 18), "22.23.9")
        self.assertEqual(versions.lowest_above(patched, 23), "24.22.6")
        self.assertIsNone(versions.lowest_above(patched, 26))


class OsvAffectedTests(unittest.TestCase):
    def affected(self, *ranges, versions_list=None, ecosystem="Linux", name="Kernel"):
        entry = {"package": {"ecosystem": ecosystem, "name": name},
                 "ranges": [{"type": "ECOSYSTEM", "events": list(events)} for events in ranges]}
        if versions_list is not None:
            entry["versions"] = versions_list
        return [entry]

    def test_a_version_inside_a_stable_branch_range_is_affected_with_that_branchs_fix(self):
        data = self.affected([{"introduced": "6.0.0"}, {"fixed": "6.18.80"}], [{"introduced": "6.19.0"}, {"fixed": "7.3.11"}])
        self.assertEqual(versions.osv_affected("7.3.10", data, "Linux", "Kernel"), (True, "7.3.11"))
        self.assertEqual(versions.osv_affected("6.12.5", data, "Linux", "Kernel"), (True, "6.18.80"))
        self.assertEqual(versions.osv_affected("7.3.11", data, "Linux", "Kernel"), (False, None))
        self.assertEqual(versions.osv_affected("6.18.80", data, "Linux", "Kernel"), (False, None))
        self.assertEqual(versions.osv_affected("5.15.0", data, "Linux", "Kernel"), (False, None))

    def test_introduced_zero_last_affected_and_an_unfixed_range(self):
        self.assertEqual(versions.osv_affected("1.0.0", self.affected([{"introduced": "0"}]), "Linux", "Kernel"), (True, None))
        last = self.affected([{"introduced": "0"}, {"last_affected": "2.0.0"}])
        self.assertEqual(versions.osv_affected("2.0.0", last, "Linux", "Kernel"), (True, None))
        self.assertEqual(versions.osv_affected("2.0.1", last, "Linux", "Kernel"), (False, None))

    def test_a_limit_ends_a_range_like_the_osv_schema_says(self):
        limited = self.affected([{"introduced": "0"}, {"limit": "6.0.0"}])
        self.assertEqual(versions.osv_affected("7.3.10", limited, "Linux", "Kernel"), (False, None))
        self.assertEqual(versions.osv_affected("6.0.0", limited, "Linux", "Kernel"), (False, None))
        self.assertEqual(versions.osv_affected("5.15.0", limited, "Linux", "Kernel"), (True, None))
        unlimited = self.affected([{"introduced": "5.0.0"}, {"fixed": "7.3.11"}, {"limit": "*"}])
        self.assertEqual(versions.osv_affected("7.3.10", unlimited, "Linux", "Kernel"), (True, "7.3.11"))
        both = self.affected([{"introduced": "6.0.0"}, {"fixed": "7.4.0"}, {"limit": "7.0.0"}])
        self.assertEqual(versions.osv_affected("7.3.10", both, "Linux", "Kernel"), (False, None))
        self.assertEqual(versions.osv_affected("6.5.0", both, "Linux", "Kernel"), (True, "7.4.0"))
        odd = self.affected([{"introduced": "0"}, {"limit": "seven"}])
        self.assertEqual(versions.osv_affected("7.3.10", odd, "Linux", "Kernel"), (None, None))

    def test_an_exact_version_list_counts(self):
        data = self.affected(versions_list=["26.13.1"])
        self.assertEqual(versions.osv_affected("26.13.1", data, "Linux", "Kernel"), (True, None))

    def test_a_listed_version_still_takes_its_fix_from_the_ranges(self):
        data = self.affected([{"introduced": "7.0.0"}, {"fixed": "7.3.11"}], versions_list=["7.3.10"])
        self.assertEqual(versions.osv_affected("7.3.10", data, "Linux", "Kernel"), (True, "7.3.11"))

    def test_git_only_or_unreadable_ranges_say_could_not_tell(self):
        git = [{"package": {"ecosystem": "Linux", "name": "Kernel"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc"}]}]}]
        self.assertEqual(versions.osv_affected("7.3.10", git, "Linux", "Kernel"), (None, None))
        odd = self.affected([{"introduced": "6.x"}, {"fixed": "7.3.11"}])
        self.assertEqual(versions.osv_affected("7.3.10", odd, "Linux", "Kernel"), (None, None))
        other = self.affected([{"introduced": "0"}], ecosystem="npm", name="left-pad")
        self.assertEqual(versions.osv_affected("7.3.10", other, "Linux", "Kernel"), (None, None))
        self.assertEqual(versions.osv_affected("7.3.10", "not a list", "Linux", "Kernel"), (None, None))

    def test_one_unreadable_range_beside_a_readable_miss_still_could_not_tell(self):
        data = self.affected([{"introduced": "6.0.0"}, {"fixed": "6.1.0"}], [{"introduced": "seven"}])
        self.assertEqual(versions.osv_affected("7.3.10", data, "Linux", "Kernel"), (None, None))


class CvssTests(unittest.TestCase):
    def test_known_vectors_give_their_published_scores(self):
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H": 5.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O": 9.8,
        }
        for vector, score in cases.items():
            with self.subTest(vector=vector):
                self.assertEqual(versions.cvss3_score(vector), score)

    def test_a_vector_omarkeel_cannot_read_has_no_score(self):
        for junk in ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                     "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "", None, "9.8"]:
            with self.subTest(junk=junk):
                self.assertIsNone(versions.cvss3_score(junk))

    def test_scores_map_to_severity_words(self):
        cases = {9.0: "Critical", 10: "Critical", 8.9: "High", 7.0: "High", 6.9: "Medium", 4.0: "Medium",
                 3.9: "Low", 0.1: "Low", 0: "Unknown", None: "Unknown", True: "Unknown", 11: "Unknown"}
        for score, word in cases.items():
            with self.subTest(score=score):
                self.assertEqual(versions.severity_of(score), word)


if __name__ == "__main__":
    unittest.main()
