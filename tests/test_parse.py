"""Boundary parsers: text in, plain values out. Each case comes from a real output shape."""

import json
import random
import shutil
import subprocess
import unittest

import support  # noqa: F401  (sets the import path)
from omakeel import parse
from support import fixture


class SsParsingTests(unittest.TestCase):
    def setUp(self):
        self.listeners = parse.parse_ss(fixture("ss.txt"))

    def find(self, proto, port, address):
        matches = [l for l in self.listeners if (l["proto"], l["port"], l["address"]) == (proto, port, address)]
        self.assertEqual(len(matches), 1, f"expected one {proto} {address}:{port}")
        return matches[0]

    def test_ipv4_wildcard_is_read_as_unspecified_address(self):
        self.assertEqual(self.find("tcp", 22, "0.0.0.0")["process"], "")

    def test_ipv6_brackets_are_removed(self):
        self.assertEqual(self.find("tcp", 8080, "::")["process"], "docker-proxy")

    def test_interface_suffix_is_dropped(self):
        self.find("tcp", 443, "100.65.61.101")

    def test_star_wildcard_is_kept_as_written(self):
        self.assertEqual(self.find("tcp", 9100, "*")["process"], "node_exporter")

    def test_first_owner_and_pid_are_taken_from_users_column(self):
        listener = self.find("tcp", 9100, "*")
        self.assertEqual((listener["process"], listener["pid"]), ("node_exporter", 901))

    def test_udp_and_tcp_are_both_read(self):
        self.assertEqual({l["proto"] for l in self.listeners}, {"tcp", "udp"})

    def test_lines_without_an_address_are_skipped(self):
        self.assertEqual(parse.parse_ss("tcp LISTEN 0 0\n\nnot-a-line"), [])


class DockerPsParsingTests(unittest.TestCase):
    def setUp(self):
        self.published = parse.parse_docker_ps(fixture("docker-ps.txt"))

    def test_ipv4_and_ipv6_publications_are_both_listed(self):
        api = [p for p in self.published if p["container"] == "recipesage_api"]
        self.assertEqual(sorted(p["address"] for p in api), ["0.0.0.0", "::"])
        self.assertTrue(all(p["port"] == 3001 for p in api))

    def test_loopback_publication_is_listed_for_the_model_to_exclude(self):
        postgres = [p for p in self.published if p["container"] == "recipesage_postgres"]
        self.assertEqual([(p["address"], p["port"]) for p in postgres], [("127.0.0.1", 5432)])

    def test_unpublished_container_port_is_skipped(self):
        self.assertFalse([p for p in self.published if p["container"] == "recipesage_static"])

    def test_tailscale_publication_keeps_its_address(self):
        metrics = [p for p in self.published if p["container"] == "metrics"]
        self.assertEqual([p["address"] for p in metrics], ["100.65.61.101"])

    def test_port_range_expands_and_keeps_protocol(self):
        ranged = [p for p in self.published if p["container"] == "ranged"]
        self.assertEqual([(p["port"], p["proto"]) for p in ranged], [(7000, "udp"), (7001, "udp"), (7002, "udp")])

    def test_a_range_wider_than_the_expansion_limit_is_kept_as_one_range(self):
        wide = parse.parse_docker_ps("game\t0.0.0.0:30000-40000->30000-40000/udp\n")
        self.assertEqual(wide, [{
            "container": "game", "proto": "udp", "address": "0.0.0.0", "port": 30000, "last": 40000,
            "mapping": "0.0.0.0:30000-40000->30000-40000/udp",
        }])

    def test_empty_output_means_nothing_published(self):
        self.assertEqual(parse.parse_docker_ps(""), [])


class ArchAuditParsingTests(unittest.TestCase):
    def test_advisories_keep_packages_cves_and_fix_version(self):
        advisories = parse.parse_arch_audit(fixture("arch-audit.json"))
        openssl = advisories[0]
        self.assertEqual(openssl["packages"], ["openssl"])
        self.assertEqual(openssl["issues"], ["CVE-2026-0001"])
        self.assertEqual(openssl["fixed"], "3.4.1-1")
        self.assertEqual(openssl["severity"], "High")

    def test_unfixed_advisory_has_no_fix_version(self):
        zlib = [a for a in parse.parse_arch_audit(fixture("arch-audit.json")) if a["packages"] == ["zlib"]][0]
        self.assertIsNone(zlib["fixed"])

    def test_package_names_that_are_not_pacman_names_are_dropped(self):
        advisories = parse.parse_arch_audit(fixture("arch-audit.json"))
        self.assertFalse([a for a in advisories if "../etc passwd" in a["packages"]])

    def test_unknown_severity_is_normalized(self):
        raw = json.dumps([{"packages": ["x"], "severity": "Apocalyptic", "issues": ["CVE-2026-1"]}])
        self.assertEqual(parse.parse_arch_audit(raw)[0]["severity"], "Unknown")

    def test_non_list_is_rejected(self):
        with self.assertRaises(parse.ParseError):
            parse.parse_arch_audit('{"avgs": []}')

    def test_broken_json_is_rejected(self):
        with self.assertRaises(ValueError):
            parse.parse_arch_audit("[{")


class KevParsingTests(unittest.TestCase):
    def test_feed_yields_its_cve_ids(self):
        self.assertEqual(parse.parse_kev(fixture("kev.json")), frozenset({"CVE-2026-0002", "CVE-2025-99999"}))

    def test_a_feed_without_a_vulnerability_list_is_rejected(self):
        with self.assertRaises(parse.ParseError):
            parse.parse_kev('{"title": "not kev"}')

    def test_a_feed_with_no_valid_ids_is_rejected(self):
        with self.assertRaises(parse.ParseError):
            parse.parse_kev('{"vulnerabilities": [{"cveID": "nope"}]}')


class VersionOrderingTests(unittest.TestCase):
    def test_numeric_fields_compare_by_value_not_text(self):
        self.assertEqual(parse.vercmp("6.9.10-arch1-1", "6.9.9-arch1-1"), 1)

    def test_a_later_minor_release_is_newer(self):
        self.assertEqual(parse.vercmp("6.10-arch1-1", "6.9-arch1-1"), 1)

    def test_identical_versions_are_equal(self):
        self.assertEqual(parse.vercmp("6.9.3-arch1-1", "6.9.3-arch1-1"), 0)

    def test_an_older_kernel_is_older(self):
        self.assertEqual(parse.vercmp("6.9.2-arch1-1", "6.9.3-arch1-1"), -1)

    # Each expected value is what pacman's stock `vercmp` printed for the pair.
    STOCK = [
        ("1:2.0-1", "2.1-1", 1), ("2.0-1", "1:1.0-1", -1), ("1.0-2", "1.0-10", -1),
        ("1.0a-1", "1.0-1", -1), ("1.0rc1-1", "1.0-1", -1), ("1.0.1-1", "1.0-1", 1),
        ("3.5.4-1", "3.5.4-1.1", -1), ("2:1-1", "1:9-1", 1), ("1.0+2-1", "1.0.2-1", 0),
        ("6.18.2.arch1-1", "6.18.10.arch1-1", -1), ("1.0-1", "1.0", 0), ("0:1.0-1", "1.0-1", 0),
        (":1.0-1", "1.0-1", 0), ("1.0_1", "1.0.1", 0), ("1.0..1", "1.0.1", 1), ("1.0a", "1.0b", -1),
        ("a", "1", -1), ("1.0", "1.0a", 1), ("3.4.2-1", "3.4.1-1", 1), ("1:1.3.1-1", "1.3.2-1", 1),
    ]

    def test_epochs_releases_and_separators_order_as_pacman_does(self):
        for left, right, expected in self.STOCK:
            self.assertEqual(parse.vercmp(left, right), expected, (left, right))
            self.assertEqual(parse.vercmp(right, left), -expected, (right, left))

    @unittest.skipUnless(shutil.which("vercmp"), "pacman's vercmp is not installed")
    def test_it_agrees_with_the_stock_vercmp_binary(self):
        atoms = ["0", "1", "2", "10", "01", "a", "rc", ".", "..", "+", "_", "-", ":", "1:"]
        rng = random.Random(7)
        for _ in range(300):
            left = "".join(rng.choice(atoms) for _ in range(rng.randint(0, 6)))
            right = "".join(rng.choice(atoms) for _ in range(rng.randint(0, 6)))
            out = subprocess.run(["vercmp", left, right], capture_output=True, text=True, check=True).stdout
            stock = int(out)
            self.assertEqual(parse.vercmp(left, right), (stock > 0) - (stock < 0), (left, right))


class PacmanParsingTests(unittest.TestCase):
    def test_installed_versions_map_each_name(self):
        self.assertEqual(parse.parse_pacman_q("openssl 3.4.0-1\ncurl 8.9.0-1\n"), {"openssl": "3.4.0-1", "curl": "8.9.0-1"})

    def test_file_listing_drops_directories_and_keeps_spaces_in_paths(self):
        listing = "openssl /usr/lib/\nopenssl /usr/lib/libssl.so.3\nlibfoo /usr/share/doc/my notes.txt\n"
        self.assertEqual(
            parse.parse_pacman_ql(listing),
            {"openssl": ["/usr/lib/libssl.so.3"], "libfoo": ["/usr/share/doc/my notes.txt"]},
        )


class ProcParsingTests(unittest.TestCase):
    def test_a_mapped_library_line_gives_its_path(self):
        line = "7f00-7f10 r-xp 00000000 08:01 1234    /usr/lib/libssl.so.3\n"
        self.assertEqual(parse.parse_maps_path(line), "/usr/lib/libssl.so.3")

    def test_anonymous_memory_gives_no_path(self):
        self.assertIsNone(parse.parse_maps_path("7f00-7f10 rw-p 00000000 00:00 0 \n"))

    def test_a_replaced_binary_keeps_its_path(self):
        self.assertEqual(parse.strip_deleted("/usr/bin/nginx (deleted)"), "/usr/bin/nginx")


class UfwConfigTests(unittest.TestCase):
    def test_quoted_and_unquoted_values_are_read(self):
        self.assertEqual(parse.parse_ufw_value('ENABLED=yes\n', "ENABLED"), "yes")
        self.assertEqual(parse.parse_ufw_value('DEFAULT_INPUT_POLICY="DROP"\n', "DEFAULT_INPUT_POLICY"), "DROP")

    def test_comments_are_ignored(self):
        self.assertIsNone(parse.parse_ufw_value("# ENABLED=yes\n", "ENABLED"))

    def test_the_raw_line_is_quoted_exactly_as_written(self):
        self.assertEqual(parse.config_line('# x\nENABLED=no\n', "ENABLED"), "ENABLED=no")
        self.assertEqual(parse.config_line('DEFAULT_INPUT_POLICY="DROP"\n', "DEFAULT_INPUT_POLICY"), 'DEFAULT_INPUT_POLICY="DROP"')
        self.assertIsNone(parse.config_line("# ENABLED=yes\n", "ENABLED"))


class AdvisoryTypeTests(unittest.TestCase):
    def test_the_advisory_type_is_kept_as_arch_audit_prints_it(self):
        raw = '[{"name": "AVG-2901", "packages": ["pam"], "status": "Vulnerable", "type": "arbitrary filesystem access", "severity": "High", "fixed": null, "issues": ["CVE-2025-6020"]}]'
        self.assertEqual(parse.parse_arch_audit(raw)[0]["type"], "arbitrary filesystem access")

    def test_a_missing_or_blank_type_falls_back_to_unknown(self):
        raw = ('[{"name": "A", "packages": ["x"], "severity": "Low", "issues": ["CVE-2026-0001"]},'
               ' {"name": "B", "packages": ["y"], "type": "  ", "severity": "Low", "issues": []}]')
        self.assertEqual([a["type"] for a in parse.parse_arch_audit(raw)], ["unknown", "unknown"])

    def test_the_fixture_type_is_carried_through(self):
        types = {a["name"]: a["type"] for a in parse.parse_arch_audit(fixture("arch-audit.json"))}
        self.assertEqual(types["ASA-202601-1"], "Denial of Service")


class CheckupdatesParsingTests(unittest.TestCase):
    def test_each_line_gives_the_package_and_its_new_version(self):
        text = "openssl 3.4.0-1 -> 3.4.2-1\nzlib 1:1.3-1 -> 1:1.4-1\n"
        self.assertEqual(parse.parse_checkupdates(text), {"openssl": "3.4.2-1", "zlib": "1:1.4-1"})

    def test_malformed_lines_and_invalid_names_are_skipped(self):
        self.assertEqual(parse.parse_checkupdates("==> ERROR: Cannot fetch updates\n../etc 1 -> 2\n"), {})

    def test_foreign_package_names_are_read_one_per_line(self):
        self.assertEqual(parse.parse_names("yay-bin\n\n../x\nlibfoo\n"), {"yay-bin", "libfoo"})

class ListenerLineTests(unittest.TestCase):
    def test_each_listener_keeps_the_ss_line_it_came_from(self):
        listeners = parse.parse_ss(fixture("ss.txt"))
        self.assertTrue(all(item["line"] for item in listeners))
        self.assertTrue(any(item["line"].startswith("tcp") for item in listeners))


if __name__ == "__main__":
    unittest.main()


class NestedJsonTests(unittest.TestCase):
    """Outside JSON nested too deeply for Python's reader is a bad shape, never an uncaught RecursionError."""

    DEEP = "[" * 300_000 + "]" * 300_000

    def test_every_json_reader_refuses_it_as_unreadable(self):
        from omakeel import circl, firmware, osv
        readers = {
            "arch-audit": parse.parse_arch_audit, "kev": parse.parse_kev, "osv batch": lambda t: osv.parse_batch(t, 1),
            "osv advisory": osv.parse_vuln, "circl": circl.parse_cve, "fwupd": firmware.parse_updates,
        }
        for name, read in readers.items():
            with self.subTest(name), self.assertRaises(parse.ParseError):
                read(self.DEEP)

    def test_a_nested_kev_feed_counts_as_unavailable(self):
        import os
        import tempfile
        from omakeel import kev
        with tempfile.TemporaryDirectory() as folder:
            feed = kev.load(os.path.join(folder, "kev.json"), 1_800_000_000, lambda url: self.DEEP)
        self.assertEqual(feed.status, "unavailable")
