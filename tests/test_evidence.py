"""What the board cites: CVE details, the fix checked against the sync database, evidence, and posture.

Every new field sits beside the fingerprinted ones, so these tests also pin that
adding or changing it never changes a finding's fingerprint.
"""

import unittest

import support  # noqa: F401  (sets the import path)
from omakeel import model
from support import advisory, facts

UPDATE = "sudo pacman -Syu"
OPENSSL = [advisory("openssl", "High", ["CVE-2026-0001"], fixed="3.4.1-1", name="ASA-202601-1")]
ON_DISK = {
    "/usr/lib/libssl.so.3": "file", "/usr/lib": "dir",
    "/usr/bin/sshd": "file", "/usr/bin": "dir",
    "/etc/ufw/ufw.conf": "file", "/etc/default/ufw": "file", "/etc/ufw": "dir", "/etc": "dir",
    "/etc/docker/daemon.json": "file",
    "/usr/lib/modules/6.9.3-arch1-1": "dir", "/proc/version": "file",
}


def run(**overrides):
    findings = model.evaluate(facts(**overrides), None, {}, 1_000_000)[0]["findings"]
    return {f["id"]: f for f in findings}


def openssl(repo=None, **overrides):
    """openssl at 3.4.0-1 with an advisory fixed in 3.4.1-1, checked against a sync database."""
    fields = dict(
        arch_audit={"state": "ok", "advisories": OPENSSL, "error": ""},
        installed={"openssl": "3.4.0-1"},
    )
    if repo is not None:
        fields["repo"] = {"state": "ok", "versions": repo}
    fields.update(overrides)
    return run(**fields)["pkg:openssl"]


class CveDetailsTests(unittest.TestCase):
    def test_each_cve_gets_its_advisory_type_id_fix_and_status(self):
        adv = [advisory("openssl", "High", ["CVE-2026-0001", "CVE-2026-0002"], fixed="3.4.1-1", status="Vulnerable", name="ASA-202601-1")]
        adv[0]["type"] = "denial of service"
        finding = openssl(arch_audit={"state": "ok", "advisories": adv, "error": ""})
        self.assertEqual(finding["cveDetails"], [
            {"id": "CVE-2026-0001", "type": "denial of service", "advisory": "ASA-202601-1", "fixed": "3.4.1-1", "status": "Vulnerable"},
            {"id": "CVE-2026-0002", "type": "denial of service", "advisory": "ASA-202601-1", "fixed": "3.4.1-1", "status": "Vulnerable"},
        ])

    def test_an_advisory_without_a_type_is_unknown_and_still_listed(self):
        finding = openssl()
        self.assertEqual(finding["cveDetails"][0]["type"], "unknown")
        self.assertEqual(finding["cveDetails"][0]["id"], "CVE-2026-0001")

    def test_a_known_type_beats_an_unknown_one_for_the_same_cve(self):
        unknown = advisory("openssl", "High", ["CVE-2026-0009"], fixed=None, name="ASA-1")
        known = advisory("openssl", "High", ["CVE-2026-0009"], fixed=None, name="ASA-2")
        known["type"] = "memory corruption"
        for order in ([unknown, known], [known, unknown]):
            finding = openssl(arch_audit={"state": "ok", "advisories": order, "error": ""})
            self.assertEqual(finding["cveDetails"][0]["type"], "memory corruption")

    def test_cve_details_sit_at_the_top_level_and_never_change_the_fingerprint(self):
        plain = openssl()
        typed = openssl(arch_audit={"state": "ok", "advisories": [dict(OPENSSL[0], type="denial of service")], "error": ""})
        self.assertNotIn("cveDetails", plain["params"])
        self.assertEqual(plain["fingerprint"], typed["fingerprint"])


class FixCheckTests(unittest.TestCase):
    def test_without_a_readable_sync_database_the_fix_is_not_checked(self):
        finding = openssl()
        self.assertEqual(finding["fixCheck"], {"state": "unverified", "repoVersion": None})
        self.assertEqual(finding["fix"], UPDATE)
        self.assertEqual(finding["fixed"], "3.4.1-1")

    def test_a_sync_database_at_or_past_the_fix_is_available_and_recommends_the_update(self):
        finding = openssl(repo={"openssl": "3.4.2-1"})
        self.assertEqual(finding["fixCheck"], {"state": "available", "repoVersion": "3.4.2-1"})
        self.assertEqual(finding["fix"], UPDATE)
        self.assertEqual(finding["level"], "warning")

    def test_a_sync_database_behind_the_fix_is_pending_with_the_refresh_command(self):
        finding = openssl(repo={"openssl": "3.4.0-1"})
        self.assertEqual(finding["fixCheck"]["state"], "pending")
        self.assertEqual(finding["fixCheck"]["repoVersion"], "3.4.0-1")
        self.assertEqual(finding["fix"], UPDATE)

    def test_a_package_missing_from_the_sync_database_gets_no_pacman_command(self):
        finding = openssl(repo={})
        self.assertEqual(finding["fixCheck"], {"state": "not-in-repos", "repoVersion": None})
        self.assertIsNone(finding["fix"])
        self.assertEqual(finding["fixed"], "3.4.1-1")

    def test_an_advisory_with_no_fixed_version_says_so(self):
        unpatched = [advisory("openssl", "High", ["CVE-2026-0005"], fixed=None, name="ASA-9")]
        finding = openssl(arch_audit={"state": "ok", "advisories": unpatched, "error": ""}, repo={"openssl": "3.4.0-1"})
        self.assertEqual(finding["fixCheck"], {"state": "no-arch-fix", "repoVersion": "3.4.0-1"})
        self.assertIsNone(finding["fix"])
        self.assertIsNone(finding["fixed"])

    def test_the_repo_version_is_shown_without_moving_the_fingerprint(self):
        old = openssl(repo={"openssl": "3.4.2-1"})
        newer = openssl(repo={"openssl": "3.4.10-1"})
        self.assertEqual(old["fingerprint"], newer["fingerprint"])
        self.assertEqual(newer["fixed"], "3.4.1-1")
        self.assertEqual(newer["fixCheck"]["repoVersion"], "3.4.10-1")

    def test_the_fix_state_does_not_change_the_level_a_package_gets(self):
        levels = {
            "unverified": openssl(loaded=["openssl"]),
            "available": openssl(loaded=["openssl"], repo={"openssl": "3.4.2-1"}),
            "not-in-repos": openssl(loaded=["openssl"], repo={}),
        }
        self.assertEqual({state: f["level"] for state, f in levels.items()}, {
            "unverified": "urgent", "available": "urgent", "not-in-repos": "urgent",
        })


class EvidenceShapeTests(unittest.TestCase):
    def test_every_finding_has_the_evidence_object(self):
        found = run(
            arch_audit={"state": "ok", "advisories": OPENSSL, "error": ""},
            installed={"openssl": "3.4.0-1"},
            firewall={"state": "inactive", "policy": None},
            listeners=[{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd", "pid": 1, "line": "tcp LISTEN", "exe": None}],
            kernel={"running": "6.9.2-arch1-1", "newest": "6.9.3-arch1-1", "dir": "/usr/lib/modules/6.9.3-arch1-1"},
        )
        self.assertGreaterEqual(len(found), 4)
        for finding in found.values():
            self.assertEqual(set(finding["evidence"]), {"paths", "openPath", "openKind", "proof"}, finding["id"])

    def test_a_path_that_is_not_on_disk_is_never_cited(self):
        finding = openssl(
            files={"openssl": ["/usr/lib/libssl.so.3"]},
            loaded_paths={"openssl": ["/usr/lib/libssl.so.3"]},
            fs={},
        )
        self.assertEqual(finding["evidence"]["paths"], [])
        self.assertIsNone(finding["evidence"]["openPath"])
        self.assertIsNone(finding["evidence"]["openKind"])

    def test_the_path_checks_reject_relative_traversal_and_control_characters(self):
        self.assertTrue(model.is_local_path("/usr/lib/libssl.so.3"))
        for bad in ("usr/lib", "/usr/../etc/shadow", "/etc/x\n/etc/y", "/etc/a\x00b", "", None, 7):
            self.assertFalse(model.is_local_path(bad), repr(bad))

    def test_a_traversal_path_on_disk_is_still_refused(self):
        finding = openssl(files={"openssl": ["/usr/../etc/shadow"]}, fs={"/usr/../etc/shadow": "file"})
        self.assertEqual(finding["evidence"]["paths"], [])

    def test_a_program_opens_its_folder_and_a_text_file_opens_itself(self):
        program = openssl(files={"openssl": ["/usr/lib/libssl.so.3"]}, fs=ON_DISK)
        self.assertEqual((program["evidence"]["openPath"], program["evidence"]["openKind"]), ("/usr/lib", "folder"))
        self.assertEqual(program["evidence"]["paths"], ["/usr/lib/libssl.so.3"])
        ufw = run(firewall={"state": "inactive", "policy": None, "confPath": "/etc/ufw/ufw.conf", "defaultPath": "/etc/default/ufw"}, fs=ON_DISK)
        self.assertEqual((ufw["firewall:ufw"]["evidence"]["openPath"], ufw["firewall:ufw"]["evidence"]["openKind"]), ("/etc/ufw/ufw.conf", "file"))

    def test_the_proof_for_a_loaded_package_names_version_advisory_and_mapping(self):
        finding = openssl(
            loaded=["openssl"], loaded_paths={"openssl": ["/usr/lib/libssl.so.3"]},
            files={"openssl": ["/usr/lib/libssl.so.3"]}, fs=ON_DISK, repo={"openssl": "3.4.2-1"},
        )
        proof = finding["evidence"]["proof"].split("\n")
        self.assertIn("pacman -Q: openssl 3.4.0-1", proof)
        self.assertIn("arch-audit: ASA-202601-1 High, Vulnerable, fixed in 3.4.1-1", proof)
        self.assertIn("mapped: /usr/lib/libssl.so.3", proof)
        self.assertIn("pacman -Si: openssl 3.4.2-1 in the sync database", proof)

    def test_the_proof_says_when_nothing_loads_the_package(self):
        finding = openssl(fs=ON_DISK)
        self.assertIn("mapped: no running program loads this package", finding["evidence"]["proof"])

    def test_proof_is_bounded(self):
        many = [advisory("openssl", "High", [f"CVE-2026-{n:04d}"], fixed="3.4.1-1", name=f"ASA-{n}") for n in range(30)]
        finding = openssl(arch_audit={"state": "ok", "advisories": many, "error": ""})
        self.assertLessEqual(len(finding["evidence"]["proof"].split("\n")), model.MAX_PROOF_LINES)


class FirewallEvidenceTests(unittest.TestCase):
    def ufw(self, **firewall):
        base = {"state": "inactive", "policy": None, "confPath": "/etc/ufw/ufw.conf", "defaultPath": "/etc/default/ufw",
                "enabledLine": "ENABLED=no", "policyLine": 'DEFAULT_INPUT_POLICY="DROP"'}
        base.update(firewall)
        return run(firewall=base, fs=ON_DISK)["firewall:ufw"]

    def test_the_proof_is_the_exact_enabled_line_from_the_config(self):
        finding = self.ufw()
        self.assertEqual(finding["evidence"]["proof"].split("\n")[0], "ENABLED=no")
        self.assertEqual(finding["evidence"]["paths"], ["/etc/ufw/ufw.conf", "/etc/default/ufw"])
        self.assertEqual(finding["level"], "warning")

    def test_a_missing_firewall_says_ufw_is_not_installed_and_offers_install_and_enable(self):
        finding = run(firewall={"state": "missing", "policy": None, "confPath": "/etc/ufw/ufw.conf"}, fs={})["firewall:ufw"]
        self.assertIn("ufw is not installed", finding["evidence"]["proof"])
        self.assertEqual(finding["evidence"]["paths"], [])
        self.assertEqual(finding["fix"], "sudo pacman -S --needed ufw && sudo ufw enable")

    def test_an_inactive_firewall_is_fixed_by_enabling_it(self):
        self.assertEqual(self.ufw()["fix"], "sudo ufw enable")


class KernelEvidenceTests(unittest.TestCase):
    def test_the_proof_compares_running_and_newest_kernel_and_opens_the_modules_folder(self):
        kernel = {"running": "6.9.2-arch1-1", "newest": "6.9.3-arch1-1", "dir": "/usr/lib/modules/6.9.3-arch1-1"}
        finding = run(kernel=kernel, fs=ON_DISK, proc_version="/proc/version")["kernel:reboot"]
        self.assertEqual(finding["evidence"]["proof"].split("\n"), [
            "running kernel: 6.9.2-arch1-1", "newest installed: 6.9.3-arch1-1",
        ])
        self.assertEqual((finding["evidence"]["openPath"], finding["evidence"]["openKind"]),
                         ("/usr/lib/modules/6.9.3-arch1-1", "folder"))
        self.assertEqual(finding["fix"], "systemctl reboot")
        self.assertEqual(finding["params"], {"running": "6.9.2-arch1-1", "newest": "6.9.3-arch1-1"})


class ListenerEvidenceTests(unittest.TestCase):
    def sshd(self, exe):
        line = 'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))'
        return {"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd", "pid": 812, "line": line, "exe": exe}

    def test_the_proof_is_the_exact_ss_line_and_the_owning_binary_is_cited(self):
        finding = run(listeners=[self.sshd("/usr/bin/sshd")], firewall={"state": "inactive", "policy": None}, fs=ON_DISK)["exposure:tcp:22"]
        proof = finding["evidence"]["proof"].split("\n")
        self.assertEqual(proof[0], self.sshd(None)["line"])
        self.assertEqual(proof[1], "ufw: inactive, default input policy unknown")
        self.assertEqual(finding["evidence"]["paths"], ["/usr/bin/sshd"])
        self.assertEqual((finding["evidence"]["openPath"], finding["evidence"]["openKind"]), ("/usr/bin", "folder"))
        self.assertEqual(finding["level"], "urgent")
        self.assertEqual(finding["fix"], "sudo ufw enable")

    def test_a_root_owned_listener_without_a_readable_binary_still_has_its_line(self):
        finding = run(listeners=[self.sshd(None)], firewall={"state": "inactive", "policy": None}, fs=ON_DISK)["exposure:tcp:22"]
        self.assertEqual(finding["evidence"]["paths"], [])
        self.assertIsNone(finding["evidence"]["openPath"])
        self.assertTrue(finding["evidence"]["proof"].startswith("tcp   LISTEN"))

    def test_a_listener_blocked_by_ufw_has_no_fix_command(self):
        finding = run(listeners=[self.sshd("/usr/bin/sshd")], firewall={"state": "active", "policy": "DROP"}, fs=ON_DISK)["exposure:tcp:22"]
        self.assertIsNone(finding["fix"])
        self.assertTrue(finding["blocked"])


class DockerEvidenceTests(unittest.TestCase):
    def test_the_proof_is_the_docker_ps_publication_and_the_daemon_config_is_cited(self):
        published = [{"container": "api", "proto": "tcp", "address": "0.0.0.0", "port": 3001, "last": 3001,
                      "mapping": "0.0.0.0:3001->3001/tcp"}]
        finding = run(docker=published, docker_config="/etc/docker/daemon.json", fs=ON_DISK)["exposure:tcp:3001"]
        self.assertEqual(finding["evidence"]["proof"], "docker ps: api  0.0.0.0:3001->3001/tcp")
        self.assertEqual(finding["evidence"]["paths"], ["/etc/docker/daemon.json"])
        self.assertEqual((finding["evidence"]["openPath"], finding["evidence"]["openKind"]), ("/etc/docker/daemon.json", "file"))
        self.assertEqual(finding["level"], "urgent")


class PostureTests(unittest.TestCase):
    def test_the_posture_reports_kernel_and_firewall_even_when_healthy(self):
        doc = model.evaluate(facts(kernel={"running": "6.9.3-arch1-1", "newest": None}), None, {}, 1)[0]
        self.assertEqual(doc["posture"], {
            "kernel": {"running": "6.9.3-arch1-1", "newest": None},
            "firewall": {"state": "active", "policy": "DROP"},
        })

    def test_a_switched_off_check_reports_nothing_for_its_posture_item(self):
        config = {"host_cves": True, "kernel": False, "exposure": False}
        doc = model.evaluate(facts(config=config, kernel=None, listeners=None, docker=None,
                                   firewall={"state": "unknown", "policy": None}), None, {}, 1)[0]
        self.assertIsNone(doc["posture"]["kernel"])
        self.assertIsNone(doc["posture"]["firewall"])

    def test_a_pending_reboot_shows_the_newest_kernel_in_the_posture(self):
        doc = model.evaluate(facts(kernel={"running": "6.9.2-arch1-1", "newest": "6.9.3-arch1-1"}), None, {}, 1)[0]
        self.assertEqual(doc["posture"]["kernel"]["newest"], "6.9.3-arch1-1")
        self.assertIn("kernel:reboot", [f["id"] for f in doc["findings"]])


if __name__ == "__main__":
    unittest.main()
