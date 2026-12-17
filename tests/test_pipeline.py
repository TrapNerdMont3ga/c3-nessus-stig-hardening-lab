#!/usr/bin/env python3
"""Pipeline tests for parse_arf_to_grc.py and sanitize_evidence.py.

Run from the repo root:
    python3 -m unittest discover -s tests -v

All fixtures in tests/fixtures/ are SYNTHETIC. They are not real scan results.
"""
import csv
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
FIX = os.path.join(HERE, "fixtures")
PARSER = os.path.join(REPO, "scripts", "parse_arf_to_grc.py")
SANITIZER = os.path.join(REPO, "scripts", "sanitize_evidence.py")
BEFORE = os.path.join(FIX, "before-arf.xml")
AFTER = os.path.join(FIX, "after-arf.xml")
HTML = os.path.join(FIX, "sample-report.html")


def run(*args):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True)


def read_csv(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c3-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_before_after_delta_shows_improvement(self):
        p = run(PARSER, "--before", BEFORE, "--after", AFTER, "--out-dir", self.tmp)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("fixed (fail -> pass): 6", p.stdout)
        self.assertIn("before compliance (pass/(pass+fail)): 20.0%", p.stdout)
        self.assertIn("after compliance (pass/(pass+fail)):  80.0%", p.stdout)
        self.assertIn("still failing: 2", p.stdout)
        self.assertIn("new failures (not failing before): 0", p.stdout)
        self.assertNotIn("REGRESSIONS", p.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "delta-summary.txt")))

    def test_mapping_uses_xccdf_references_and_fallback(self):
        p = run(PARSER, "--before", BEFORE, "--after", AFTER, "--out-dir", self.tmp)
        self.assertEqual(p.returncode, 0, p.stderr)
        rows = {r["rule_id"]: r for r in read_csv(os.path.join(self.tmp, "nist-800-53-mapping.csv"))}
        self.assertEqual(len(rows), 10)
        # Declared in the fixture's XCCDF <reference> tags
        self.assertEqual(rows["sshd_disable_root_login"]["mapping_source"], "xccdf")
        self.assertIn("AC-17(2)", rows["sshd_disable_root_login"]["nist_800_53_rev5_controls"])
        self.assertEqual(rows["sshd_disable_root_login"]["stig_ids"], "UBTU-22-255010")
        # No 800-53 reference -> documented fallback, which always carries the lab controls
        shadow = rows["file_permissions_etc_shadow"]
        self.assertTrue(shadow["mapping_source"].startswith("fallback-keyword"), shadow["mapping_source"])
        for c in ("CM-6", "RA-5", "SI-2", "AC-3"):
            self.assertIn(c, shadow["nist_800_53_rev5_controls"])
        redir = rows["sysctl_net_ipv4_conf_all_accept_redirects"]
        self.assertTrue(redir["mapping_source"].startswith("fallback"))
        self.assertEqual(redir["result_before"], "pass")
        # Result columns
        self.assertEqual(rows["accounts_maximum_age_login_defs"]["result_before"], "fail")
        self.assertEqual(rows["accounts_maximum_age_login_defs"]["result_after"], "pass")
        self.assertEqual(rows["package_audit_installed"]["result_after"], "fail")

    def test_poam_lists_only_open_findings_after_remediation(self):
        p = run(PARSER, "--before", BEFORE, "--after", AFTER, "--out-dir", self.tmp)
        self.assertEqual(p.returncode, 0, p.stderr)
        rows = read_csv(os.path.join(self.tmp, "poam.csv"))
        all_rules = "; ".join(r["rule_ids"] for r in rows)
        self.assertIn("package_audit_installed", all_rules)
        self.assertIn("accounts_tmout", all_rules)
        self.assertNotIn("sshd_disable_root_login", all_rules)
        self.assertEqual(sum(int(r["open_findings_count"]) for r in rows), 2)
        for r in rows:
            self.assertEqual(r["status"], "Open")
            self.assertTrue(r["poam_id"].startswith("POAM-C3-"))

    def test_before_only_mode(self):
        p = run(PARSER, "--before", BEFORE, "--out-dir", self.tmp)
        self.assertEqual(p.returncode, 0, p.stderr)
        rows = read_csv(os.path.join(self.tmp, "poam.csv"))
        self.assertEqual(sum(int(r["open_findings_count"]) for r in rows), 8)
        m = read_csv(os.path.join(self.tmp, "nist-800-53-mapping.csv"))
        self.assertTrue(all(r["result_after"] == "" for r in m))

    def test_plain_xccdf_results_without_arf_wrapper(self):
        # Strip the ARF wrapper: keep only the Benchmark element.
        import xml.etree.ElementTree as ET
        tree = ET.parse(BEFORE)
        bench = [e for e in tree.getroot().iter() if e.tag.endswith("Benchmark")][0]
        plain = os.path.join(self.tmp, "plain-results.xml")
        ET.ElementTree(bench).write(plain)
        p = run(PARSER, "--before", plain, "--out-dir", self.tmp)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(read_csv(os.path.join(self.tmp, "nist-800-53-mapping.csv"))), 10)

    def test_rejects_non_results_xml(self):
        bad = os.path.join(self.tmp, "bad.xml")
        with open(bad, "w") as fh:
            fh.write("<root><nothing/></root>")
        p = run(PARSER, "--before", bad, "--out-dir", self.tmp)
        self.assertNotEqual(p.returncode, 0)


class SanitizerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c3-san-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sanitize(self, *files):
        return run(SANITIZER, *files, "--out-dir", self.tmp, "--username", "testuser", "--no-current-user")

    def test_verify_fails_on_raw_fixture(self):
        p = run(SANITIZER, "--verify", HTML, BEFORE, "--username", "testuser", "--no-current-user")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("FAIL", p.stdout)

    def test_redacts_ips_macs_usernames_hostnames(self):
        p = self.sanitize(HTML, BEFORE)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for name in ("sample-report.html", "before-arf.xml"):
            with open(os.path.join(self.tmp, name)) as fh:
                text = fh.read()
            for leaked in ("192.168.64.23", "10.0.2.15", "203.0.113.7", "fe80::8c1d",
                           "52:54:00:AB:CD:EF", "52:54:00:ab:cd:ef", "testuser", "labvm-testuser"):
                self.assertNotIn(leaked, text, f"{leaked} leaked in {name}")
            self.assertIn("[REDACTED-", text)
        # Non-identifying content survives
        with open(os.path.join(self.tmp, "sample-report.html")) as fh:
            html = fh.read()
        self.assertIn("Benchmark version 0.1.74", html)
        self.assertIn("Ubuntu 22.04", html)

    def test_verify_passes_after_sanitize(self):
        self.sanitize(HTML, BEFORE, AFTER)
        p = run(SANITIZER, "--verify", self.tmp, "--username", "testuser", "--no-current-user")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("3/3 clean", p.stdout)

    def test_sanitized_arf_still_parses(self):
        self.sanitize(BEFORE, AFTER)
        out = os.path.join(self.tmp, "grc")
        p = run(PARSER, "--before", os.path.join(self.tmp, "before-arf.xml"),
                "--after", os.path.join(self.tmp, "after-arf.xml"), "--out-dir", out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("fixed (fail -> pass): 6", p.stdout)

    def test_originals_untouched(self):
        with open(HTML) as fh:
            orig = fh.read()
        self.sanitize(HTML)
        with open(HTML) as fh:
            self.assertEqual(orig, fh.read())


if __name__ == "__main__":
    unittest.main(verbosity=2)
