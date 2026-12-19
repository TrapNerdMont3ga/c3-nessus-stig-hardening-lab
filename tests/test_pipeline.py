#!/usr/bin/env python3
"""Pipeline tests for parse_arf_to_grc.py, sanitize_evidence.py,
remediation/apply_safe_stig_fixes.sh and scripts/run_scan.sh datastream selection.

Run from the repo root:
    python3 -m unittest discover -s tests -v

All fixtures in tests/fixtures/ are SYNTHETIC. They are not real scan results.
"""
import csv
import re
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


# ---------------------------------------------------------------------------
# Remediation script and run_scan.sh datastream selection.
# Everything below uses SYNTHETIC fake roots and fake content directories.
# ---------------------------------------------------------------------------
REMEDIATION = os.path.join(REPO, "remediation", "apply_safe_stig_fixes.sh")
RUN_SCAN = os.path.join(REPO, "scripts", "run_scan.sh")

SSH_DROPIN_LINES = [
    "ClientAliveInterval 600",
    "ClientAliveCountMax 1",
    "PermitEmptyPasswords no",
    "X11Forwarding no",
    "X11UseLocalhost yes",
    "PermitUserEnvironment no",
    "PubkeyAuthentication yes",
    "PermitRootLogin no",
    "MaxAuthTries 4",
]


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def read_text(path):
    with open(path) as fh:
        return fh.read()


def snapshot(root):
    """Map of relative path -> content for every file under root (backups excluded)."""
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if rel.startswith(os.path.join("var", "backups")):
                continue
            with open(full, "rb") as fh:
                out[rel] = fh.read()
    return out


class RemediationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c3-rem-")
        self.root = os.path.join(self.tmp, "fakeroot")
        write(os.path.join(self.root, "etc/login.defs"),
              "# synthetic login.defs\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_MIN_LEN\t15\nUMASK\t\t022\n")
        write(os.path.join(self.root, "etc/ssh/sshd_config"),
              "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\n")
        write(os.path.join(self.root, "etc/ssh/sshd_config.d/50-cloud-init.conf"),
              "PasswordAuthentication yes\nX11Forwarding yes\n")
        write(os.path.join(self.root, "etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n")
        self.env = dict(os.environ, C3_ROOT=self.root)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fix(self, *args):
        return subprocess.run(["bash", REMEDIATION, *args], capture_output=True, text=True, env=self.env)

    def path(self, rel):
        return os.path.join(self.root, rel)

    def backups(self):
        base = self.path("var/backups/c3-stig")
        return sorted(os.path.join(base, d) for d in os.listdir(base)) if os.path.isdir(base) else []

    def test_list_shows_the_five_new_fixes(self):
        p = self.fix("--list")
        self.assertEqual(p.returncode, 0, p.stderr)
        for needle in ("PASS_MAX_DAYS 60", "UMASK 077", "00-stig-hardening.conf", "ClientAliveCountMax 1",
                       "kernel.dmesg_restrict=1", "usb-storage /bin/false"):
            self.assertIn(needle, p.stdout)
        self.assertNotIn("gshadow", p.stdout)
        self.assertNotIn("suid_dumpable", p.stdout)

    def test_default_is_dry_run_and_changes_nothing(self):
        before = snapshot(self.root)
        p = self.fix()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("mode: dry-run", p.stdout)
        self.assertIn("[WOULD CHANGE]", p.stdout)
        self.assertIn("PASS_MAX_DAYS: '99999' -> '60'", p.stdout)
        self.assertIn("UMASK: '022' -> '077'", p.stdout)
        self.assertEqual(before, snapshot(self.root))
        self.assertEqual(self.backups(), [])

    def test_dry_run_reports_dropin_precedence(self):
        p = self.fix("--dry-run")
        self.assertIn("50-cloud-init.conf sets: x11forwarding. 00-stig-hardening.conf is read first", p.stdout.lower())

    def test_apply_writes_all_five_fixes(self):
        p = self.fix("--apply")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        login = read_text(self.path("etc/login.defs"))
        self.assertRegex(login, r"(?m)^PASS_MAX_DAYS\t60$")
        self.assertRegex(login, r"(?m)^PASS_MIN_DAYS\t1$")
        self.assertRegex(login, r"(?m)^UMASK\t077$")
        self.assertRegex(login, r"(?m)^PASS_MIN_LEN\t15$")
        self.assertNotIn("UMASK\t\t022", login)

        dropin = self.path("etc/ssh/sshd_config.d/00-stig-hardening.conf")
        self.assertTrue(os.path.exists(dropin))
        self.assertFalse(os.path.exists(self.path("etc/ssh/sshd_config.d/99-stig-hardening.conf")))
        settings = [l for l in read_text(dropin).splitlines() if l and not l.startswith("#")]
        self.assertEqual(settings, SSH_DROPIN_LINES)
        self.assertEqual(oct(os.stat(dropin).st_mode & 0o777), "0o644")
        # the 00- name sorts before Ubuntu's 50-cloud-init.conf
        self.assertLess("00-stig-hardening.conf", "50-cloud-init.conf")

        sysctl = read_text(self.path("etc/sysctl.d/99-stig-hardening.conf"))
        for line in ("net.ipv4.tcp_syncookies = 1", "kernel.dmesg_restrict = 1", "kernel.randomize_va_space = 2"):
            self.assertIn(line, sysctl)
        self.assertNotIn("accept_redirects", sysctl)
        self.assertNotIn("suid_dumpable", sysctl)

        usb = read_text(self.path("etc/modprobe.d/usb-storage.conf"))
        self.assertRegex(usb, r"(?m)^install usb-storage /bin/false$")
        self.assertRegex(usb, r"(?m)^blacklist usb-storage$")

        b = self.backups()
        self.assertEqual(len(b), 1)
        manifest = read_text(os.path.join(b[0], "MANIFEST.txt"))
        self.assertIn("present /etc/login.defs", manifest)
        self.assertIn("absent /etc/ssh/sshd_config.d/00-stig-hardening.conf", manifest)
        self.assertIn("absent /etc/sysctl.d/99-stig-hardening.conf", manifest)
        self.assertIn("absent /etc/modprobe.d/usb-storage.conf", manifest)
        self.assertIn("--rollback", p.stdout)

    def test_apply_does_not_touch_passwd_permissions(self):
        mode_before = os.stat(self.path("etc/passwd")).st_mode
        self.fix("--apply")
        self.assertEqual(mode_before, os.stat(self.path("etc/passwd")).st_mode)

    def test_second_apply_is_idempotent(self):
        self.fix("--apply")
        after_first = snapshot(self.root)
        p = self.fix("--apply")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Changes made: 0", p.stdout)
        self.assertEqual(after_first, snapshot(self.root))

    def test_rollback_restores_original_state(self):
        before = snapshot(self.root)
        self.fix("--apply")
        self.assertNotEqual(before, snapshot(self.root))
        p = self.fix("--rollback", self.backups()[0])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(before, snapshot(self.root))

    def test_rollback_without_manifest_fails(self):
        p = self.fix("--rollback", os.path.join(self.tmp, "nope"))
        self.assertNotEqual(p.returncode, 0)

    def test_existing_modprobe_lines_are_kept(self):
        write(self.path("etc/modprobe.d/usb-storage.conf"), "# vendor note\noptions usb-storage delay_use=5\n")
        self.fix("--apply")
        usb = read_text(self.path("etc/modprobe.d/usb-storage.conf"))
        self.assertIn("options usb-storage delay_use=5", usb)
        self.assertIn("install usb-storage /bin/false", usb)
        self.assertIn("blacklist usb-storage", usb)
        self.fix("--rollback", self.backups()[0])
        self.assertEqual(read_text(self.path("etc/modprobe.d/usb-storage.conf")),
                         "# vendor note\noptions usb-storage delay_use=5\n")

    def test_old_phase1_dropin_is_removed_and_restored(self):
        old = self.path("etc/ssh/sshd_config.d/99-stig-hardening.conf")
        write(old, "ClientAliveCountMax 0\n")
        self.fix("--apply")
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(self.path("etc/ssh/sshd_config.d/00-stig-hardening.conf")))
        self.fix("--rollback", self.backups()[0])
        self.assertEqual(read_text(old), "ClientAliveCountMax 0\n")
        self.assertFalse(os.path.exists(self.path("etc/ssh/sshd_config.d/00-stig-hardening.conf")))

    def test_warns_when_earlier_dropin_would_win(self):
        write(self.path("etc/ssh/sshd_config.d/00-aaa-example.conf"), "PermitRootLogin yes\n")
        p = self.fix("--dry-run")
        self.assertIn("00-aaa-example.conf sorts BEFORE 00-stig-hardening.conf", p.stdout)

    def test_skips_ssh_when_no_include(self):
        write(self.path("etc/ssh/sshd_config"), "KbdInteractiveAuthentication no\n")
        p = self.fix("--apply")
        self.assertIn("Skipping fix 3", p.stdout)
        self.assertFalse(os.path.exists(self.path("etc/ssh/sshd_config.d/00-stig-hardening.conf")))


DS_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<ds:data-stream-collection xmlns:ds="http://scap.nist.gov/schema/scap/source/1.2"
    xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2" id="scap_org.open-scap_collection_from_xccdf_synthetic">
  <ds:data-stream id="scap_org.open-scap_datastream_from_xccdf_synthetic" scap-version="1.3" use-case="OTHER">
    <ds:checklists><ds:component-ref id="cref" xlink:href="#comp" xmlns:xlink="http://www.w3.org/1999/xlink"/></ds:checklists>
  </ds:data-stream>
  <ds:component id="comp">
    <xccdf:Benchmark id="xccdf_org.ssgproject.content_benchmark_SYNTHETIC">
      <xccdf:status date="2026-01-01">draft</xccdf:status>
      <xccdf:title>Synthetic benchmark</xccdf:title>
      <xccdf:version>{version}</xccdf:version>
    </xccdf:Benchmark>
  </ds:component>
</ds:data-stream-collection>
"""

FAKE_OSCAP = """#!/usr/bin/env bash
# Synthetic oscap stub for tests. Does not scan anything.
case "$1" in
  --version) echo "OpenSCAP command line tool (oscap) 1.3.9"; exit 0 ;;
  info) echo "xccdf_org.ssgproject.content_profile_stig:Canonical Ubuntu STIG (synthetic)"; exit 0 ;;
  xccdf)
    shift
    arf=""; html=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --results-arf) arf="$2"; shift ;;
        --report) html="$2"; shift ;;
      esac
      shift
    done
    echo "<synthetic/>" > "$arf"; echo "<html>synthetic</html>" > "$html"
    printf 'Title\\tSynthetic rule A\\nRule\\txccdf_org.ssgproject.content_rule_synth_a\\nResult\\tpass\\n'
    printf 'Title\\tSynthetic rule B\\nRule\\txccdf_org.ssgproject.content_rule_synth_b\\nResult\\tfail\\n'
    exit 2 ;;
esac
exit 0
"""


class RunScanDatastreamTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c3-scan-")
        self.bin = os.path.join(self.tmp, "bin")
        write(os.path.join(self.bin, "oscap"), FAKE_OSCAP)
        os.chmod(os.path.join(self.bin, "oscap"), 0o755)
        self.osr = os.path.join(self.tmp, "os-release")
        write(self.osr, 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\n')
        self.apt = os.path.join(self.tmp, "apt-content")
        self.local = os.path.join(self.tmp, "local-content")
        os.makedirs(self.apt)
        os.makedirs(self.local)
        self.out = os.path.join(self.tmp, "out")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self):
        env = dict(os.environ,
                   PATH=self.bin + os.pathsep + os.environ.get("PATH", ""),
                   C3_OS_RELEASE=self.osr,
                   C3_CONTENT_DIRS=self.apt + ":" + self.local)
        return subprocess.run(["bash", RUN_SCAN, self.out], capture_output=True, text=True, env=env)

    def test_fails_loudly_when_only_other_os_content_exists(self):
        write(os.path.join(self.apt, "ssg-ubuntu2204-ds.xml"), DS_TEMPLATE.format(version="0.1.71"))
        p = self.scan()
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("no SSG datastream matches this OS", p.stderr)
        self.assertIn("ssg-ubuntu2404-ds.xml", p.stderr)
        self.assertIn("Refusing to fall back", p.stderr)
        self.assertIn("ssg-ubuntu2204-ds.xml", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.out, "scan-metadata.txt")))

    def test_fails_when_no_content_at_all(self):
        p = self.scan()
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("no SSG datastream matches this OS", p.stderr)

    def test_finds_manually_installed_content_in_local_dir(self):
        write(os.path.join(self.apt, "ssg-ubuntu2204-ds.xml"), DS_TEMPLATE.format(version="0.1.71"))
        ds = os.path.join(self.local, "ssg-ubuntu2404-ds.xml")
        write(ds, DS_TEMPLATE.format(version="0.1.83"))
        p = self.scan()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        meta = read_text(os.path.join(self.out, "scan-metadata.txt"))
        self.assertIn("datastream=ssg-ubuntu2404-ds.xml", meta)
        self.assertIn("datastream_path=" + ds, meta)
        self.assertIn("content_version=0.1.83", meta)
        self.assertIn("profile=xccdf_org.ssgproject.content_profile_stig", meta)
        summary = read_text(os.path.join(self.out, "scan-summary.txt"))
        self.assertIn("Content version: 0.1.83", summary)
        self.assertIn("pass           1", summary)
        self.assertIn("fail           1", summary)

    def test_matching_content_in_apt_dir_is_used(self):
        ds = os.path.join(self.apt, "ssg-ubuntu2404-ds.xml")
        write(ds, DS_TEMPLATE.format(version="0.1.80"))
        p = self.scan()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("datastream_path=" + ds, read_text(os.path.join(self.out, "scan-metadata.txt")))


class MainSshdConfigX11Tests(unittest.TestCase):
    """Round 1 finding: the X11 check reads the main sshd_config, so fix 3 also edits it."""

    MAIN = ("Include /etc/ssh/sshd_config.d/*.conf\n"
            "#X11Forwarding yes\n"
            "  # X11Forwarding yes\n"
            "X11Forwarding yes\n"
            "PrintMotd no\n")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c3-x11-")
        self.root = os.path.join(self.tmp, "fakeroot")
        write(os.path.join(self.root, "etc/login.defs"), "PASS_MAX_DAYS\t60\nPASS_MIN_DAYS\t1\nUMASK\t077\n")
        self.main = os.path.join(self.root, "etc/ssh/sshd_config")
        write(self.main, self.MAIN)
        self.env = dict(os.environ, C3_ROOT=self.root)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fix(self, *args):
        return subprocess.run(["bash", REMEDIATION, *args], capture_output=True, text=True, env=self.env)

    def backups(self):
        base = os.path.join(self.root, "var/backups/c3-stig")
        return sorted(os.path.join(base, d) for d in os.listdir(base)) if os.path.isdir(base) else []

    def test_list_mentions_main_file_edit(self):
        p = self.fix("--list")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("main /etc/ssh/sshd_config", p.stdout)
        self.assertIn("X11Forwarding yes", p.stdout)

    def test_dry_run_shows_main_file_change_and_changes_nothing(self):
        before = snapshot(self.root)
        p = self.fix()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("[WOULD CHANGE] edit", p.stdout)
        self.assertIn("'X11Forwarding yes' line(s) -> 'X11Forwarding no'", p.stdout)
        self.assertIn("line 4:X11Forwarding yes", p.stdout)
        self.assertEqual(before, snapshot(self.root))

    def test_apply_changes_active_yes_to_no_and_leaves_comments(self):
        p = self.fix("--apply")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        text = read_text(self.main)
        self.assertEqual(text, self.MAIN.replace("\nX11Forwarding yes\n", "\nX11Forwarding no\n"))
        self.assertIn("#X11Forwarding yes\n", text)
        self.assertIn("  # X11Forwarding yes\n", text)
        self.assertNotRegex(text, r"(?m)^X11Forwarding yes$")
        manifest = read_text(os.path.join(self.backups()[0], "MANIFEST.txt"))
        self.assertIn("present /etc/ssh/sshd_config", manifest)

    def test_case_and_leading_whitespace_variants(self):
        write(self.main, "Include /etc/ssh/sshd_config.d/*.conf\n\tx11forwarding YES\n  X11Forwarding yes  # vendor\n")
        self.fix("--apply")
        self.assertEqual(read_text(self.main),
                         "Include /etc/ssh/sshd_config.d/*.conf\n\tx11forwarding no\n  X11Forwarding no  # vendor\n")

    def test_main_file_edited_even_when_dropin_already_in_place(self):
        # State after round 1 on the VM: drop-in present, main file still says yes.
        self.fix("--apply")
        write(self.main, self.MAIN)
        p = self.fix("--dry-run")
        self.assertIn("SSH drop-in already in place", p.stdout)
        self.assertIn("[WOULD CHANGE] edit", p.stdout)
        p = self.fix("--apply")
        self.assertIn("Changes made: 1", p.stdout)
        self.assertRegex(read_text(self.main), r"(?m)^X11Forwarding no$")

    def test_no_active_yes_line_means_no_main_file_change(self):
        write(self.main, "Include /etc/ssh/sshd_config.d/*.conf\n#X11Forwarding yes\nX11Forwarding no\n")
        before = read_text(self.main)
        p = self.fix("--apply")
        self.assertIn("has no active 'X11Forwarding yes' line", p.stdout)
        self.assertEqual(before, read_text(self.main))
        manifest = read_text(os.path.join(self.backups()[0], "MANIFEST.txt"))
        self.assertNotIn("/etc/ssh/sshd_config\n", manifest)

    def test_second_run_changes_nothing(self):
        self.fix("--apply")
        after_first = snapshot(self.root)
        n_backups = len(self.backups())
        p = self.fix("--apply")
        self.assertIn("Changes made: 0", p.stdout)
        self.assertEqual(after_first, snapshot(self.root))
        self.assertEqual(n_backups, len(self.backups()))

    def test_rollback_restores_main_file(self):
        before = snapshot(self.root)
        self.fix("--apply")
        self.assertNotEqual(before, snapshot(self.root))
        p = self.fix("--rollback", self.backups()[0])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("restored /etc/ssh/sshd_config", p.stdout)
        self.assertEqual(read_text(self.main), self.MAIN)
        self.assertEqual(before, snapshot(self.root))


def _fails(path):
    out = {}
    with open(path) as fh:
        for line in fh:
            m = re.match(r"\s+xccdf_org\.ssgproject\.content_rule_(\S+)\s+\|\s+(.*)", line)
            if m:
                out[m.group(1)] = m.group(2).strip()
    return out


def _counts(path):
    out = {}
    with open(path) as fh:
        for line in fh:
            m = re.match(r"\s+(pass|fail|error|unknown|notapplicable|notchecked)\s+(\d+)", line)
            if m:
                out[m.group(1)] = int(m.group(2))
    return out


class Round1EvidenceTests(unittest.TestCase):
    """Checks on the sanitized round 1 evidence committed in evidence/ and grc/."""

    BEFORE = os.path.join(REPO, "evidence", "before", "scan-summary.txt")
    R1 = os.path.join(REPO, "evidence", "after", "round1", "scan-summary.txt")
    R1B = os.path.join(REPO, "evidence", "after", "round1b", "scan-summary.txt")

    def test_sanitized_evidence_passes_verify(self):
        files = [os.path.join(REPO, "evidence", d, f)
                 for d in ("before", os.path.join("after", "round1"), os.path.join("after", "round1b"))
                 for f in ("scan-summary.txt", "scan-metadata.txt")]
        for f in files:
            self.assertTrue(os.path.exists(f), f)
        p = run(SANITIZER, "--verify", *files, "--no-current-user")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("6/6 clean", p.stdout)

    def test_evidence_has_no_identifying_patterns(self):
        root = os.path.join(REPO, "evidence")
        for dirpath, _d, files in os.walk(root):
            for name in files:
                with open(os.path.join(dirpath, name), errors="replace") as fh:
                    text = fh.read()
                self.assertNotRegex(text, r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", name)
                self.assertNotRegex(text, r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", name)
                self.assertNotIn("/home/", text, name)
                self.assertNotIn("/Users/", text, name)
                self.assertNotRegex(text, r"(?i)machine-id", name)

    def test_counts_match_expected_results(self):
        self.assertEqual((_counts(self.BEFORE)["pass"], _counts(self.BEFORE)["fail"]), (56, 65))
        self.assertEqual((_counts(self.R1)["pass"], _counts(self.R1)["fail"]), (69, 52))
        c = _counts(self.R1B)
        self.assertEqual((c["pass"], c["fail"], c["error"], c["notapplicable"], c["notchecked"]), (70, 51, 0, 115, 4))

    def test_fourteen_targeted_rules_flipped_and_no_regressions(self):
        b, a, c = _fails(self.BEFORE), _fails(self.R1), _fails(self.R1B)
        self.assertEqual((len(b), len(a), len(c)), (65, 52, 51))
        self.assertEqual(len(set(b) - set(a)), 13)
        self.assertIn("sshd_disable_x11_forwarding", a)
        self.assertEqual(set(a) - set(c), {"sshd_disable_x11_forwarding"})
        self.assertEqual(len(set(b) - set(c)), 14)
        # a regression would show up as a failed rule in a later scan that was not failing earlier
        self.assertEqual(set(a) - set(b), set())
        self.assertEqual(set(c) - set(a), set())

    def test_baseline_metadata_notes_content_version(self):
        with open(os.path.join(REPO, "evidence", "before", "scan-metadata.txt")) as fh:
            text = fh.read()
        self.assertIn("content_version=0.1.83", text)

    def test_poam_open_findings_equal_remaining_fails(self):
        rows = read_csv(os.path.join(REPO, "grc", "poam.csv"))
        open_rules = [r for row in rows if row["status"] == "Open" for r in row["rule_ids"].split(";") if r]
        self.assertEqual(len(open_rules), len(set(open_rules)))
        self.assertEqual(set(open_rules), set(_fails(self.R1B)))
        closed = [r for row in rows if row["status"] == "Closed" for r in row["rule_ids"].split(";") if r]
        self.assertEqual(len(set(closed)), 14)


if __name__ == "__main__":
    unittest.main(verbosity=2)
