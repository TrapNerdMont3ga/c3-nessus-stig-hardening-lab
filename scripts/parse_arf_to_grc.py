#!/usr/bin/env python3
"""parse_arf_to_grc.py - turn OpenSCAP STIG scan results into GRC tables.

Reads a BEFORE scan (ARF XML from "oscap xccdf eval --results-arf", or plain
XCCDF results) and optionally an AFTER scan, then writes:

  <out-dir>/nist-800-53-mapping.csv   one row per rule that was evaluated
  <out-dir>/poam.csv                  one row per rule still failing (after scan if given, else before)
  <out-dir>/delta-summary.txt         before/after counts and the list of fixed rules

and prints the delta summary to the screen.

NIST 800-53 mapping, in priority order:
  1. xccdf   - the rule's own XCCDF <reference> tags that point at NIST SP 800-53.
               These are what the SCAP Security Guide content itself declares.
  2. fallback-keyword - documented keyword table below, used only when a rule has
               no 800-53 reference. Always includes the lab controls RA-5
               (Vulnerability Monitoring and Scanning: the scan itself),
               CM-6 (Configuration Settings: a STIG finding is a config deviation)
               and SI-2 (Flaw Remediation: fixing findings).
  3. fallback-default - CM-6, RA-5, SI-2 when no keyword matches.

The "mapping_source" column records which of these produced each row, so a
reviewer can tell content-declared mappings from lab fallbacks.

Usage:
  python3 scripts/parse_arf_to_grc.py --before evidence/before/scan-arf.xml \
      [--after evidence/after/scan-arf.xml] [--out-dir grc]
"""
import argparse
import csv
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import date

LAB_CONTROLS = ["CM-6", "RA-5", "SI-2"]

# Documented fallback map: (keyword regex matched against rule id + title, extra controls, why)
FALLBACK_KEYWORDS = [
    (r"ssh|sshd", ["AC-17", "IA-2"], "remote access / SSH authentication"),
    (r"password|passwd|pam_|faillock|pwquality|pw_|(?<!_)account(?!s_umask)|lockout", ["IA-5"], "authenticator (password) management"),
    (r"permission|permissions|owner|group_owner|umask|world.writable|unauthorized", ["AC-3", "AC-6"], "access enforcement / least privilege"),
    (r"audit|audisp|rsyslog|journald|logging|log_file|var_log", ["AU-2", "AU-12"], "audit events and record generation"),
    (r"sysctl|redirect|kernel|module|suid_dumpable|core_dump|aslr|ptrace", ["CM-6", "SC-7"], "kernel / network configuration"),
    (r"firewall|ufw|nftables|iptables", ["SC-7"], "boundary protection"),
    (r"package|update|patch|unattended|upgrade", ["SI-2"], "flaw remediation / patching"),
    (r"aide|integrity|file_integrity", ["SI-7"], "software and information integrity"),
    (r"banner|issue", ["AC-8"], "system use notification"),
    (r"usb|mount|cramfs|squashfs|udf", ["CM-7"], "least functionality"),
    (r"sudo|root", ["AC-6"], "least privilege"),
    (r"chrony|ntp|timesync|time", ["AU-8"], "time stamps"),
    (r"crypto|fips|grub|bootloader", ["SC-13", "CM-6"], "cryptographic protection / config"),
    (r"session|timeout|tmout|inactive", ["AC-11", "AC-12"], "session lock / termination"),
]

CONTROL_RE = re.compile(r"^[A-Z]{2}-\d+(?:\(\d+\))?$")
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "unknown": 3, "": 4}


def lname(tag):
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def text_of(el):
    return " ".join("".join(el.itertext()).split())


def find_benchmarks(root):
    return [el for el in root.iter() if lname(el.tag) == "Benchmark"]


def collect_rules(benchmark):
    """Return {rule_id: {title, severity, refs, stig_ids}} and {group_id: [rule_id]}."""
    rules = {}
    for el in benchmark.iter():
        if lname(el.tag) != "Rule":
            continue
        rid = el.get("id", "")
        title, refs, idents = "", [], []
        for child in el:
            ln = lname(child.tag)
            if ln == "title" and not title:
                title = text_of(child)
            elif ln == "reference":
                refs.append((child.get("href", ""), text_of(child)))
            elif ln == "ident":
                idents.append(text_of(child))
        rules[rid] = {
            "title": title,
            "severity": el.get("severity", "unknown"),
            "refs": refs,
            "idents": idents,
        }
    return rules


def collect_results(root):
    """Return (results {rule_id: result}, meta dict) from the last TestResult."""
    test_results = [el for el in root.iter() if lname(el.tag) == "TestResult"]
    if not test_results:
        raise ValueError("no <TestResult> found - is this an OpenSCAP results/ARF file?")
    tr = test_results[-1]
    results = {}
    meta = {
        "test_result_id": tr.get("id", ""),
        "start_time": tr.get("start-time", ""),
        "end_time": tr.get("end-time", ""),
        "profile": "",
        "target": "",
        "score": "",
    }
    for child in tr:
        ln = lname(child.tag)
        if ln == "rule-result":
            res = ""
            for c in child:
                if lname(c.tag) == "result":
                    res = (c.text or "").strip()
                    break
            results[child.get("idref", "")] = res or "unknown"
        elif ln == "profile":
            meta["profile"] = child.get("idref", "")
        elif ln == "target":
            meta["target"] = (child.text or "").strip()
        elif ln == "score":
            meta["score"] = (child.text or "").strip()
    return results, meta


def load_scan(path):
    root = ET.parse(path).getroot()
    rules = {}
    bench_meta = {"benchmark_id": "", "benchmark_version": ""}
    for b in find_benchmarks(root):
        rules.update(collect_rules(b))
        if not bench_meta["benchmark_id"]:
            bench_meta["benchmark_id"] = b.get("id", "")
            for c in b:
                if lname(c.tag) == "version":
                    bench_meta["benchmark_version"] = (c.text or "").strip()
                    break
    results, meta = collect_results(root)
    meta.update(bench_meta)
    meta["path"] = path
    return rules, results, meta


def nist_from_refs(rule):
    ctrls = []
    for href, txt in rule.get("refs", []):
        if "800-53" in href.lower() or "800_53" in href.lower():
            for part in re.split(r"[,;\s]+", txt):
                part = part.strip().upper()
                if CONTROL_RE.match(part) and part not in ctrls:
                    ctrls.append(part)
    return ctrls


def stig_ids(rule):
    ids = []
    for href, txt in rule.get("refs", []):
        if "disa" in href.lower() or "stig" in href.lower():
            if txt and txt not in ids:
                ids.append(txt)
    return ids


def cci_ids(rule):
    return [i for i in rule.get("idents", []) if i.startswith("CCI-")]


def map_controls(rule_id, rule):
    declared = nist_from_refs(rule) if rule else []
    if declared:
        return declared, "xccdf"
    hay = (rule_id + " " + (rule.get("title", "") if rule else "")).lower()
    extra, why = [], []
    for pattern, ctrls, reason in FALLBACK_KEYWORDS:
        if re.search(pattern, hay):
            why.append(reason)
            for c in ctrls:
                if c not in extra:
                    extra.append(c)
    out = []
    for c in extra + LAB_CONTROLS:
        if c not in out:
            out.append(c)
    if why:
        return out, "fallback-keyword (" + "; ".join(why) + ")"
    return out, "fallback-default"


def control_sort_key(c):
    m = re.match(r"([A-Z]+)-(\d+)(?:\((\d+)\))?", c)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0)) if m else (c, 0, 0)


def short_rule(rule_id):
    return rule_id.replace("xccdf_org.ssgproject.content_rule_", "")


def counts(results):
    c = {}
    for v in results.values():
        c[v] = c.get(v, 0) + 1
    return c


def compliance_pct(results):
    p = sum(1 for v in results.values() if v == "pass")
    f = sum(1 for v in results.values() if v == "fail")
    return (100.0 * p / (p + f)) if (p + f) else 0.0


def severity_for(poam_findings):
    # POA&M risk: High if any high-severity rule is open, else Medium if any medium, else Low.
    sevs = {s for _, s in poam_findings}
    if "high" in sevs:
        return "High"
    if "medium" in sevs:
        return "Medium"
    return "Low" if poam_findings else "None"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Turn OpenSCAP STIG results into NIST 800-53 mapping and POA&M CSVs.")
    ap.add_argument("--before", required=True, help="before (baseline) ARF or XCCDF results XML")
    ap.add_argument("--after", help="after (post-remediation) ARF or XCCDF results XML")
    ap.add_argument("--out-dir", default="grc", help="output directory (default: grc)")
    ap.add_argument("--system", default="C3 lab VM (Ubuntu)", help="system name for POA&M rows")
    args = ap.parse_args(argv)

    b_rules, b_res, b_meta = load_scan(args.before)
    a_rules, a_res, a_meta = ({}, {}, {})
    if args.after:
        a_rules, a_res, a_meta = load_scan(args.after)
    rules = dict(b_rules)
    rules.update({k: v for k, v in a_rules.items() if k not in rules})

    evaluated = sorted(set(b_res) | set(a_res), key=short_rule)
    os.makedirs(args.out_dir, exist_ok=True)

    # ---- mapping CSV ----
    map_path = os.path.join(args.out_dir, "nist-800-53-mapping.csv")
    rule_controls = {}
    with open(map_path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["rule_id", "rule_title", "severity", "stig_ids", "cci_ids",
                    "result_before", "result_after", "nist_800_53_rev5_controls", "mapping_source"])
        for rid in evaluated:
            rule = rules.get(rid, {})
            ctrls, src = map_controls(rid, rule)
            rule_controls[rid] = ctrls
            w.writerow([short_rule(rid), rule.get("title", ""), rule.get("severity", ""),
                        "; ".join(stig_ids(rule)), "; ".join(cci_ids(rule)),
                        b_res.get(rid, "not-in-scan"),
                        a_res.get(rid, "not-in-scan") if args.after else "",
                        "; ".join(ctrls), src])

    # ---- delta ----
    fixed, new_fail, still_fail, regressed = [], [], [], []
    if args.after:
        for rid in evaluated:
            b, a = b_res.get(rid), a_res.get(rid)
            if b == "fail" and a in ("pass", "fixed"):
                fixed.append(rid)
            elif b == "fail" and a == "fail":
                still_fail.append(rid)
            elif b != "fail" and a == "fail":
                new_fail.append(rid)
            if b == "pass" and a == "fail":
                regressed.append(rid)

    # ---- POA&M: group still-open failures by primary NIST control ----
    open_src = a_res if args.after else b_res
    open_fail = [rid for rid in evaluated if open_src.get(rid) == "fail"]
    groups = {}
    for rid in open_fail:
        primary = sorted(rule_controls[rid], key=control_sort_key)[0] if rule_controls[rid] else "CM-6"
        # prefer CM-6 as the primary for config findings when present
        if "CM-6" in rule_controls[rid]:
            primary = "CM-6"
        groups.setdefault(primary, []).append(rid)

    poam_path = os.path.join(args.out_dir, "poam.csv")
    today = date.today().isoformat()
    with open(poam_path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["poam_id", "weakness_name", "control", "related_controls", "severity", "status",
                    "open_findings_count", "rule_ids", "source_scan", "date_identified",
                    "remediation_plan", "milestone", "scheduled_completion", "notes"])
        for i, ctrl in enumerate(sorted(groups, key=control_sort_key), start=1):
            rids = groups[ctrl]
            sev = severity_for([(r, rules.get(r, {}).get("severity", "unknown")) for r in rids])
            related = sorted({c for r in rids for c in rule_controls[r]} - {ctrl}, key=control_sort_key)
            w.writerow([
                f"POAM-C3-{i:02d}",
                f"{len(rids)} DISA STIG rule(s) failing, grouped under {ctrl}",
                ctrl, "; ".join(related), sev, "Open", len(rids),
                "; ".join(short_rule(r) for r in rids),
                os.path.basename(args.after or args.before), today,
                "Review each rule in the OpenSCAP HTML report; apply safe fixes or document risk acceptance",
                "Triage findings; remediate safe items; rescan", "TBD",
                "Auto-generated from scan results. Owner: Lamont. Dates and risk decisions are set by Lamont.",
            ])

    # ---- summary ----
    lines = []
    lines.append("C3 OpenSCAP STIG scan - GRC summary")
    lines.append(f"Before: {args.before}  (benchmark {b_meta.get('benchmark_id','')} {b_meta.get('benchmark_version','')}, profile {b_meta.get('profile','')})")
    bc = counts(b_res)
    lines.append("  before counts: " + ", ".join(f"{k}={bc[k]}" for k in sorted(bc)))
    lines.append(f"  before compliance (pass/(pass+fail)): {compliance_pct(b_res):.1f}%")
    if args.after:
        ac = counts(a_res)
        lines.append(f"After:  {args.after}  (profile {a_meta.get('profile','')})")
        lines.append("  after counts:  " + ", ".join(f"{k}={ac[k]}" for k in sorted(ac)))
        lines.append(f"  after compliance (pass/(pass+fail)):  {compliance_pct(a_res):.1f}%")
        lines.append(f"  fixed (fail -> pass): {len(fixed)}")
        for r in fixed:
            lines.append(f"    + {short_rule(r)}")
        lines.append(f"  still failing: {len(still_fail)}")
        lines.append(f"  new failures (not failing before): {len(new_fail)}")
        for r in new_fail:
            lines.append(f"    - {short_rule(r)}")
        if regressed:
            lines.append(f"  REGRESSIONS (pass -> fail): {len(regressed)}")
    lines.append(f"  open failures in latest scan: {len(open_fail)}  -> POA&M rows: {len(groups)}")
    src_counts = {}
    for rid in evaluated:
        s = map_controls(rid, rules.get(rid, {}))[1].split(" ")[0]
        src_counts[s] = src_counts.get(s, 0) + 1
    lines.append("  mapping sources: " + ", ".join(f"{k}={v}" for k, v in sorted(src_counts.items())))
    lines.append(f"Wrote: {map_path}")
    lines.append(f"Wrote: {poam_path}")
    summary = "\n".join(lines)
    with open(os.path.join(args.out_dir, "delta-summary.txt"), "w") as fh:
        fh.write(summary + "\n")
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
