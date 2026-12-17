#!/usr/bin/env python3
"""sanitize_evidence.py - redact identifying details from OpenSCAP evidence.

Redacts, in HTML / XML / TXT / CSV evidence files:
  - IPv4 addresses (private and public)          -> [REDACTED-IP]
  - IPv6 addresses (full, and :: compressed)     -> [REDACTED-IP]
  - MAC addresses (aa:bb:cc:dd:ee:ff / aa-bb-..) -> [REDACTED-MAC]
  - personal usernames: --username values, the scanning user, and names in
    /home/<name> paths                            -> [REDACTED-USER]
  - custom hostnames: --hostname values, plus hostnames discovered in the
    scan itself (<target>, host_name facts)       -> [REDACTED-HOST]

Usage:
  # write sanitized copies into evidence/before (originals untouched)
  python3 scripts/sanitize_evidence.py _rehearsal/raw-before/* --out-dir evidence/before \
      --username lamont --hostname my-mac-vm
  # sanitize in place
  python3 scripts/sanitize_evidence.py --in-place evidence/before/scan-report.html
  # check only: exits 1 if any target pattern remains
  python3 scripts/sanitize_evidence.py --verify evidence/before/* --username lamont

Notes:
  - Loopback 127.0.0.1 and 0.0.0.0 are redacted too (harmless, keeps the check simple).
  - Four-part dotted numbers that are version strings are also redacted; that is
    acceptable because evidence readability matters less than not leaking an IP.
  - Always run --verify before committing evidence.
"""
import argparse
import getpass
import os
import re
import sys

IP_TOKEN = "[REDACTED-IP]"
MAC_TOKEN = "[REDACTED-MAC]"
USER_TOKEN = "[REDACTED-USER]"
HOST_TOKEN = "[REDACTED-HOST]"

OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_RE = re.compile(r"(?<![\w.])" + OCTET + r"(?:\." + OCTET + r"){3}(?![\w.])")
MAC_RE = re.compile(r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])")
# IPv6: at least two colons, hex groups; covers compressed forms like fe80::1 and ::1
IPV6_RE = re.compile(
    r"(?<![\w:.])(?:"
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}"
    r")(?![\w:.])"
)
HOME_RE = re.compile(r"/home/([A-Za-z_][A-Za-z0-9._-]*)")

# Hostnames discovered from scan content.
TARGET_XML_RE = re.compile(r"<target>\s*([^<\s]+)\s*</target>")
HOSTNAME_FACT_RE = re.compile(
    r"(?:host[_-]?name\"?\s*[>:]\s*|fqdn\"?>\s*)([A-Za-z0-9][A-Za-z0-9.-]{1,253})", re.I)
HTML_TARGET_RE = re.compile(r"[Hh]ost\s*name\s*</t[dh]>\s*<t[dh][^>]*>\s*([^<\s]+)", re.S)

GENERIC_HOSTS = {"localhost", "localhost.localdomain"}
TEXT_EXT = {".html", ".htm", ".xml", ".txt", ".csv", ".md", ".log", ""}


def word_re(value):
    return re.compile(r"(?<![A-Za-z0-9_])" + re.escape(value) + r"(?![A-Za-z0-9_])")


def discover(text):
    users, hosts = set(), set()
    for m in HOME_RE.finditer(text):
        if not m.group(1).startswith("[REDACTED"):
            users.add(m.group(1))
    for rx in (TARGET_XML_RE, HOSTNAME_FACT_RE, HTML_TARGET_RE):
        for m in rx.finditer(text):
            h = m.group(1).strip().rstrip(".")
            if h and not IPV4_RE.fullmatch(h) and not h.startswith("[REDACTED"):
                hosts.add(h)
                if "." in h:
                    hosts.add(h.split(".")[0])
    return users, hosts


def sanitize_text(text, users, hosts):
    counts = {"ip": 0, "mac": 0, "user": 0, "host": 0}
    text, n = MAC_RE.subn(MAC_TOKEN, text); counts["mac"] += n
    text, n = IPV6_RE.subn(IP_TOKEN, text); counts["ip"] += n
    text, n = IPV4_RE.subn(IP_TOKEN, text); counts["ip"] += n
    # hosts before users (a hostname may contain the username)
    for h in sorted(hosts, key=len, reverse=True):
        if h.lower() in GENERIC_HOSTS or len(h) < 2:
            continue
        text, n = word_re(h).subn(HOST_TOKEN, text); counts["host"] += n
    for u in sorted(users, key=len, reverse=True):
        if u in {"root"} or len(u) < 2:
            continue
        text, n = word_re(u).subn(USER_TOKEN, text); counts["user"] += n
    return text, counts


def verify_text(text, users, hosts):
    problems = []
    for label, rx in (("MAC", MAC_RE), ("IPv6", IPV6_RE), ("IPv4", IPV4_RE)):
        found = rx.findall(text)
        if found:
            problems.append(f"{label}: {len(found)} occurrence(s), e.g. {found[0]}")
    for m in HOME_RE.finditer(text):
        if m.group(1) != USER_TOKEN:
            problems.append(f"home path: {m.group(0)}")
            break
    for h in sorted(hosts):
        if h.lower() in GENERIC_HOSTS or len(h) < 2:
            continue
        if word_re(h).search(text):
            problems.append(f"hostname still present: {h}")
    for u in sorted(users):
        if u == "root" or len(u) < 2:
            continue
        if word_re(u).search(text):
            problems.append(f"username still present: {u}")
    return problems


def read(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for d, _, files in os.walk(p):
                for f in sorted(files):
                    if f != ".gitkeep":
                        yield os.path.join(d, f)
        else:
            yield p


def main(argv=None):
    ap = argparse.ArgumentParser(description="Redact usernames, IPs, MACs and hostnames from scan evidence.")
    ap.add_argument("paths", nargs="+", help="evidence files or directories")
    ap.add_argument("--out-dir", help="write sanitized copies here (default: alongside, suffix .sanitized)")
    ap.add_argument("--in-place", action="store_true", help="overwrite the input files")
    ap.add_argument("--verify", action="store_true", help="only check; exit 1 if anything remains")
    ap.add_argument("--username", action="append", default=[], help="username to redact (repeatable)")
    ap.add_argument("--hostname", action="append", default=[], help="hostname to redact (repeatable)")
    ap.add_argument("--no-current-user", action="store_true", help="do not auto-add the current login name")
    args = ap.parse_args(argv)

    files = [f for f in iter_files(args.paths) if os.path.splitext(f)[1].lower() in TEXT_EXT]
    if not files:
        print("No text evidence files found.", file=sys.stderr)
        return 1

    base_users = set(args.username)
    if not args.no_current_user:
        try:
            base_users.add(getpass.getuser())
        except Exception:
            pass
        for v in ("SUDO_USER", "USER", "LOGNAME"):
            if os.environ.get(v):
                base_users.add(os.environ[v])
    base_hosts = set(args.hostname)

    # Discover across all files first so a hostname found in the XML is also removed from the HTML.
    disc_users, disc_hosts = set(), set()
    contents = {}
    for f in files:
        contents[f] = read(f)
        u, h = discover(contents[f])
        disc_users |= u; disc_hosts |= h
    users = base_users | disc_users
    hosts = base_hosts | disc_hosts

    if args.verify:
        bad = 0
        for f in files:
            probs = verify_text(contents[f], users, hosts)
            if probs:
                bad += 1
                print(f"FAIL {f}")
                for p in probs:
                    print(f"   - {p}")
            else:
                print(f"OK   {f}")
        print(f"verify: {len(files) - bad}/{len(files)} clean")
        return 1 if bad else 0

    if args.out_dir:
        os.makedirs(args.out_dir, exist_ok=True)
    rc = 0
    for f in files:
        clean, c = sanitize_text(contents[f], users, hosts)
        if args.in_place:
            dest = f
        elif args.out_dir:
            dest = os.path.join(args.out_dir, os.path.basename(f))
        else:
            dest = f + ".sanitized"
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(clean)
        left = verify_text(clean, users, hosts)
        status = "clean" if not left else "RECHECK: " + "; ".join(left)
        if left:
            rc = 1
        print(f"{f} -> {dest}  (ip={c['ip']} mac={c['mac']} host={c['host']} user={c['user']})  {status}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
