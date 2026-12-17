# Runbook: C3 Nessus/STIG lab on Lamont's Mac VM

**Status:** Draft (Phase 1)
**Owner:** Lamont
**Cost:** $0. UTM or VirtualBox, Ubuntu, OpenSCAP and SCAP Security Guide are all free.

Every command below is meant to be copied into the **Ubuntu VM's terminal**, unless it says "on the Mac".
Take a **VM snapshot** before Step 5 so you can roll back the whole VM if anything looks wrong.

---

## Step 0. Create the Ubuntu VM (UTM or VirtualBox)

1. Download the Ubuntu Server or Desktop ISO, 22.04 LTS or 24.04 LTS, from https://ubuntu.com/download (free).
2. **UTM:** Create a New VM, Virtualize, Linux, pick the ISO, 2 CPU, 4 GB RAM, 25 GB disk.
   **VirtualBox:** New, name `lab-vm`, pick the ISO, 2 CPU, 4 GB RAM, 25 GB disk.
3. Install Ubuntu with a normal user account. Remember the username. You will pass it to the sanitizer later.
4. Take a snapshot named `clean-install`.

## Step 1. Get this repo onto the VM

After Lamont approves the GitHub repo:

```bash
sudo apt update
sudo apt install -y git
git clone https://github.com/TrapNerdMont3ga/c3-nessus-stig-hardening-lab.git
cd c3-nessus-stig-hardening-lab
```

Until then, copy the local folder from the Mac into the VM (shared folder or `scp`). Do not push anything.

## Step 2. Install OpenSCAP and the SCAP Security Guide content

```bash
sudo apt update
sudo apt install -y openscap-scanner ssg-debderived python3
oscap --version
ls /usr/share/xml/scap/ssg/content/
```

You should see a datastream such as `ssg-ubuntu2204-ds.xml` or `ssg-ubuntu2404-ds.xml`.
Check that it has a STIG profile:

```bash
oscap info --profiles /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml
```

Look for a line containing `stig`. Write down the `oscap` version and the SSG package version for the README:

```bash
dpkg-query -W openscap-scanner ssg-debderived
```

If `ssg-debderived` is not available on your release, install `ssg-base` instead, then check the content folder again.

## Step 3. Baseline scan (before)

Keep raw output outside the evidence folders:

```bash
mkdir -p ~/c3-raw/before ~/c3-raw/after
sudo ./scripts/run_scan.sh ~/c3-raw/before
```

The scan only reads the system. Exit code 2 from `oscap` means "some rules failed", which is normal for a baseline. The script treats it as success.
You get `scan-arf.xml`, `scan-report.html`, `scan-summary.txt` and `scan-metadata.txt`.

Open the HTML report in the VM browser to see the findings:

```bash
xdg-open ~/c3-raw/before/scan-report.html   # Desktop; on Server, copy the file to the Mac and open it there
```

## Step 4. Parse the baseline into GRC tables

```bash
python3 scripts/parse_arf_to_grc.py --before ~/c3-raw/before/scan-arf.xml --out-dir ~/c3-raw/grc-baseline
cat ~/c3-raw/grc-baseline/poam.csv
```

This is your "before" picture: how many rules failed, and which NIST controls they map to.

## Step 5. Apply the 5 safe STIG fixes

First the dry run. It changes nothing and shows what would change:

```bash
sudo ./remediation/apply_safe_stig_fixes.sh --dry-run
```

Review the list. Then apply:

```bash
sudo ./remediation/apply_safe_stig_fixes.sh --apply
```

The 5 fixes:

| # | Fix | File |
|---|---|---|
| 1 | Password aging: `PASS_MAX_DAYS 60`, `PASS_MIN_DAYS 1`, `PASS_MIN_LEN 15` | `/etc/login.defs` |
| 2 | SSH: `PermitEmptyPasswords no`, `PermitRootLogin no`, `ClientAliveInterval 600`, `ClientAliveCountMax 0`, `X11Forwarding no`, `MaxAuthTries 4` | `/etc/ssh/sshd_config.d/99-stig-hardening.conf` |
| 3 | Permissions: `/etc/passwd` and `/etc/group` 0644 root:root; `/etc/shadow` and `/etc/gshadow` 0640 root:shadow | those files |
| 4 | Default `UMASK 027` | `/etc/login.defs` |
| 5 | Kernel: `fs.suid_dumpable = 0`, `net.ipv4.conf.all.accept_redirects = 0`, `net.ipv4.conf.default.accept_redirects = 0` | `/etc/sysctl.d/99-stig-hardening.conf` |

Lockout safety: nothing disables your normal login, sudo or the VM console. `PermitRootLogin no` only blocks logging in **as root** over SSH. Keep a second terminal open, and confirm you can still log in as your normal user before closing it. The script checks the SSH config with `sshd -t` and rolls the SSH change back if the check fails.

The script prints a backup folder such as `/var/backups/c3-stig/20261217-153000`. To undo everything:

```bash
sudo ./remediation/apply_safe_stig_fixes.sh --rollback /var/backups/c3-stig/<timestamp>
```

Note: `PASS_MIN_LEN` in `login.defs` is a legacy setting. Ubuntu checks password length through `pam_pwquality`. If the rescan still fails a minimum-length rule, record it in the POA&M rather than forcing it.

## Step 6. Rescan (after)

```bash
sudo ./scripts/run_scan.sh ~/c3-raw/after
```

## Step 7. Compare before and after

```bash
python3 scripts/parse_arf_to_grc.py \
  --before ~/c3-raw/before/scan-arf.xml \
  --after  ~/c3-raw/after/scan-arf.xml \
  --out-dir ~/c3-raw/grc
cat ~/c3-raw/grc/delta-summary.txt
```

The summary shows compliance before and after, the rules that went from fail to pass, rules still failing, and any new failures.

## Step 8. Sanitize the evidence

Replace `<vm-user>` and `<vm-hostname>` with your VM's values (`whoami` and `hostname`):

```bash
python3 scripts/sanitize_evidence.py ~/c3-raw/before/* --out-dir evidence/before --username <vm-user> --hostname <vm-hostname>
python3 scripts/sanitize_evidence.py ~/c3-raw/after/*  --out-dir evidence/after  --username <vm-user> --hostname <vm-hostname>
python3 scripts/sanitize_evidence.py --verify evidence/before evidence/after --username <vm-user> --hostname <vm-hostname>
```

`--verify` must end with every file `OK` and exit code 0. Then build the GRC tables **from the sanitized files**:

```bash
python3 scripts/parse_arf_to_grc.py \
  --before evidence/before/scan-arf.xml \
  --after  evidence/after/scan-arf.xml \
  --out-dir grc
python3 scripts/sanitize_evidence.py --verify grc --username <vm-user> --hostname <vm-hostname>
```

Then open the files and look for anything personal the patterns could miss.

## Step 9. Review before any GitHub push

```bash
git status
git diff --stat
git check-ignore -v _rehearsal
```

Checklist:

- [ ] `evidence/` and `grc/` contain only sanitized Mac VM output. No `_rehearsal/` files.
- [ ] `--verify` passes on `evidence/` and `grc/`.
- [ ] No usernames, IPs, MAC addresses, hostnames, emails or serial numbers in any file or screenshot.
- [ ] README System Boundary block is filled in with the VM tool, OS, OpenSCAP/SSG versions and scan dates.
- [ ] Every claim in the README matches a file in `evidence/`.
- [ ] POA&M dates and risk decisions are Lamont's.

Commit locally, then **ask Lamont**. Creating the GitHub repo and pushing happen only after his explicit approval.

## Optional: run the tests

```bash
python3 -m unittest discover -s tests -v
```
