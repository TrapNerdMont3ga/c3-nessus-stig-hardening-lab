# Runbook: C3 Nessus/STIG lab on Lamont's Mac VM

**Status:** Draft (Phase 1). Round 1 closed at 14 of 14 targeted rules (rescans 2026-12-19 UTC).
**Owner:** Lamont
**Cost:** $0. UTM or VirtualBox, Ubuntu, OpenSCAP and SCAP Security Guide are all free.

Every command below is meant to be copied into the **Ubuntu VM's terminal**, unless it says "on the Mac".

## System Boundary

> Filled from the real Mac VM baseline scan (2026-12-18). Update the rescan row after the after-scan.
> No usernames, IP addresses, MAC addresses or hostnames belong in this table.

| Item | Value |
|---|---|
| Environment | Lamont's Mac, local Linux VM (build-box rehearsal is **not** evidence) |
| VM tool | UTM, running a QEMU 10.0 ARM virtual machine (Apple silicon M4 host) |
| Guest OS | Ubuntu 24.04.5 LTS, arm64, kernel 6.8.0-155-generic, 4 GB RAM |
| Scanner | OpenSCAP (`oscap`) 1.3.9 |
| SCAP content | `ssg-ubuntu2404-ds.xml` from ComplianceAsCode release **v0.1.83** (released 2026-11-27, sha512 checked), installed by hand into `/usr/local/share/xml/scap/ssg/content` |
| Why not apt content | The apt package `ssg-debderived` 0.1.71 only ships content up to `ubuntu2204`. Its package version (0.1.71) is **not** the content version used. Record **0.1.83**. |
| Profile | `xccdf_org.ssgproject.content_profile_stig` (Canonical Ubuntu 24.04 STIG V1R6) |
| Baseline scan date | 2026-12-18 (UTC) |
| Baseline results | 56 pass, 65 fail, 0 error, 0 unknown, 115 not applicable, 4 not checked |
| Round 1 rescan date | 2026-12-19 (UTC) |
| Round 1b rescan date | 2026-12-19 (UTC), after the main-file X11Forwarding fix |
| In scope | The single Ubuntu VM: OS configuration checked by the STIG profile |
| Out of scope | The macOS host, other VMs, networks, AWS, Nessus (until added) |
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

**Ubuntu 24.04 note (found during the 2026-12-18 baseline):** on the Mac VM, apt `ssg-debderived` 0.1.71
only shipped content up to `ubuntu2204`, and there was no `ssg-ubuntu2404-ds.xml`. The 24.04 datastream from
ComplianceAsCode **v0.1.83** was downloaded, its sha512 checksum checked against the release, and installed into
`/usr/local/share/xml/scap/ssg/content/`. `run_scan.sh` searches that folder as well as the apt folders.

`run_scan.sh` now **stops with an error** if no datastream matches the OS version. It no longer falls back to
another release's content (for example scanning 24.04 with 22.04 content). Its metadata records
`datastream_path` and `content_version` read from inside the datastream. `ssg_package` is only the apt package
version and can differ.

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

The 5 fixes (chosen from the 65 baseline failures; expected effect: **14 rules move fail -> pass**):

| # | Fix | File | STIG rules | NIST 800-53 |
|---|---|---|---|---|
| 1 | Password aging: `PASS_MAX_DAYS 60`, `PASS_MIN_DAYS 1` (`PASS_MIN_LEN` left as is) | `/etc/login.defs` | `accounts_maximum_age_login_defs`, `accounts_minimum_age_login_defs` | IA-5(1) |
| 2 | Default umask `UMASK 077` | `/etc/login.defs` | `accounts_umask_etc_login_defs` | CM-6, AC-6 |
| 3 | SSH: `ClientAliveInterval 600`, `ClientAliveCountMax 1`, `PermitEmptyPasswords no`, `X11Forwarding no`, `X11UseLocalhost yes`, `PermitUserEnvironment no`, `PubkeyAuthentication yes`, `PermitRootLogin no`, `MaxAuthTries 4` | `/etc/ssh/sshd_config.d/00-stig-hardening.conf` | `sshd_set_idle_timeout`, `sshd_set_keepalive`, `sshd_disable_empty_passwords`, `sshd_disable_x11_forwarding`, `sshd_x11_use_localhost`, `sshd_do_not_permit_user_env`, `sshd_enable_pubkey_auth` | AC-12, AC-17, CM-7, SC-10 |
| 4 | Kernel: `net.ipv4.tcp_syncookies = 1`, `kernel.dmesg_restrict = 1`, `kernel.randomize_va_space = 2` (loaded with `sysctl -p` on that file) | `/etc/sysctl.d/99-stig-hardening.conf` | `sysctl_net_ipv4_tcp_syncookies`, `sysctl_kernel_dmesg_restrict`, `sysctl_kernel_randomize_va_space` | SC-5, SI-11, SI-16 |
| 5 | USB storage driver disabled: `install usb-storage /bin/false`, `blacklist usb-storage` | `/etc/modprobe.d/usb-storage.conf` | `kernel_module_usb-storage_disabled` | CM-7, MP-7 |

**Why the SSH drop-in is named `00-stig-hardening.conf`:** sshd uses the **first** value it reads for each
keyword. Ubuntu's `/etc/ssh/sshd_config` starts with `Include /etc/ssh/sshd_config.d/*.conf`, and the shell
expands `*.conf` in lexical (alphabetical) order. A file named `99-...` would be read **after**
`50-cloud-init.conf`, so if cloud-init set e.g. `X11Forwarding yes`, that value would win and the fix would not
take effect. `00-` sorts before `50-` and before most other names, so our values win. The dry run lists the other
drop-ins and warns if one sorts before `00-stig-hardening.conf` and sets one of these keys, or if the main
`sshd_config` sets one of them before the `Include` line. Check that `sshd -T` output after applying if you want
to confirm the effective values (`sudo sshd -T | grep -Ei 'clientalive|x11|permit'`).

The Phase 1 draft also changed permissions on `/etc/passwd`, `/etc/group`, `/etc/shadow` and `/etc/gshadow`.
That fix was dropped because those rules already passed in the baseline.

**Main-file X11Forwarding edit (added after round 1):** fix 3 also backs up `/etc/ssh/sshd_config` and changes
any active `X11Forwarding yes` line there to `X11Forwarding no`. Commented lines are left alone. See
"Round 1 finding" below.

Lockout safety: nothing disables your normal login, sudo or the VM console. `PermitRootLogin no` only blocks logging in **as root** over SSH. Keep a second terminal open, and confirm you can still log in as your normal user before closing it. The script checks the SSH config with `sshd -t` and rolls the SSH change back if the check fails.

The script prints a backup folder such as `/var/backups/c3-stig/20261217-153000`. To undo everything:

```bash
sudo ./remediation/apply_safe_stig_fixes.sh --rollback /var/backups/c3-stig/<timestamp>
```

Note: USB storage stays disabled for module loads after the change. If the rescan still fails
`kernel_module_usb-storage_disabled` because the module is loaded, reboot the VM and rescan.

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

## Next phase: apply the fixes on the Mac VM and rescan

The baseline is done. No fixes have been applied yet. Do these steps in order:

1. **Snapshot the VM** in UTM (VM settings / snapshots), named e.g. `before-stig-fixes`, so the whole VM can be restored.
2. **Copy the updated repo into the VM** (shared folder or `scp` from the Mac). Do not push anything to GitHub.
   In the VM, check you have the new version:

   ```bash
   cd ~/c3-nessus-stig-hardening-lab
   ./remediation/apply_safe_stig_fixes.sh --list      # should list 00-stig-hardening.conf and usb-storage
   ```

3. **Dry run** (changes nothing):

   ```bash
   sudo ./remediation/apply_safe_stig_fixes.sh
   ```

   Read the output. Look for any `[WARN]` about SSH drop-in order. Note the other files in
   `/etc/ssh/sshd_config.d/` if a warning appears:

   ```bash
   ls /etc/ssh/sshd_config.d/
   ```

4. **Apply:**

   ```bash
   sudo ./remediation/apply_safe_stig_fixes.sh --apply
   ```

   Write down the backup folder it prints (needed only if you want to undo). Keep your current session open and
   confirm a new login still works.

5. **Rescan:**

   ```bash
   sudo ./scripts/run_scan.sh ~/c3-raw/after
   ```

6. **Send back** the after-scan `~/c3-raw/after/scan-summary.txt` and `~/c3-raw/after/scan-metadata.txt` for review.
   These are raw files: keep them out of git until they are sanitized.

Expected: the 14 rules listed in the Step 5 table move from fail to pass (65 fails down to about 51), unless a
rule depends on something else, such as a loaded usb-storage module (reboot, then rescan).

## Round 1 finding

- **Expected 14 rules to flip; 13 did.** `sshd_disable_x11_forwarding` still failed.
- **Why:** the ComplianceAsCode check reads the configuration files, not the settings sshd actually uses
  (which `sudo sshd -T` shows). Ubuntu ships `X11Forwarding yes` in the main `/etc/ssh/sshd_config`. The
  `00-stig-hardening.conf` drop-in wins at runtime, but the check still saw the `yes` in the main file.
- **Fix:** fix 3 now also edits the main `sshd_config`: it backs the file up, then changes any active
  `X11Forwarding yes` line to `X11Forwarding no`. Commented lines are left alone. The edit is covered by the
  same `sshd -t` check, and `--rollback` restores the main file.
- **Counts:** baseline 56 pass / 65 fail. After round 1: 69 pass / 52 fail (scan 2026-12-19 17:42 UTC).
- **Status:** done. The post-fix rescan (round 1b, 2026-12-19 19:07 UTC) shows `sshd_disable_x11_forwarding` passing:
  70 pass / 51 fail. Round 1 closed at 14 of 14. The main-file change on the VM was made by hand (backup, sed,
  `sshd -t`, reload); the script now makes the same edit. See [evidence/comparison.md](../evidence/comparison.md).

## Deferred to POA&M

These baseline failures are **not** in the safe-fix set. They stay open and go on the POA&M with a reason.

| Finding area | Why it is deferred |
|---|---|
| FIPS mode (`is_fips_mode_enabled`) | Needs Ubuntu Pro / FIPS packages and a kernel change; not a free, simple config edit |
| Smart card / MFA (opensc, smart card PAM and certificate checks) | No CAC/smart card or PKI in the lab to configure or test against |
| pam_faillock, pam_faildelay, pwquality | Account lockout risk if misconfigured; planned for the next round |
| GRUB / UEFI boot loader password | Boot lockout risk; a forgotten password blocks startup |
| ufw (active, rate limit) | SSH lockout risk if rules are applied in the wrong order; planned for the next round |
| SSH FIPS ciphers / MACs / key exchange (server and client) | Client compatibility risk: older or non-FIPS clients could be refused |
| auditd and AIDE | Larger change (packages, rules, database, scheduling); planned for the next round |
| chrony vs systemd-timesyncd | Requires swapping the time service; needs a separate check |
| Login and SSH banners | Need approved banner text before they are set |

Other baseline failures not listed above also stay open for the POA&M review.

## NIST 800-53 control family legend

| Family | Meaning (short) |
|---|---|
| **IA** Identification and Authentication | Proves who a user or device is before access, e.g. password rules (IA-5). |
| **CM** Configuration Management | Keeps systems in a known, secure, documented setup (CM-6 settings, CM-7 least functionality). |
| **AC** Access Control | Decides who can reach what, and limits sessions (AC-6 least privilege, AC-12 session termination, AC-17 remote access). |
| **SC** System and Communications Protection | Protects data and services in transit and at the system boundary (SC-5 denial-of-service protection, SC-10 network disconnect). |
| **SI** System and Information Integrity | Finds and fixes flaws and protects the system from bad or leaked information (SI-11 error handling, SI-16 memory protection). |
| **MP** Media Protection | Controls access to, and use of, storage media such as USB drives (MP-7 media use). |

## Optional: run the tests

```bash
python3 -m unittest discover -s tests -v
```
