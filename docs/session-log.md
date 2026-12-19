# C3 Session Log

Public-safe log. No IPs, usernames, hostnames, or raw scan files.
Raw files stay in `~/c3-raw/` on the VM and out of git.

## System Boundary
- In scope: one lab VM (hostname redacted), Ubuntu Server 24.04.5 LTS (arm64), running in UTM (QEMU 10.0) on a personal Mac.
- Network: UTM Shared Network (NAT), private lab subnet only. No production systems, no client data.
- Out of scope: the host Mac itself, any other device or network.

## Session 1 - 2026-12-18 (ET)

### Build
| Step | Result |
|---|---|
| Create VM (2 CPU, 4 GB RAM, ~25 GB disk) | Done |
| Install Ubuntu Server 24.04.5 LTS arm64 with OpenSSH | Done |
| Snapshot `clean-install` | Done, 1:56 PM ET |
| Copy repo to VM over scp, work over ssh from Mac Terminal | Done |
| Install `openscap-scanner` 1.3.9, `ssg-debderived` 0.1.71 | Done |

### Issues found and fixed
| Issue | Cause | Fix |
|---|---|---|
| Installer would not boot | Bad / wrong-version ISO files | Re-downloaded official 24.04.5 live-server arm64 ISO |
| No display output | Display device missing / not active | Added display device (virtio-gpu) |
| No `ssg-ubuntu2404-ds.xml` in apt content | Ubuntu's `ssg-debderived` 0.1.71 only ships up to 22.04 content; scan script would have silently fallen back to 22.04 rules | Installed `ssg-ubuntu2404-ds.xml` from ComplianceAsCode v0.1.83 (released 2026-11-27), SHA-512 verified, into `/usr/local/share/xml/scap/ssg/content/` |
| `run_scan.sh` picked profile `..._stig:Canonical` | oscap 1.3.9 prints profiles as `id:title` | Line 74 now uses `cut -d: -f1` (commit `ea86136`) |

### Baseline scan (before)
- Benchmark: Canonical Ubuntu 24.04 LTS STIG V1R6 (`xccdf_org.ssgproject.content_profile_stig`)
- Content: ComplianceAsCode 0.1.83 (metadata line `ssg_package` shows the apt 0.1.71 package and should be ignored)
- Scanner: OpenSCAP 1.3.9
- Scan time: 2026-12-18 19:22:40 UTC (2:22 PM ET)

| Result | Count |
|---|---|
| pass | 56 |
| fail | 65 |
| error | 0 |
| unknown | 0 |
| notapplicable | 115 |
| notchecked | 4 |

Pass rate on applicable, checked rules: 56 / 121 = 46.3%.

- Snapshot `baseline-scanned` taken 2:30 PM ET.

### Decisions
- Elon (technical PM) approved 5 safe, reversible fixes for round 1, expected to close 14 of 65 fails:
  password aging (IA-5(1)), UMASK 077 (CM-6, AC-6), SSH drop-in settings (AC-12, AC-17, CM-7, SC-10),
  kernel sysctls (SC-5, SI-11, SI-16), USB storage disabled (CM-7, MP-7).
- Deferred to POA&M with reasons: FIPS (needs Ubuntu Pro), smart card/MFA (needs CAC), faillock/PAM,
  GRUB password, ufw, SSH ciphers/MACs/KEX (lockout risk), auditd and AIDE (next round), chrony
  (service swap), banners (need approved text).

### Next session
1. Wait for Elon's updated remediation script.
2. Dry run, then `--apply` (snapshot first).
3. Rescan into `~/c3-raw/after`, compare, sanitize, update POA&M.
4. Review everything before any push.

## Session 2 - 2026-12-19 (ET)

### Round 1 apply and rescan
| Step | Result |
|---|---|
| Dry run, then `sudo ./remediation/apply_safe_stig_fixes.sh --apply` (5 safe fixes) | Done |
| Rescan into the round 1 after folder, 2026-12-19 17:42 UTC (12:42 PM ET) | 69 pass / 52 fail |

- 13 of the 14 targeted rules flipped fail -> pass.
- `sshd_disable_x11_forwarding` still failed.

### X11Forwarding finding
- Cause: the ComplianceAsCode check reads the configuration files, not the effective configuration (`sshd -T`).
  Ubuntu ships `X11Forwarding yes` in the main `/etc/ssh/sshd_config`. The `00-stig-hardening.conf` drop-in wins
  at runtime, but the check still saw `yes` in the main file.
- Script fix: fix 3 now also backs up the main `sshd_config` and changes active `X11Forwarding yes` to `no`
  (commit `5244c08`).
- On the VM, Lamont did the main-file X11Forwarding fix by hand with 6 manual steps (backup, sed, `sshd -t`, reload),
  not with the updated script from commit `5244c08`.

### Round 1b rescan
- 2026-12-19 19:07:16 UTC (2:07 PM ET): 70 pass / 51 fail / 0 error / 115 not applicable / 4 not checked.
- `sshd_disable_x11_forwarding` now passes. **Round 1 closed at 14 of 14.**
- No rule went from pass to fail in any scan.
- Lesson: verify both `sshd -T` and the config files.

### Snapshots (user-reported)
- `hardened-round1`: taken after the round 1 apply and rescan (user-reported).
- `hardened-round1b`: taken after the X11Forwarding fix and the round 1b rescan (user-reported).

### Evidence
- Sanitized summaries and metadata are in `evidence/before/`, `evidence/after/round1/` and `evidence/after/round1b/`.
- Comparison: `evidence/comparison.md`. Mapping and POA&M: `grc/`.
- Raw scan files stay out of git.

### Next session
1. Owner decision 2026-12-19: the 5 leftover fails in the "other" groups (session limits and locking, package maintenance) are remediated in round 2, not accepted risk.
2. Plan round 2 for the deferred groups and the 5 leftover fails.
3. Review everything before any push.
