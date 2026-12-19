# C3 Round 1 Evidence: Baseline vs Round 1 vs Round 1b

**Date:** 2026-12-19  
**Status:** Draft  
**Owner:** Lamont

Sources: sanitized Mac VM scan summaries and metadata in `evidence/before/`, `evidence/after/round1/` and `evidence/after/round1b/`.
Same VM, same profile (Canonical Ubuntu 24.04 STIG V1R6, `xccdf_org.ssgproject.content_profile_stig`), same content (`ssg-ubuntu2404-ds.xml`, ComplianceAsCode 0.1.83), OpenSCAP 1.3.9.

| Scan | Scan time (UTC) | What had been changed |
|---|---|---|
| Baseline | 2026-12-18 19:22:40 | Nothing (before any fix) |
| Round 1 (r1) | 2026-12-19 17:42:44 | The 5 safe fixes applied with `remediation/apply_safe_stig_fixes.sh` |
| Round 1b (r1b) | 2026-12-19 19:07:16 | Main `/etc/ssh/sshd_config` `X11Forwarding yes` changed to `no` by hand (backup, sed, `sshd -t`, reload), not with the script |

## Result counts

| Scan | pass | fail | error | unknown | not applicable | not checked | Pass rate (pass / (pass + fail)) |
|---|---|---|---|---|---|---|---|
| Baseline | 56 | 65 | 0 | 0 | 115 | 4 | 56 / 121 = 46.3% |
| Round 1 | 69 | 52 | 0 | 0 | 115 | 4 | 69 / 121 = 57.0% |
| Round 1b | 70 | 51 | 0 | 0 | 115 | 4 | 70 / 121 = 57.9% |
| Change baseline -> r1 | +13 | -13 | 0 | 0 | 0 | 0 | +10.7 points |
| Change r1 -> r1b | +1 | -1 | 0 | 0 | 0 | 0 | +0.8 points |
| Change baseline -> r1b | +14 | -14 | 0 | 0 | 0 | 0 | +11.6 points |

The applicable, checked rules stayed at 121 in all three scans, so the scans are directly comparable.

## The 14 targeted rules that flipped fail -> pass

| # | Rule | Title | Fix | NIST 800-53 (fix plan) | NIST 800-53 (rule mapping) | Mapping source | Baseline | r1 | r1b | Flipped in |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `accounts_maximum_age_login_defs` | Set Password Maximum Age | Fix 1 password aging (login.defs) | IA-5(1) | IA-5, CM-6, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | pass | pass | r1 |
| 2 | `accounts_minimum_age_login_defs` | Set Password Minimum Age | Fix 1 password aging (login.defs) | IA-5(1) | IA-5, CM-6, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | pass | pass | r1 |
| 3 | `accounts_umask_etc_login_defs` | Ensure the Default Umask is Set Correctly in login.defs | Fix 2 UMASK 077 (login.defs) | CM-6, AC-6 | AC-6(1) | xccdf (declared in content) | fail | pass | pass | r1 |
| 4 | `sshd_disable_empty_passwords` | Disable SSH Access via Empty Passwords | Fix 3 SSH hardening | AC-17 | AC-17, IA-2, IA-5, CM-6, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | pass | pass | r1 |
| 5 | `sshd_disable_x11_forwarding` | Disable X11 Forwarding | Fix 3 SSH hardening | AC-17, CM-7 | AC-17, IA-2, CM-6, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | fail | pass | r1b |
| 6 | `sshd_do_not_permit_user_env` | Do Not Allow SSH Environment Options | Fix 3 SSH hardening | AC-17, CM-7 | AC-17, IA-2, CM-6, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | pass | pass | r1 |
| 7 | `sshd_enable_pubkey_auth` | Enable Public Key Authentication | Fix 3 SSH hardening | AC-17 | AC-17, IA-2, CM-6, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | pass | pass | r1 |
| 8 | `sshd_set_idle_timeout` | Set SSH Client Alive Interval | Fix 3 SSH hardening | AC-12, SC-10 | AC-2(5), AC-12, SC-10 | xccdf (declared in content) | fail | pass | pass | r1 |
| 9 | `sshd_set_keepalive` | Set SSH Client Alive Count Max | Fix 3 SSH hardening | AC-12, SC-10 | AC-2(5), AC-12, SC-10 | xccdf (declared in content) | fail | pass | pass | r1 |
| 10 | `sshd_x11_use_localhost` | Prevent remote hosts from connecting to the proxy display | Fix 3 SSH hardening | AC-17, CM-7 | AC-17, IA-2, CM-6, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | pass | pass | r1 |
| 11 | `sysctl_kernel_dmesg_restrict` | Restrict Access to Kernel Message Buffer | Fix 4 kernel sysctls | SI-11 | CM-6, SC-7, RA-5, SI-2 | fallback-keyword (parser fallback; review) | fail | pass | pass | r1 |
| 12 | `sysctl_kernel_randomize_va_space` | Enable Randomized Layout of Virtual Address Space | Fix 4 kernel sysctls | SI-16 | SC-30, SC-30(2) | xccdf (declared in content) | fail | pass | pass | r1 |
| 13 | `sysctl_net_ipv4_tcp_syncookies` | Enable Kernel Parameter to Use TCP Syncookies on Network Interfaces | Fix 4 kernel sysctls | SC-5 | SC-5(1), SC-5(2) | xccdf (declared in content) | fail | pass | pass | r1 |
| 14 | `kernel_module_usb-storage_disabled` | Disable Modprobe Loading of USB Storage Driver | Fix 5 USB storage disabled | CM-7, MP-7 | MP-7 | xccdf (declared in content) | fail | pass | pass | r1 |

13 rules flipped in round 1. `sshd_disable_x11_forwarding` flipped in round 1b. **Round 1 closed at 14 of 14.**

Note on the NIST columns: "fix plan" is the control named for each fix in the runbook. "Rule mapping" comes from the baseline mapping draft, which used the same logic as `scripts/parse_arf_to_grc.py`. Where it says fallback, the parser inferred the control from the rule name; review those before citing them.

## Regression check (did any rule go pass -> fail?)

Method: the summaries list every failed rule. A rule that passed earlier and failed later would appear as a failed rule in the later scan that was not in the earlier failed list. Passing rule names are not listed in the summaries, so this check compares the failed-rule lists and cross-checks the counts.

| Comparison | Rules failing later but not earlier | pass change | fail change |
|---|---|---|---|
| baseline -> r1 | 0 | +13 | -13 |
| r1 -> r1b | 0 | +1 | -1 |
| baseline -> r1b | 0 | +14 | -14 |

**Result: no regressions found.** No rule appears as a new failure in any later scan, and each rise in passes equals the drop in fails (13, then 1). Error, unknown, not applicable and not checked counts did not change.

Limit: only the summary and metadata text files were provided for review, not the ARF XML. The check relies on the failed-rule lists and counts in those summaries.

## The 51 remaining failures after round 1b, by theme

| Theme | Remaining fails | Note |
|---|---|---|
| FIPS mode | 1 | Needs Ubuntu Pro / FIPS packages |
| Smart card / MFA | 8 | No CAC or smart card in the lab |
| pam_faillock / faildelay / pwquality (and related password/PAM rules) | 11 | Lockout risk; next round |
| GRUB / UEFI boot loader password | 2 | Boot lockout risk |
| ufw firewall | 2 | SSH lockout risk if misordered; next round |
| SSH FIPS ciphers / MACs / key exchange | 5 | Client compatibility |
| auditd + AIDE (and related logging / file integrity rules) | 12 | Larger change; next round |
| chrony vs systemd-timesyncd | 2 | Service swap; needs a separate check |
| Login and SSH banners | 3 | Need approved banner text |
| Session limits and locking (other) | 4 | Not in a deferred group by name; pointed here as the closest theme. Owner decision 2026-12-19: remediate in round 2, not accepted risk |
| Package maintenance (other) | 1 | Not in a deferred group by name. Owner decision 2026-12-19: remediate in round 2, not accepted risk |
| **Total** | **51** | |

### FIPS mode (1)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `is_fips_mode_enabled` | Verify '/proc/sys/crypto/fips_enabled' exists | high | UBTU-24-600030 |

### Smart card / MFA (8)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `package_opensc_installed` | Install the opensc-pkcs11 Package For Multifactor Authentication | medium | UBTU-24-100900 |
| `install_smartcard_packages` | Install Smart Card Packages For Multifactor Authentication | medium | UBTU-24-100910 |
| `smartcard_configure_ca` | Configure Smart Card Certificate Authority Validation | medium | UBTU-24-400375 |
| `smartcard_configure_cert_checking` | Configure Smart Card Certificate Status Checking | medium | UBTU-24-400060 |
| `smartcard_configure_crl` | Configure Smart Card Local Cache of Revocation Data | medium | UBTU-24-400380 |
| `smartcard_pam_enabled` | Enable Smart Card Logins in PAM | medium | UBTU-24-400020 |
| `package_nss_sss_installed` | Install nss-sss Package | medium | UBTU-24-100650 |
| `package_pam_sss_installed` | Install pam-sss Package | medium | UBTU-24-100650 |

### pam_faillock / faildelay / pwquality (and related password/PAM rules) (11)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `package_pam_pwquality_installed` | Install pam_pwquality Package | medium | UBTU-24-100600 |
| `accounts_passwords_pam_faildelay_delay` | Enforce Delay After Failed Logon Attempts | medium | UBTU-24-300017 |
| `accounts_passwords_pam_faillock_audit` | Account Lockouts Must Be Logged | medium | UBTU-24-200610 |
| `accounts_passwords_pam_faillock_deny` | Lock Accounts After Failed Password Attempts | medium | UBTU-24-200610 |
| `accounts_passwords_pam_faillock_interval` | Set Interval For Counting Failed Password Attempts | medium | UBTU-24-200610 |
| `accounts_passwords_pam_faillock_silent` | Do Not Show System Messages When Unsuccessful Logon Attempts Occur | medium | UBTU-24-200610 |
| `accounts_passwords_pam_faillock_unlock_time` | Set Lockout Time for Failed Password Attempts | medium | UBTU-24-200610 |
| `set_password_hashing_algorithm_auth_stig` | Set Password Hashing Algorithm for PAM | medium | UBTU-24-400220 |
| `accounts_password_pam_unix_rounds_password_auth` | Set number of Password Hashing Rounds - password-auth | medium | UBTU-24-400220 |
| `no_empty_passwords` | Prevent Login to Accounts With Empty Password | high | UBTU-24-300028 |
| `account_disable_post_pw_expiration` | Set Account Expiration Following Inactivity | medium | UBTU-24-200260 |

### GRUB / UEFI boot loader password (2)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `grub2_password` | Set Boot Loader Password in grub2 | high | UBTU-24-102000 |
| `grub2_uefi_password` | Set the UEFI Boot Loader Password | high | UBTU-24-102000 |

### ufw firewall (2)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `check_ufw_active` | Verify ufw Active | medium | UBTU-24-100310 |
| `ufw_rate_limit` | ufw Must rate-limit network interfaces | medium | UBTU-24-600200 |

### SSH FIPS ciphers / MACs / key exchange (5)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `ssh_client_use_approved_ciphers_ordered_stig` | Use Only FIPS 140-3 Validated Ciphers in SSH Client Configuration | medium | UBTU-24-100850 |
| `ssh_use_approved_macs_ordered_stig` | Use Only FIPS 140-3 Validated MACs | medium | UBTU-24-100860 |
| `sshd_use_approved_ciphers_ordered_stig` | Use Only FIPS 140-2 Validated Ciphers | medium | UBTU-24-100820 |
| `sshd_use_approved_macs_ordered_stig` | Use Only FIPS 140-2 Validated MACs | medium | UBTU-24-100830 |
| `sshd_use_approved_kex_ordered_stig` | Use Only FIPS 140-2 Validated Key Exchange Algorithms | medium | UBTU-24-100840 |

### auditd + AIDE (and related logging / file integrity rules) (12)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `package_audit_installed` | Ensure the audit Subsystem is Installed | medium | UBTU-24-100400 |
| `package_audit-audispd-plugins_installed` | Ensure the default plugins for the audit dispatcher are Installed | medium | UBTU-24-100450 |
| `grub2_audit_argument` | Enable Auditing for Processes Which Start Prior to the Audit Daemon | low | UBTU-24-102010 |
| `rsyslog_remote_access_monitoring` | Ensure remote access methods are monitored in Rsyslog | medium | UBTU-24-200090 |
| `dir_permissions_system_journal` | Verify Permissions on the system journal directories | medium | UBTU-24-700020 |
| `file_permissions_journalctl` | Verify Permissions on the journal command | medium | UBTU-24-700030 |
| `file_permissions_var_log_stig` | Verify permissions of log files | medium | UBTU-24-700010 |
| `package_aide_installed` | Install AIDE | medium | UBTU-24-100100 |
| `aide_build_database` | Build and Test AIDE Database | medium | UBTU-24-100110 |
| `aide_check_audit_tools` | Configure AIDE to Verify the Audit Tools | medium | UBTU-24-909890 |
| `aide_disable_silentreports` | Configure AIDE To Notify Personnel if Baseline Configurations Are Altered | medium | UBTU-24-100130 |
| `aide_periodic_cron_checking` | Configure Periodic Execution of AIDE | medium | UBTU-24-100120 |

### chrony vs systemd-timesyncd (2)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `package_chrony_installed` | The Chrony package is installed | medium | UBTU-24-100700 |
| `package_timesyncd_removed` | Remove the systemd_timesyncd Service | low | UBTU-24-100010 |

### Login and SSH banners (3)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `banner_etc_issue_net` | Modify the System Login Banner for Remote Connections | medium | UBTU-24-200640 |
| `banner_etc_profiled_ssh_confirm` | Enable the SSH login confirmation banner | medium | UBTU-24-200680 |
| `sshd_enable_warning_banner_net` | Enable SSH Warning Banner | medium | UBTU-24-200640 |

### Session limits and locking (other) (4)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `accounts_tmout` | Set Interactive Session Timeout | medium | UBTU-24-200060 |
| `accounts_max_concurrent_login_sessions` | Limit the Number of Concurrent Login Sessions Allowed Per User | low | UBTU-24-200000 |
| `vlock_installed` | Check that vlock is installed to allow session locking | medium | UBTU-24-101000 |
| `disable_ctrlaltdel_reboot` | Disable Ctrl-Alt-Del Reboot Activation | high | UBTU-24-300026 |

### Package maintenance (other) (1)

| Rule | Title | Severity | STIG ID |
|---|---|---|---|
| `clean_components_post_updating` | Ensure apt_get Removes Previous Package Versions | low | UBTU-24-700320 |

The "other" themes hold remaining fails that the deferred list does not name. They are grouped by closest topic. Owner decision 2026-12-19: remediate in round 2, not accepted risk (milestone "Round 2 (TBD)", status Open).

## Learning legend

- **Baseline / rescan**: the first scan records the starting state; a rescan after changes shows what improved.
- **fail -> pass (flipped)**: a rule that failed before and passes after a fix. This is the evidence that remediation worked.
- **Regression (pass -> fail)**: a rule that passed before and fails after a change. Checking for regressions shows a fix did not break something else.
- **Pass rate**: pass / (pass + fail). Rules marked not applicable or not checked are left out.
- **Effective vs file configuration**: `sshd -T` prints what sshd actually uses; a check that reads files can disagree with it, as happened with X11Forwarding.
- **POA&M**: the list of remaining weaknesses, each with a reason, risk, planned fix and milestone.
- **RA-5** Vulnerability Monitoring and Scanning: the scans. **CM-6** Configuration Settings: the settings changed and checked. **SI-2** Flaw Remediation: fixing and verifying findings.
