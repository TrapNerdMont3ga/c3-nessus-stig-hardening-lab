# C3 Nessus/STIG Hardening Lab: OpenSCAP Vulnerability Scanning and DISA STIG Remediation

**Status:** Draft (Phase 1: local scaffold and rehearsal complete, 2026-12-17)
**Owner:** Lamont
**Brand:** Prim3Secured
**Cost:** $0. Local open-source tools only. No sign-ups, no cloud spend.

## What this project is

A before-and-after hardening lab on one Ubuntu Linux VM:

1. **Baseline scan.** OpenSCAP checks the VM against the DISA STIG profile and records every pass and fail.
2. **Map to NIST 800-53.** Each finding is mapped to NIST SP 800-53 Rev 5 controls, including RA-5, CM-6 and SI-2.
3. **Harden.** Apply 5 safe, reversible STIG fixes (dry run first, timestamped backups).
4. **Rescan.** Run the same scan again and compare before and after.
5. **POA&M.** Whatever still fails goes on a Plan of Action and Milestones.

This is the third GRC portfolio project, after the B3 AWS IAM Identity Center lab and its compliance pack.
Nessus Essentials may be added later as a second scanner. It needs a free Tenable registration, which Lamont would do himself.

## System Boundary

> Filled from the real Mac VM scans. No usernames, IP addresses, MAC addresses or hostnames are recorded here.

| Item | Value |
|---|---|
| Environment | Local Linux VM on an Apple-silicon Mac host (rehearsal on the build box is **not** evidence) |
| VM tool | UTM (QEMU 10.0), ARM virtual machine |
| Guest OS | Ubuntu 24.04.5 LTS, arm64, kernel 6.8.0-155 |
| Scanner | OpenSCAP (`oscap`) 1.3.9 |
| SCAP content | `ssg-ubuntu2404-ds.xml`, ComplianceAsCode content 0.1.83 (installed by hand; the apt package version 0.1.71 is not the content version) |
| Profile | Canonical Ubuntu 24.04 STIG V1R6 (`xccdf_org.ssgproject.content_profile_stig`) |
| Baseline scan date | 2026-12-18 (UTC) |
| Round 1 rescan date | 2026-12-19 (UTC) |
| Round 1b rescan date | 2026-12-19 (UTC) |
| In scope | The single Ubuntu VM: OS configuration checked by the STIG profile |
| Out of scope | The Apple-silicon Mac host, other VMs, networks, AWS, Nessus (until added) |

## Results summary (Round 1)

| Scan | Date (UTC) | pass | fail |
|---|---|---|---|
| Baseline | 2026-12-18 | 56 | 65 |
| Round 1 (5 safe fixes) | 2026-12-19 | 69 | 52 |
| Round 1b (main-file X11Forwarding fix) | 2026-12-19 | 70 | 51 |

Round 1 closed **14 of 14** targeted rules (13 in round 1, X11Forwarding in round 1b). No rule went from pass to fail.
51 findings remain and are tracked in the POA&M. Details: [evidence/comparison.md](evidence/comparison.md),
mapping: [grc/nist-800-53-mapping.csv](grc/nist-800-53-mapping.csv), POA&M: [grc/poam.csv](grc/poam.csv).

## Evidence rule

Only **sanitized evidence from Lamont's Mac VM** goes in `evidence/` or `grc/`.
Rehearsal output stays in `_rehearsal/`, which git ignores. Before anything is committed, personal usernames,
IP addresses, MAC addresses and custom hostnames are removed with `scripts/sanitize_evidence.py`, and
`--verify` must pass. See [evidence/README.md](evidence/README.md).

## Repository layout

| Path | What it is |
|---|---|
| [docs/runbook.md](docs/runbook.md) | Step-by-step, copy-paste runbook for the Mac VM |
| [scripts/run_scan.sh](scripts/run_scan.sh) | Finds the right SSG datastream and STIG profile, runs the scan, saves ARF XML, HTML report and summary |
| [scripts/parse_arf_to_grc.py](scripts/parse_arf_to_grc.py) | Turns before/after scan XML into the NIST mapping, the POA&M and a delta summary |
| [scripts/sanitize_evidence.py](scripts/sanitize_evidence.py) | Redacts usernames, IPs, MACs and hostnames; `--verify` fails if any remain |
| [remediation/apply_safe_stig_fixes.sh](remediation/apply_safe_stig_fixes.sh) | 5 safe, reversible STIG fixes; dry run by default; `--apply`; `--rollback` |
| [evidence/before/](evidence/before/), [evidence/after/](evidence/after/) | Sanitized Mac VM scan evidence (baseline; round 1 and round 1b in `after/round1/` and `after/round1b/`) |
| [evidence/comparison.md](evidence/comparison.md) | Baseline vs round 1 vs round 1b comparison, flipped rules, regression check, remaining fails by theme |
| [grc/nist-800-53-mapping.csv](grc/nist-800-53-mapping.csv) | Rule-to-control mapping for the 14 round 1 rules, plus RA-5, CM-6, SI-2 process rows |
| [grc/poam.csv](grc/poam.csv) | POA&M: closed round 1 items and open items for the remaining fails |
| [tests/test_pipeline.py](tests/test_pipeline.py) | Unit tests for the parser and sanitizer on synthetic fixtures |
| `_rehearsal/` | Git-ignored rehearsal output. Never published |

## Learning legend

- **OpenSCAP**: a free, open-source scanner (`oscap`) that checks a system against a security checklist and writes a report. It plays the same role Nessus does for configuration compliance, at $0.
- **SCAP Security Guide (SSG)**: the open-source project that publishes the checklists OpenSCAP reads, including DISA STIG profiles for Ubuntu.
- **DISA STIG**: Defense Information Systems Agency *Security Technical Implementation Guide*. A STIG is a list of required secure settings for a product (for example "SSH must not allow root login"). Each rule has a STIG ID such as `UBTU-22-255010`.
- **XCCDF**: *Extensible Configuration Checklist Description Format*. The XML format of the checklist and of scan results: each rule, and pass/fail for each rule.
- **ARF**: *Asset Reporting Format*. A wrapper XML that bundles the XCCDF results with details about the scanned asset (hostname, IP, MAC). That is why ARF files need sanitizing.
- **POA&M**: *Plan of Action and Milestones*. The fix-it list: each open weakness, its risk, the planned fix, the milestone and the due date.
- **NIST SP 800-53 Rev 5**: the catalog of security and privacy controls used by federal systems. Three controls anchor this lab:
  - **RA-5, Vulnerability Monitoring and Scanning**: scan for weaknesses on a defined schedule and when new ones appear. The baseline scan and the rescan are RA-5 evidence.
  - **CM-6, Configuration Settings**: set and document secure configuration settings, and find and fix deviations. Every STIG failure is a CM-6 deviation.
  - **SI-2, Flaw Remediation**: fix flaws (including bad configurations) in good time, and test and document the fixes. The hardening step, the rescan and the POA&M are SI-2 evidence.

## How rules are mapped to NIST 800-53

`parse_arf_to_grc.py` maps each rule in this order, and records which method it used in the `mapping_source` column:

1. **`xccdf`**: the rule's own XCCDF `<reference>` tags that point at NIST SP 800-53. This is what the SSG content itself declares.
2. **`fallback-keyword`**: used only when a rule has no 800-53 reference. A documented keyword table in the script adds related controls (for example SSH rules get AC-17, permission rules get AC-3/AC-6). It always includes the lab controls **CM-6, RA-5 and SI-2**.
3. **`fallback-default`**: CM-6, RA-5, SI-2 when no keyword matches.

Fallback mappings are lab judgments, not content-declared mappings. Review them before citing them.

## Phase 1 status (2026-12-17)

- Scaffold, scripts, runbook and tests are built locally.
- `oscap` is not installed on the build box, so the pipeline was rehearsed end to end on **synthetic fixtures** (`tests/fixtures/`), and the remediation script was rehearsed against a throwaway fake root directory. No real scan has been run yet.
- The real baseline scan, fixes, rescan and POA&M will be produced on Lamont's Mac VM.
- Nothing has been pushed. The GitHub repo `c3-nessus-stig-hardening-lab` will be created only after Lamont approves.
