# GRC outputs

**Status:** Draft. Filled from the sanitized Mac VM round 1 evidence (2026-12-19).

Update 2026-12-19: both CSV files are now filled from the sanitized summary files. Only the 14 round 1 rules have result columns, because the summaries list failed rules only; the POA&M also lists the remaining failures grouped by theme. Original note from Phase 1: both CSV files held **headers only** on purpose. They contain no scan results yet, and no results will be
invented. They get filled from Lamont's sanitized Mac VM scans:

```bash
python3 scripts/parse_arf_to_grc.py \
  --before evidence/before/scan-arf.xml \
  --after  evidence/after/scan-arf.xml \
  --out-dir grc
```

- `nist-800-53-mapping.csv`: one row per evaluated STIG rule, with before/after result, STIG ID, CCI, mapped NIST SP 800-53 Rev 5 controls, and `mapping_source` (`xccdf`, `fallback-keyword` or `fallback-default`). Lab anchor controls: RA-5, CM-6, SI-2.
- `poam.csv`: one row per NIST control that still has failing rules after remediation (or after the baseline if no rescan is given). Scheduled completion dates and risk decisions are set by Lamont.
- `delta-summary.txt` (written by the parser): before/after counts, compliance percentage, fixed rules, still-failing rules and new failures.

Only output derived from sanitized Mac VM evidence belongs here. Rehearsal output stays in `_rehearsal/`.
