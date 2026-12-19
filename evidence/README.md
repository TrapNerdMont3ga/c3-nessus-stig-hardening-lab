# Evidence

**Status:** Draft. Holds sanitized baseline, round 1 and round 1b summaries and metadata from the Mac VM.

## Rule: only sanitized Mac VM evidence goes here

- `before/` holds the **baseline** scan from Lamont's Mac VM: ARF XML, HTML report, summary.
- `after/round1/` holds the **round 1 rescan** after the 5 safe STIG fixes, from the same VM.
- `after/round1b/` holds the **round 1b rescan** after the main-file X11Forwarding fix.
- `comparison.md` compares the three scans.
- Only summary and metadata text files were provided for these scans; no ARF XML or HTML report is stored here.
- **Rehearsal output never goes here.** Rehearsals on the build box stay in `_rehearsal/`, which git ignores.
- Test fixtures in `tests/fixtures/` are synthetic and are labeled that way. They are not evidence.

## Before committing

1. Keep raw scan files out of git. Raw names should match `*.raw.*`, which `.gitignore` excludes.
2. Sanitize:
   ```bash
   python3 scripts/sanitize_evidence.py _rehearsal/mac-before/* --out-dir evidence/before --username <your-vm-user> --hostname <your-vm-hostname>
   ```
3. Verify (must print `clean` for every file and exit 0):
   ```bash
   python3 scripts/sanitize_evidence.py --verify evidence/before evidence/after --username <your-vm-user> --hostname <your-vm-hostname>
   ```
4. Open each file and look for anything personal the patterns could miss (real names, emails, serial numbers).
5. Record the VM tool, OS, OpenSCAP/SSG versions and scan dates in the README System Boundary block.
