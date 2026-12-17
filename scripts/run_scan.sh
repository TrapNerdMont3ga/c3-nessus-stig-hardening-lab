#!/usr/bin/env bash
# run_scan.sh - read-only DISA STIG scan with OpenSCAP.
#
# Usage:
#   sudo ./scripts/run_scan.sh <output-dir> [profile]
#
# Examples:
#   sudo ./scripts/run_scan.sh evidence/before
#   sudo ./scripts/run_scan.sh evidence/after
#   sudo ./scripts/run_scan.sh evidence/before stig        # force a profile id/short name
#
# What it does:
#   1. Finds the SCAP Security Guide (SSG) datastream for this OS
#      (Ubuntu, Debian or RHEL family).
#   2. Picks the STIG profile (or the profile you name).
#   3. Runs: oscap xccdf eval --profile <profile> --results-arf ... --report ...
#   4. Saves ARF XML, HTML report, a plain-text summary, and scan metadata.
#
# The scan only READS the system. It changes nothing.
# Exit codes: 0 = scan finished (rules may have failed, that is normal),
#             1 = setup problem (oscap or content missing, bad profile).

set -uo pipefail

OUT_DIR="${1:-}"
WANT_PROFILE="${2:-stig}"

if [[ -z "$OUT_DIR" ]]; then
  echo "Usage: sudo $0 <output-dir> [profile]" >&2
  exit 1
fi

if ! command -v oscap >/dev/null 2>&1; then
  echo "ERROR: oscap not found. Install it first: sudo apt install -y openscap-scanner ssg-debderived" >&2
  exit 1
fi

# ---- 1. Detect OS -----------------------------------------------------------
OS_ID=""; OS_VER=""; PRETTY_NAME=""
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"; OS_VER="${VERSION_ID:-}"
fi
OS_TAG="${OS_ID}$(echo "$OS_VER" | tr -d '.')"   # e.g. ubuntu2204, ubuntu2404, debian12

# ---- 2. Find the datastream -------------------------------------------------
CONTENT_DIRS=(
  /usr/share/xml/scap/ssg/content
  /usr/share/scap-security-guide
  /usr/local/share/xml/scap/ssg/content
)
DS=""
for d in "${CONTENT_DIRS[@]}"; do
  [[ -d "$d" ]] || continue
  if [[ -f "$d/ssg-${OS_TAG}-ds.xml" ]]; then DS="$d/ssg-${OS_TAG}-ds.xml"; break; fi
done
if [[ -z "$DS" ]]; then
  # Fall back: any Ubuntu, Debian or RHEL-family datastream on disk.
  for d in "${CONTENT_DIRS[@]}"; do
    [[ -d "$d" ]] || continue
    for pat in "ssg-ubuntu*-ds.xml" "ssg-debian*-ds.xml" "ssg-rhel*-ds.xml"; do
      cand=$(ls "$d"/$pat 2>/dev/null | sort -V | tail -n1 || true)
      if [[ -n "$cand" ]]; then DS="$cand"; break 2; fi
    done
  done
fi
if [[ -z "$DS" ]]; then
  echo "ERROR: no SSG datastream found. Install content: sudo apt install -y ssg-debderived   (or ssg-base for RHEL)" >&2
  exit 1
fi

# ---- 3. Pick the profile ----------------------------------------------------
PROFILES=$(oscap info --profiles "$DS" 2>/dev/null | awk '{print $1}')
PROFILE=""
if grep -qx "$WANT_PROFILE" <<<"$PROFILES"; then
  PROFILE="$WANT_PROFILE"
elif grep -qx "xccdf_org.ssgproject.content_profile_${WANT_PROFILE}" <<<"$PROFILES"; then
  PROFILE="xccdf_org.ssgproject.content_profile_${WANT_PROFILE}"
else
  # Any profile whose name contains "stig" (some content uses e.g. stig_gui).
  PROFILE=$(grep -i stig <<<"$PROFILES" | head -n1 || true)
fi
if [[ -z "$PROFILE" ]]; then
  echo "ERROR: no STIG profile found in $DS. Profiles available:" >&2
  echo "$PROFILES" >&2
  exit 1
fi
if [[ "$PROFILE" != *stig* ]]; then
  echo "NOTE: using profile $PROFILE (no STIG profile matched)." >&2
fi

# ---- 4. Run the scan --------------------------------------------------------
mkdir -p "$OUT_DIR"
ARF="$OUT_DIR/scan-arf.xml"
HTML="$OUT_DIR/scan-report.html"
SUMMARY="$OUT_DIR/scan-summary.txt"
META="$OUT_DIR/scan-metadata.txt"

echo "Datastream : $DS"
echo "Profile    : $PROFILE"
echo "Output dir : $OUT_DIR"

oscap xccdf eval \
  --profile "$PROFILE" \
  --results-arf "$ARF" \
  --report "$HTML" \
  "$DS" > "$OUT_DIR/.oscap-stdout.txt" 2> "$OUT_DIR/.oscap-stderr.txt"
RC=$?
# oscap exit codes: 0 = all rules pass, 2 = at least one rule failed (normal for a baseline), other = error.
if [[ $RC -ne 0 && $RC -ne 2 ]]; then
  echo "ERROR: oscap failed (exit $RC). See $OUT_DIR/.oscap-stderr.txt" >&2
  cat "$OUT_DIR/.oscap-stderr.txt" >&2
  exit 1
fi

# ---- 5. Summary + metadata --------------------------------------------------
{
  echo "OpenSCAP STIG scan summary"
  echo "Scan date (UTC): $(date -u '+%Y-%m-%d %H:%M:%S')"
  echo "OS             : ${PRETTY_NAME:-unknown}"
  echo "Datastream     : $(basename "$DS")"
  echo "Profile        : $PROFILE"
  echo "oscap version  : $(oscap --version | head -n1)"
  echo
  echo "Result counts:"
  for res in pass fail error unknown notapplicable notchecked fixed; do
    n=$(grep -cE "^Result[[:space:]]+${res}$" "$OUT_DIR/.oscap-stdout.txt" || true)
    printf '  %-14s %s\n' "$res" "$n"
  done
  echo
  echo "Failed rules:"
  awk '/^Title/{t=substr($0, index($0,$2))} /^Rule/{r=$2} /^Result/{ if ($2=="fail") print "  " r "  |  " t }' "$OUT_DIR/.oscap-stdout.txt"
} > "$SUMMARY"

{
  echo "scan_date_local=$(date '+%Y-%m-%d %H:%M:%S %Z')"
  echo "os=${PRETTY_NAME:-unknown}"
  echo "kernel=$(uname -r)"
  echo "arch=$(uname -m)"
  echo "oscap=$(oscap --version | head -n1)"
  echo "datastream=$(basename "$DS")"
  echo "ssg_package=$(dpkg-query -W -f='${Package} ${Version}' ssg-debderived ssg-base ssg-debian 2>/dev/null | tr '\n' ';')"
  echo "profile=$PROFILE"
  echo "oscap_exit_code=$RC"
} > "$META"

rm -f "$OUT_DIR/.oscap-stdout.txt"
# keep stderr only if it has content
[[ -s "$OUT_DIR/.oscap-stderr.txt" ]] || rm -f "$OUT_DIR/.oscap-stderr.txt"

cat "$SUMMARY"
echo
echo "Saved: $ARF"
echo "Saved: $HTML"
echo "Saved: $SUMMARY"
echo "Saved: $META"
echo
echo "Next: these files are RAW. Keep them out of git, then run"
echo "scripts/sanitize_evidence.py before anything goes into evidence/."
