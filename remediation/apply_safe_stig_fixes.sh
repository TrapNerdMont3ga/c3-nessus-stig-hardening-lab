#!/usr/bin/env bash
# apply_safe_stig_fixes.sh - five safe, reversible Linux DISA STIG hardening fixes.
#
# Usage:
#   sudo ./remediation/apply_safe_stig_fixes.sh              # dry run (DEFAULT): shows what would change
#   sudo ./remediation/apply_safe_stig_fixes.sh --dry-run    # same as default
#   sudo ./remediation/apply_safe_stig_fixes.sh --apply      # make the changes (timestamped backups first)
#   sudo ./remediation/apply_safe_stig_fixes.sh --rollback <backup-dir>
#   ./remediation/apply_safe_stig_fixes.sh --list            # list the five fixes
#
# The five fixes:
#   1. Password aging in /etc/login.defs: PASS_MAX_DAYS 60, PASS_MIN_DAYS 1, PASS_MIN_LEN 15
#   2. SSH hardening drop-in /etc/ssh/sshd_config.d/99-stig-hardening.conf:
#      PermitEmptyPasswords no, PermitRootLogin no, ClientAliveInterval 600,
#      ClientAliveCountMax 0, X11Forwarding no, MaxAuthTries 4
#   3. File permissions: /etc/passwd 0644 root:root, /etc/group 0644 root:root,
#      /etc/shadow 0640 root:shadow, /etc/gshadow 0640 root:shadow
#   4. Default umask in /etc/login.defs: UMASK 027
#   5. Kernel hardening drop-in /etc/sysctl.d/99-stig-hardening.conf:
#      fs.suid_dumpable = 0, net.ipv4.conf.all.accept_redirects = 0,
#      net.ipv4.conf.default.accept_redirects = 0
#
# Lockout safety:
#   - Nothing here disables password login, public-key login, sudo, or the console.
#   - PermitRootLogin no only blocks direct ROOT login. Log in as your normal user, then sudo.
#   - SSH changes go in a drop-in file. sshd is checked with "sshd -t" BEFORE reload;
#     if the check fails, the drop-in is rolled back automatically.
#   - sshd is reloaded (not restarted), so existing sessions stay open.
#   - Every edited file is copied to a timestamped backup dir first.
#
# Backup location: /var/backups/c3-stig/<YYYYmmdd-HHMMSS>/
# Overrides for testing only: C3_ROOT=/some/dir (pretend /some/dir is /), C3_BACKUP_BASE=...

set -uo pipefail

ROOT="${C3_ROOT:-}"
BACKUP_BASE="${C3_BACKUP_BASE:-${ROOT}/var/backups/c3-stig}"
MODE="dry-run"
ROLLBACK_DIR=""

LOGIN_DEFS="${ROOT}/etc/login.defs"
SSH_DROPIN="${ROOT}/etc/ssh/sshd_config.d/99-stig-hardening.conf"
SSHD_MAIN="${ROOT}/etc/ssh/sshd_config"
SYSCTL_DROPIN="${ROOT}/etc/sysctl.d/99-stig-hardening.conf"

usage() { sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'; }

list_fixes() {
  cat <<'EOF'
1. Password aging (/etc/login.defs): PASS_MAX_DAYS 60, PASS_MIN_DAYS 1, PASS_MIN_LEN 15
2. SSH hardening (/etc/ssh/sshd_config.d/99-stig-hardening.conf): PermitEmptyPasswords no,
   PermitRootLogin no, ClientAliveInterval 600, ClientAliveCountMax 0, X11Forwarding no, MaxAuthTries 4
3. Permissions: /etc/passwd 0644 root:root, /etc/group 0644 root:root,
   /etc/shadow 0640 root:shadow, /etc/gshadow 0640 root:shadow
4. Default umask (/etc/login.defs): UMASK 027
5. Kernel (/etc/sysctl.d/99-stig-hardening.conf): fs.suid_dumpable=0,
   net.ipv4.conf.all.accept_redirects=0, net.ipv4.conf.default.accept_redirects=0
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run" ;;
    --apply) MODE="apply" ;;
    --rollback) MODE="rollback"; ROLLBACK_DIR="${2:-}"; shift ;;
    --list) list_fixes; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
  shift
done

if [[ $EUID -ne 0 && -z "$ROOT" ]]; then
  echo "Please run with sudo (reading /etc/shadow permissions and editing system files needs root)." >&2
  exit 1
fi

TS="$(date '+%Y%m%d-%H%M%S')"
BACKUP_DIR="${BACKUP_BASE}/${TS}"
# never reuse an existing backup dir (two runs in the same second)
n=1; while [[ -e "$BACKUP_DIR" ]]; do BACKUP_DIR="${BACKUP_BASE}/${TS}-$n"; n=$((n+1)); done
CHANGES=0

say()   { printf '%s\n' "$*"; }
plan()  { CHANGES=$((CHANGES+1)); printf '  [WOULD CHANGE] %s\n' "$*"; }
ok()    { printf '  [OK] %s\n' "$*"; }
done_() { CHANGES=$((CHANGES+1)); printf '  [CHANGED] %s\n' "$*"; }
warn()  { printf '  [WARN] %s\n' "$*"; }

flat() { echo "${1#${ROOT}}" | sed 's#^/##; s#/#__#g'; }

# Backup a file (or record that it did not exist) before editing.
backup_file() {
  local f="$1"
  mkdir -p "$BACKUP_DIR"
  if [[ -e "$f" ]]; then
    cp -a "$f" "$BACKUP_DIR/$(flat "$f")"
    printf 'present %s\n' "${f#${ROOT}}" >> "$BACKUP_DIR/MANIFEST.txt"
  else
    printf 'absent %s\n' "${f#${ROOT}}" >> "$BACKUP_DIR/MANIFEST.txt"
  fi
}

# ---------- login.defs helpers (fixes 1 and 4) ----------
login_defs_get() {
  local key="$1"
  [[ -f "$LOGIN_DEFS" ]] || return 0
  awk -v k="$key" '$1==k {v=$2} END {print v}' "$LOGIN_DEFS"
}

login_defs_set() {
  local key="$1" val="$2"
  if grep -qE "^[[:space:]]*${key}[[:space:]]" "$LOGIN_DEFS"; then
    sed -i -E "s|^[[:space:]]*${key}[[:space:]].*|${key}\t${val}|" "$LOGIN_DEFS"
  else
    printf '%s\t%s\n' "$key" "$val" >> "$LOGIN_DEFS"
  fi
}

fix_login_defs() {
  say ""
  say "Fixes 1 + 4: password aging and default umask in /etc/login.defs"
  if [[ ! -f "$LOGIN_DEFS" ]]; then warn "$LOGIN_DEFS not found; skipping."; return; fi
  local -a want=( "PASS_MAX_DAYS=60" "PASS_MIN_DAYS=1" "PASS_MIN_LEN=15" "UMASK=027" )
  local -a todo=()
  local kv key val cur
  for kv in "${want[@]}"; do
    key="${kv%%=*}"; val="${kv#*=}"
    cur="$(login_defs_get "$key")"
    if [[ "$cur" == "$val" ]]; then
      ok "$key already $val"
    else
      todo+=("$kv")
      if [[ "$MODE" == "dry-run" ]]; then plan "$key: '${cur:-<unset>}' -> '$val'"; fi
    fi
  done
  [[ ${#todo[@]} -eq 0 ]] && return
  if [[ "$MODE" == "apply" ]]; then
    backup_file "$LOGIN_DEFS"
    for kv in "${todo[@]}"; do
      key="${kv%%=*}"; val="${kv#*=}"; cur="$(login_defs_get "$key")"
      login_defs_set "$key" "$val"
      done_ "$key: '${cur:-<unset>}' -> '$val'"
    done
  fi
}

# ---------- fix 2: SSH drop-in ----------
ssh_dropin_content() {
  cat <<'EOF'
# Managed by c3-nessus-stig-hardening-lab: remediation/apply_safe_stig_fixes.sh
# DISA STIG-aligned SSH hardening. Remove this file and reload ssh to undo.
PermitEmptyPasswords no
PermitRootLogin no
ClientAliveInterval 600
ClientAliveCountMax 0
X11Forwarding no
MaxAuthTries 4
EOF
}

sshd_bin() { command -v sshd 2>/dev/null || { [[ -x /usr/sbin/sshd ]] && echo /usr/sbin/sshd; } || true; }

fix_ssh() {
  say ""
  say "Fix 2: SSH hardening drop-in /etc/ssh/sshd_config.d/99-stig-hardening.conf"
  if [[ ! -f "$SSHD_MAIN" ]]; then warn "$SSHD_MAIN not found (SSH server not installed?); skipping."; return; fi
  if ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD_MAIN"; then
    warn "$SSHD_MAIN has no 'Include /etc/ssh/sshd_config.d/*.conf' line, so a drop-in would be ignored. Skipping fix 2."
    return
  fi
  local tmp; tmp="$(mktemp)"; ssh_dropin_content > "$tmp"
  if [[ -f "$SSH_DROPIN" ]] && cmp -s "$tmp" "$SSH_DROPIN"; then
    ok "SSH drop-in already in place"; rm -f "$tmp"; return
  fi
  if [[ "$MODE" == "dry-run" ]]; then
    plan "write $SSH_DROPIN with:"; sed 's/^/                   /' "$tmp"
    say "                   then validate with 'sshd -t' and reload ssh (existing sessions stay open)"
    rm -f "$tmp"; return
  fi
  backup_file "$SSH_DROPIN"
  mkdir -p "$(dirname "$SSH_DROPIN")"
  cp "$tmp" "$SSH_DROPIN"; chmod 0644 "$SSH_DROPIN"; rm -f "$tmp"
  local sb; sb="$(sshd_bin)"
  if [[ -n "$sb" && -z "$ROOT" ]]; then
    if ! "$sb" -t 2>/tmp/c3-sshd-test.err; then
      warn "sshd -t rejected the config; rolling back the SSH drop-in."
      cat /tmp/c3-sshd-test.err
      if [[ -e "$BACKUP_DIR/$(flat "$SSH_DROPIN")" ]]; then
        cp -a "$BACKUP_DIR/$(flat "$SSH_DROPIN")" "$SSH_DROPIN"
      else
        rm -f "$SSH_DROPIN"
      fi
      return
    fi
    if command -v systemctl >/dev/null 2>&1; then
      systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || warn "Could not reload ssh; the change applies on next ssh start."
    fi
  fi
  done_ "wrote $SSH_DROPIN (validated)"
}

# ---------- fix 3: permissions ----------
perm_of() { stat -c '%a %U:%G' "$1" 2>/dev/null; }

fix_perms() {
  say ""
  say "Fix 3: permissions on /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow"
  local -a spec=( "etc/passwd|644|root:root" "etc/group|644|root:root" "etc/shadow|640|root:shadow" "etc/gshadow|640|root:shadow" )
  local s rel mode owner f cur grp curmode curown
  for s in "${spec[@]}"; do
    IFS='|' read -r rel mode owner <<<"$s"
    f="${ROOT}/${rel}"
    if [[ ! -e "$f" ]]; then warn "/$rel not found; skipping."; continue; fi
    grp="${owner#*:}"
    if [[ "$grp" != "root" ]] && ! getent group "$grp" >/dev/null 2>&1; then owner="root:root"; fi
    cur="$(perm_of "$f")"
    curmode="${cur%% *}"; curown="${cur#* }"
    # compare numerically so 644 and 0644 match
    if [[ "$((8#$curmode))" == "$((8#$mode))" && "$curown" == "$owner" ]]; then
      ok "/$rel already $mode $owner"; continue
    fi
    if [[ "$MODE" == "dry-run" ]]; then plan "/$rel: $cur -> $mode $owner"; continue; fi
    mkdir -p "$BACKUP_DIR"
    printf 'perm /%s %s %s\n' "$rel" "$curmode" "$curown" >> "$BACKUP_DIR/MANIFEST.txt"
    if chown "$owner" "$f" && chmod "$mode" "$f"; then
      done_ "/$rel: $cur -> $(perm_of "$f")"
    else
      warn "/$rel: could not set $mode $owner (need root?); left as $(perm_of "$f")"
    fi
  done
}

# ---------- fix 5: sysctl ----------
sysctl_content() {
  cat <<'EOF'
# Managed by c3-nessus-stig-hardening-lab: remediation/apply_safe_stig_fixes.sh
# DISA STIG-aligned kernel hardening. Remove this file and reboot (or reset values) to undo.
fs.suid_dumpable = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
EOF
}

fix_sysctl() {
  say ""
  say "Fix 5: kernel hardening drop-in /etc/sysctl.d/99-stig-hardening.conf"
  local tmp; tmp="$(mktemp)"; sysctl_content > "$tmp"
  if [[ -f "$SYSCTL_DROPIN" ]] && cmp -s "$tmp" "$SYSCTL_DROPIN"; then
    ok "sysctl drop-in already in place"; rm -f "$tmp"; return
  fi
  if [[ "$MODE" == "dry-run" ]]; then
    plan "write $SYSCTL_DROPIN with:"; sed 's/^/                   /' "$tmp"
    say "                   then load it with 'sysctl -p $SYSCTL_DROPIN'"
    rm -f "$tmp"; return
  fi
  backup_file "$SYSCTL_DROPIN"
  mkdir -p "$(dirname "$SYSCTL_DROPIN")"
  cp "$tmp" "$SYSCTL_DROPIN"; chmod 0644 "$SYSCTL_DROPIN"; rm -f "$tmp"
  if [[ -z "$ROOT" ]] && command -v sysctl >/dev/null 2>&1; then
    sysctl -q -p "$SYSCTL_DROPIN" || warn "sysctl -p reported a problem; values apply on reboot."
  fi
  done_ "wrote $SYSCTL_DROPIN"
}

# ---------- rollback ----------
do_rollback() {
  local b="$1"
  if [[ -z "$b" || ! -f "$b/MANIFEST.txt" ]]; then
    echo "Rollback needs a backup dir containing MANIFEST.txt. Available backups:" >&2
    ls -1 "$BACKUP_BASE" 2>/dev/null >&2 || echo "  (none)" >&2
    exit 1
  fi
  say "Rolling back from $b"
  local state path a c name
  while read -r state path a c; do
    case "$state" in
      present)
        name="$(echo "${path#/}" | sed 's#/#__#g')"
        cp -a "$b/$name" "${ROOT}${path}" && say "  restored $path" ;;
      absent)
        rm -f "${ROOT}${path}" && say "  removed $path (did not exist before)" ;;
      perm)
        chmod "$a" "${ROOT}${path}"; chown "$c" "${ROOT}${path}"; say "  reset $path to $a $c" ;;
    esac
  done < "$b/MANIFEST.txt"
  if [[ -z "$ROOT" ]]; then
    [[ -f "$SYSCTL_DROPIN" ]] && sysctl -q -p "$SYSCTL_DROPIN" 2>/dev/null
    if command -v systemctl >/dev/null 2>&1; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; fi
  fi
  say "Rollback complete. Rescan to confirm."
}

# ---------- main ----------
if [[ "$MODE" == "rollback" ]]; then do_rollback "$ROLLBACK_DIR"; exit 0; fi

say "C3 safe STIG fixes - mode: $MODE"
[[ "$MODE" == "dry-run" ]] && say "(dry run: nothing is changed. Re-run with --apply to make changes.)"

fix_login_defs
fix_ssh
fix_perms
fix_sysctl

say ""
if [[ "$MODE" == "apply" ]]; then
  if [[ -d "$BACKUP_DIR" ]]; then
    say "Backups: $BACKUP_DIR"
    say "Undo with: sudo $0 --rollback $BACKUP_DIR"
  fi
  say "Changes made: $CHANGES"
else
  say "Planned changes: $CHANGES"
fi
exit 0
