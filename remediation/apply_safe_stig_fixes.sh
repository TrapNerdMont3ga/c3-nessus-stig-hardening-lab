#!/usr/bin/env bash
# apply_safe_stig_fixes.sh - five safe, reversible Ubuntu DISA STIG hardening fixes
# (chosen from the 2026-12-18 Ubuntu 24.04 STIG V1R6 baseline).
#
# Usage:
#   sudo ./remediation/apply_safe_stig_fixes.sh              # dry run (DEFAULT): shows what would change
#   sudo ./remediation/apply_safe_stig_fixes.sh --dry-run    # same as default
#   sudo ./remediation/apply_safe_stig_fixes.sh --apply      # make the changes (timestamped backups first)
#   sudo ./remediation/apply_safe_stig_fixes.sh --rollback <backup-dir>
#   ./remediation/apply_safe_stig_fixes.sh --list            # list the five fixes
#
# The five fixes:
#   1. Password aging in /etc/login.defs: PASS_MAX_DAYS 60, PASS_MIN_DAYS 1
#      (PASS_MIN_LEN is left as it is.)
#      Rules: accounts_maximum_age_login_defs, accounts_minimum_age_login_defs. NIST IA-5(1).
#   2. Default umask in /etc/login.defs: UMASK 077
#      Rule: accounts_umask_etc_login_defs. NIST CM-6, AC-6.
#   3. SSH hardening drop-in /etc/ssh/sshd_config.d/00-stig-hardening.conf:
#      ClientAliveInterval 600, ClientAliveCountMax 1, PermitEmptyPasswords no,
#      X11Forwarding no, X11UseLocalhost yes, PermitUserEnvironment no,
#      PubkeyAuthentication yes, PermitRootLogin no, MaxAuthTries 4
#      Rules: sshd_set_idle_timeout, sshd_set_keepalive, sshd_disable_empty_passwords,
#      sshd_disable_x11_forwarding, sshd_x11_use_localhost, sshd_do_not_permit_user_env,
#      sshd_enable_pubkey_auth. NIST AC-12, AC-17, CM-7, SC-10.
#      Why "00-": sshd uses the FIRST value it reads for each keyword, and Ubuntu's
#      sshd_config starts with "Include /etc/ssh/sshd_config.d/*.conf", which is read in
#      lexical order. "00-" sorts before "50-cloud-init.conf" and before the "99-" name
#      used in the Phase 1 draft, so these values win over later drop-ins. The script
#      lists the other drop-ins and warns if one sorts before ours, or if the main file
#      sets one of these keys before the Include line.
#      Plus: in the main /etc/ssh/sshd_config, replace any active
#      "X11Forwarding yes" line with "X11Forwarding no" (commented lines are left
#      alone). Round 1 finding (2026-12-19): the 00- drop-in wins at runtime, but the
#      ComplianceAsCode check for sshd_disable_x11_forwarding reads the main file,
#      where Ubuntu ships "X11Forwarding yes", so the rule still failed.
#   4. Kernel hardening drop-in /etc/sysctl.d/99-stig-hardening.conf:
#      net.ipv4.tcp_syncookies = 1, kernel.dmesg_restrict = 1, kernel.randomize_va_space = 2
#      Rules: sysctl_net_ipv4_tcp_syncookies, sysctl_kernel_dmesg_restrict,
#      sysctl_kernel_randomize_va_space. NIST SC-5, SI-11, SI-16.
#   5. Disable the USB storage driver: /etc/modprobe.d/usb-storage.conf gets
#      "install usb-storage /bin/false" and "blacklist usb-storage"
#      Rule: kernel_module_usb-storage_disabled. NIST CM-7, MP-7.
#      (Applies to module loads after this; a reboot guarantees it.)
#
# Expected effect: 14 rules move from fail to pass.
# Dropped from the Phase 1 draft: the /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow
# permissions fix (already passing in the baseline).
#
# Lockout safety:
#   - Nothing here disables password login, public-key login, sudo, or the console.
#   - PermitRootLogin no only blocks direct ROOT login. Log in as your normal user, then sudo.
#   - SSH changes go in a drop-in file, plus the main-file X11Forwarding edit.
#     sshd is checked with "sshd -t" BEFORE reload; if the check fails, the drop-in
#     change and the main-file edit are both rolled back automatically.
#   - sshd is reloaded (not restarted), so existing sessions stay open.
#   - Every edited file is copied to a timestamped backup dir first.
#   - Re-running is safe: settings that are already correct are left alone.
#
# Backup location: /var/backups/c3-stig/<YYYYmmdd-HHMMSS>/
# Overrides for testing only: C3_ROOT=/some/dir (pretend /some/dir is /), C3_BACKUP_BASE=...

set -uo pipefail

ROOT="${C3_ROOT:-}"
BACKUP_BASE="${C3_BACKUP_BASE:-${ROOT}/var/backups/c3-stig}"
MODE="dry-run"
ROLLBACK_DIR=""

LOGIN_DEFS="${ROOT}/etc/login.defs"
SSH_DIR="${ROOT}/etc/ssh/sshd_config.d"
SSH_DROPIN_NAME="00-stig-hardening.conf"
SSH_DROPIN="${SSH_DIR}/${SSH_DROPIN_NAME}"
OLD_SSH_DROPIN="${SSH_DIR}/99-stig-hardening.conf"   # name used by the Phase 1 draft
SSHD_MAIN="${ROOT}/etc/ssh/sshd_config"
SYSCTL_DROPIN="${ROOT}/etc/sysctl.d/99-stig-hardening.conf"
MODPROBE_CONF="${ROOT}/etc/modprobe.d/usb-storage.conf"

SSH_KEYS=(ClientAliveInterval ClientAliveCountMax PermitEmptyPasswords X11Forwarding
          X11UseLocalhost PermitUserEnvironment PubkeyAuthentication PermitRootLogin MaxAuthTries)
SYSCTL_KEYS=(net.ipv4.tcp_syncookies kernel.dmesg_restrict kernel.randomize_va_space)

usage() { sed -n '2,54p' "$0" | sed 's/^# \{0,1\}//'; }

list_fixes() {
  cat <<'EOF'
1. Password aging (/etc/login.defs): PASS_MAX_DAYS 60, PASS_MIN_DAYS 1
   Rules: accounts_maximum_age_login_defs, accounts_minimum_age_login_defs. NIST IA-5(1)
2. Default umask (/etc/login.defs): UMASK 077
   Rule: accounts_umask_etc_login_defs. NIST CM-6, AC-6
3. SSH hardening (/etc/ssh/sshd_config.d/00-stig-hardening.conf): ClientAliveInterval 600,
   ClientAliveCountMax 1, PermitEmptyPasswords no, X11Forwarding no, X11UseLocalhost yes,
   PermitUserEnvironment no, PubkeyAuthentication yes, PermitRootLogin no, MaxAuthTries 4
   Plus: main /etc/ssh/sshd_config: active "X11Forwarding yes" -> "X11Forwarding no"
   (the ComplianceAsCode check reads the main file; commented lines are left alone)
   Rules: sshd_set_idle_timeout, sshd_set_keepalive, sshd_disable_empty_passwords,
   sshd_disable_x11_forwarding, sshd_x11_use_localhost, sshd_do_not_permit_user_env,
   sshd_enable_pubkey_auth. NIST AC-12, AC-17, CM-7, SC-10
4. Kernel (/etc/sysctl.d/99-stig-hardening.conf): net.ipv4.tcp_syncookies=1,
   kernel.dmesg_restrict=1, kernel.randomize_va_space=2
   Rules: sysctl_net_ipv4_tcp_syncookies, sysctl_kernel_dmesg_restrict,
   sysctl_kernel_randomize_va_space. NIST SC-5, SI-11, SI-16
5. USB storage (/etc/modprobe.d/usb-storage.conf): install usb-storage /bin/false;
   blacklist usb-storage
   Rule: kernel_module_usb-storage_disabled. NIST CM-7, MP-7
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
  echo "Please run with sudo (editing system files under /etc needs root)." >&2
  exit 1
fi

TS="$(date '+%Y%m%d-%H%M%S')"
BACKUP_DIR="${BACKUP_BASE}/${TS}"
# never reuse an existing backup dir (two runs in the same second)
n=1; while [[ -e "$BACKUP_DIR" ]]; do BACKUP_DIR="${BACKUP_BASE}/${TS}-$n"; n=$((n+1)); done
CHANGES=0
BACKED_UP=0

say()   { printf '%s\n' "$*"; }
plan()  { CHANGES=$((CHANGES+1)); printf '  [WOULD CHANGE] %s\n' "$*"; }
ok()    { printf '  [OK] %s\n' "$*"; }
done_() { CHANGES=$((CHANGES+1)); printf '  [CHANGED] %s\n' "$*"; }
warn()  { printf '  [WARN] %s\n' "$*"; }
info()  { printf '  [INFO] %s\n' "$*"; }

flat() { echo "${1#"${ROOT}"}" | sed 's#^/##; s#/#__#g'; }

# Backup a file (or record that it did not exist) before editing.
backup_file() {
  local f="$1"
  mkdir -p "$BACKUP_DIR"
  BACKED_UP=1
  if [[ -e "$f" ]]; then
    cp -a "$f" "$BACKUP_DIR/$(flat "$f")"
    printf 'present %s\n' "${f#"${ROOT}"}" >> "$BACKUP_DIR/MANIFEST.txt"
  else
    printf 'absent %s\n' "${f#"${ROOT}"}" >> "$BACKUP_DIR/MANIFEST.txt"
  fi
}

# Record a runtime sysctl value so --rollback can put it back.
record_sysctl_runtime() {
  local k="$1" v
  [[ -z "$ROOT" ]] && command -v sysctl >/dev/null 2>&1 || return 0
  v="$(sysctl -n "$k" 2>/dev/null)" || return 0
  mkdir -p "$BACKUP_DIR"
  printf 'sysctl %s %s\n' "$k" "$v" >> "$BACKUP_DIR/MANIFEST.txt"
}

# Restore one path from the current BACKUP_DIR according to MANIFEST.txt.
restore_one() {
  local f="$1" state path
  [[ -f "$BACKUP_DIR/MANIFEST.txt" ]] || return 0
  while read -r state path _; do
    [[ "${ROOT}${path}" == "$f" ]] || continue
    case "$state" in
      present) cp -a "$BACKUP_DIR/$(flat "$f")" "$f" ;;
      absent)  rm -f "$f" ;;
    esac
  done < "$BACKUP_DIR/MANIFEST.txt"
}

# ---------- login.defs helpers (fixes 1 and 2) ----------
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
  say "Fixes 1 + 2: password aging and default umask in /etc/login.defs"
  if [[ ! -f "$LOGIN_DEFS" ]]; then warn "$LOGIN_DEFS not found; skipping."; return; fi
  local -a want=( "PASS_MAX_DAYS=60" "PASS_MIN_DAYS=1" "UMASK=077" )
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
  cur="$(login_defs_get PASS_MIN_LEN)"
  info "PASS_MIN_LEN is '${cur:-<unset>}' and is left unchanged"
  [[ ${#todo[@]} -eq 0 ]] && return
  if [[ "$MODE" == "apply" ]]; then
    backup_file "$LOGIN_DEFS"
    for kv in "${todo[@]}"; do
      key="${kv%%=*}"; val="${kv#*=}"; cur="$(login_defs_get "$key")"
      login_defs_set "$key" "$val"
      done_ "$key: '${cur:-<unset>}' -> '$val'"
    done
  fi
  return 0
}

# ---------- fix 3: SSH drop-in ----------
ssh_dropin_content() {
  cat <<'EOF'
# Managed by c3-nessus-stig-hardening-lab: remediation/apply_safe_stig_fixes.sh
# DISA STIG-aligned SSH hardening. Named 00-* so it is read BEFORE other drop-ins
# such as 50-cloud-init.conf (sshd uses the first value it finds for each keyword).
# Remove this file and reload ssh to undo.
ClientAliveInterval 600
ClientAliveCountMax 1
PermitEmptyPasswords no
X11Forwarding no
X11UseLocalhost yes
PermitUserEnvironment no
PubkeyAuthentication yes
PermitRootLogin no
MaxAuthTries 4
EOF
}

# Active (uncommented) "X11Forwarding yes" lines in the main sshd_config.
# Leading whitespace and any letter case are allowed; commented lines never match.
X11_YES_RE='^[[:space:]]*x11forwarding([[:space:]]+|=)yes([[:space:]]*(#.*)?)$'

main_x11_yes_count() {
  grep -ciE "$X11_YES_RE" "$SSHD_MAIN" 2>/dev/null || true
}

sshd_bin() { command -v sshd 2>/dev/null || { [[ -x /usr/sbin/sshd ]] && echo /usr/sbin/sshd; } || true; }

# Report other drop-ins and main-file lines that could override our values.
ssh_precedence_check() {
  local f base keys re
  re="$(IFS='|'; echo "${SSH_KEYS[*]}")"
  if [[ -d "$SSH_DIR" ]]; then
    for f in "$SSH_DIR"/*.conf; do
      [[ -e "$f" ]] || continue
      base="$(basename "$f")"
      [[ "$base" == "$SSH_DROPIN_NAME" ]] && continue
      keys="$(grep -oiE "^[[:space:]]*(${re})([[:space:]]|=)" "$f" | awk '{print $1}' | sort -u | tr '\n' ' ')"
      keys="${keys% }"
      if [[ "$base" < "$SSH_DROPIN_NAME" ]]; then
        if [[ -n "$keys" ]]; then
          warn "$base sorts BEFORE $SSH_DROPIN_NAME and sets: $keys. Those values would win; review it before applying."
        else
          info "$base sorts before $SSH_DROPIN_NAME but sets none of our keys"
        fi
      elif [[ -n "$keys" ]]; then
        info "$base sets: $keys. $SSH_DROPIN_NAME is read first, so our values win."
      else
        info "$base sets none of our keys"
      fi
    done
  fi
  # Does the main file set one of our keys before the Include line?
  local first_inc first_key
  first_inc="$(grep -niE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD_MAIN" | head -n1 | cut -d: -f1)"
  first_key="$(grep -niE "^[[:space:]]*(${re})([[:space:]]|=)" "$SSHD_MAIN" | head -n1 | cut -d: -f1)"
  if [[ -n "$first_inc" && -n "$first_key" && "$first_key" -lt "$first_inc" ]]; then
    warn "$SSHD_MAIN sets one of our keys on line $first_key, before the Include on line $first_inc; that value would win."
  fi
  return 0
}

fix_ssh() {
  say ""
  say "Fix 3: SSH hardening drop-in /etc/ssh/sshd_config.d/$SSH_DROPIN_NAME + main sshd_config X11Forwarding"
  if [[ ! -f "$SSHD_MAIN" ]]; then warn "$SSHD_MAIN not found (SSH server not installed?); skipping."; return; fi

  # --- main-file X11Forwarding edit (needed even when the drop-in is already in place) ---
  local x11_count x11_needed=0
  x11_count="$(main_x11_yes_count)"; x11_count="${x11_count:-0}"
  if [[ "$x11_count" -gt 0 ]]; then
    x11_needed=1
  else
    ok "$SSHD_MAIN has no active 'X11Forwarding yes' line"
  fi

  # --- drop-in ---
  local include_ok=1
  if ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD_MAIN"; then
    warn "$SSHD_MAIN has no 'Include /etc/ssh/sshd_config.d/*.conf' line, so a drop-in would be ignored. Skipping fix 3 drop-in."
    include_ok=0
  fi
  local tmp old_present=0 in_place=0 dropin_change=0
  tmp="$(mktemp)"; ssh_dropin_content > "$tmp"
  if [[ $include_ok -eq 1 ]]; then
    ssh_precedence_check
    [[ -e "$OLD_SSH_DROPIN" ]] && old_present=1
    if [[ -f "$SSH_DROPIN" ]] && cmp -s "$tmp" "$SSH_DROPIN"; then in_place=1; fi
    [[ $in_place -eq 0 || $old_present -eq 1 ]] && dropin_change=1
  fi

  if [[ $dropin_change -eq 0 && $x11_needed -eq 0 ]]; then
    [[ $include_ok -eq 1 ]] && ok "SSH drop-in already in place"
    rm -f "$tmp"; return
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    if [[ $include_ok -eq 1 ]]; then
      if [[ $in_place -eq 1 ]]; then
        ok "SSH drop-in already in place"
      else
        plan "write $SSH_DROPIN with:"; sed 's/^/                   /' "$tmp"
      fi
      [[ $old_present -eq 1 ]] && plan "remove old Phase 1 drop-in $OLD_SSH_DROPIN (backed up first)"
    fi
    if [[ $x11_needed -eq 1 ]]; then
      plan "edit $SSHD_MAIN (backed up first): $x11_count active 'X11Forwarding yes' line(s) -> 'X11Forwarding no':"
      grep -niE "$X11_YES_RE" "$SSHD_MAIN" | sed 's/^/                   line /'
    fi
    say "                   then validate with 'sshd -t' and reload ssh (existing sessions stay open)"
    rm -f "$tmp"; return
  fi

  # --- apply ---
  if [[ $include_ok -eq 1 && $in_place -eq 0 ]]; then
    backup_file "$SSH_DROPIN"
    mkdir -p "$SSH_DIR"
    cp "$tmp" "$SSH_DROPIN"; chmod 0644 "$SSH_DROPIN"
  fi
  rm -f "$tmp"
  if [[ $old_present -eq 1 ]]; then
    backup_file "$OLD_SSH_DROPIN"
    rm -f "$OLD_SSH_DROPIN"
    done_ "removed old Phase 1 drop-in $OLD_SSH_DROPIN"
  fi
  local main_edited=0
  if [[ $x11_needed -eq 1 ]]; then
    backup_file "$SSHD_MAIN"
    sed -i -E "/^[[:space:]]*#/! s/^([[:space:]]*x11forwarding([[:space:]]+|=))yes([[:space:]]*(#.*)?)$/\1no\3/I" "$SSHD_MAIN"
    main_edited=1
  fi

  local sb; sb="$(sshd_bin)"
  if [[ -n "$sb" && -z "$ROOT" ]]; then
    if ! "$sb" -t 2>"${TMPDIR:-/tmp}/c3-sshd-test.err"; then
      warn "sshd -t rejected the config; rolling back the SSH changes (drop-in and main file)."
      cat "${TMPDIR:-/tmp}/c3-sshd-test.err"
      [[ $include_ok -eq 1 && $in_place -eq 0 ]] && restore_one "$SSH_DROPIN"
      [[ $old_present -eq 1 ]] && restore_one "$OLD_SSH_DROPIN"
      [[ $main_edited -eq 1 ]] && restore_one "$SSHD_MAIN"
      return
    fi
    if command -v systemctl >/dev/null 2>&1; then
      systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || warn "Could not reload ssh; the change applies on next ssh start."
    fi
  fi
  [[ $include_ok -eq 1 && $in_place -eq 0 ]] && done_ "wrote $SSH_DROPIN (validated)"
  if [[ $main_edited -eq 1 ]]; then
    local left; left="$(main_x11_yes_count)"; left="${left:-0}"
    done_ "$SSHD_MAIN: $x11_count active 'X11Forwarding yes' line(s) -> 'X11Forwarding no'"
    [[ "$left" -gt 0 ]] && warn "$SSHD_MAIN still has $left active 'X11Forwarding yes' line(s); review it."
  fi
  return 0
}

# ---------- fix 4: sysctl ----------
sysctl_content() {
  cat <<'EOF'
# Managed by c3-nessus-stig-hardening-lab: remediation/apply_safe_stig_fixes.sh
# DISA STIG-aligned kernel hardening. Remove this file and reboot (or reset values) to undo.
net.ipv4.tcp_syncookies = 1
kernel.dmesg_restrict = 1
kernel.randomize_va_space = 2
EOF
}

fix_sysctl() {
  say ""
  say "Fix 4: kernel hardening drop-in /etc/sysctl.d/99-stig-hardening.conf"
  local tmp k; tmp="$(mktemp)"; sysctl_content > "$tmp"
  if [[ -f "$SYSCTL_DROPIN" ]] && cmp -s "$tmp" "$SYSCTL_DROPIN"; then
    ok "sysctl drop-in already in place"; rm -f "$tmp"; return
  fi
  if [[ "$MODE" == "dry-run" ]]; then
    plan "write $SYSCTL_DROPIN with:"; sed 's/^/                   /' "$tmp"
    say "                   then load it with 'sysctl -p $SYSCTL_DROPIN'"
    rm -f "$tmp"; return
  fi
  for k in "${SYSCTL_KEYS[@]}"; do record_sysctl_runtime "$k"; done
  backup_file "$SYSCTL_DROPIN"
  mkdir -p "$(dirname "$SYSCTL_DROPIN")"
  cp "$tmp" "$SYSCTL_DROPIN"; chmod 0644 "$SYSCTL_DROPIN"; rm -f "$tmp"
  if [[ -z "$ROOT" ]] && command -v sysctl >/dev/null 2>&1; then
    sysctl -q -p "$SYSCTL_DROPIN" || warn "sysctl -p reported a problem; values apply on reboot."
  fi
  done_ "wrote $SYSCTL_DROPIN"
}

# ---------- fix 5: USB storage ----------
usb_has_install()   { [[ -f "$MODPROBE_CONF" ]] && grep -qE '^[[:space:]]*install[[:space:]]+usb[-_]storage[[:space:]]+/bin/false[[:space:]]*$' "$MODPROBE_CONF"; }
usb_has_blacklist() { [[ -f "$MODPROBE_CONF" ]] && grep -qE '^[[:space:]]*blacklist[[:space:]]+usb[-_]storage[[:space:]]*$' "$MODPROBE_CONF"; }

fix_usb_storage() {
  say ""
  say "Fix 5: disable USB storage driver in /etc/modprobe.d/usb-storage.conf"
  local need_install=1 need_blacklist=1
  usb_has_install && need_install=0
  usb_has_blacklist && need_blacklist=0
  if [[ $need_install -eq 0 && $need_blacklist -eq 0 ]]; then
    ok "usb-storage already disabled (install ... /bin/false and blacklist present)"; return
  fi
  if [[ "$MODE" == "dry-run" ]]; then
    [[ $need_install -eq 1 ]] && plan "add to $MODPROBE_CONF: install usb-storage /bin/false"
    [[ $need_blacklist -eq 1 ]] && plan "add to $MODPROBE_CONF: blacklist usb-storage"
    return
  fi
  backup_file "$MODPROBE_CONF"
  mkdir -p "$(dirname "$MODPROBE_CONF")"
  if [[ ! -e "$MODPROBE_CONF" ]]; then
    printf '# Managed by c3-nessus-stig-hardening-lab: remediation/apply_safe_stig_fixes.sh\n' > "$MODPROBE_CONF"
  elif [[ -s "$MODPROBE_CONF" && -n "$(tail -c1 "$MODPROBE_CONF")" ]]; then
    printf '\n' >> "$MODPROBE_CONF"   # file did not end with a newline
  fi
  if [[ $need_install -eq 1 ]]; then
    # comment out a conflicting "install usb-storage /bin/true", if present
    sed -i -E 's|^([[:space:]]*install[[:space:]]+usb[-_]storage[[:space:]]+/bin/true.*)$|# disabled by c3 stig fix: \1|' "$MODPROBE_CONF"
    printf 'install usb-storage /bin/false\n' >> "$MODPROBE_CONF"
  fi
  [[ $need_blacklist -eq 1 ]] && printf 'blacklist usb-storage\n' >> "$MODPROBE_CONF"
  chmod 0644 "$MODPROBE_CONF"
  done_ "updated $MODPROBE_CONF (usb-storage stays disabled on next load; reboot to be sure)"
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
  local state path a name target
  local usb_touched=0
  # Pass 1: restore or remove files.
  while read -r state path a _; do
    target="${ROOT}${path}"
    case "$state" in
      present)
        name="${path#/}"; name="${name//\//__}"
        mkdir -p "$(dirname "$target")"
        cp -a "$b/$name" "$target" && say "  restored $path" ;;
      absent)
        rm -f "$target" && say "  removed $path (did not exist before)" ;;
    esac
    [[ "$path" == /etc/modprobe.d/* ]] && usb_touched=1
  done < "$b/MANIFEST.txt"
  # Pass 2: put runtime sysctl values back (after files are restored).
  if [[ -z "$ROOT" ]] && command -v sysctl >/dev/null 2>&1; then
    while read -r state path a _; do
      [[ "$state" == "sysctl" ]] || continue
      sysctl -q -w "$path=$a" && say "  reset runtime $path=$a"
    done < "$b/MANIFEST.txt"
  fi
  if [[ -z "$ROOT" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  fi
  [[ $usb_touched -eq 1 ]] && say "  note: modprobe rules apply to future module loads; reboot if usb-storage must be re-enabled now."
  say "Rollback complete. Rescan to confirm."
}

# ---------- main ----------
if [[ "$MODE" == "rollback" ]]; then do_rollback "$ROLLBACK_DIR"; exit 0; fi

say "C3 safe STIG fixes - mode: $MODE"
[[ "$MODE" == "dry-run" ]] && say "(dry run: nothing is changed. Re-run with --apply to make changes.)"

fix_login_defs
fix_ssh
fix_sysctl
fix_usb_storage

say ""
if [[ "$MODE" == "apply" ]]; then
  if [[ $BACKED_UP -eq 1 && -d "$BACKUP_DIR" ]]; then
    say "Backups: $BACKUP_DIR"
    say "Undo with: sudo $0 --rollback $BACKUP_DIR"
  fi
  say "Changes made: $CHANGES"
else
  say "Planned changes: $CHANGES"
fi
exit 0
