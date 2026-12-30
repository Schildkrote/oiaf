#!/usr/bin/env bash
# oiaf-pam-install.sh — install the PAM helper on a Linux client host.
#
# Usage:
#   Production (as root, on the target host):
#     ./oiaf-pam-install.sh <path-to-oiaf-pam-helper-binary>
#   Staging (unprivileged; writes only below DIR, never touches the real /etc):
#     ./oiaf-pam-install.sh --staging-root DIR <path-to-oiaf-pam-helper-binary>
#
# Preflight (everything is checked BEFORE anything is written; a failed
# preflight leaves the filesystem untouched):
#   * production mode requires root; staging mode requires an existing DIR
#   * the helper must be a regular, executable, non-symlink file that is not
#     group/other-writable (and, in production, owned by root)
#   * <root>/etc/oiaf/pam-env must already exist as a regular non-symlink
#     file with mode 0600 (owned by root in production), and must contain a
#     real OIAF_ADAPTER_TOKEN and OIAF_SERVER — missing values and
#     placeholders (e.g. __FILL_ME__) are refused. This script never creates
#     the config and never prints the token.
#   * destinations (helper, exec wrapper, config dir, pam.d fragment, and
#     their parent directories this script writes into) must not be symlinks
#
# What it does once preflight passes:
#   1. Installs the helper to <root>/usr/local/bin/oiaf-pam-helper (0755).
#   2. Installs the template-only wrapper <root>/usr/local/bin/oiaf-pam-exec
#      (0755). The wrapper loads /etc/oiaf/pam-env, then execs the helper
#      with its arguments; it contains no credentials.
#   3. Writes the PAM fragment <root>/etc/pam.d/oiaf-pam.conf (0644). An
#      existing fragment is first copied to oiaf-pam.conf.bak.<timestamp>.
#   4. Prints the line to add to /etc/pam.d/sshd (or sudo/login).
#
# It does NOT edit /etc/pam.d/<service> files — you decide when OIAF is in
# the chain. The fragment is fail-closed: helper, system and auth errors fail
# the auth stack. ignore=ignore accepts only PAM_IGNORE, including pam_exec's
# documented setcred result; the helper never exits with PAM_IGNORE status 25.
#
# Scope: this script and its tests only check file placement and content.
# They do not certify sshd/PAM behaviour and do not resolve how an SSH
# password and a TOTP code share stdin; live Linux integration testing
# remains a separate required gate.
set -euo pipefail

umask 022
PROG="oiaf-pam-install"
ROOT=""        # "" in production; absolute staging dir otherwise
STAGING=0
BIN=""

die() { echo "$PROG: $*" >&2; exit 1; }

usage() {
  echo "usage: $0 [--staging-root DIR] <path-to-oiaf-pam-helper-binary>" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --staging-root)
      [ $# -ge 2 ] || usage
      ROOT="$2"; STAGING=1; shift 2 ;;
    --staging-root=*)
      ROOT="${1#--staging-root=}"; STAGING=1; shift ;;
    -h|--help) usage ;;
    --) shift; break ;;
    -*) echo "$PROG: unknown option: $1" >&2; usage ;;
    *) break ;;
  esac
done
[ $# -eq 1 ] || usage
BIN="$1"

# ---- mode / root validation -------------------------------------------------
if [ "$STAGING" -eq 1 ]; then
  [ -n "$ROOT" ] || die "--staging-root requires a directory"
  case "$ROOT" in /*) ;; *) die "--staging-root must be an absolute path" ;; esac
  while [ "${#ROOT}" -gt 1 ] && [ "${ROOT%/}" != "$ROOT" ]; do ROOT="${ROOT%/}"; done
  [ "$ROOT" != "/" ] || die "--staging-root must not be /"
  [ -d "$ROOT" ] || die "staging root does not exist or is not a directory: $ROOT"
else
  [ "$(id -u)" -eq 0 ] || die "run as root (or use --staging-root DIR for an unprivileged staged install)"
fi

BIN_DEST_DIR="$ROOT/usr/local/bin"
BIN_DEST="$BIN_DEST_DIR/oiaf-pam-helper"
EXEC_DEST="$BIN_DEST_DIR/oiaf-pam-exec"
CFG_DIR="$ROOT/etc/oiaf"
CFG="$CFG_DIR/pam-env"
PAM_DIR="$ROOT/etc/pam.d"
FRAG="$PAM_DIR/oiaf-pam.conf"

# ---- helpers ----------------------------------------------------------------
file_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }
file_uid()  { stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"; }

# Fail if $1 exists and is a symlink (also catches dangling links).
refuse_symlink() {
  if [ -L "$1" ]; then die "refusing symlink: ${1#"$ROOT"}"; fi
}

# Last uncommented KEY=value from the env file; quotes/CR/space trimmed.
cfg_value() {
  awk -v key="$1" '
    { line=$0; sub(/^[ \t]+/, "", line); sub(/^export[ \t]+/, "", line) }
    substr(line,1,1) == "#" { next }
    index(line, key "=") == 1 { val=substr(line, length(key)+2) }
    END {
      gsub(/\r/, "", val); sub(/^[ \t]+/, "", val); sub(/[ \t]+$/, "", val)
      if ((val ~ /^".*"$/) || (val ~ /^'"'"'.*'"'"'$/)) val=substr(val, 2, length(val)-2)
      print val
    }' "$CFG"
}

is_placeholder() {
  local v
  v="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$v" in
    ""|__*__|"<"*">"|'${'*|*fill_me*|*fill-me*|*fillme*|*changeme*|*change_me*|*change-me*) return 0 ;;
    *replace*|*placeholder*|*todo*|*your_*|*your-*|*example*|*xxxx*|*"..."*) return 0 ;;
  esac
  return 1
}

# ---- preflight (no writes below this line until "install phase") ------------
# Helper binary.
[ -n "$BIN" ] || usage
refuse_symlink "$BIN"
[ -e "$BIN" ] || die "helper not found: $BIN"
[ -f "$BIN" ] || die "helper is not a regular file: $BIN"
[ -x "$BIN" ] || die "helper is not executable: $BIN"
bin_mode="$(file_mode "$BIN")"
if [ $(( 8#$bin_mode & 8#022 )) -ne 0 ]; then
  die "helper is group/other-writable (mode $bin_mode): $BIN"
fi
if [ "$STAGING" -eq 0 ] && [ "$(file_uid "$BIN")" != "0" ]; then
  die "helper must be owned by root: $BIN"
fi

# Config: must be pre-provisioned; never created here.
refuse_symlink "$CFG_DIR"
refuse_symlink "$CFG"
if [ ! -e "$CFG" ]; then
  die "config ${CFG#"$ROOT"} does not exist; create it (mode 0600) with real OIAF_SERVER and OIAF_ADAPTER_TOKEN values, then re-run. Nothing was installed."
fi
[ -f "$CFG" ] || die "config is not a regular file: ${CFG#"$ROOT"}"
cfg_mode="$(file_mode "$CFG")"
[ "$cfg_mode" = "600" ] || die "config ${CFG#"$ROOT"} must have mode 0600 (found $cfg_mode)"
if [ "$STAGING" -eq 0 ] && [ "$(file_uid "$CFG")" != "0" ]; then
  die "config ${CFG#"$ROOT"} must be owned by root"
fi

token="$(cfg_value OIAF_ADAPTER_TOKEN)"
server="$(cfg_value OIAF_SERVER)"
if is_placeholder "$token"; then
  die "OIAF_ADAPTER_TOKEN is missing or a placeholder in ${CFG#"$ROOT"}; refusing to install. Nothing was installed."
fi
if is_placeholder "$server"; then
  die "OIAF_SERVER is missing or a placeholder in ${CFG#"$ROOT"}; refusing to install. Nothing was installed."
fi
case "$server" in
  http://?*|https://?*) ;;
  *) die "OIAF_SERVER in ${CFG#"$ROOT"} must start with http:// or https://. Nothing was installed." ;;
esac
fail_open="$(cfg_value OIAF_PAM_FAIL_OPEN | tr '[:upper:]' '[:lower:]')"
case "$fail_open" in
  1|t|true|yes|on) die "OIAF_PAM_FAIL_OPEN is enabled in ${CFG#"$ROOT"}; this installer only installs a fail-closed hook. Nothing was installed." ;;
esac

# Destinations.
refuse_symlink "$BIN_DEST_DIR"
refuse_symlink "$PAM_DIR"
refuse_symlink "$BIN_DEST"
refuse_symlink "$EXEC_DEST"
refuse_symlink "$FRAG"
if [ -e "$BIN_DEST" ] && [ ! -f "$BIN_DEST" ]; then die "destination is not a regular file: ${BIN_DEST#"$ROOT"}"; fi
if [ -e "$EXEC_DEST" ] && [ ! -f "$EXEC_DEST" ]; then die "destination is not a regular file: ${EXEC_DEST#"$ROOT"}"; fi
if [ -e "$FRAG" ] && [ ! -f "$FRAG" ]; then die "destination is not a regular file: ${FRAG#"$ROOT"}"; fi
for d in "$BIN_DEST_DIR" "$PAM_DIR"; do
  if [ -e "$d" ] && [ ! -d "$d" ]; then die "destination directory is not a directory: ${d#"$ROOT"}"; fi
done

# ---- install phase ------------------------------------------------------------
TMP_FILES=()
cleanup() { [ "${#TMP_FILES[@]}" -eq 0 ] || rm -f "${TMP_FILES[@]}"; }
trap cleanup EXIT

mkdir -p "$BIN_DEST_DIR" "$PAM_DIR"

# Helper. In production `make install-pam` may already have placed the binary
# at its final path; installing a file over itself is a no-op.
if [ -e "$BIN_DEST" ] && [ "$BIN" -ef "$BIN_DEST" ]; then
  echo "helper already in place: ${BIN_DEST#"$ROOT"}"
else
  tmp="$(mktemp "$BIN_DEST_DIR/.oiaf-pam-helper.XXXXXX")"
  TMP_FILES+=("$tmp")
  cat "$BIN" > "$tmp"
  chmod 0755 "$tmp"
  [ "$STAGING" -eq 1 ] || chown root:root "$tmp"
  mv -f "$tmp" "$BIN_DEST"
fi

# Exec wrapper. It only loads the root-only environment file and execs the
# helper; no token or other credential is embedded in the wrapper itself.
tmp="$(mktemp "$BIN_DEST_DIR/.oiaf-pam-exec.XXXXXX")"
TMP_FILES+=("$tmp")
cat > "$tmp" <<'PAMEXEC'
#!/bin/sh
set -eu
set -a
. /etc/oiaf/pam-env
set +a
exec /usr/local/bin/oiaf-pam-helper "$@"
PAMEXEC
chmod 0755 "$tmp"
[ "$STAGING" -eq 1 ] || chown root:root "$tmp"
mv -f "$tmp" "$EXEC_DEST"

# Preserve any existing fragment before replacing it.
if [ -e "$FRAG" ]; then
  stamp="$(date +%Y%m%d%H%M%S)"
  backup="$FRAG.bak.$stamp.$$"
  n=0
  while [ -e "$backup" ] || [ -L "$backup" ]; do n=$((n + 1)); backup="$FRAG.bak.$stamp.$$.$n"; done
  cp -p "$FRAG" "$backup"
  echo "backed up existing fragment to ${backup#"$ROOT"}"
fi

tmp="$(mktemp "$PAM_DIR/.oiaf-pam.conf.XXXXXX")"
TMP_FILES+=("$tmp")
cat > "$tmp" <<'PAMCONF'
# OIAF PAM hook (loaded via @include from /etc/pam.d/<service>).
# /usr/local/bin/oiaf-pam-exec loads /etc/oiaf/pam-env (0600) and execs the
# helper; no credentials live in the wrapper or in this fragment.
# Fail-closed: helper, system and auth errors fail the auth stack. The
# ignore=ignore control permits only PAM_IGNORE, including pam_exec's
# documented setcred result; the helper never exits with PAM_IGNORE status 25.
# All other non-success results still fail closed.
auth [success=ok ignore=ignore default=die] pam_exec.so expose_authtok /usr/local/bin/oiaf-pam-exec
PAMCONF
chmod 0644 "$tmp"
[ "$STAGING" -eq 1 ] || chown root:root "$tmp"
mv -f "$tmp" "$FRAG"

if [ "$STAGING" -eq 1 ]; then
  echo "Staged install complete under $ROOT (no real /etc or /usr/local was touched)."
else
  echo "Installed helper, exec wrapper, and PAM fragment."
fi

cat <<'EOF'

Next steps, by you (lockout risk — keep a root shell open):

  1. Add this line to /etc/pam.d/sshd (or sudo / login), ABOVE the existing
     auth stack:

       @include oiaf-pam.conf

  2. Test with a throwaway user; the helper logs to stderr and
     `journalctl -u oiafd` shows the server side.
  3. Rollback: remove the @include line (the previous fragment, if any, is
     kept as /etc/pam.d/oiaf-pam.conf.bak.*).

Not covered here: this installer and the helper unit tests do not certify
sshd/PAM behaviour, and they do not resolve how an SSH password and a TOTP
code share stdin. Live Linux integration testing is a separate required gate.
EOF
