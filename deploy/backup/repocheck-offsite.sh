#!/bin/bash
# Off-host copy of the Repocheck backups (P08). Uploads the newest daily
# snapshot and every monthly snapshot to an rclone remote, prunes old daily
# copies there, then downloads the uploaded daily snapshot again and checks
# its SHA256SUMS: every run is also an off-host restore check.
#
# Use an rclone crypt remote so file contents and names are encrypted before
# they leave the host. The database dump is additionally encrypted with the
# backup key; keep that key and the crypt passwords outside this host.
#
# Configuration via environment or REPOCHECK_OFFSITE_ENV (key=value file):
#   BACKUP_ROOT      local backup root with daily/ and monthly/ (required)
#   OFFSITE_REMOTE   rclone remote and path, e.g. repocheck-offsite: (required)
#   RCLONE_CONFIG    private rclone configuration file (required, mode 0600)
#   OFFSITE_KEEP_DAILY   daily copies kept remotely (default 7)
#   OFFSITE_STATUS   status file written after success
#                    (default $BACKUP_ROOT/receipts/offsite-status.json)
#   OFFSITE_TIMEOUT  seconds per rclone call (default 3600)
set -Eeuo pipefail
umask 077

log() { printf '%s repocheck-offsite %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
fail() { log "FAILED: $*"; exit 1; }

if [[ -n "${REPOCHECK_OFFSITE_ENV:-}" ]]; then
  [[ -f "$REPOCHECK_OFFSITE_ENV" && ! -L "$REPOCHECK_OFFSITE_ENV" ]] || fail "configuration file is missing"
  while IFS='=' read -r key value; do
    [[ -z "$key" || "$key" == \#* ]] && continue
    case "$key" in
      BACKUP_ROOT | OFFSITE_REMOTE | RCLONE_CONFIG | OFFSITE_KEEP_DAILY | OFFSITE_STATUS | OFFSITE_TIMEOUT)
        printf -v "$key" '%s' "$value" ;;
      *) fail "unknown configuration key: $key" ;;
    esac
  done < "$REPOCHECK_OFFSITE_ENV"
fi

: "${BACKUP_ROOT:?BACKUP_ROOT is required}"
: "${OFFSITE_REMOTE:?OFFSITE_REMOTE is required (an rclone crypt remote)}"
: "${RCLONE_CONFIG:?RCLONE_CONFIG is required}"
OFFSITE_KEEP_DAILY="${OFFSITE_KEEP_DAILY:-7}"
OFFSITE_STATUS="${OFFSITE_STATUS:-$BACKUP_ROOT/receipts/offsite-status.json}"
OFFSITE_TIMEOUT="${OFFSITE_TIMEOUT:-3600}"
export RCLONE_CONFIG

[[ "$OFFSITE_REMOTE" =~ ^[A-Za-z0-9_-]+:[A-Za-z0-9/_.-]*$ ]] || fail "OFFSITE_REMOTE must look like name:path"
[[ "$OFFSITE_KEEP_DAILY" =~ ^[1-9][0-9]?$ ]] || fail "OFFSITE_KEEP_DAILY must be 1-99"
[[ "$OFFSITE_TIMEOUT" =~ ^[1-9][0-9]{1,5}$ ]] || fail "OFFSITE_TIMEOUT must be whole seconds"
[[ -f "$RCLONE_CONFIG" && ! -L "$RCLONE_CONFIG" ]] || fail "RCLONE_CONFIG is missing"
[[ "$(stat -c %a "$RCLONE_CONFIG")" == 600 ]] || fail "RCLONE_CONFIG must have mode 0600"
command -v rclone > /dev/null || fail "rclone is not installed"
remote=${OFFSITE_REMOTE%/}
[[ "$remote" == *: ]] || remote="$remote/"

rc() { timeout "$OFFSITE_TIMEOUT" rclone --config "$RCLONE_CONFIG" --retries 3 --low-level-retries 10 "$@"; }

daily_name='^[0-9]{8}T[0-9]{6}Z$'
monthly_name='^[0-9]{6}$'
latest=$(find "$BACKUP_ROOT/daily" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' |
  grep -E "$daily_name" | LC_ALL=C sort | tail -n 1) || true
[[ -n "$latest" ]] || fail "no completed daily backup found"
snapshot="$BACKUP_ROOT/daily/$latest"
[[ -s "$snapshot/database.dump.enc" && -f "$snapshot/SHA256SUMS" && -f "$snapshot/manifest.json" ]] ||
  fail "daily backup $latest is incomplete"

exec 9> "$BACKUP_ROOT/.offsite.lock"
flock -n 9 || { log "another off-host copy is running; skipping"; exit 0; }

log "uploading daily backup $latest"
rc copy "$snapshot" "${remote}daily/$latest" || fail "upload of $latest failed"

if [[ -d "$BACKUP_ROOT/monthly" ]]; then
  while IFS= read -r month; do
    rc copy "$BACKUP_ROOT/monthly/$month" "${remote}monthly/$month" || fail "upload of monthly $month failed"
  done < <(find "$BACKUP_ROOT/monthly" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' |
    grep -E "$monthly_name" | LC_ALL=C sort)
fi

# Prune remote daily copies beyond the retention, oldest first.
remote_daily=$(rc lsf --dirs-only "${remote}daily/" 2> /dev/null | tr -d '/' | grep -E "$daily_name" | LC_ALL=C sort) || true
while IFS= read -r old; do
  [[ -n "$old" && "$old" != "$latest" ]] || continue
  rc purge "${remote}daily/$old" || fail "pruning remote $old failed"
  log "pruned remote $old"
done < <(printf '%s\n' "$remote_daily" | grep -v '^$' | head -n "-$OFFSITE_KEEP_DAILY")

# Restore check: fetch the uploaded snapshot back and verify its hashes.
check=$(mktemp -d "${TMPDIR:-/tmp}/repocheck-offsite-check.XXXXXXXX")
trap 'rm -rf -- "$check"' EXIT
rc copy "${remote}daily/$latest" "$check" --exclude 'evidence/**' || fail "download of $latest failed"
(cd -- "$check" && sha256sum --quiet -c SHA256SUMS) || fail "downloaded $latest does not match its SHA256SUMS"
cmp -s "$check/manifest.json" "$snapshot/manifest.json" || fail "downloaded manifest differs"
# cryptcheck compares local hashes with the encrypted copies without
# downloading the evidence again.
rc cryptcheck "$snapshot/evidence" "${remote}daily/$latest/evidence" --one-way > /dev/null 2>&1 ||
  fail "remote evidence of $latest differs from the local snapshot"

mkdir -p "$(dirname -- "$OFFSITE_STATUS")"
cat > "$OFFSITE_STATUS.next" << EOF
{"schemaVersion": "repocheck-offsite-status-v1", "completedAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)", "snapshot": "$latest", "verified": "download-sha256-and-cryptcheck"}
EOF
mv -f "$OFFSITE_STATUS.next" "$OFFSITE_STATUS"
log "off-host copy of $latest complete and verified"
