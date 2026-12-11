#!/bin/bash
# Daily Repocheck backup (P08): encrypted PostgreSQL dump, then an incremental
# hard-link snapshot of the MinIO evidence data, a manifest with hashes, and
# retention (daily + monthly). Read-only towards the running services.
#
# Order matters: the database is dumped first, so every evidence object a row
# refers to was written before the snapshot starts.
#
# Configuration: /boot/config/vulnweave-backup.env (override with
# REPOCHECK_BACKUP_ENV). Run as root via a scheduler; see deploy/backup/README.md.
set -Eeuo pipefail
umask 077

ENV_FILE="${REPOCHECK_BACKUP_ENV:-/boot/config/vulnweave-backup.env}"
# shellcheck source=/dev/null
[[ -r "$ENV_FILE" ]] && source "$ENV_FILE"

: "${BACKUP_ROOT:?BACKUP_ROOT is required (e.g. /mnt/user/backups/vulnweave)}"
: "${KEY_FILE:?KEY_FILE is required (32-byte key, mode 0600, kept off the backup share)}"
PG_CONTAINER="${PG_CONTAINER:-vulnweave-postgres}"
PG_USER="${PG_USER:-postgres}"
PG_DATABASE="${PG_DATABASE:-vulnweave}"
if [[ -z "${EVIDENCE_DIR:-}" ]]; then
  : "${APPDATA_ROOT:?Set EVIDENCE_DIR or the parent application data directory}"
  EVIDENCE_DIR="$APPDATA_ROOT/vulnweave/minio"
fi
KEEP_DAILY="${KEEP_DAILY:-14}"
KEEP_MONTHLY="${KEEP_MONTHLY:-12}"
DUMP_TIMEOUT="${DUMP_TIMEOUT:-1800}"
COPY_TIMEOUT="${COPY_TIMEOUT:-3600}"
DOCKER_TIMEOUT="${DOCKER_TIMEOUT:-30}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

log() { printf '%s vulnweave-backup %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
fail() { log "FAILED: $*"; exit 1; }

daily_name='[0-9]{8}T[0-9]{6}Z'
monthly_name='[0-9]{6}'
retained_names() {
  find "$1" -regextype posix-extended -mindepth 1 -maxdepth 1 -type d \
    -regex ".*/$2" -printf '%f\n' | LC_ALL=C sort
}

[[ "$KEEP_DAILY" =~ ^[1-9][0-9]*$ && "$KEEP_MONTHLY" =~ ^[0-9]+$ ]] || fail "retention must be whole numbers"
[[ -f "$KEY_FILE" && "$(stat -c %a "$KEY_FILE")" == "600" ]] || fail "KEY_FILE must exist with mode 0600"
case "$(readlink -f "$KEY_FILE")" in "$(readlink -f "$BACKUP_ROOT")"/*) fail "KEY_FILE must not live on the backup share";; esac
[[ -d "$EVIDENCE_DIR" ]] || fail "evidence directory not found"

mkdir -p "$BACKUP_ROOT/daily" "$BACKUP_ROOT/monthly" "$BACKUP_ROOT/receipts"
chmod 700 "$BACKUP_ROOT"

# One run at a time; a second scheduler tick exits instead of queueing.
exec 9>"$BACKUP_ROOT/.lock"
flock -n 9 || { log "another backup is running; skipping"; exit 0; }

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
work="$BACKUP_ROOT/daily/$stamp.partial"
mkdir "$work"
monthly_work=""
cleanup() {
  local partial
  for partial in "$work" "$monthly_work"; do
    if [[ -n "$partial" && -d "$partial" ]]; then
      rm -rf -- "$partial"
      log "aborted; partial backup removed"
    fi
  done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

log "dumping database $PG_DATABASE from $PG_CONTAINER"
timeout "$DOCKER_TIMEOUT" docker inspect --format '{{.State.Running}}' "$PG_CONTAINER" | grep -qx true || fail "database container is not running"
alembic="$(timeout "$DOCKER_TIMEOUT" docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DATABASE" -Atc 'SELECT version_num FROM alembic_version' | head -n1)"
[[ -n "$alembic" ]] || fail "could not read the schema version"
timeout "$DUMP_TIMEOUT" docker exec "$PG_CONTAINER" pg_dump -U "$PG_USER" -d "$PG_DATABASE" --format=custom --compress=6 \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass "file:$KEY_FILE" -out "$work/database.dump.enc"
[[ -s "$work/database.dump.enc" ]] || fail "empty database dump"

log "snapshotting evidence"
previous="$(retained_names "$BACKUP_ROOT/daily" "$daily_name" | tail -n1)"
link=()
if [[ -n "$previous" && -d "$BACKUP_ROOT/daily/$previous/evidence" ]]; then
  link=(--link-dest="$BACKUP_ROOT/daily/$previous/evidence")
fi
# Evidence objects are immutable, so unchanged files become hard links to the last snapshot.
copy_status=0
timeout "$COPY_TIMEOUT" bash -c '
  set -e
  destination="$1"
  source="$2"
  shift 2
  if rsync -a --delete --numeric-ids "$@" -- "$source" "$destination/"; then
    exit 0
  else
    status=$?
  fi
  [[ "$status" == 24 ]] || exit "$status"
  printf "%s vulnweave-backup evidence files vanished; retrying the snapshot copy once\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  rm -rf -- "$destination"
  rsync -a --delete --numeric-ids "$@" -- "$source" "$destination/"
' bash "$work/evidence" "$EVIDENCE_DIR/" "${link[@]}" || copy_status=$?
[[ "$copy_status" == 0 ]] || fail "evidence snapshot copy failed (exit $copy_status)"
snapshot_fingerprint="$(timeout "$COPY_TIMEOUT" bash "$SCRIPT_DIR/repocheck-snapshot-fingerprint.sh" --all-files "$work/evidence")" \
  || fail "evidence snapshot fingerprint could not be computed"
[[ "$snapshot_fingerprint" =~ ^[0-9a-f]{64}$ ]] || fail "snapshot fingerprint is invalid"

dump_sha="$(sha256sum "$work/database.dump.enc" | cut -d' ' -f1)"
files="$(find "$work/evidence" -type f | wc -l)"
bytes="$(du -sb "$work/evidence" | cut -f1)"
cat >"$work/manifest.json" <<JSON
{
  "schemaVersion": "vulnweave-backup-v3",
  "createdAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "database": {"name": "$PG_DATABASE", "alembicVersion": "$alembic", "file": "database.dump.enc", "sha256": "$dump_sha", "encryption": "openssl aes-256-cbc pbkdf2 200000"},
  "evidence": {"directory": "evidence", "files": $files, "bytes": $bytes, "snapshotFingerprint": "$snapshot_fingerprint"}
}
JSON
(cd -- "$work" && sha256sum -- database.dump.enc manifest.json >SHA256SUMS)
mv -T -- "$work" "$BACKUP_ROOT/daily/$stamp"
work=""
log "backup $stamp complete (schema $alembic, $files evidence files)"

# The first backup of a month is also kept as that month's backup (hard links, no extra space).
month="${stamp:0:6}"
monthly="$BACKUP_ROOT/monthly/$month"
if [[ "$KEEP_MONTHLY" -gt 0 ]]; then
  if [[ ! -e "$monthly" && ! -L "$monthly" ]]; then
    monthly_work="$(mktemp -d -- "$monthly.XXXXXXXX.partial")"
    cp -al -- "$BACKUP_ROOT/daily/$stamp/." "$monthly_work/"
    mv -T --no-clobber -- "$monthly_work" "$monthly"
    [[ ! -e "$monthly_work" ]] || fail "monthly backup destination already exists"
    monthly_work=""
    log "kept as monthly backup $month"
  else
    [[ -d "$monthly" && ! -L "$monthly" && -s "$monthly/database.dump.enc" &&
       -f "$monthly/manifest.json" && -f "$monthly/SHA256SUMS" && -d "$monthly/evidence" ]] \
      || fail "existing monthly backup is incomplete; inspect before retrying"
  fi
fi

prune() {
  local dir="$1" keep="$2" name_pattern="$3" old
  retained_names "$dir" "$name_pattern" | head -n "-$keep" | while IFS= read -r old; do
    rm -rf -- "$dir/$old"
    log "pruned $old"
  done
}
prune "$BACKUP_ROOT/daily" "$KEEP_DAILY" "$daily_name"
[[ "$KEEP_MONTHLY" -gt 0 ]] && prune "$BACKUP_ROOT/monthly" "$KEEP_MONTHLY" "$monthly_name"
# Stale partial runs older than a day (crashed host) are removed.
find "$BACKUP_ROOT/daily" -regextype posix-extended -mindepth 1 -maxdepth 1 -type d \
  -regex ".*/$daily_name\.partial" -mmin +1440 -exec rm -rf -- {} +
find "$BACKUP_ROOT/monthly" -regextype posix-extended -mindepth 1 -maxdepth 1 -type d \
  -regex ".*/$monthly_name\.[a-zA-Z0-9]{8}\.partial" -mmin +1440 -exec rm -rf -- {} +
exit 0
