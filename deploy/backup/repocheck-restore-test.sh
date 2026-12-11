#!/bin/bash
# Restore test for a Repocheck backup (P08). Restores the encrypted dump into a
# throw-away PostgreSQL container without network access, checks the schema and
# row counts, and checks that every evidence object the restored database lists
# is present in the evidence snapshot. Writes a JSON receipt; never touches the
# running services or the backup itself.
#
# Usage: repocheck-restore-test.sh [backup-directory]   (default: newest daily)
set -Eeuo pipefail
umask 077

ENV_FILE="${REPOCHECK_BACKUP_ENV:-/boot/config/vulnweave-backup.env}"
# shellcheck source=/dev/null
[[ -r "$ENV_FILE" ]] && source "$ENV_FILE"

: "${BACKUP_ROOT:?BACKUP_ROOT is required}"
: "${KEY_FILE:?KEY_FILE is required}"
# The same major version as production; pinned by digest in deploy/release/base-images.json.
RESTORE_PG_IMAGE="${RESTORE_PG_IMAGE:-postgres:18-alpine@sha256:77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873}"
RESTORE_VERIFY_API_IMAGE="${RESTORE_VERIFY_API_IMAGE:-}"
# Empty: use the snapshot's repocheck-evidence bucket, or the legacy
# vulnweave-evidence bucket of a backup taken before the rename.
EVIDENCE_BUCKET="${EVIDENCE_BUCKET:-}"
RESTORE_TIMEOUT="${RESTORE_TIMEOUT:-1800}"
DOCKER_TIMEOUT="${DOCKER_TIMEOUT:-60}"
RESTORE_PG_MEMORY_LIMIT="${RESTORE_PG_MEMORY_LIMIT:-}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

postgres_limits=()
if [[ -n "$RESTORE_PG_MEMORY_LIMIT" ]]; then
  if [[ ! "$RESTORE_PG_MEMORY_LIMIT" =~ ^[1-9][0-9]{0,3}m$ ]]; then
    printf 'RESTORE_PG_MEMORY_LIMIT must be a positive number of MiB, for example 384m.\n' >&2
    exit 2
  fi
  postgres_limits=(--memory "$RESTORE_PG_MEMORY_LIMIT" --cpus 0.5 --pids-limit 96)
fi

log() { printf '%s vulnweave-restore-test %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

uptime_centiseconds() {
  local uptime remainder
  read -r uptime remainder </proc/uptime || return 1
  [[ "$uptime" =~ ^([0-9]{1,12})\.([0-9]{2})$ ]] || return 1
  printf '%s\n' "$(( 10#${BASH_REMATCH[1]} * 100 + 10#${BASH_REMATCH[2]} ))"
}

(( $# <= 1 )) || { log "expected at most one backup directory"; exit 2; }
if ! IFS= read -r -d '' BACKUP_ROOT < <(realpath -ez -- "$BACKUP_ROOT") || [[ ! -d "$BACKUP_ROOT" ]]; then
  log "backup root not found"; exit 2
fi
daily_dir="${BACKUP_ROOT%/}/daily"
monthly_dir="${BACKUP_ROOT%/}/monthly"
exec 8>"$BACKUP_ROOT/.restore-test.lock"
flock -n 8 || { log "another restore test is running"; exit 2; }
exec 9>>"$BACKUP_ROOT/.lock"
flock -sn 9 || { log "backup or retention rotation is running"; exit 2; }

backup="${1:-}"
[[ "$backup" != *[$'\r\n']* ]] || { log "backup path contains a control character"; exit 2; }
if [[ -z "$backup" ]]; then
  [[ -d "$daily_dir" && ! -L "$daily_dir" ]] || { log "daily backup directory unavailable"; exit 2; }
  latest="$(find "$daily_dir" -regextype posix-extended -mindepth 1 -maxdepth 1 \
    -regex '.*/[0-9]{8}T[0-9]{6}Z' -printf '%f\n' | LC_ALL=C sort | tail -n1)"
  [[ -n "$latest" ]] || { log "no complete backup found"; exit 2; }
  backup="$daily_dir/$latest"
fi
backup_name="$(basename -- "$backup")"
if ! IFS= read -r -d '' backup_parent < <(realpath -ez -- "$(dirname -- "$backup")"); then
  log "backup parent unavailable"; exit 2
fi
if [[ "$backup_parent" == "$daily_dir" && "$backup_name" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
  backup_date="${backup_name:0:4}-${backup_name:4:2}-${backup_name:6:2} ${backup_name:9:2}:${backup_name:11:2}:${backup_name:13:2}"
  backup_format='+%Y%m%dT%H%M%SZ'
elif [[ "$backup_parent" == "$monthly_dir" && "$backup_name" =~ ^[0-9]{6}$ ]]; then
  backup_date="${backup_name:0:4}-${backup_name:4:2}-01"
  backup_format='+%Y%m'
else
  log "select a retained daily or monthly backup under the configured root"; exit 2
fi
if ! normalized="$(date -u -d "$backup_date" "$backup_format" 2>/dev/null)" ||
   [[ "$normalized" != "$backup_name" || "$backup_name" > "$(date -u "$backup_format")" ]]; then
  log "backup directory has an invalid or future timestamp"; exit 2
fi
backup="$backup_parent/$backup_name"
[[ -d "$backup" && ! -L "$backup" && -f "$backup/manifest.json" ]] || { log "no complete backup found"; exit 2; }
if [[ -z "$EVIDENCE_BUCKET" ]]; then
  for candidate in repocheck-evidence vulnweave-evidence; do
    if [[ -d "$backup/evidence/$candidate" && ! -L "$backup/evidence/$candidate" ]]; then
      EVIDENCE_BUCKET="$candidate"
      break
    fi
  done
  EVIDENCE_BUCKET="${EVIDENCE_BUCKET:-repocheck-evidence}"
fi
[[ "$EVIDENCE_BUCKET" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] || { log "invalid evidence bucket name"; exit 2; }
restore_run="$(openssl rand -hex 12)"
[[ "$restore_run" =~ ^[0-9a-f]{24}$ ]] || { log "could not allocate restore test identity"; exit 2; }
name="vulnweave-restore-test-$restore_run"
verifier_name="$name-verifier"
scratch="$(mktemp -d)"
receipt="$BACKUP_ROOT/receipts/restore-$(date -u +%Y%m%dT%H%M%SZ).json"
restore_started="$(uptime_centiseconds)" || restore_started=""
receipt_tmp=""
mkdir -p "$BACKUP_ROOT/receipts"
remove_owned_container() {
  local recorded id
  recorded="$(timeout "$DOCKER_TIMEOUT" docker inspect --type container \
    --format '{{.Id}} {{index .Config.Labels "dev.vulnweave.restore-run"}}' "$1" 2>/dev/null)" || return 0
  id="${recorded%% *}"
  if [[ "$id" =~ ^[0-9a-f]{64}$ && "$recorded" == "$id $restore_run" ]]; then
    timeout "$DOCKER_TIMEOUT" docker rm -f "$id" >/dev/null 2>&1 || true
  fi
}
cleanup() {
  if [[ -n "$RESTORE_VERIFY_API_IMAGE" ]]; then
    remove_owned_container "$verifier_name"
  fi
  remove_owned_container "$name"
  if [[ -n "$receipt_tmp" ]]; then rm -f -- "$receipt_tmp"; fi
  rm -rf "$scratch"
}
trap cleanup EXIT

result="failed"
reason="unknown"
counts="{}"
missing=0
listed=0
snapshot_present=0
verified_retired=0
backup_manifest_sha=null
receipt_backup_schema=null
snapshot_fingerprint=null
write_receipt() {
  trap - ERR
  local restore_finished duration_ms=null
  if [[ -n "$restore_started" ]] && restore_finished="$(uptime_centiseconds)" &&
     (( restore_finished >= restore_started )); then
    duration_ms=$(( (restore_finished - restore_started) * 10 ))
  fi
  receipt_tmp="$(mktemp "$BACKUP_ROOT/receipts/.restore.XXXXXX")"
  cat >"$receipt_tmp" <<JSON
{
  "schemaVersion": "vulnweave-restore-test-v1",
  "testedAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "durationMilliseconds": $duration_ms,
  "backup": "$backup_name",
  "backupSchemaVersion": $receipt_backup_schema,
  "backupManifestSha256": $backup_manifest_sha,
  "snapshotFingerprint": $snapshot_fingerprint,
  "result": "$result",
  "reason": "$reason",
  "counts": $counts,
  "evidence": {"listed": $listed, "missing": $missing, "snapshotPresent": $snapshot_present, "verifiedRetired": $verified_retired}
}
JSON
  mv -f -- "$receipt_tmp" "$receipt"
  receipt_tmp=""
  log "result $result ($reason); receipt $(basename "$receipt")"
}
trap 'write_receipt' ERR

log "verifying checksums of $(basename "$backup")"
for member in database.dump.enc manifest.json SHA256SUMS; do
  [[ -f "$backup/$member" && ! -L "$backup/$member" ]] || { reason="checksum_mismatch"; write_receipt; exit 1; }
done
if ! checksums="$(cd -- "$backup" && sha256sum -- database.dump.enc manifest.json)" \
  || ! cmp -s -- "$backup/SHA256SUMS" <(printf '%s\n' "$checksums"); then
  reason="checksum_mismatch"; write_receipt; exit 1
fi
manifest_line="${checksums##*$'\n'}"
backup_manifest_sha="\"${manifest_line%% *}\""
backup_schema="$(sed -nE 's/^[[:space:]]*"schemaVersion":[[:space:]]*"([^"]+)".*/\1/p' "$backup/manifest.json")"
recorded_dump_sha="$(sed -nE 's/.*"sha256":[[:space:]]*"([0-9a-f]{64})".*/\1/p' "$backup/manifest.json")"
[[ "$recorded_dump_sha" == "${checksums%% *}" ]] || { reason="dump_manifest_mismatch"; write_receipt; exit 1; }
case "$backup_schema" in
  vulnweave-backup-v1) receipt_backup_schema='"vulnweave-backup-v1"' ;;
  vulnweave-backup-v2|vulnweave-backup-v3)
    receipt_backup_schema="\"$backup_schema\""
    fingerprint_options=()
    if [[ "$backup_schema" == vulnweave-backup-v3 ]]; then
      fingerprint_options=(--all-files)
    fi
    expected_fingerprint="$(sed -nE 's/.*"snapshotFingerprint":[[:space:]]*"([0-9a-f]{64})".*/\1/p' "$backup/manifest.json")"
    if [[ ! "$expected_fingerprint" =~ ^[0-9a-f]{64}$ ]] \
      || ! actual_fingerprint="$(timeout "$RESTORE_TIMEOUT" bash "$SCRIPT_DIR/repocheck-snapshot-fingerprint.sh" "${fingerprint_options[@]}" "$backup/evidence")" \
      || [[ "$actual_fingerprint" != "$expected_fingerprint" ]]; then
      reason="snapshot_fingerprint_mismatch"; write_receipt; exit 1
    fi
    snapshot_fingerprint="\"$actual_fingerprint\""
    ;;
  *) reason="backup_schema_unsupported"; write_receipt; exit 1;;
esac

openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass "file:$KEY_FILE" -in "$backup/database.dump.enc" -out "$scratch/database.dump" \
  || { reason="decrypt_failed"; write_receipt; exit 1; }

log "starting isolated database"
timeout "$DOCKER_TIMEOUT" docker run -d --name "$name" --label "dev.vulnweave.restore-run=$restore_run" --network none "${postgres_limits[@]}" --tmpfs /var/lib/postgresql:rw,size=4g \
  -e POSTGRES_PASSWORD=restore-test -e POSTGRES_DB=restored "$RESTORE_PG_IMAGE" >/dev/null
postgres_ready=false
for _ in $(seq 1 60); do
  # The entrypoint's temporary server only listens on a Unix socket. Wait for
  # the final server and verify that the target database actually accepts SQL.
  if timeout 10 docker exec "$name" sh -ec \
    'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -w -h 127.0.0.1 -U postgres -d restored -v ON_ERROR_STOP=1 -c "SELECT 1"' \
    >/dev/null 2>&1; then
    postgres_ready=true
    break
  fi
  sleep 2
done
[[ "$postgres_ready" == true ]] || { reason="postgres_not_ready"; write_receipt; exit 1; }
# Stream the private dump so the restore image can run PostgreSQL as a non-root user.
timeout "$RESTORE_TIMEOUT" docker exec -i "$name" pg_restore -U postgres -d restored --no-owner --exit-on-error < "$scratch/database.dump" \
  || { reason="restore_failed"; write_receipt; exit 1; }

sql() { timeout "$DOCKER_TIMEOUT" docker exec "$name" psql -U postgres -d restored -Atc "$1"; }
expected="$(sed -n 's/.*"alembicVersion": "\([^"]*\)".*/\1/p' "$backup/manifest.json")"
actual="$(sql 'SELECT version_num FROM alembic_version')"
[[ "$actual" == "$expected" ]] || { reason="schema_version_mismatch"; write_receipt; exit 1; }
organisations="$(sql 'SELECT count(*) FROM organisations')"
findings="$(sql 'SELECT count(*) FROM findings')"
evidence_rows="$(sql 'SELECT count(*) FROM evidence_objects')"
counts="{\"organisations\": $organisations, \"findings\": $findings, \"evidenceObjects\": $evidence_rows}"
[[ "$organisations" -gt 0 ]] || { reason="empty_database"; write_receipt; exit 1; }

log "checking evidence objects against the snapshot"
if [[ -n "$RESTORE_VERIFY_API_IMAGE" ]]; then
  image_pattern='^([a-z0-9][a-zA-Z0-9._:/-]*@)?sha256:[0-9a-f]{64}$'
  [[ "$RESTORE_VERIFY_API_IMAGE" =~ $image_pattern ]] || { reason="snapshot_verifier_image_invalid"; write_receipt; exit 1; }
  snapshot_root="$(realpath -- "$backup/evidence")"
  if ! snapshot_counts="$(timeout "$RESTORE_TIMEOUT" docker run --rm --pull never \
    --name "$verifier_name" --label "dev.vulnweave.restore-run=$restore_run" --network "container:$name" --read-only --user 10001:10001 \
    --cap-drop ALL --security-opt no-new-privileges --memory 256m --pids-limit 64 \
    --mount "type=bind,source=$snapshot_root,target=/snapshot,readonly" \
    --entrypoint python "$RESTORE_VERIFY_API_IMAGE" -m repocheck_api.evidence.snapshot_recovery \
    --snapshot-root /snapshot --bucket "$EVIDENCE_BUCKET")"; then
    reason="snapshot_verification_failed"; write_receipt; exit 1
  fi
  count_pattern='^(0|[1-9][0-9]{0,9}) (0|[1-9][0-9]{0,9}) (0|[1-9][0-9]{0,9})$'
  [[ "$snapshot_counts" =~ $count_pattern ]] || { reason="snapshot_verifier_output_invalid"; write_receipt; exit 1; }
  listed="${BASH_REMATCH[1]}"
  snapshot_present="${BASH_REMATCH[2]}"
  verified_retired="${BASH_REMATCH[3]}"
  if (( snapshot_present + verified_retired != listed )); then
    reason="snapshot_verifier_count_mismatch"; write_receipt; exit 1
  fi
else
  sql 'SELECT object_key FROM evidence_objects' >"$scratch/keys"
  while IFS= read -r key; do
    [[ -z "$key" ]] && continue
    listed=$((listed + 1))
    # MinIO single-drive layout: <bucket>/<object key>/xl.meta for every stored object.
    [[ -f "$backup/evidence/$EVIDENCE_BUCKET/$key/xl.meta" ]] || missing=$((missing + 1))
  done <"$scratch/keys"
  snapshot_present=$((listed - missing))
fi

[[ "$listed" == "$evidence_rows" ]] || { reason="snapshot_evidence_count_mismatch"; write_receipt; exit 1; }
if [[ "$missing" -gt 0 ]]; then
  reason="evidence_missing"
  write_receipt
  exit 1
fi
result="passed"
reason="restored_and_complete"
write_receipt
exit 0
