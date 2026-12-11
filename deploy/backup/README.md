# Repocheck backups (P08)

Daily backup of the canonical database and the evidence store, with a restore
test that proves a backup can be used. Chosen by the product owner on
2026-10-29:
- destination is a protected share on the Unraid array;
- 14 daily and 12 monthly copies;
- the database dump is encrypted.

| Script | What it does |
|---|---|
| `repocheck-backup.sh` | Encrypts a PostgreSQL dump, hard-links unchanged MinIO files, and writes the v3 manifest, full snapshot fingerprint and checksums before rotation. |
| `repocheck-restore-test.sh` | Verifies checksums, decrypts, restores into a throw-away `postgres:18-alpine` (pinned digest, `--network none`, tmpfs), checks the schema version against the manifest and the row counts, and checks that every `evidence_objects` row has its object in the snapshot. Writes `receipts/restore-*.json`; exit 0 only when complete. |
| `repocheck-offsite.sh` | Copies the newest daily and every monthly backup to an rclone crypt remote, keeps 7 daily copies there, then downloads the uploaded daily copy and checks its `SHA256SUMS` and evidence (`rclone cryptcheck`). Writes `receipts/offsite-status.json` only after that check passes. |
| `repocheck-backup-status.py` | Reports freshness and metadata consistency of the newest completed daily backup and the newest restore receipt. Requires Python 3.11 or later. |

The backup and restore shell scripts:
- read `/boot/config/vulnweave-backup.env` (see `repocheck-backup.env.example`);
- run under `flock -n`;
- bound every `docker` call with `timeout`;
- never write to the running services;
- remove a partial backup on failure.

The database is dumped **before** the evidence snapshot, so every object a row
refers to already existed when the snapshot started.

If rsync reports that source files vanished during the copy (exit 24), the
runner discards the staged evidence copy and starts it once more from an empty
directory. Both attempts share the existing copy timeout. Only a complete
copy is fingerprinted and published. A second failure or any other copy error
ends the job and leaves previous backups available.

Automatic restore selection uses the newest daily UTC timestamp name,
`YYYYMMDDTHHMMSSZ`. Failure to read that recovery point requires operator
attention. The rehearsal does not fall back to an older copy automatically.
Retention and hard-link reuse use only the backup runner's recognized names.
Daily and monthly retention recognize UTC timestamps and `YYYYMM` respectively.
To rehearse a particular retained point, pass its directory under `daily/` or
`monthly/` beneath `BACKUP_ROOT`. The runner verifies the directory and its UTC
timestamp before creating a receipt. A staged recovery copy needs its own
configured root with the same directory layout.
Stale partial cleanup recognizes the dated staging names used by the daily
and monthly runners.

The first successful monthly copy is assembled with hard links in a temporary
directory next to the final copy, then published in one rename. An interrupted
monthly copy leaves the completed daily backup available. If an older runner
left a month directory without the expected members, the job fails and leaves
that directory for the operator to inspect. File and evidence integrity still
require the restore checks.

## Standalone installation

For a small recovery point on a shared test host, set
`RESTORE_PG_MEMORY_LIMIT=384m` in the operator configuration to cap the isolated
database to 384 MiB, half a CPU and 96 processes. Size the limit to the backup
and leave the normal restore timeout in place. The command records a failure
if the database cannot restore within those resources.

Follow the [standalone deployment runbook](../standalone/README.md#update-restore-and-move-an-installation).
Use `REPOCHECK_BACKUP_ENV` to select the operator's private settings file.
Set `EVIDENCE_DIR` to the standalone MinIO bind directory and `PG_CONTAINER`
to the PostgreSQL container ID from that Compose project. The scripts use the
selected local Docker engine and the configured backup path.

Schedule the backup daily under the deployment operator's account. Resolve the
PostgreSQL container from the project's Compose configuration when preparing the
job and after each release. Keep the environment file and the encryption key
private and outside the backup directory. Run the status probe against the same
root with `--require-recovery-point-target` to alert when the newest backup is
older than the 24-hour recovery point objective. Schedule a separate restore
rehearsal outside the backup window and retain its receipt with the archive.

For a weekly Sunday rehearsal, run this read-only check every five minutes.
Set the paths to existing directories on the operator host. The example
reserves 10 GiB on each filesystem. Size the reserve for a new dump, changed
objects, restore staging and normal growth before enabling alerts.

```sh
python3 "$TOOLS/repocheck-backup-status.py" \
  --backup-root "$BACKUP_ROOT" --require-recovery-point-target \
  --max-restore-age-hours 170 --min-free-bytes 10737418240 \
  --check-filesystem "$EVIDENCE_DIR" --check-filesystem "$POSTGRES_DIR"
```

The 170-hour limit allows seven days plus two hours for a daylight-saving
change and job completion. Set it between 1 and 840 hours. Exactly the limit
passes. A newer failed receipt overrides any earlier pass. The probe reports
`restore.maxAgeSeconds` when configured. Any successful rehearsal, including
a release preflight, refreshes the age. Monitor the scheduler separately to
detect a missed Sunday job or a stopped probe.

With `--min-free-bytes`, the first entry in `capacity.filesystems` describes
the backup root. Up to eight additional directories follow in argument
order. Use absolute paths to directories, with no symlink as the final
component. The JSON omits paths. A directory below the minimum reports
`low`, equality passes, and an unreadable measurement reports `unavailable`.
Either failure returns attention (exit 1). An unavailable backup root still
exits 2. Alert on any nonzero exit and on missing check-ins.

The probe reads filesystem statistics without creating files. Repeated
paths on the same filesystem share the available bytes. Check expected
mount identities separately, since an unmounted directory can report its
parent filesystem. This check cannot prove writability, inode availability
or successful off-host recovery. Without either new limit the original
JSON and 35-day restore window remain unchanged.

## Installing on an Unraid host

Installing touches the host: scheduler, key file and share permissions. Have
the host owner approve and perform these steps.

1. Create the share directory `/mnt/user/backups/vulnweave`, owned by
   `root:root` with mode `0700`.
2. Create the key and store a second copy offline:
   `openssl rand -out /boot/config/vulnweave-backup.key 32 && chmod 600 /boot/config/vulnweave-backup.key`.
   Without this key no dump can be restored.
3. Install both shell runners and `repocheck-snapshot-fingerprint.sh` in the
   same directory. Copy the env example to `/boot/config/vulnweave-backup.env`
   (mode `0600`) and confirm `APPDATA_ROOT` matches the stack's appdata root.
4. Schedule `repocheck-backup.sh` daily at 03:30 with the User Scripts plugin,
   or with cron: `30 3 * * * flock -n /tmp/vulnweave-backup.cron /path/repocheck-backup.sh >> /var/log/vulnweave-backup.log 2>&1`.
5. Run `repocheck-restore-test.sh` once right after the first backup, then
   monthly (at least quarterly per [SLO and recovery](../../docs/slo-retention-recovery.md)).
6. Alert on failed backup and restore jobs. Use the application probe for the
   share and receipt freshness checks below.

### Monitoring backup and restore freshness

Run the probe with Python 3.11 or later and a read-only view of the protected
share. Pass the absolute backup root explicitly. The probe needs no database,
object storage or encryption credentials.

```sh
python3 /path/repocheck-backup-status.py --backup-root /mnt/user/backups/vulnweave
```

The probe writes one JSON record. With the default limits, exit `0` means the newest daily backup is
at most 26 hours old and the newest restore receipt records a passing check
within 35 days. Exit `1` signals an unmet check, including a missing, stale or
invalid record or a recorded restore failure. Exit `2` means the root is
unavailable or the invocation is invalid. A newer failed or malformed receipt
takes precedence over earlier passes. In-progress `.partial` directories do
not count as daily backups. A previous restore receipt may outlive the daily
directory it checked under the normal retention policy.
For a recognized daily backup and restore receipt, each section includes its
`backup` name. Compare them to see which recovery point the rehearsal checked.

For valid backup metadata, `withinRecoveryPointTarget` compares the age of
the start of the newest completed daily backup with the 24-hour baseline.
The overall health check still allows the documented 26-hour alert window.
Add `--require-recovery-point-target` when the caller uses the main exit code
to enforce the 24-hour baseline. With this flag, a valid backup between 24 and
26 hours old still has a `fresh` backup status, but the overall result is
`attention` and exits with code 1. Exactly 24 hours meets the target.

New restore receipts include `durationMilliseconds`, measured from Linux
uptime between starting the isolated rehearsal and writing its result. The
probe carries that duration through on valid success and failure receipts.
Older receipts and unavailable measurements return null. This measurement
covers the rehearsal steps and excludes production restart, post-restore
reconciliation and traffic recovery.

The probe verifies the manifest checksum and consistency of the recorded dump
checksum without rereading the encrypted dump or the evidence objects. Keep
the isolated restore test and post-restore object verification on their own
schedules.

The v3 manifest binds the encrypted database dump to a fingerprint of the
MinIO snapshot. It covers relative paths, types, file sizes and every regular
file's bytes, including separate object data parts. The restore runner
recomputes it before starting the database. Existing v2 snapshots retain their
original inventory and `xl.meta`-only fingerprint. Older v1 backups remain
readable.

The receipt records the backup schema, manifest digest and, for v2 and v3, the
recomputed fingerprint. The monitor compares those fields while the backup is
retained. For older receipts it uses the retained backup's schema when available.
Install the updated restore runner, fingerprint helper and monitor before the
first v3 backup. Full-file hashing reads the snapshot inside the existing copy
and restore timeouts. Measure it on the target storage. Separately verify the
restored objects against database digests using the S3 reconciliation procedure.

Restore rehearsals take a separate lock so only one writes receipts at a time
and share the backup lock to keep retention rotation from changing the selected
snapshot during inspection. Schedule rehearsals outside the backup window. The
runner streams the decrypted dump into `pg_restore` so non-root PostgreSQL
images can read it. It publishes each finished receipt atomically. Capture the
restore job exit status as well, including failures before a receipt can be
published.

### Rehearsing backups with retired raw reports

For schema `20261116_0049` or later, the operator can preload the approved Repocheck
API image containing `snapshot_recovery` and set `RESTORE_VERIFY_API_IMAGE` to
its registry digest reference. The runner starts the verifier without a pull,
with the evidence snapshot mounted read-only and access to the isolated restore
database through its network namespace. The verifier uses a read-only
transaction and the canonical retirement record and audit checks.

The receipt records `snapshotPresent` for stored objects with MinIO
`xl.meta` and `verifiedRetired` for audit-verified retirements whose exact
key directory is absent. Pending and corrupt retirement records, partial
object paths and a missing bucket fail verification. With the verifier unset
the same runner requires a file for every listed object, including on older
backups. The post-restore S3 reconciliation remains the byte-integrity check.

Schedule referenced-report retirement outside the backup window. Finish or
reconcile started retirements before taking the next recovery point. The dump
precedes the MinIO snapshot, so an overlapping deletion can leave the dump
referencing bytes that are absent from the copy and lack a completed retirement
record in the dump. Use the passing restore receipt to qualify the recovery point.

## Off-host copy

A backup on the same pool as the data does not survive the loss of that pool.
`repocheck-offsite.sh` copies the backups to an rclone remote after the
daily backup. Use a `crypt` remote over the storage remote (for example
OneDrive), so contents and file names are encrypted before they leave the
host. The script refuses a configuration file that is not mode `0600`.

```sh
BACKUP_ROOT=/srv/repocheck/recovery/live OFFSITE_REMOTE=repocheck-offsite: \
RCLONE_CONFIG=/etc/repocheck/rclone.conf deploy/backup/repocheck-offsite.sh
```

Every run is also a small restore check: it downloads the uploaded daily
copy, verifies the checksums and compares the evidence with
`rclone cryptcheck`. Alert on a nonzero exit and on a
`receipts/offsite-status.json` older than two days.

Keep three secrets outside the host, for example in a password manager: the
backup key that encrypts the database dump, and the two crypt passwords.
Without them the off-host copy cannot be read. To recover on a new host,
configure the same crypt remote with those passwords, copy a snapshot back
with `rclone copy repocheck-offsite:daily/<stamp> <dir>`, check
`sha256sum -c SHA256SUMS`, and follow the steps below.

## Recovery

Restore order follows [SLO and recovery](../../docs/slo-retention-recovery.md):
1. Stop API, worker, and any other ingestion or retention writers.
2. Decrypt and restore the dump into the database.
3. Copy the snapshot's `evidence/` back into the MinIO data directory.
4. Restore the secrets from their own protected backup.
5. Run `python -m repocheck_api.evidence.reconcile` per organisation
   ([Evidence recovery verification](../../docs/evidence-recovery-verification.md)).
6. Start Redis empty and restart the services after reconciliation succeeds.
   Verify health before reconnecting Collectors.

The restore test checks that each object is present. Full SHA-256 verification
of the objects is the reconciliation command's job after a real restore.

## Verified

The scripts were run against throw-away containers with a local Docker engine:
- backup;
- retention, keeping 2 daily copies in the test;
- the monthly copy;
- an encrypted dump;
- shared hard links;
- concurrent runs skipped;
- a restore test that passed;
- a missing object, detected as `evidence_missing`;
- a tampered dump, detected as `checksum_mismatch`.

An isolated packaged rehearsal also restored one present evidence object and
the metadata and audit trail of one referenced raw report whose bytes had been
retired. The digest-pinned snapshot verifier counted both, and the post-restore
reconciliation checked the present object's bytes and the retired key's absence
through MinIO.

Host installation and the first scheduled restore remain operator steps.
