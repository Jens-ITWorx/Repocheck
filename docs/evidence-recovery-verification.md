# Evidence recovery verification

The offline reconciliation command verifies that a restored organisation's
database-listed evidence still exists and matches its recorded SHA-256 and byte
count. It reads PostgreSQL and object storage without repairing or deleting data.
It does not run API startup, bootstrap identities, apply migrations, or write audit
events. Keep its output with the operator's recovery evidence.

## Recovery boundary

Run against an isolated, restored database and evidence bucket while ingestion,
workers, and retention writers are stopped. The selected database and bucket must
belong to the same recovery point. Do not point a restore operation at the live
production database or bucket. This command only verifies existing data; it does
not perform a restore.

Use a database account with SELECT-only access to `organisations` and
`evidence_objects`, and an S3 credential with read access to the restored objects.
Supply connection settings through the existing protected environment injection:

- `REPOCHECK_DATABASE_URL` (PostgreSQL with the `psycopg` driver);
- `REPOCHECK_ENV=production`;
- `REPOCHECK_S3_ENDPOINT`, `REPOCHECK_S3_BUCKET`, `REPOCHECK_S3_REGION`;
- `REPOCHECK_S3_ACCESS_KEY` and `REPOCHECK_S3_SECRET_KEY`.

Do not put credentials in command arguments or attach the environment to recovery
reports. The command starts a PostgreSQL read-only transaction before querying.
It rejects non-production mode before creating database or storage clients, so
the local ambient S3 credential chain cannot substitute for explicit production
credentials. Database connections default to a five-second connection timeout
when no value is configured, including an empty URL parameter. A nonempty timeout
must be a single decimal integer from 1 through 30 seconds; zero, negative,
repeated and invalid values fail before client creation. The connection timeout
applies separately to each host/address,
not to the complete verification. Each query has a 30-second statement timeout
and a five-second lock timeout.

```text
python -m repocheck_api.evidence.reconcile --organisation-id <canonical-organisation-uuid>
```

The organisation must exist. Run the command separately for every organisation
expected in the backup inventory, including any deliberately isolated demo tenant.
The optional `--page-size` controls database fetch size (default 100, maximum
1000); it does not limit how many evidence objects are checked. Object reads use
the existing bounded reader and the evidence format's maximum size, independently
of any subsequently lowered upload limit.

## Results

JSON lines contain individual issues and a final count/status summary. An issue
contains an evidence ID and a fixed error code; it does not expose object keys,
source identities, payloads, connection strings, or storage exception messages.
Malformed evidence IDs use the fixed placeholder `invalid-id`.

### Recovery points with confirmed raw-report retirement

For a restored schema at migration `20261116_0049` or later, add
`--verify-retirements` when the recovery point contains referenced raw-report
retirement records. In addition to the normal database read grants, the
reconciliation account needs SELECT on `evidence_blob_retirements` and
`audit_events`. The storage credential must have read-only access that can
distinguish an absent key from denied access in the restored bucket.

This mode verifies the retained subject, policy record and audit events through
the existing retirement verifier. A completed retirement counts only when a
ranged read of the exact restored key receives S3's object-level `NoSuchKey`
response. Access errors, a missing bucket, and an ambiguous 404 fail. An object
still present for a completed retirement also fails. A prepared or started
retirement remains an unresolved reconciliation issue. Cancelled records
still require full object-byte verification.

The JSON summary adds `retired` for verified retirement and current-key
absence. `verified` continues to count only objects whose bytes and digest
were checked, and `checked = verified + retired + failed`. A report where all
entries were legitimately retired may succeed with `verified: 0`. This
confirms absence in the restored bucket's current view.

| Exit code | Meaning |
|---|---|
| `0` | The organisation exists, contains evidence, and every listed entry passed the selected verification mode. |
| `1` | One or more listed objects or metadata rows failed verification. |
| `2` | Verification could not establish success: empty or unknown organisation, invalid configuration/arguments, or a database/startup failure. |

An empty organisation is explicitly reported as `empty` and does not count as a
successful restore. Preserve both the exit status and output; a process that stops
before emitting its final summary has not established successful verification.

| Code | Meaning | Operator response |
|---|---|---|
| `EVIDENCE_METADATA_INTEGRITY` | Restored metadata is invalid, including a key outside the recorded organisation's namespace. | Investigate the database restore; the object was not read. |
| `EVIDENCE_OBJECT_INTEGRITY` | Actual bytes disagree with the database digest or length. | Recheck the backup and object restore. Preserve the failure evidence. |
| `EVIDENCE_OBJECT_UNAVAILABLE` | The object cannot be read. | Check existence, credentials, and storage health. Missing objects and transport failures share this safe code. |
| `EVIDENCE_RETIREMENT_PROOF_INVALID` | The exact retirement record or audit history failed verification. | Check the restored database and audit trail. |
| `EVIDENCE_RETIREMENT_INCOMPLETE` | The restored record contains a prepared or started retirement. | Review the recovery-point boundary before continuing. |
| `EVIDENCE_RETIRED_OBJECT_PRESENT` | The exact key was restored despite a completed retirement. | Check that the database and object snapshot belong to the same recovery point. |

No failure changes a Finding, risk evaluation, evidence row, or object. The command
does not convert missing evidence into successful release proof. Retention dates
do not exempt database-listed objects from verification; they do not constitute
proof that an object was intentionally deleted.

## Scope of proof

A successful run proves the selected database rows match the readable objects
or the verified retirement and absence result selected above. Backup
completeness, orphan detection, the full audit history, recovery-point and
recovery-time objectives, application login and worker recovery each require
separate evidence.

Before accepting disaster recovery, also compare the restored organisation and
data inventory with the backup manifest, restore the protected configuration,
exercise the application with isolated Redis, and record health and functional
checks. Automatic backups, scheduling, full restore tooling, and these broader
acceptance checks remain separate operational requirements in
[SLO, retention and recovery](slo-retention-recovery.md).
