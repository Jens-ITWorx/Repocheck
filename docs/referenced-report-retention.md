# Referenced operational report retirement

This explicit offline lane retires expired `raw_scan_report` **bytes** while
keeping `EvidenceObject`, completed scans, normalized observations and history.
It is separate from [orphan disposal](evidence-retention.md): the orphan protocol
withdraws an unreferenced FK target; this protocol retains that identity and
introduces a verified raw-availability fence. Neither ordinary workers nor web
actions perform deletion automatically.

## Eligibility

Policy `referenced-raw-report-v1` requires the original 90-day raw-report minimum
and any later current `retention_until`. At least one completed, verified scan
must reference the object. Only Scan/Observation metadata references are exempt;
observations must belong to those scans and share the evidence identity. Bounded
normalized-content/provenance verification must succeed. Excessive verification
work protects the object instead of truncating a proof.

Every other incoming evidence FK protects it, including Passport, SBOM,
provenance, Lab, assessments, artifact evidence and Nexus. Release evaluations
referencing any associated scan also protect it. All pending/processing scan
jobs remain protective regardless of lease age: processing can carry raw input
outside a SQL transaction. Existing release pins retain their two-year or longer
policy; a 90-day report deadline cannot override them.

The operator checks the actual PostgreSQL 18 incoming-FK catalog against the
known schema. Unknown relations, unsupported constraints, deferrable/unenforced
or unvalidated constraints, RLS and inheritance refuse admission. Prepare and
start acquire the organisation mutex and exclusive source-table lock, then
recheck current expiry, source identity, references and active jobs.

## Durable phases

`EvidenceBlobRetirement` retains exact tenant/request/evidence/digest/size/key,
complete canonical original metadata and hash, policy, requester, starter and
completer. Private keys/original metadata are never public DTOs. The evidence row
remains intact; mutable retention extensions do not rewrite the original receipt.
They are rechecked before start. Unique active evidence/digest reservations and
phase/audit checks prevent conflicting intents.

1. **Prepared:** commit intent before object I/O. New raw dependencies and uploads
   of that content refuse with 409. A current administrator can cancel before
   start; cancellation changes no bytes and proves no current byte integrity.
2. **Started:** commit irreversible start before any possible delete request.
   Tenant/content re-upload is permanently fenced, including after completion.
   Started operations cannot be cancelled or resurrected.
3. **Deleted / already missing:** use only the exact captured digest, size and
   key with the existing bounded, unversioned-bucket, verified-byte/ETag
   conditional deletion and absence check. Record the verified result in a
   fresh SQL transaction. Storage I/O holds no SQL transaction or table lock.
   Lost acknowledgments leave a resumable started intent; concurrent resumptions
   preserve the first committed final result.

Every phase rechecks current administrator authority and exact request identity.
An already-started resume verifies its durable fence/identity/audits and reconciles
storage; later normalized release metadata cannot cancel a delete that may have
been sent. `already_missing` or uncertain I/O does not claim newly observed
deletion. `physicalStorageReclaimed` is null: there is no media, backup or
cross-provider erasure assertion. Retain the ledger with PostgreSQL backups.

## Availability and admission

`GET /api/v1/evidence/{id}/availability` uses the existing metadata read and
ownership boundary. Its exact `evidence-raw-availability-v1` DTO contains
`organisationId`, `evidenceId`, and `rawAvailability`:

- `not_checked`: no active retirement marker, including verified cancellations;
  this is not an assertion that storage exists or hashes correctly now;
- `retiring`: a verified prepared/started intent; new raw-dependent actions refuse
  with `409 EVIDENCE_RAW_RETIRING`;
- `retired`: a verified terminal retirement; raw-dependent actions refuse with
  `410 EVIDENCE_RAW_RETIRED`.

Corrupt or unverifiable retirement history is
`503 EVIDENCE_RAW_RETENTION_INTEGRITY`, not planned unavailability. Metadata
remains readable with the unchanged metadata DTO; the old withdrawn-orphan path
keeps its original 410 semantics. The new read performs no storage I/O.

New Passport/raw-snapshot/supplement pins, Nexus source pins, provenance/claim
verification and qualification imports take the organisation mutex before domain
locks and consult the fence before raw use. New scan admission and worker raw
reads do likewise at their applicable boundary. Exact historical replay and
metadata-only verification stay readable. Central evidence ingestion adds the
permanent digest fence without weakening orphan withdrawal guarantees.

Normalized release-policy formulas and all historical canonical manifests remain
unchanged. Their `rawEvidenceAvailability: not_checked` remains metadata semantics,
not a current S3 promise. A new Passport raw pin is refused for retiring/retired
content even when its normalized release decision remains readable.

## Operator use and acceptance

`python -m repocheck_api.evidence.blob_retention` uses the operator's existing
production PostgreSQL 18 and object-store settings, tenant and current human
administrator UUIDs. Default preview is read-only, with at most 100 evidence IDs
per stable keyset page. Explicit apply targets one exact evidence identity,
request UUID, bare lowercase SHA-256 and size; exact retries resume its durable
state. Cancellation is only available before start. The CLI does not fetch
source URLs, start scanners, run code or change shared infrastructure.

Source/fixture checks are not native PostgreSQL/MinIO concurrency or recovery
qualification. Those checks, real storage execution, restore reconciliation and
release acceptance remain separate gates. No live retirement is performed by
the implementation task.
