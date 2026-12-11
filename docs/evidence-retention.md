# Explicit orphan-report retention

The source implements a narrow offline operator lane for expired, completely
unreferenced `raw_scan_report` objects. It does not prune referenced reports,
release/SBOM/provenance/Lab evidence or Collector snapshot payloads. The ordinary
worker performs no automatic object deletion. See [ADR-0012](adr/0012-orphan-evidence-disposal.md).

Referenced completed operational reports use a separate
[metadata-preserving protocol](referenced-report-retention.md). Do not apply this
orphan lane to an object with live references or relax its withdrawal checks.

## Preview

`python -m repocheck_api.evidence.retention --organisation-id <uuid>` requires
production PostgreSQL settings but uses a read-only transaction, bounded queries
and no object store. `--limit` (1–1000) and `--after-id` page by stable evidence ID.
The report contains candidate IDs, digests, sizes, expiry and page-scoped protected,
invalid and not-yet-expired counts. It omits object keys, source identities and
payloads. Every mapped FK protects evidence; ambiguous schemas refuse preview.
Preview is not deletion authority and does not replace apply's live catalog check.

The minimum raw-report lifetime is 90 days. A later explicit `retention_until`
extends that lifetime. Invalid metadata cannot manufacture a deletion candidate.

## Exact application and recovery

The explicit CLI is `python -m repocheck_api.evidence.disposal`. It requires
`--organisation-id`, `--actor-id` of a current local administrator,
`--evidence-id`, `--request-id`, `--sha256` (bare lowercase SHA-256), `--size-bytes`
and exactly one of `--apply` or `--cancel`. These are exact metadata locks, not
arbitrary object keys or paths. There is no browser or general service-token
deletion endpoint. Use the same request UUID when resuming an uncertain operation.

Preparation verifies expiry and the actual PostgreSQL 18 FK catalog under tenant,
schema and evidence locks. Any typed reference, unsupported/hidden/unvalidated
constraint or metadata mismatch prevents withdrawal. Eligible metadata moves to a
canonical, hash- and audit-bound disposal ledger; its old FK target is removed in
the committed prepare transaction before any storage call. Historical audits and
complete original metadata remain retained. An initially protected attempt keeps
the active evidence row and records that outcome without storage I/O.

Apply durably records that execution started, rechecks the live schema/absence of
an active identity and uses only the captured exact key/digest/size. It verifies
bytes, requires an unversioned bucket, uses exact-ETag conditional deletion and
checks absence. Versioned/suspended buckets and unconfirmed storage operations
are refused. A lost SQL/storage acknowledgement leaves durable pending intent;
resume checks that intent and distinguishes `deleted` from `already_missing`.

**Once apply starts, this tenant/content digest cannot be uploaded again.** Both
pending and completed retirement keep that fence. A late storage request therefore
cannot delete a newly accepted same-key object. Obtain a fresh scanner report;
do not edit old evidence to evade the identity. This first lane deliberately has
no content resurrection or object-generation migration.

Cancellation is possible only before any apply-start fact exists. Another current
administrator may cancel an abandoned unstarted request, restoring its metadata
without touching or asserting the integrity of storage bytes. Started operations
must be reconciled, not cancelled. Original requester, starter and completer stay
separately attributable. Protected/cancelled history remains immutable and a new
request may be attempted when eligible. Final authorized metadata lookup of a
retired identity answers `410 EVIDENCE_RETIRED`; unrelated identities remain 404.

The disposal report never equates unconfirmed or already-missing bytes with a
newly observed deletion. Back up the ledger with PostgreSQL. Restore reconciliation
checks active evidence; the ledger explains archived orphan identities. Genuine
PostgreSQL concurrency/connection-loss and MinIO conditional-delete/recovery
qualification remains required before operational acceptance. Mocked source tests
and an explicit CLI flag do not establish that qualification.
