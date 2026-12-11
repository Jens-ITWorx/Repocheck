# Explicit Collector detail retirement

The default retirement policy removes detailed JSON from expired, unreferenced
**incomplete** inventory attempts. A separate `complete-inventory-v1` policy
requires explicit `--include-complete` selection. It uses verified normalized
predecessor hashes to preserve drift verification without depending on retired
raw detail. A normalized receipt remains a prerequisite, not deletion authority.

## Admission and atomic change

An offline operator uses the existing production PostgreSQL 18 configuration and
an existing current human administrator. Preview is read-only. Apply requires
one exact snapshot, expected original manifest and normalized projection digests,
and a canonical request UUID. There is no automatic worker, S3 operation or REST
delete endpoint. No command is executed by the source build itself.

The minimum age is original server `receivedAt + 30 days`. Apply verifies the
retained normalized receipt and the original detailed source. It protects the
latest attempt and latest complete snapshot, every scan-job or estate-evaluation
reference, queued/leased estate jobs for the Collector regardless of lease age,
and retained Nexus source pins. Latest complete is protected independently of
latest attempt, including when a newer incomplete attempt exists. Only known inventory-event metadata and the
normalized receipt are exempt from incoming-reference protection. Actual
PostgreSQL catalog inspection refuses unknown or unsupported constraints, RLS or
ambiguous schemas; mapped-model inspection alone is insufficient.

The transaction locks the organisation, then the Collector, then the snapshot
table in `ACCESS EXCLUSIVE` mode. It rechecks eligibility and references after
acquiring those locks. This drains existing SQL readers before changing raw
bytes. Active estate jobs remain protected because those workers can carry
verified inputs between transactions. Lock/statement timeouts bound the explicit
operation; this is not a continuously running pruning service.

The same transaction replaces only `manifest_json` with the empty-string retired
sentinel and writes immutable `RuntimeInventoryRetirement` metadata and an audit.
Snapshot identity, original manifest digest, envelope, acknowledgment, normalized
receipt and events remain unchanged. Exact request replay verifies and returns
the original retirement; conflicting identities/digests refuse the request.
There is no pending state, cancellation or raw restoration path.

Policy `incomplete-inventory-v1` always requires an incomplete source;
`complete-inventory-v1` always requires a complete source. Migration 0048 widens
the retained discriminator without rewriting existing v1 retirement records.
Downgrade refuses complete-policy history before narrowing the constraint.

## Availability and privacy

Raw reads centrally verify the retirement metadata, normalized receipt and audit.
A valid retired sentinel returns `410 COLLECTOR_INVENTORY_RETIRED`. A missing or
corrupt proof is an integrity failure, not evidence of intentional retirement.
Normalized summaries and event history remain readable. An exact Collector
submission retry may return its verified original acknowledgment without storing
the resubmitted bytes; a changed manifest is a conflict, never resurrection.

Reports expose bounded identities, reasons and logical UTF-8 payload byte counts,
not private inventory details. `physicalStorageReclaimed` remains null. Clearing
the current SQL value does not prove erasure from MVCC, WAL, backups or media and
does not invoke VACUUM or alter backup retention. Restores must preserve both
retirement metadata and normalized receipts. The audit and retained digests keep
the historical observation attributable without presenting unavailable details
as current or independently verified security evidence.

Human administrators can inspect the verified retirement record from the
normalized history view via
`GET /api/v1/collectors/{collectorId}/inventory/history/{snapshotId}/retirement`.
The read verifies the same sentinel, receipt and audit bindings, exposes only
retirement metadata, and uses no-store. The UI links that exact retirement ID
to its administrative audit history.
The audit event links back to the same record by retirement ID through
`GET /api/v1/runtime/inventory-retirements/{retirementId}`. That read uses the
same checks and provides the Collector, snapshot and original manifest digest
for opening the exact retained inventory.

The normalized history view downloads the full validated receipt, even when a
configuration filter is active. The export uses canonical JSON. From a source
checkout, verify the download offline with Node 24 and the expected identifiers
and hashes from a trusted record of the original read:

```text
node scripts/verify_runtime_inventory_history.mjs --file RECEIPT.json --organisation UUID --collector UUID --snapshot UUID --manifest sha256:HEX --projection sha256:HEX
```

The check validates the expected scope, canonical representation and normalized
projection digest. The original manifest and record digests identify archived
inputs whose raw bytes are unavailable from this receipt.

Administrators can also download the retirement record and the matching
receipt together from **Inspect retirement record**. Use the same command with
`--retirement UUID` to match the bundle against the retirement ID from the audit
event. This verifies the receipt digest and the correspondence between both
records. The live retirement read performs the server-side audit verification.

When verifying a retained raw snapshot's drift, the immediate previous complete
snapshot is still selected by the original host/revision semantics. If that
predecessor has a normalized receipt, its verified full-record hashes supply the
before-state for appeared/disappeared/changed comparisons. This does not assert
current integrity or availability of predecessor raw bytes. A corrupt receipt
refuses verification; only a missing legacy receipt permits raw fallback.
Record hashes include omitted fields, so port-only or tag-only changes retain
their original meaning. No events, acknowledgments or manifests are rewritten.

## Operator invocation

Use the backend environment with existing production PostgreSQL 18 credentials.
The command is `python -m repocheck_api.runtime.inventory_retention` with
`--organisation-id` and `--actor-id` of an existing current human administrator.
Default preview supports `--limit` (1–100) and `--after-id` keyset pagination.
Optional `--include-complete` extends preview/admission to the separate complete
policy; it does not relax current-snapshot, job, reference or pin protection.

`--apply` additionally requires `--snapshot-id`, `--request-id`,
`--expected-manifest-digest` and `--expected-projection-digest`. Expected digests
are bare lowercase 64-character SHA-256 strings from the reviewed identities.
Apply handles exactly one object in one SQL transaction. Reuse its exact request
UUID and identities after an uncertain acknowledgment; do not change source
bytes or mint a different request to bypass protection.

## Remaining acceptance

Native PostgreSQL locking/reference races, actual populated upgrades and restore
reconciliation require separate operational evidence. Focused source checks do
not qualify them. The normalized-predecessor path and protection for every
dependent raw consumer require the same operational qualification.
Release-linked evidence and raw scanner reports retain their own
policies; this SQL lane cannot delete them.
