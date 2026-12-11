# ADR-0012 — Explicit retirement of unreferenced raw reports

Status: **accepted**

## Context

The retention contract expires operational reports without discarding release
proof or normalized history. Deleting a bucket prefix or an aged object alone
can race uploads or leave existing immutable references pointing at absent bytes.

## Decision

The first physical lane retires only expired `raw_scan_report` objects with no
live foreign-key references. It is an explicit offline production/PostgreSQL 18
operator action, not automatic worker cleanup. A separate durable disposal ledger
retains canonical complete original metadata, its hash, initial actor, request,
policy and independently attributable completion actor/result. Intent commits
before storage I/O. All original audit events remain immutable.

Uploads and disposal take the tenant mutex before subordinate locks. Preparation
takes a self-exclusive evidence-table/schema fence and evidence row lock, checks
the real FK catalog, expiry and references, then withdraws the unreferenced
EvidenceObject row in the same committed transaction as intent. Removing that FK
target prevents new references even if a later storage operation loses its SQL
connection. Apply commits a separate started fact before any object I/O, verifies
exact unversioned bytes, uses conditional exact-key deletion, verifies absence and
records completion. No SQL rollback is claimed to undo an object-store request.
Protected references always prevent deletion; no body/key/prefix comes from a
scanner instruction. Versioned buckets and unsupported schemas are refused.

After a crash, durable pending intent permits guarded resumption by a current
administrator. Already missing bytes are distinct from a newly observed deletion.
Once apply may have started, the tenant/digest is permanently fenced, including
after completion: delayed requests must never delete a same-key reupload. Fresh
scanner evidence must have a new content identity. This deliberately narrow
offline lane does not provide object generations or resurrection.
Protected attempts keep their original metadata and allow a new request later.
An active administrator may cancel only before the durable started fact; that
restores metadata without claiming raw-byte integrity. Cancellation after start
is refused. Issuer, starter and completer identities remain independently saved.

## Consequences

Referenced operational reports, release/SBOM/provenance/Lab evidence and pinned
captures are outside this first lane. Complete historical disposal metadata is
backed up with PostgreSQL. Reconciliation still verifies active evidence rows;
the ledger explains retired orphan identities. Authorized metadata drilldown
returns explicit retired/unavailable state rather than rewriting evidence bytes.
Real PostgreSQL concurrency/DDL fencing and MinIO conditional deletion/recovery
remain native acceptance requirements. Source fixtures do not prove those gates.
