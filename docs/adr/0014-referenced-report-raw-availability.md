# ADR-0014: Separate report identity from raw availability

Status: Accepted

## Context

Completed scans and observations must outlive operational raw report retention.
The orphan protocol cannot delete their `EvidenceObject` FK target. Retaining
that target alone would also allow new raw-evidence promises after storage
deletion, and processing can span separate SQL transactions.

## Decision

Keep metadata and normalized history. Add a distinct audit-bound blob retirement
ledger and raw-admission fence. Prepare blocks new raw dependencies; durable start
permanently fences the content digest before conditional storage deletion. Cancel
only before start. Perform storage I/O without SQL locks and reconcile completion
or lost acknowledgments through exact immutable request/identity replay.

Protect every non-operational reference, release-linked scan and active processing
job. Gate new raw dependencies under organisation-first locking, including
Passport issuance. Expose only `not_checked`, `retiring` and `retired`; metadata
alone never becomes `available`. Keep existing normalized policy formulas and
historical manifests unchanged. Do not weaken the separate orphan protocol.

## Consequences

Retained metadata is useful after raw retirement without misleading byte-presence
claims. New raw-dependent operations may require fresh evidence. Cross-store
uncertainty is explicit and resumable; it is not undone by a late upload or cancel.
Native storage/concurrency/restore evidence is still required before operational
acceptance. The authoritative details are [referenced report retention](../referenced-report-retention.md).
