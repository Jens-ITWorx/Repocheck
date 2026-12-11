# ADR-0013: Retire Collector details separately from normalized history

Status: Accepted

## Context

Collector snapshots currently store detailed JSON inline in PostgreSQL. The
snapshot envelope and events also identify retained normalized history and raw
source references. Deleting the snapshot row or reusing S3 evidence disposal
would break these meanings. Complete raw history still participates in drift
verification through predecessor manifests.

## Decision

Preserve immutable snapshot identity, envelope, original manifest digest,
acknowledgment and normalized receipt. An explicit, bounded offline operator
transaction may retire only old incomplete attempts that pass current-admin,
reference, schema, pin, job and latest-snapshot checks. It replaces the raw JSON
with an empty sentinel and atomically writes a restrictive retirement ledger and
audit. Valid retired source reads return 410; an empty or corrupt source without
verified retirement evidence is an integrity failure.

Serialise against admission and source readers using organisation, Collector and
snapshot table locks, and protect estate work that can carry inputs between
transactions. Exact old submission replay returns its retained acknowledgment
without restoring raw bytes. Complete-snapshot retirement is excluded from the
first incomplete policy.

The additive complete policy uses a verified normalized predecessor receipt as
the before-state for full-record hash comparisons, retaining original drift
semantics without requiring old raw details. Only missing legacy receipts use
raw fallback; corruption refuses verification. Explicit `--include-complete`
selects the new policy, with separate latest-complete protection and unchanged
reference/job/pin guards. Existing incomplete-policy records are not rewritten.

## Consequences

Normalized history and retired-detail availability are separate. Retirement is
auditable and idempotent without a cross-store pending phase. No background
pruner or browser deletion API is introduced. Logical SQL payload removal does
not claim media, MVCC, WAL or backup erasure. Native concurrency and recovery
acceptance remain required before operational use. The detailed contract is
[Collector retention](../collector-retention.md).
