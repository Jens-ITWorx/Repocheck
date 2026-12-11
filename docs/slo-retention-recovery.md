# SLO, Retention and Recovery

## Scope

These are initial engineering targets for the self-hosted product. They are not contractual SaaS SLAs.

## Service objectives

### API availability

Target monthly availability for core API in production:

- 99.5% initial self-hosted target.

Deployment/operator outages are measured separately from application defects where telemetry permits.

### Read latency

For normal portfolio sizes:

- p95 finding list/filter API < 500 ms;
- p95 finding detail < 300 ms;
- p95 project security summary < 500 ms.

### Ingestion acknowledgement

- p95 accepted response < 2 s for normal report submission after upload transfer;
- parsing/normalization asynchronous.

### Scan processing freshness

For typical Trivy report <50 MiB:

- p95 completed normalization/correlation < 2 minutes under normal queue load.

### Runtime inventory freshness

Healthy Collector default heartbeat:

- 60 s.

Host considered stale:

- 3 missed heartbeats.

Inventory target:

- update within 5 minutes of meaningful change or configured inventory cadence.

### Threat intelligence freshness

Target:

- refresh at least daily for daily feeds;
- surface last successful refresh time.

Feed failure never silently resets data to "safe".

### Policy evaluation

- p95 < 1 s for normal release/PR subject after required evidence is present.

### Nexus

See dedicated performance budget.

## Data freshness labels

UI uses:

- fresh
- aging
- stale
- unknown

Thresholds depend on data class.

A stale scan is not displayed as current truth without warning.

## Retention classes

### Audit events

Default:

- 2 years.

Configurable longer.

### Release/security passport evidence

Default:

- 2 years minimum;
- configurable indefinite for selected releases.

### Raw operational scan reports

Default:

- 90 days.

Normalized findings/history retained longer.

The first physical implementation is the explicit, default-inactive
[orphan-report lane](evidence-retention.md). It protects every live typed reference,
retains complete disposal metadata and permanently fences a content identity once
apply starts. It does not implement removal of referenced operational reports or
Collector payloads, and native concurrency/storage qualification is separate.

The separate [referenced-report lane](referenced-report-retention.md) preserves
evidence identity and completed normalized data while gating new raw promises.
Its prepared/started/final ledger, permanent digest fence and exact conditional
storage operation are independent of orphan withdrawal. Release-linked evidence,
other typed pins and active jobs remain protected; policy formulas and historical
manifests retain their metadata-only meaning. Neither lane runs automatically.

### SBOM

Default:

- 1 year;
- release-linked SBOM follows release evidence retention.

### Agent run metadata

Default:

- 180 days for detailed context metadata;
- aggregated security outcomes may remain longer.

Do not retain hidden chain-of-thought.

### External assessment cloned source

Ephemeral only; deleted after assessment job.

### Demo sessions

Ephemeral/resettable.

### Collector inventory snapshots

The local Nexus capture contract stores self-contained **normalized** projection
metadata for one-year availability. It does not pin every referenced raw
Collector snapshot or scanner report for a year. Detailed inventory source pins
follow the thirty-day policy below; expiry may make source drilldown unavailable
without replacing frozen normalized facts with current data. Capture source-pin
release and prune eligibility are distinct from physical object deletion. A
configured deadline alone is not evidence that storage bytes were removed.

Detailed raw snapshots:

- 30 days.

Normalized workload history:

- 1 year.

The additive [normalized inventory receipts](collector-protocol.md#separate-normalized-inventory-history)
retain bounded workload/image identities, state and full-record hashes separately
from detailed manifests, anchored to original server receipt time. New submissions
write them atomically; legacy records use explicit bounded backfill. Summary/event
consumers can read verified normalized history. The separate
[Collector retirement lane](collector-retention.md) provides explicit offline
SQL-payload retirement after age, current-snapshot, schema/reference, job and pin
checks. Default selection covers incomplete attempts; complete history needs its
own opt-in and verified normalized-predecessor comparisons. No automatic cleanup
or storage-media reclamation is claimed. Orphan S3 report disposal cannot delete
inline Collector data.

## Legal/privacy override

Retention configuration may require shorter periods for privacy/organisation policy.

Deletion is logged.

## Backups

### PostgreSQL

Target:

- daily full/base backup;
- more frequent WAL/incremental strategy where enabled.

### Object storage

Target:

- daily backup or replication for evidence;
- verify object hashes during restore sampling.

### Configuration

Back up non-secret configuration and integration metadata.

Secrets use separate protected backup process.

### Implementation

Daily encrypted database dump, hard-link evidence snapshots (14 daily, 12
monthly) and a scripted restore test: [deploy/backup](../deploy/backup/README.md).

## Recovery targets

Initial self-hosted goals:

### RPO

- PostgreSQL/evidence: <=24 h baseline;
- recommended <=1 h with WAL/replication for serious production usage.

### RTO

- <=4 h documented target for single-server deployment given valid backups.

These are operator-dependent engineering targets.

## Restore procedure

Restore order:

1. Keep ingestion, workers and retention writers stopped.
2. Restore PostgreSQL and object storage from the same recovery point.
3. Restore protected secrets and signing configuration.
4. Reconcile evidence for every expected organisation against the isolated restore.
5. After the checks pass, start Redis empty and restart application services.
6. Run health and functional checks before reconnecting Collectors.

## Restore verification

A backup is not considered healthy until periodic restore test succeeds.

At minimum quarterly during active development/production.

## Evidence reconciliation

The offline [evidence recovery verifier](evidence-recovery-verification.md)
checks database-listed object digests and lengths for one restored organisation
without writing to the database or bucket. Its report is one part of recovery
acceptance, not proof of a complete backup or successful application restore.

After restore:

- verify DB evidence rows reference existing objects;
- sample/recompute SHA-256;
- mark unavailable evidence explicitly;
- do not silently reconstruct release proof from missing objects.

## Queue recovery

Redis/worker queue is non-authoritative.

After queue loss:

- requeue scans/jobs in resumable states;
- expire stale leases;
- never lose canonical completed state.

## Disaster scenarios

Document/playbook eventually for:

- PostgreSQL corruption;
- MinIO loss;
- Redis loss;
- collector offline;
- threat-intel outage;
- signing key compromise;
- accidental policy deletion/change.

## Signing key compromise

If evidence signing is introduced:

- revoke/rotate key;
- record compromise timestamp;
- re-evaluate trust status of affected attestations;
- never rewrite historical signatures as if new key created them.

## Capacity alerts

Alert/surface:

- DB disk >80%;
- object storage >80%;
- queue age threshold;
- repeated ingest failures;
- stale collectors;
- threat feed stale;
- backup failure;
- restore test overdue.
