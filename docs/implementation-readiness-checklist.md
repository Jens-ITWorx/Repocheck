# Implementation Readiness Checklist

## Foundation gate

The Foundation phase may be considered complete when all items below are true.

## Product

- [x] Product purpose and non-goals documented
- [x] Core workflows documented
- [x] External repository assessment defined
- [x] Runtime estate/collector concept defined
- [x] Portfolio demo boundary defined
- [x] Nexus is a first-class product capability

## Architecture

- [x] Modular monolith decision recorded
- [x] Canonical database authority recorded
- [x] Object evidence storage defined
- [x] Domain model defined
- [x] Initial logical database schema defined
- [x] Event/state machine model defined
- [x] API/ingestion contract defined
- [x] Versioning strategy defined

## Security semantics

- [x] Observation vs Finding separation defined
- [x] Fingerprint/deduplication rules defined
- [x] Resolve/regress semantics defined
- [x] Risk Model v1 defined
- [x] Baseline and release policy semantics defined
- [x] Exception lifecycle defined
- [x] RBAC matrix defined
- [x] Threat model defined
- [x] Secret retention rule recorded

## Runtime/external

- [x] Collector enrollment/heartbeat/inventory protocol defined
- [x] Collector command surface bounded
- [x] Image digest deduplication defined
- [x] External repository URL/sandbox policy defined
- [x] No-execution default recorded in ADR

## AI/agents

- [x] Security learning lifecycle defined
- [x] Agent context classes defined
- [x] Agent action trust boundaries defined
- [x] Independent verification rule defined
- [x] Agent outcome attribution defined

## Nexus

- [x] Visualizer concept defined
- [x] Motion semantics defined
- [x] Renderer architecture defined
- [x] Scene DTO/semantic contract defined
- [x] LOD model defined
- [x] Performance budgets defined
- [x] Reduced-motion/fallback requirement defined
- [x] Design tokens defined

## Quality/operations

- [x] Testing strategy defined
- [x] Engineering standards defined
- [x] SLO/freshness targets defined
- [x] Retention classes defined
- [x] Backup/RPO/RTO goals defined
- [x] Demo dataset specified
- [x] Adapter SDK defined
- [x] Compliance evidence mapping bounded

## Remaining implementation-time decisions

These are intentionally deferred until measured/prototyped:

- exact UI font family;
- exact final color values;
- exact Nexus geometry/shader implementation;
- worker/queue Python library selection;
- ORM/query library selection;
- authentication provider selection for first deployment;
- exact object-storage deployment topology;
- whether OPA becomes useful after policy complexity is measured;
- whether a dedicated graph database is justified;
- production notification channels.

These do not block v0.1.

## v0.1 entry criteria

Before code for the first vertical slice:

- [ ] Foundation documentation merged to main
- [ ] Repository skeleton created
- [ ] Toolchain versions chosen/pinned
- [ ] CI baseline working
- [ ] Initial migrations wired
- [ ] Demo fixture scaffold present
- [ ] Trivy golden fixture added
- [ ] Minimal API/web health endpoints running

After those steps implementation can proceed vertically:

```text
Trivy report
 -> ingest
 -> evidence
 -> normalize
 -> finding
 -> API
 -> Findings UI
 -> minimal Nexus projection
```

## Rule

Do not delay v0.1 for speculative post-v1 design. If a new idea does not affect the contracts above, capture it in roadmap/backlog and keep building.
