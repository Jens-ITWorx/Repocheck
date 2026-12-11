# Repocheck Nexus Scene Contract

## Purpose

This document defines the shared semantic contract between Repocheck backend/view models and the 3D renderer.

The renderer must never invent security meaning from arbitrary visual properties.

## Scene response

```json
{
  "schemaVersion": "1",
  "sceneType": "security_universe",
  "sceneId": "...",
  "generatedAt": "...",
  "scope": {},
  "nodes": [],
  "edges": [],
  "clusters": [],
  "events": [],
  "summary": {}
}
```

## Scene types

Initial:

- security_universe
- runtime_constellation
- blast_radius
- remediation_flow
- learning_convergence
- security_time_machine

Each scene type has a specialized layout strategy.

## Node kinds

Initial semantic kinds:

- organisation
- project
- repository
- revision
- build
- artifact
- image
- runtime_host
- runtime_workload
- component
- finding
- policy
- exception
- remediation
- lesson
- agent_run
- evidence
- release

## Node contract

```json
{
  "id": "node:...",
  "entityRef": {
    "type": "runtime_workload",
    "id": "..."
  },
  "kind": "runtime_workload",
  "label": "gitea",
  "clusterId": "cluster:host:tower",
  "semanticState": "normal",
  "riskBand": "high",
  "activityState": "running",
  "importance": "normal",
  "lod": {
    "min": 1,
    "max": 3
  },
  "metrics": {},
  "flags": []
}
```

Coordinates are normally a client layout concern unless the server returns a persisted/stable layout hint.

## Semantic states

Common:

- normal
- selected
- degraded
- stale
- offline
- active
- verifying
- verified
- warning
- immediate
- resolved
- historical

The renderer maps semantic state to visual tokens.

## Edge kinds

- owns
- source_of
- built_from
- produced
- deployed_as
- runs
- contains
- depends_on
- affected_by
- observed_by
- remediates
- verifies
- derived_from
- supplied_to
- governed_by
- attests
- supersedes

## Edge contract

```json
{
  "id": "edge:...",
  "source": "node:...",
  "target": "node:...",
  "kind": "affected_by",
  "direction": "forward",
  "semanticState": "active",
  "weight": 1,
  "animated": true
}
```

The server may suggest `animated`, but client motion system decides exact rendering based on accessibility/performance settings.

## Clusters

Cluster types:

- project
- host
- environment
- external
- technology
- aggregate

```json
{
  "id": "cluster:host:tower",
  "kind": "host",
  "label": "Tower",
  "entityRef": {"type":"runtime_host","id":"..."},
  "aggregate": {
    "nodeCount": 42,
    "immediateFindings": 2
  }
}
```

## LOD levels

### LOD 0 — Portfolio

Render:

- organisation/project/host anchors;
- aggregate risk;
- immediate anomalies;
- major active remediation.

### LOD 1 — Cluster

Render:

- repositories;
- images;
- workloads;
- major findings.

### LOD 2 — Investigation

Render:

- components;
- dependency paths;
- evidence-relevant links.

### LOD 3 — Precision

Mostly inspector/table. Do not render infinite graph detail.

## Risk visual mapping

Risk band is a semantic token, not direct RGB.

Renderer maps through design tokens.

Severity and risk remain distinct.

## Scene events

Events describe meaningful animation triggers.

```json
{
  "id": "...",
  "type": "finding.created",
  "subjectNodeId": "...",
  "relatedNodeIds": [],
  "occurredAt": "...",
  "priority": "normal"
}
```

Renderer may ignore old/non-visible events.

## Selection

Selection state is URL/store-driven, not embedded permanently in scene data.

Example:

```text
/nexus/runtime?host=...&focus=runtime_workload:...
```

## Layout hints

Optional:

- anchor group
- preferred radial ring
- hierarchy depth
- stable seed
- ordering key

Never send arbitrary executable layout code.

## Runtime Constellation layout

Hierarchy:

```text
host anchor
 -> image digest ring/shared image nodes
 -> workload instances
 -> risk/anomaly satellites
```

Same digest should visually converge even when multiple workloads reference it.

## Blast Radius layout

Directed layers:

1. finding
2. component
3. artifact/image
4. workload/deployment
5. environment/exposure

Multiple shared paths are bundled at distance.

## Remediation layout

Ordered stages:

1. finding
2. context
3. source/branch
4. validation
5. rescan
6. policy
7. verified/failed outcome

## Learning Convergence layout

Historical findings/remediations converge into:

- candidate lesson;
- validated lesson;
- future agent uses/outcomes.

## Security Universe layout

Stable high-level anchors:

- owned source estate;
- runtime estate;
- external/tracked estate;
- intelligence/lessons;
- active security/remediation layer.

Exact positions are design implementation, but user orientation must remain stable across refreshes.

## Time Machine

### Local V02 capture protocol

The history layer records a bounded current canonical scope through
`POST /api/v1/nexus/captures` (`nexus-capture-request-v1`). The client supplies a
request UUID, scene type and typed selector only. Server adapters assemble
Universe, Runtime, runtime/component Blast Radius, Remediation and Learning
facts. Client scene JSON, coordinates, arbitrary asset URLs and claimed
historical timestamps are not accepted as evidence. Scope and tenant come from
the authenticated actor and validated selector.

Each capture retains a versioned canonical manifest: capture/organisation/actor,
read interval, selector and scope digest, typed source facts, source references,
coverage and a normalized entity/relation projection. Risk facts retain their
evaluation/model/input identities and `isCurrentAtCapture`. A stale evaluation
does not contribute a current risk band. The payload is immutable evidence,
verified before acknowledgement and on read. Export returns its exact canonical
manifest UTF-8 bytes; their SHA-256 equals `manifestDigest`.

The request UUID is an idempotency boundary. Retrying the same selector returns
the original capture and timestamps; reusing its identity for different scope
conflicts. Capture creation admits human analysts/administrators; reads admit
the existing organisation-bound human security/project roles. It grants no
Collector, service, provider or agent execution capability.

`GET /captures` returns bounded summaries. `GET /captures/select` chooses the
nearest retained capture **at or before** the requested UTC time for an exact
scene/scope digest. Before the first recorded capture the result is `no_capture`;
expired data is explicit. There is no later-capture or current-state fallback.
This is captured projection history, not reconstruction of arbitrary past
instants from an incomplete event ledger. Capture time, source observation,
receipt and evaluation times remain separate.

`GET /captures/diff` compares two verified captures with identical tenant,
selector/scope and projection version. It reports entities/relations present or
absent in those projections and semantic/risk changes. Absence does not mean a
Finding was resolved or an entity deleted. Partial coverage prevents a complete
absence comparison. Changed risk model identities are non-comparable, without
an inferred improvement. Timestamps and spatial positions do not create a
semantic change. Historical viewers read only retained payloads; links to current
canonical detail pages are labelled accordingly. The source-reference table
links scan, SBOM and evidence IDs to their canonical records. A recorded
inventory snapshot opens with its Collector ID and pinned manifest digest
only when that binding is present in the frozen facts. The destination can
report unavailable detail or show verified retained normalized history.
Comparison rows link to the relevant recorded entity or relation endpoint
in the baseline or target graph. Each link opens that capture in a new tab
with the typed entity selected. Opening a comparison does not fetch current
entity records.

Bounds are 2 MiB per detail/export/diff, 2,000 projected entities, 5,000 relations,
256 source references and the underlying adapter limits. An organisation may
create 32 captures per UTC day and retain at most 1,024 unexpired normalized
captures; quota enforcement never silently deletes old evidence. The browser
retains only the selected capture and bounded comparison, without preloading
every historical graph.

Normalized capture history has one-year availability. The Collector contract's
thirty-day detailed raw inventory policy remains distinct: a capture does not
extend every raw inventory/report lifetime to a year. Source pin expiry/release
and normalized payload availability are explicit. This source layer does not
claim a global physical S3 pruner or deletion proof; those remain operational
retention acceptance. Historical source drilldown may therefore be unavailable
even while the self-contained normalized capture remains readable.

The detailed runtime and runtime Blast Radius captures page through retained
configurations, workloads, registry references and positive Finding records
locally, up to 50 entries per collection page. Searching by configuration digest
filters only the selected host's captured configurations. The graph, coverage
and verified export continue to describe the complete retained projection.
Navigation and paging use the captured snapshot and its pinned digest without
fetching current runtime facts.

The offline operator command `python -m repocheck_api.nexus.retention`
requires `--organisation-id` and `--actor-id` for an existing, enabled local
administrator in a real organisation and uses production PostgreSQL 18 settings.
The default preview reports pending pin and history eligibility counts for one
batch. `--apply` releases only due pins and records eligibility for expired
captures in the same transaction as the audit events. `--limit` defaults to 256
and caps each category at 1,000. `morePins` and `moreHistory` indicate that a
further batch is available. Each apply is a new batch with its own request ID.
After an uncertain response, inspect the audit log or preview before applying
another batch. The command removes no capture rows, inventory payloads or object
bytes. Collector inventory retirement remains a separate operator decision.

Snapshot/delta responses should preserve entity IDs.

Transition logic receives:

- entities added;
- entities removed/retired;
- semantic state changed;
- relation added/removed;
- risk changed.

## Accessibility projection

Same scene model must support structured representation:

```text
Scene summary
 -> clusters
 -> entities
 -> selected relationships
```

No security fact exists only as spatial position.

## Security

All labels/metadata are inert text.

Scene contract rejects:

- HTML/script;
- arbitrary external asset URL;
- shader code;
- unbounded arrays;
- unsupported node/edge kind.

## Versioning

### Local S06 source implementation — 7 November 2026

`/nexus/runtime` now projects the human-only, tenant-scoped
`GET /api/v1/nexus/runtime` facts contract. Select one to five explicit
`collectorId` values, an optional `findingId`, and optional
`snapshot=collectorUUID:snapshotUUID` pins. The API verifies the selected
inventory and each own-host/current-generation scan/provenance binding through
the shared runtime read model. The estate consumer and paged runtime Finding
consumer use that same verified selection; an arbitrary 1,024-job history cap
does not determine which retained scan is visible.

Runtime facts have independent inventory observation/receipt timestamps,
Collector status, latest inventory attempt, last complete inventory, latest scan
attempt and verified completed scan. An incomplete inventory attempt does not
replace the complete snapshot. A pinned snapshot projects inventory only:
Finding state is `unassessed`, with no scan or Finding relationships. This is
not historical risk, lifecycle, policy or Time Machine reconstruction.

Renderer references preserve actual identity namespaces:

| Kind | Reference ID |
|---|---|
| `collector` | Collector UUID when no RuntimeHost exists |
| `runtime_host` | RuntimeHost UUID |
| `runtime_image` | `collectorUUID/sha256:<Docker-config-hex>`; a host/config observation |
| `runtime_workload` | `collectorUUID/<container-hex>` |
| `finding`, `component`, `sbom`, `project` | Canonical entity UUID |

Host/config nodes remain separate even when the digest is identical. This
prevents one host's positive findings or scan coverage being attributed to an
unscanned host. Finding nodes can converge only through each independently
verified host/config edge. Docker config digests, registry manifest digests,
mutable tags and SBOM subject identities remain separate.

`/nexus/blast` offers two independent modes: a runtime Finding's verified
config/workload/host paths, and a component's declared SBOM occurrences and
owning projects. The component mode retains artifact/revision subject identity
in its table and fetches bounded dependency paths only on demand. No runtime
config-to-SBOM bridge or internet/network propagation is inferred. Scanner
severity stays separate from risk; these new projections use `riskBand:null`.

Both modes retain the structured facts, local detail links and selection when
WebGL or the layout worker fails. Reduced motion opens the structured runtime
view. Invalid, duplicate, missing and foreign references never choose a nearby
entity. Organisation/session changes discard prior query data. User/scanner
labels are inert text; no server-provided assets, shaders or arbitrary links are
executed. Physical hardware and live runtime qualification remain deferred.

### Explicit runtime artifact graph

The [runtime artifact workspace](runtime-artifact-links.md#human-workspace-and-explicit-graph)
adds an ephemeral client projection of the separately verified content query.
Its bundled renderer supports `artifact` references with exact SHA-256 IDs and
`content_ref`, `describes`, `declared_in` edges. Existing API scenes and capture
formats do not emit or acquire these relationships. The screen verifies source
and reviewed proof echoes before projection, retains page bounds and separates
Collector observations from current SBOM declarations. Zero matching SBOMs never
produce a component declaration edge. No capture action is offered for this
ephemeral proof; old historical formats and selectors remain unchanged.

### Structural runtime overview

The additive human-only `GET /api/v1/nexus/runtime/overview` returns
`nexus-runtime-overview-v1`. It accepts one to five unique `collectorId` UUIDs
and up to five selected `snapshot=collectorUUID:snapshotUUID` pins; it rejects
Finding selectors and unknown or duplicate selectors. The existing detailed
`nexus-runtime-facts-v1` route and its capture adapters retain their contracts.
The runtime page selects this view explicitly with `view=overview`; old URLs
still select detailed relationships.

At `aggregationLevel: host_config`, each actual host and host/config identity is
one selectable node. Host summaries retain selected observation/receipt times,
contact health and freshness separately. Config summaries retain workload and
running-workload counts, the latest attempt and the independently verified scan
reference where available. Positive vulnerability **relation** counts and scanner
severity bins describe only records in that retained scan; a canonical Finding
present on two verified host/config relations can contribute twice. They are
not unique global Finding counts or current active-Finding/lifecycle counts.
`overallClean` and `riskBand` remain null; no reachability, exposure or registry
manifest/SBOM linkage is inferred.

Per-config assessment states are `retained`, `unassessed` and `limited`.
Unassessed or limited configs have null scan/count/severity facts, with fixed
reasons (`no_verified_scan`, `historical_inventory`, `not_running`, `source_budget`).
Pinned snapshots are inventory-only. A retained scan with incomplete/unsupported
coverage retains that explicit coverage and does not prove absence. Host and
response totals distinguish observed positive relations from unknown assessments.
Missing inventory uses null workload/image counts, not a fabricated empty estate.

The response and renderer share a 1,000-node and 2 MiB budget. Above that node
ceiling, `aggregationLevel: host` returns only actual host identities with exact
available inventory totals and explicit `detail_budget` assessment limits; no
scan queries or zero-clean assessment are substituted. The overview has a
25,000 verified source-relation budget and retains the shared per-config source
verification ceiling. Integrity mismatches never become partial success.

The existing spatial renderer and structured entity table consume the same
strictly checked overview. Config summaries are paged in groups of fifty and
retain normal scan/detail links. Beyond the config detail budget, each host links
to its normal paged inventory. WebGL/layout failure and reduced motion preserve
these structured counts, unknown states and actions. This overview grants no
execution authority, creates no new semantic entity kind and does not change
old Time Machine captures. Its explicit capture control uses the additive
`runtime_overview` selector with `schemaVersion: nexus-runtime-overview-selector-v1`,
one to five sorted unique `collectorIds` and required `snapshots: []` or explicit
sorted Collector/snapshot pairs within that scope. The scene remains
`runtime_constellation`; only this selector uses
`nexus-runtime-overview-projection-v1` and frozen `nexus-runtime-overview-v1` facts.
Old selector/projection bytes and hashes remain unchanged. The saved projection
contains actual host/config identities and null risk; it preserves aggregation,
unknown assessments, scanner relation counts and severity bins without expanding
the detailed workload/Finding graph or reading current state during replay.

Capture uses normal human membership, source verification and retention gates.
Selected, last-attempt and last-complete inventory sources, scan-bound inventory,
latest-job inventory and referenced scans/evidence receive exact source pins.
The existing 256-reference and complete 2 MiB manifest ceilings refuse capture
before object storage writes; the UI never silently truncates a requested capture.
Pinned snapshots remain inventory-only. Partial coverage suppresses absence
inference. Diff compares only the same scope and projection version, using the
existing entity label/state/risk and relation semantics: count/severity-only
changes remain visible in each frozen capture and are not semantic diff events.
Configuration links open the captured inventory selection when its source
reference matches the captured snapshot ID and manifest digest. Other detail
links open current canonical records. Physical performance acceptance is
independent of these structural source checks.

`schemaVersion` changes only for contract changes.

Semantic node/edge kinds are centrally enumerated.

Renderer and API publish compatibility matrix.

### Remediation Flow and Learning Convergence source consumers

`/nexus/remediation?finding=<UUID>` projects existing retained remediation reads.
It preserves baseline assessment/time, exact fix revision, independent
verification decisions, assessment/scan references, requestor and attempt history.
The live projection shows a retained baseline scan with a `uses_baseline` edge
and verification scans with `assessed_by` edges. The table can open a comparison
when the attempt supplies distinct baseline and verification IDs. New Time
Machine captures use the `remediation_baseline` selector and bind every baseline
edge to its retained scan source pin. The earlier `remediation` selector keeps
its projection and scope. Time Machine compares captures within the same
selector scope and projection version.
The Finding's current state and `regressedSinceVerification` remain separate from
an earlier verification. A graph edge says an attempt references a scan; it does
not grant a scan outcome or treat a commit/PR as evidence of a fix. At most
twenty loaded attempts, five hundred nested decisions and one thousand history
events are projected. Exceeding these bounds produces an explicit budget notice
and canonical-record link, without silent truncation.

`/nexus/learning?lesson=<UUID>` consumes the canonical convergence API. The
normalizer preserves version UUIDs as `lesson_version` references, parent Lesson
IDs as metadata/detail links, candidate UUIDs as `lesson_candidate` and actual
task UUIDs as `agent_task`. Multiple versions never collapse to the parent
Lesson ID. Task-target edges are labelled `targets`, without asserting that
the task fixed its Finding. Task result/state combinations must match retained
outcome semantics; unknown or contradictory success claims fail closed.
Functional colours, confidence labels and layout never infer risk or prevention.

Both consumers offer typed URL selection, local detail actions and complete
bounded structured facts alongside the worker-layout view. Learning truncation,
source timestamps and descriptive/non-randomized attribution limits remain
visible. These are current retained views, not historical security reconstruction;
ordinary-hardware and Time Machine acceptance remain separate.
