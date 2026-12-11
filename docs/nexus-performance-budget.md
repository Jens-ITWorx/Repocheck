# Repocheck Nexus Performance Budget

## Goal

Nexus should be visually exceptional without becoming a benchmark demo that only performs well on a high-end development GPU.

The public portfolio experience must remain usable on ordinary modern laptops.

## Supported quality tiers

### Ultra

For high-end discrete GPUs.

### High

Default for capable discrete/integrated systems after capability check.

### Balanced

Default fallback for ordinary laptops or larger scenes.

### Reduced

Low animation/effect profile before falling back to structured topology.

### Structured fallback

No 3D dependency required for usability.

## Target frame behavior

During active pointer/camera interaction:

- target: 60 FPS;
- acceptable typical floor: 45 FPS;
- sustained <30 FPS triggers adaptive degradation.

Idle scenes may render less frequently when nothing meaningful changes.

## Main-thread budget

During interaction, aim for:

- <8 ms typical JavaScript/layout work per frame;
- expensive graph layout offloaded to worker;
- no large synchronous JSON transformations in render loop.

## GPU/draw-call budget

Initial targets to validate empirically:

### Portfolio LOD

- <= 150 draw calls preferred;
- <= 250 hard warning threshold.

### Focused investigation

- <= 250 preferred;
- <= 400 hard warning threshold.

Use instancing/batching for repeated nodes.

Budgets are test targets, not excuses to reduce semantic correctness.

## Logical scene benchmark fixtures

### Small

- 250 logical nodes
- 500 logical edges
- 5 clusters

Expectation: render mostly individual objects.

### Medium

- 2,000 logical nodes
- 5,000 logical edges
- 25 clusters

Expectation: LOD/edge aggregation active.

### Large

- 10,000 logical nodes
- 25,000 logical edges
- 100 clusters

Expectation: never render all logical objects simultaneously. Portfolio view is aggregated.

The renderer uses a bounded overview once the current quality tier exceeds its
individual node or edge budget. At Balanced, it draws up to 400 entities, 600
exact arcs, 96 group marks and 160 bundles. Group marks summarize positions of
entities hidden at that detail level. Bundles summarize existing links between
those groups and have no selection or evidence identity. Selecting an entity
gives priority to its canonical neighbors and cluster within the same budget.
With no entity selected, zoom toward a rendered group to reveal its local
entities and exact relationships. Zooming out returns that group to the overview.
The entry and exit thresholds differ so small camera movements do not toggle the
detail level repeatedly.
The structured view keeps the complete loaded projection. The synthetic Large
fixture exercises the renderer limits separately from physical GPU acceptance.
Build its offline hardware probe with
`node scripts/package-nexus-benchmark.mjs --fixture large --output dist/nexus-large.html`.
The default package continues to use the medium fixture and its own layout target.

### Estate stress

- 5 Docker hosts
- 500 running workloads
- 300 unique image digests
- 10,000 component occurrences
- 2,500 findings

Used for runtime/blast-radius query and scene generation benchmarks.

## DOM budget

Do not mirror every 3D node as visible DOM.

Accessible structured list is virtualized/paginated as needed.

Persistent DOM overlays should remain small.

## Label budget

At global view:

- cluster labels;
- selected entity;
- immediate/high-priority highlights.

Never draw thousands of text labels.

## Particle budget

Particles are semantic.

Initial maxima per quality tier:

- Ultra: 4,000
- High: 2,000
- Balanced: 750
- Reduced: 0

Only visible/active paths receive particles.

## Animated edge budget

Simultaneously animated edges:

- Ultra: <= 250
- High: <= 120
- Balanced: <= 40
- Reduced: 0

Selection path takes precedence over ambient activity.

## Post-processing

Default maximum passes:

- High/Ultra: 2 lightweight passes;
- Balanced: 0–1;
- Reduced: none.

Bloom must be tightly thresholded.

## Memory

Client should avoid retaining historical scene snapshots indefinitely.

Time Machine uses:

- current snapshot;
- bounded adjacent delta/cache;
- server retrieval for distant history.

Release GPU resources when leaving scenes.

## Adaptive quality triggers

Measure rolling frame time.

Example policy:

- >22 ms median for sustained window -> reduce particles/post-processing;
- >28 ms -> reduce edge animation and label density;
- >33 ms -> lower geometry/detail tier;
- continued degradation -> offer/activate Reduced;
- context loss/repeated failure -> structured fallback.

Recovery upward is conservative to avoid oscillation.

## Device capability

Initial quality selection may consider:

- WebGL version/capabilities;
- device pixel ratio;
- renderer info where safe;
- viewport size;
- prior measured frame time.

Do not fingerprint users beyond what is necessary for local rendering decisions.

## Resolution scaling

Allow internal canvas pixel ratio to reduce independently of DOM UI.

Cap device pixel ratio for expensive scenes.

UI text in DOM remains crisp.

## Loading budget

First meaningful UI should not wait for full 3D initialization.

Sequence:

1. shell/overview data;
2. action queue/summary;
3. Nexus skeleton;
4. scene materialization.

If renderer loads slowly/fails, structured content remains usable.

## Layout budget

Medium scene initial layout target:

- <500 ms worker compute after data available.

Incremental updates:

- prefer <100 ms compute for local changes.

Large scene uses aggregation; do not attempt full force convergence interactively.
Each layout worker handles one scene. The client terminates it after a result,
failure, five-second deadline or scene replacement. A timed-out job cannot
replace the structured view with a late result.

## Network

Scene APIs return only required fields for selected LOD/scope.

Avoid shipping complete SBOM/component graph when global estate only needs aggregates.

Compression enabled.

## Battery/visibility

When tab hidden:

- pause animation loop where possible;
- stop particles;
- suspend idle camera.

When browser indicates reduced motion/data/energy constraints where available, honor conservatively.

## Benchmark hardware classes

Validate at least:

### Class A — ordinary laptop

Modern integrated GPU, 16 GB RAM.

### Class B — midrange desktop

Mainstream discrete GPU.

### Class C — high-end workstation

Used for Ultra but not minimum bar.

The project owner's high-end GPU is useful for development, not the baseline product requirement.

## CI/performance regression

Maintain deterministic synthetic scenes.

Track:

- scene build time;
- worker layout time;
- draw calls;
- triangle/instance counts;
- memory estimate;
- interaction frame-time sample where browser automation allows.

Meaningful regressions require explanation.

## Definition of acceptable

The history viewer keeps the selected capture and, when requested, one baseline.
List results are summaries; there is no preload of all historical graphs. Each
historical projection and diff retains the 2 MiB / 2,000-node / 5,000-edge bounds,
and unsupported, expired or unavailable captures do not trigger a live-scene
replacement. Scope changes and session changes discard previous query data.
Physical memory, FPS, scene switching and context-loss measurements still require
their ordinary-hardware evidence.

The detailed S06 runtime projection enforces hard response bounds before rendering:
five explicit hosts, 1,000 loaded host/config/Finding relations, 2,000 projected
nodes, 5,000 projected edges and 2 MiB of JSON. Counts are conservative before
renderer deduplication. Exceeding a bound returns `409 NEXUS_BUDGET_EXCEEDED`;
it never reports a truncated scene as complete. The error offers the ordinary
paged host inventory. Component impact retains its 500-occurrence bound and
explicit truncation, with at most ten dependency paths and sixteen edges per
requested path search in the web consumer.

The separate `nexus-runtime-overview-v1` structural projection groups individual
workloads and positive Finding relations into actual host/config nodes. Its
1,000-node ceiling keeps the 5-host/500-workload/300-config/2,500-Finding scenario
at 305 nodes and 300 edges. This is source-level aggregation, not a measured FPS
or hardware acceptance. Larger config inventories fall back to actual host nodes
with exact verified inventory totals, null security assessment and explicit
`detail_budget` coverage. Paged host inventory remains the drilldown.

The overview does not construct the detailed scene and discard its nodes. It
counts each verified, bounded inventory manifest once and retains only image
identities/counts. It consumes at most one verified retained scan at a time,
under the existing 1,000-Finding per-config verification bound and a 25,000
source-relation budget across the request. It does not fetch all current Finding
rows or expose their individual identities. A source-budget excess leaves that
config's scan/counts unknown; integrity failures still fail closed. No mutable
tag, RepoDigest or Docker config becomes an artifact binding through aggregation.
The response remains bounded to 2 MiB, and its structured table pages 50 config
summaries at a time. No reference dataset is reduced to claim native acceptance.

Physical qualification of the full stress scenario, scene-switch memory,
draw calls and ordinary-hardware interaction budgets remains open. Existing
Time Machine projections and bytes are unchanged; this additive overview has no
capture selector or historical reconstruction authority.

Nexus is not accepted merely because screenshots look impressive.

It must:

- remain controllable during animation;
- degrade gracefully;
- preserve data correctness;
- retain structured fallback;
- meet measured budgets on ordinary hardware.
