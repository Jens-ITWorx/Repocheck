# Nexus prototype

The `/nexus` workspace projects the active organisation's canonical browse records
into the Security Universe. Projects, repositories and findings retain their typed
canonical IDs. Layout, grouping, colour and selection do not create findings or
change risk. Unknown or unevaluated risk remains distinct from low risk.

## Navigation and selection

The entity list, spatial view and inspector share one selection. Use a list button
with the keyboard, pick a spatial node, or open `/nexus?focus=<type>:<uuid>`.
Supported focus types are `organisation`, `project`, `repository` and `finding`.
Malformed, ambiguous, missing and inaccessible targets leave selection empty.
Project and finding inspectors link to their existing detail pages; repository
inspectors link to the owning project.

Each domain loads at most 250 records per API page. The structured list displays
25 entities per page. Search covers the loaded projection, not the whole estate.
The domain paging controls replace that domain's current API page. A focused
entity outside these pages is resolved through its tenant-scoped detail endpoint.
Already loaded entities do not depend on an additional detail request. Loaded
counts and relationships are never presented as organisation-wide totals.

The scene validates organisation and typed identity before projection. Switching
connections clears requests, scene data and selection context through the existing
connection gate. A deep link does not grant access to its target.

## Spatial behaviour and fallback

Layout runs in a dedicated worker and uses stable tenant, entity and cluster seeds.
Node instances and edges are batched. Initial framing fits the scene; subsequent
refreshes preserve the camera. A new selection focuses its canonical position.
Reduced motion makes focus immediate and disables damping. Hidden tabs pause
rendering; sustained slow active frames reduce the canvas pixel ratio.

The structured list and inspector remain usable when WebGL, context, chunk loading
or the layout worker fails. Users can also choose structured view explicitly.
No runtime, learning, remediation or external-estate inventory is inferred from
source repository data.

The current Security Universe renderer adds celestial entity shapes, bounded
energy flow and optional bloom. These remain presentation effects over the
same canonical scene; the other signature scenes still need their domain
projections. Reduced quality removes post-processing, and theme/quality changes
release the compositor, both passes and their render targets/materials. The
resource-lifecycle regression exercises real Three disposal events across
repeated mounts without claiming GPU performance acceptance.

## Acceptance evidence

The local S06 build on 7 November 2026 adds the runtime facts API, Runtime
Constellation, runtime Finding Blast Radius and component/SBOM Blast Radius.
The source contract and limits are in [the scene contract](nexus-scene-contract.md).
At this boundary: 52 focused API cases passed with no skips, 285 web cases
passed, the production Next build passed, standard Ruff passed for 408 files,
and standard mypy passed for 368 source files with Next type generation and
TypeScript passing. The genuine API facts fixture was also accepted by the
strict web reader. The production Next → proxy → API/SQLite workflow exercised
runtime scene selection, verified relationships, Finding impact and pinned
historical inventory in reduced motion. Its Docker/scanner inputs remain
explicitly controlled fixtures; this is not native scanner or GPU qualification.

Local proof files are under `.data/release-trust-checks/nexus-*`. The deferred
gates include the large estate aggregation projection, physical hardware,
real backing services, native runtime/executor qualification, historical
security reconstruction and the other signature scenes. Source implementation,
integration and live release remain separate states.

The subsequent local workflow-consumer build adds Remediation Flow and Learning
Convergence with distinct version/task identities, retained verification history,
descriptive caveats and URL selection. The strict readers accepted actual DTOs
from the existing independent-remediation-rescan and convergence API scenarios
(two passing cases); five focused projection cases passed, including contradictory
task-success rejection and explicit nested-history budgets. These consumers are
included in the combined 297-case web suite, production build and standard
types/lint checks recorded with the B01 boundary. Physical scene interaction and
historical reconstruction are still separate acceptance gates.

The subsequent local V02 capture build provides server-assembled immutable
captures for all five scene families and both Blast selectors. At its source
boundary: 26 API/core/migration cases passed, followed by 21 focused transaction/
migration regressions after independent review (each suite without skips).
The web suite passed 318 cases; production Next build, standard Ruff (430 files)
and mypy (388 source files) with Next/TypeScript passed. Six actual local API
capture fixtures pass manifest/scope hashing, typed facts, identity, selection
and worker-layout compatibility checks without any live-state reads.

The production Next → proxy → API/SQLite browser flow captured the runtime
projection, downloaded and verified its exact manifest, recorded a later empty
inventory, compared captures without resolving its canonical Finding, reopened
the earlier workload through time selection, and showed `no_capture` before the
first snapshot. The existing scan, estate, release, Passport and Lab flows remain
in that controlled fixture. Proofs are under
`.data/release-trust-checks/nexus-history-*`; API compatibility fixtures are in
`fixtures/benchmarks/nexus-capture-v1`. Real PostgreSQL concurrency, physical
pruning, backing services, GPU/ordinary-hardware and live release remain deferred.

Pure selector, identity, layout, quality and data-boundary tests are included in
the normal web suite. Managed browser acceptance exercises genuine ingested
fixture records, linked selection, out-of-page detail resolution, foreign and
malformed focus, session changes, mobile layout and keyboard access.

The medium browser benchmark imports the same renderer and worker, with an
explicitly synthetic fixture of 2,000 nodes, 5,000 edges and 25 clusters. It checks
worker time, real renderer counters, canonical canvas picking and context loss.
Benchmark assets are intercepted by the test browser; there is no public benchmark
route and no synthetic benchmark mixed into canonical data.

The acceptance thresholds remain those in [the performance budget](nexus-performance-budget.md).
Headless runner measurements must identify the renderer and do not establish
ordinary integrated-GPU performance. A successful unit suite or build alone is
not complete Slice 9 acceptance or a live release.

`scripts/package-nexus-benchmark.mjs` packages the production renderer and medium
fixture into one offline HTML artifact, including its layout worker. It records
the source commit, tree and input hashes, and refuses dirty tracked source unless
explicitly labelled exploratory. Capture results separate demand-idle gaps from
active interaction, require eight seconds of accumulated motion, and retain
sustained-input stalls in the frame statistics. Hardware-class selection alone
does not certify a device. Render-call CPU time is not total JavaScript/layout or
GPU time, so those budgets still require a separate measurement.

The local renderer presentation pass of 14 November 2026 leaves scene data,
picking and the structured views untouched. It does change the deterministic
layout: project clusters now lie along three spiral arms around the organisation
core, repositories orbit their project in that system's own tilted plane and
findings form a belt outside them. Positions still derive only from tenant,
entity and cluster identity, so an entity keeps its place across refreshes and
unrelated additions, but every position differs from earlier builds. Projects
render as suns, repositories as planets lit by their own sun, and a decorative
dust disc follows the same arm curve; none of it encodes a record. Each planet
has its own drawn orbit, its class follows the orbit (rocky worlds inside, gas
and ice worlds outside, rings on gas giants only), and relationship lines appear
only near the camera or on the selected path. Scenes without an organisation
node are not galaxies: their clusters sit on one close ring, they are lit evenly
and their relationship lines stay visible at every range. Findings are small
rocks that each carry a risk-coloured point with a minimum screen size, and
findings and planets have larger invisible click targets.
The organisation star has a limb-anchored corona that dims as the camera
approaches instead of an unbounded sprite, selection and anomaly glows and flow
packets have a capped screen size, relationship lines fade with distance while
selected paths stay lit, planets and moons turn in their procedural lookup,
a position-seeded subset of planets carries a decorative ring, and the sky is
painted once into a texture. Interactive stages open with one camera descent
that any input or selection cancels and that is excluded from quality sampling;
decorative previews orbit slowly. Reduced motion skips all of it. Checked locally
with the 366-case web suite, TypeScript and the production Next build, plus
exploratory headless captures of the synthetic small and medium fixtures on one
integrated-GPU machine. Managed browser acceptance, physical hardware classes and
the performance budget remain unverified for this pass.
