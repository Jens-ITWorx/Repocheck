# Demo Dataset Specification

## Goal

The public/demo mode must demonstrate the full Repocheck product without exposing real infrastructure.

The dataset is synthetic, deterministic and story-driven.

## Dataset identity

Version:

```text
demo-v1
```

A seed version fully determines:

- entity IDs where practical;
- project names;
- findings;
- scan history;
- runtime inventory;
- remediation history;
- lessons;
- agent runs;
- release evidence.

Resetting demo restores the canonical seed.

### Optional canonical workflow stories

The offline seed/reset command can opt in with `--stories canonical-workflows-v1`.
Without that option, demo-v1 definitions, their digest and the default seed remain
unchanged. The optional profile has its own `story_definition_digest()`, bound to
the base definition digest. It requires the same isolated, owned demo boundary.

This profile adds actual canonical domain records:

- Atlas has a remediation created against the positive baseline, a separately
  registered fix revision and independently issued clean scan, a server-computed
  verification, and a later scan on a separate regression revision. Historical
  verification is retained while the subsequent regression remains visible.
- A synthetic human author proposes two evidence-linked lessons. A different
  synthetic human reviewer approves one; the other remains proposed.
- The policy service records clean-versus-baseline and regression-versus-clean
  evaluations. The seed stores their computed decisions rather than assigning
  success labels.
- A synthetic artifact digest has a release evaluation and a metadata Passport
  issued through canonical services. The artifact deliberately has no retained
  artifact scan, SBOM or signing evidence. Its Passport preserves those gaps;
  it demonstrates inspection and export, not release approval or clean status.

Both human identities are scoped to the demo organisation and have no credentials,
federated identity, bearer token or browser session. No agent outcome, accepted
Agent Lab result, real provider transaction or native executor qualification is
created by this profile.

After all stories succeed, the seed records one `demo.stories.seeded` audit event
attributed to the reviewer. Its typed `demo-story-index-v1` payload contains the
profile digest and actual domain IDs and outcomes; the same payload is returned
under `semantic_summary.domainStories`. It is a seed-time index. Canonical detail
screens remain authoritative for subsequent changes.

### Optional synthetic runtime estate

`--stories canonical-estate-v1` composes the workflow profile with bounded,
canonical Collector inventory. Its separate estate-definition digest binds the
workflow digest and exact synthetic inventory projections. Neither existing
profile's definition changes.

The profile enrolls `nova-01` and `nova-02` with the inventory-only
`docker-list-v1` grant, records one heartbeat per host, then submits three complete
inventory snapshots through normal services. Two `nova-01` snapshots show a
changed Atlas config, a disappeared telemetry workload and an appeared Beacon
workload. The two Forge workloads on `nova-02` share one exact config digest.
These generate ordinary immutable snapshots and drift events for Runtime and
Nexus views. They do not link config digests to registry manifests or releases.

Enrollment and Collector token strings remain only in memory; protocol services
retain their normal hashes. No raw credential enters the index or audit payload.
No scan grant, runtime scan, Docker access or live heartbeat process is created.
Freshness therefore becomes stale normally after seeding. A final
`demo.estate.seeded` audit records the typed `demo-story-index-v2`, including actual
host/snapshot references, `assessmentScope: inventory_only` and `overallClean: null`.

The estate profile also creates two real server captures of the same `nova-01`
Runtime Constellation scope: after its first inventory, and after its second.
Their actual UUIDs and shared scope digest are included in the required `history`
index section. Each capture stores canonical manifest evidence and inventory
source pins through the normal capture service. Time Machine opens, exports and
compares these retained projections; it does not reconstruct arbitrary past state.
Because vulnerability coverage is unassessed, partial-projection absences remain
unknown and are never presented as resolved Findings or proven deletions.

## Synthetic organisation

```text
Northstar Labs
```

This name is fictional and must not overlap with real private infrastructure.

## Projects

### Atlas API

Python/FastAPI service.

Purpose:

- demonstrate dependency vulnerability;
- remediation flow;
- release passport.

### Horizon Web

TypeScript/Next.js application.

Purpose:

- demonstrate secret detection;
- repository finding;
- policy block.

### Beacon Gateway

Containerized edge/API gateway.

Purpose:

- internet-exposed runtime risk;
- critical blast radius.

### Forge Worker

Background worker.

Purpose:

- shared vulnerable component;
- runtime image deduplication.

## Runtime hosts

### nova-01

Synthetic production Docker host.

Workloads:

- atlas-api
- beacon-gateway
- redis
- postgres
- telemetry-agent

### nova-02

Synthetic secondary host.

Workloads:

- forge-worker-1
- forge-worker-2
- reverse-proxy

## Required demo scenarios

# Scenario A — Critical Blast Radius

Finding:

- fictional or safely represented vulnerability fixture;
- severity critical;
- known-exploited flag in synthetic threat intel;
- affected component inside Beacon Gateway;
- internet exposed;
- two runtime occurrences.

Story:

1. new finding arrives;
2. Security Universe pulses;
3. user selects finding;
4. Blast Radius reveals component -> image -> workloads -> production exposure;
5. Risk Score becomes Immediate;
6. remediation references safe fixed dependency/image;
7. validation/rescan succeeds;
8. finding collapses to resolved/historical state;
9. release policy passes.

## Scenario B — Runtime Drift

- Forge Worker tag points to newer digest;
- one running workload remains on old digest;
- old digest has two high findings;
- new digest resolves them.

Story:

1. Runtime Constellation highlights drift;
2. same tag maps to old/new digest history;
3. user compares scans;
4. upgrade candidate appears;
5. second workload already healthy;
6. first workload remains action item.

## Scenario C — Secret Policy Block

Horizon Web contains a dummy token fixture guaranteed to be non-functional.

Story:

1. repository scan detects dummy secret;
2. finding appears;
3. PR policy blocks;
4. remediation removes token and references environment configuration;
5. rescan passes;
6. policy becomes pass.

The dummy value must not resemble a valid real credential more than necessary for scanner testing.

## Scenario D — Learning Convergence

Historical findings:

- six root-container misconfigurations across synthetic services;
- five successful remediation records;
- one false-positive/exception case.

Story:

1. findings converge;
2. candidate lesson is shown;
3. lesson becomes validated/active;
4. later agent task receives lesson;
5. subsequent task does not reintroduce pattern;
6. Agent Lab contains controlled with/without lesson comparison.

## Scenario E — External Adoption Review

Tracked synthetic external repository:

```text
aurora-cache
```

Results:

- no secrets;
- several high vulnerabilities;
- one license concern;
- newer release available.

Story:

- compare assessed revisions;
- show improvement/degradation;
- demonstrate ownership classification as third-party.

## Scenario F — Security Passport

Atlas API release `v2.4.0`.

Evidence:

- source revision;
- successful tests;
- SBOM;
- vulnerability scan;
- no secret findings;
- provenance fixture;
- signature fixture;
- release policy pass.

UI builds a complete Security Passport.

## Finding distribution

Seed should contain enough noise to make filters realistic, for example:

- 4 immediate
- 12 severe
- 30 high
- 45 moderate
- 20 low

Not every finding needs rich story content.

## Scan history

At least 30 days synthetic history.

Include:

- daily/scheduled runtime scans;
- release scans;
- regressions;
- resolved issues;
- threat-intelligence-driven risk change without code change.

## Agent runs

Include several models/harness labels that are explicitly synthetic.

Do not present them as measured claims about real products unless backed by real controlled runs.

Demo labels may be:

- Agent Alpha
- Agent Beta
- Local Coder

## Agent Lab fixture

Challenge:

```text
Build secure file upload endpoint
```

Two conditions:

- baseline;
- with Repocheck lessons.

Store deterministic fixture outcomes for demo narrative, clearly labeled synthetic.

## Nexus layout fixtures

Seed stable scene anchors so screenshots and visual regression tests are reproducible.

Provide:

- Security Universe medium fixture;
- Runtime Constellation fixture;
- Blast Radius fixture;
- Learning Convergence fixture.

## Forbidden strings check

Demo build fails if seed/output contains configured forbidden patterns:

- real private domain names;
- private repository names;
- real internal hostnames;
- real usernames;
- real project identifiers;
- known token prefixes/values from production configuration.

## Demo actions

Real infrastructure mutations disabled.

Allowed simulated interactions:

- start synthetic remediation;
- advance scenario state;
- rerun synthetic scan;
- reset demo.

Simulation state is isolated per demo session or resettable.

## Documentation

Each showcase scenario gets a short narrative for portfolio viewers, but normal product navigation remains usable without the narrative.
## Additive canonical platform story

The opt-in `canonical-platform-v1` profile composes the unchanged
`canonical-estate-v1` story with a bounded, credentialless synthetic agent task.
Its story index is `demo-story-index-v3`; the earlier v1/v2 indexes and definition
digests remain unchanged. The task uses the normal preparation and retained
context/retrieval services for the existing regressed Finding and reviewed
lesson. It remains `prepared`: no provider/model/harness is started, no remote
branch or PR is created and no external consumer is claimed as verified.
An independent human reviewer records the normal evidence-only
`inconclusive / pull_request_not_linked` outcome. The task does not resolve or
change the Finding or earlier remediation. Its service identity has no API token.

The v3 index adds `agents` with task, agent identity, Finding, frozen context
digest and outcome identities; explicit `providerInvoked:false`,
`modelInvoked:false` and `externalConsumerVerified:false` fields preserve the
boundary. The guide opens the existing Finding task panel and agent management,
not a fabricated task-detail route. No actual model/provider call is required.

