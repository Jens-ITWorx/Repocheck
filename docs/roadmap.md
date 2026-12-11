# Repocheck Roadmap

Repocheck aims to be a self-hosted workspace where a team can see, per project,
what changed, which action comes first and which evidence justifies a fix or a
release. The Security Universe (Nexus) is the visual entry point; the action
queue, the project dossier and the evidence details carry the daily work.
PostgreSQL remains the canonical source of the facts behind both views.

The [source-of-truth matrix](source-of-truth-matrix.md) defines the semantics of
every feature. This roadmap only defines order and acceptance. "Done" means the
agreed evidence for source, integration or production exists; missing or
incomplete evidence stays visible as an explicit status.

## Current status

| Area | Status | Remaining |
|---|---|---|
| Deployment | A self-hosted production installation runs six services from pinned images through the [standalone runbook](../deploy/standalone/README.md). | Make the release procedure fully reproducible and transferable; minimise the short interruption during a switch. |
| Daily UX | Overview, Nexus, Findings, Scans, Projects and Settings are verified on desktop and mobile widths. | Broader task-based review of deeper and administrative routes, error states, accessibility and large datasets. |
| First project | Repocheck's own repository went through the real source chain: every original finding received verified closure, with evidence and reopen behaviour recorded. | Repeat with other real projects, technologies, roles and scale. |
| Quality | The web suite (591 tests) and API suite (about 3,900 tests) pass. | Root-cause intermittent scan-job lease claims under heavy parallel runs; one reproducible qualification with a complete per-step outcome. |
| Recovery | Database and evidence restore from a snapshot succeeded; images and configuration are pinned for rollback. | Continuous backup monitoring, off-host restore, measured RPO/RTO and a full upgrade/rollback rehearsal including Redis loss. |
| Identity | Native OIDC administrator sign-in and session persistence are proven; an isolated SSO rehearsal covers several roles and tenant isolation. | Live provider roles per profile, project assignment, role change, revocation and the full session lifecycle. |
| Release trust | Own source is Apache-2.0. The release standard describes a project-owned Ed25519 signing key. | Working signing environment, builder trust, production signing, rotation and independent verification of a real release and export. |
| Advanced features | Source and interfaces include the Collector, Git assessments, governance, provenance, lessons, MCP, Agent Lab and Nexus scenes. | Each native or provider acceptance is delivered separately. A visible route or test fixture does not prove operational activation. |

## Delivery waves

| Wave | Priority | Outcome | Can start when |
|---|---|---|---|
| 1. Self-hosted production platform | P0 | One protected source line, reliable quality checks, observable deployment and recovery | Now |
| 2. Real project pilot and daily UX | P0/P1 | Several projects routinely scanned, prioritised, fixed and traceable | From the proven baseline, one tested integration at a time |
| 3. Evidence-driven releases | P1 | A real PR check and a signed release with a verifiable Security Passport | One complete project chain and a designated project builder |
| 4. Runtime, supply chain and Nexus | P1/P2 | Validated host and artifact relationships, usable on ordinary hardware | Data and proof contracts from waves 2 and 3 |
| 5. Lessons, agents and sandboxes | P2 | Bounded assistance with independent evidence and verifiable outcomes | Stable triage and evidence chain; own qualification per sandbox |
| 6. Public demo and v1.0 | P1 exit gate | Hands-on demo, independently installable release and formal acceptance | All v1 criteria proven, or publicly and explicitly revised before release |
| 7. After v1.0 | P3 | Targeted extensions backed by a tested product need | v1.0 and a separate scope decision |

P0 is required for further production use and the real project pilot. P1 is
required for the public v1.0. P2 can be prepared in parallel and is only offered
once its own qualification passes. Waves are acceptance boundaries, not calendar
promises about provider or infrastructure dependencies.

### 1. Self-hosted release, quality and operations

| Card | Work | Acceptance evidence |
|---|---|---|
| P01 | Reproduce early `claim_job` failures with PostgreSQL diagnostics and fix the proven cause; run the release-workflow browser journey. | Durable processing stays correct with delayed or duplicate Redis wake-ups; repeated full runs pass without exclusions or manual reruns. |
| P05 | Qualify a fixed Linux builder, exact tool and service pins, unit/integration/browser/SSO/worker/demo/dogfood checks and per-image scans and SBOMs. | One reviewable release package with Git tree, six image identities, results, known findings and a rollback reference. Any failing mandatory step blocks promotion. |
| P06 | Product-owned deployment rights, release lock, partial-transfer handling, preflight and unambiguous fallback. | A failed candidate start-up returns to the last healthy version; a successful roll-out records the measured interruption and actor. |
| P07 | OIDC for all agreed role profiles; browser/API access per project; login, refresh, deep link, logout, disabled user, revoked role, two tenants and last admin. | The auth and permission matrix has positive and negative proofs; access after revocation is refused server-side. |
| P08 | Alerts for backup age, restore failures, disk, RAM, queue age, failed jobs and object store; encrypted off-host copy and clean-host restore. | Monitoring with a received test alert; rebuild of database, objects and configuration with hash checks and measured RPO/RTO. |
| P09 | Record a load profile and operating envelope; rehearse upgrade with migration, schema-aware rollback and recovery after interruption. | A failed preflight leaves production running; documented RAM, swap, I/O, disk, p95 and availability measurements. |
| V01 | Review API stability, error codes, pagination, deprecation, migration compatibility, role management and audit filtering. | OpenAPI contract and compatibility tests cover the supported upgrade paths. |

See the [standalone runbook](../deploy/standalone/README.md),
[testing and quality](testing-and-quality.md), [SLO and recovery](slo-retention-recovery.md),
[RBAC](rbac-permission-matrix.md) and [release policy](release-and-versioning.md).

### 2. Project pilot, Findings and daily experience

| Card | Work | Acceptance evidence |
|---|---|---|
| P04 | Make the Repocheck self-scan repeatable for the exact source commit and the published images. | One repeated run needs no broad shared rights; repository and image data stay separately traceable. |
| D01 | Exercise scan comparison over the same scope and different profiles. | Deep links open exact scan pairs; a missing or failed report closes nothing. |
| D02 | Operate one real managed intelligence feed with snapshots, stale/unknown states and retries. | Working refresh and provider outage shown; valid evidence is kept and priorities update reproducibly. |
| D03 | Validate risk factors, context, SLA, next action and human explanation from portfolio to Finding. | Detail view and queue explain the same priority. |
| D04 | Extend the Overview with expired exceptions, failed gates or scans and verified recent fixes. | Provable counts; zero/unknown/stale shown correctly. |
| T01–T03 | Owner, status, deadline and bulk triage; exceptions with a second reviewer; remediation verified only by an independent scan. | Self-reporting, a merge or a ticket never closes a Finding; a valid follow-up scan closes it with evidence. |
| T04 | Onboard two more approved projects with different dependency models. | Three source-bound project chains through the UI and a repeatable onboarding checklist. |
| V03 | Design and copy review on real data; keyboard, focus, contrast, zoom, screen reader and reduced motion. | Core routes fully operable without a mouse; targeted WCAG 2.2 AA acceptance for the core routes. |

See [UX](ux-information-architecture.md), [scan comparison](scan-comparison.md),
[triage](finding-triage.md) and [remediation](finding-remediation.md).

### 3. Governance, provenance and Security Passport

| Card | Work | Acceptance evidence |
|---|---|---|
| G01 | Validate policy versioning, observe mode, exceptions, stricter activation, fallback and deterministic replay. | Replay reproduces the original decision byte for byte. |
| G02 | Connect one real Gitea repository for scan and policy feedback, starting in advisory mode. | Status is bound to the exact repository, PR and SHA; an older result can never turn a new head green. |
| G03 | Readiness per artifact digest with current SBOM, scan, exceptions and trust. | An example release passes one valid block, one remediation route and one successful evaluation. |
| E01 | Link real build claims to source commit, exact OCI manifests, materials and test results. | Independent verification connects source, image/SBOM, test result and statement; missing claims stay open gaps. |
| E02 | Signing identity with a builder-bound trust root; key rotation, revocation and verification by a separate verifier. | A real artifact digest is signed and verified; wrong root, digest or revoked key is refused. No key material in the repository. |
| E03 | An immutable Security Passport for one accepted production version with evidence gaps and offline verification. | A third party can verify export, provenance, policy and evidence links. |

See [Gitea checks](gitea-checks.md), [release readiness](release-readiness.md),
[artifact evidence](artifact-evidence.md), [Security Passport](security-passport.md)
and [signing and distribution](release-and-versioning.md).

### 4. Software supply chain, runtime and Nexus

| Card | Work | Acceptance evidence |
|---|---|---|
| S01–S02 | Import real CycloneDX and SPDX SBOMs from at least two build chains; version-bound reprocessing. | The same component across artifacts stays traceable; duplicate imports and missing versions are explicit. |
| S03 | Validate component impact, dependency paths and proven config → manifest → artifact → SBOM links. | From a concrete dependency to affected artifacts and back to evidence. |
| S04–S05 | One authorised Linux/Docker host as an opt-in Collector pilot; native Trivy/Docker scans of running artifact digests. | Hosts only see their own inventory; lost connections show stale/unknown; no inference from mutable tags. |
| S06, V02 | Finish all Nexus scenes with real Collector/SBOM chains and larger portfolios. | The same traceable relationships in 3D and in tables; predictable degradation and a structured fallback. |
| P02 | Measure the Security Universe on an ordinary laptop and phone. | Recorded browser/GPU/viewport data; software-renderer and physical hardware results kept separately. |

See the [Collector protocol](collector-protocol.md), [runtime artifact links](runtime-artifact-links.md),
[Nexus scenes](nexus-scene-contract.md) and the [performance budget](nexus-performance-budget.md).

### 5. External assessments, lessons, agent integrations and Agent Lab

| Card | Work | Acceptance evidence |
|---|---|---|
| D05 | Qualify passive public Git assessment of source and dependencies without executing project code. | One pre-selected public repository is assessed at an exact SHA through the normal chain. |
| L01–L04 | Curated lessons, local semantic search, candidate lessons from proven patterns and measured reuse. | A second curator reviews lessons; no automatic promotion from model output; every number states its window and missing evidence. |
| A01–A03 | Read-only MCP tools in a real client, scoped agent tasks and independent verification of agent proposals. | Correct scoped reads and refusals; an agent can never validate its own outcome. |
| A04 | Connect individual MCP clients, each with its own scoped identity. | Positive and negative journeys per client, revocation and a clear fallback. |
| B01–B03 | Lab challenges, native executor/evaluator qualification and controlled comparisons of provided candidates. | Only purpose-specific qualification enables execution; reports support only conclusions the trial can carry. |

See the [assessment sandbox](external-assessment-sandbox.md), [Agent MCP](agent-mcp.md),
[agent security contract](agent-security-contract.md), [lessons](security-learning-engine.md)
and [Agent Lab](agent-lab.md).

### 6. A complete public v1.0

| Card | Work | Acceptance evidence |
|---|---|---|
| P03 | Shape the synthetic demo into short stories: from first scan to fix, from component to impact, from release decision to Passport. | Controlled reset and data scoping in a separate environment; no production data or real credentials. |
| V03 | Help, onboarding, terminology, first-run, error feedback and an operator guide; supported configurations and browsers. | A new operator installs, uses and recovers the platform with the runbooks. |
| V04 | Freeze one candidate against the [v1 acceptance criteria](product-specification.md#10-v1-acceptance-criteria) with changelog, upgrade/rollback, security contact, versioning policy, compatibility matrix, licences, SBOM, attestation and evidence index. | Clean install and upgrade succeed; formal acceptance per core card; independent digest verification. |

The distribution must include, per exact image, the applicable notices, sources
and build instructions for bundled third-party services such as Redis and MinIO.

### 7. After v1.0

| Cards | Theme | Entry condition |
|---|---|---|
| X01–X03 | Semgrep/SARIF, CodeQL enrichment, Grype/Syft | Robust mapping, coverage, deduplication and licence review per import profile. |
| X04 | Optional defensive DAST integration | Separate product decision on allowed targets and test windows; no public scanning feature. |
| X05 | VEX import and export | Chosen trust profile, scope, validity and impact on current evidence. |
| X06–X07 | Notifications and ticket integration | One channel with idempotent delivery first (source: a webhook or ntfy outbox for work, exception, scan and Gitea status events; a received live notification is not yet proven), then one ticket system with bounded mapping. |
| X08 | Compliance evidence views | One framework and version at a time, reporting coverage and evidence gaps. |
| X09–X10 | Graph store or hosted multi-organisation edition | Graph store only after a measured PostgreSQL limit; hosting assessed separately. |
| X11 | Private GitHub App and upstream change watch | Explicit provider consent and per-installation credential scope. |
| X12 | More Docker hosts, then containerd/Kubernetes | Native Docker parity first, then separate adapter and controller evidence. |

## Release acceptance targets

| Measure | Target |
|---|---|
| Core availability | 99.5% per month, measured with external health and API probes. |
| API and policy | p95 Finding list < 500 ms, detail < 300 ms, project summary < 500 ms, policy evaluation < 1 s with evidence ready. |
| Scan and queue | p95 ingest acknowledgement < 2 s after upload; common Trivy reports < 50 MiB processed in < 2 minutes under normal load. |
| Recovery and capacity | Baseline RPO ≤ 24 hours and RTO ≤ 4 hours, with proven off-host recovery. |
| Intelligence and Collector | Feeds refreshed at least daily; heartbeat 60 s, stale after three missed heartbeats. |
| Nexus | Medium scene of 2,000 nodes / 5,000 edges with worker layout < 500 ms; 60 FPS target, 45 FPS floor, adaptation below 30 FPS. |
| UX and accessibility | Tasks completed with touch and keyboard, including unauthorised, empty and error states. |
| Evidence and isolation | Every closed Finding backed by an independent source with sufficient coverage; zero cross-tenant reads or writes in explicit negative tests. |

## Delivery philosophy

Build vertical slices that produce useful end-to-end behavior early.

Do not spend months building infrastructure before the first real Trivy report can be ingested and explored.

## Milestone 0 — Foundation

Goal: make architecture and delivery rules explicit.

Deliverables:

- product specification
- domain model
- threat/trust model
- API/integration direction
- UX information architecture
- Nexus 3D visual language, motion system and renderer architecture
- repository structure
- CI baseline
- architecture decision records
- API/ingestion contract
- scanner normalization/finding identity contract
- initial logical database schema
- collector protocol and external assessment sandbox
- RBAC and agent security contracts
- risk/policy model and workflow state machines
- Nexus scene contract and performance budget
- engineering, release, SLO/retention and adapter standards
- reproducible demo dataset specification

Exit criteria:

- no unresolved foundational contradiction
- implementation boundaries are clear
- v0.1 slice can be built without redesigning the model
- implementation-readiness checklist is satisfied for the documentation foundation
- source-of-truth matrix identifies authoritative contracts

See [v0.1 implementation plan](v0.1-implementation-plan.md) for the executable vertical-slice sequence.


## v0.1 — Trivy Ingestion

Goal: ingest real scan data and make it explorable.

Deliver:

- API skeleton
- PostgreSQL schema/migrations
- object storage abstraction
- project/repository inventory
- scan model
- Trivy JSON adapter
- vulnerability observations
- canonical findings
- basic Findings Explorer
- project scan history
- ingest authentication/idempotency
- seed/demo dataset
- Nexus prototype shell with synthetic estate, stable camera and selection/inspector synchronization
- reduced-motion baseline

First useful workflow:

```text
Trivy -> Repocheck ingest -> scan -> findings -> project UI
```

## v0.2 — Diff & Risk Intelligence

Goal: move from a report viewer to security intelligence.

Deliver:

- scan comparison
- new/resolved/regressed classification
- risk model v1
- explainable factor contributions
- threat-intelligence enrichment abstraction
- age/SLA handling
- portfolio overview
- project posture
- external public Git repository assessment MVP
- immutable commit resolution for remote assessments
- isolated non-executing repository scan workflow

## v0.3 — Triage & Remediation

Goal: operationalize findings.

Deliver:

- finding state machine
- assignment/ownership
- remediation records
- fix availability
- before/after evidence
- rescan verification
- exception workflow
- expiry handling
- audit timeline

## v0.4 — Supply Chain Graph

Goal: understand where vulnerabilities exist and how software was assembled.

Deliver:

- CycloneDX ingestion
- SPDX ingestion
- component catalog
- component occurrences
- dependency relationships
- artifact/SBOM linkage
- blast-radius queries
- Software Graph UI
- shared-component analysis
- Repocheck Collector registration
- Docker/Unraid host inventory
- running container and unique image-digest discovery
- scan selected/all running production images
- runtime-to-image finding correlation
- Runtime Constellation scene
- Blast Radius scene with semantic LOD and clustering

## v0.5 — Governance

Goal: enforce explainable security policy.

Deliver:

- policy model/versioning
- CI baseline policies
- release policies
- policy evaluation API
- Gitea status/check integration
- block/warn/pass decisions
- exception-aware evaluation
- release readiness view

## v0.6 — Security Learning

Goal: prevent recurring mistakes.

Deliver:

- SecurityLesson model
- manually curated lessons
- task-time retrieval
- pgvector index
- lesson-use tracking
- candidate lesson generation
- recurrence analytics
- agent context package API
- Learning Convergence Nexus scene

## v0.7 — Agent Remediation

Goal: connect intelligence to coding agents safely.

Deliver:

- remediation context package
- agent task/run attribution
- Gitea branch/PR references
- Codex and ChatGPT/ProjectBrain integration
- independent verification gate
- security delta view
- Remediation Flow Nexus scene
- lesson feedback

## v0.8 — Agent Lab

Goal: measure secure AI-assisted engineering under controlled conditions.

Deliver:

- benchmark challenge format
- isolated run executor
- functional test contract
- security evaluation contract
- model/harness metadata
- with/without lesson experiments
- reproducible comparison UI

## v0.9 — Evidence & Provenance

Goal: prove release security state.

Deliver:

- SBOM evidence
- provenance ingestion
- signature verification abstraction
- attestation ingestion
- immutable evidence references
- Security Passport
- release evidence exports

## v1.0 — Productization

Goal: polished self-hostable platform.

Deliver:

- hardened auth/RBAC
- scoped service tokens
- complete audit views
- backup/restore documentation
- documented upgrade process
- operational observability
- performance baselines
- public-safe demo deployment
- stable API v1
- stable initial MCP surface
- deployment guide
- security review
- dogfooding against Repocheck itself
- Security Universe polished as the signature product surface
- Security Time Machine
- adaptive quality/performance benchmarks
- complete structured fallback and accessibility parity for Nexus

## Post-v1 candidates

- Semgrep adapter
- CodeQL/SARIF improvements
- Grype/Syft adapters
- OWASP ZAP/DAST
- richer VEX workflows
- notification integrations
- external issue/ticket systems
- advanced compliance evidence mapping
- dedicated graph store if justified
- multi-organisation hosted edition if ever desired
- private GitHub App assessment integration
- upstream release/change watch for tracked third-party projects
- multi-host Docker and containerd/Kubernetes collectors
- runtime drift and image-upgrade intelligence

## Cross-cutting quality gates

Every milestone should consider:

- migrations
- backward compatibility
- authorization
- auditability
- demo-mode safety
- observability
- documentation
- tests
- data retention
- performance

## Explicit non-goal

Do not turn each milestone into a release-blocking full-suite security marathon for every code slice.

Use tiered validation:

### Fast development gate

- formatting/lint
- targeted tests
- lightweight security checks

### PR/review gate

- full relevant unit/integration tests
- changed-surface security checks
- policy evaluation

### Artifact/release gate

- build
- full artifact/container scan
- SBOM
- release policy
- required attestations

### Scheduled deep checks

- portfolio-wide rescans
- deeper security analysis
- stale exception review
- vulnerability intelligence refresh
