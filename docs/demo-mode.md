# Portfolio Demo Mode

## Purpose

Repocheck is intended to be a strong portfolio showcase, but the real platform contains sensitive security and infrastructure information.

Demo mode provides a realistic interactive product experience without exposing production data.

## Principle

**Demo mode is synthetic by design.**

Do not implement it as:

> production database + hide sensitive columns

Use an isolated dataset boundary.

## Optional canonical workflow profile

`--stories canonical-evidence-v1` composes the unchanged platform profile with
normal provenance registration, a separate blocked `release-verified-v2` decision,
its metadata Passport, an authenticated artifact-test claim and an additive
Passport supplement. The synthetic bare provenance is unsigned; no signing keys,
model/provider calls or native execution qualifications are introduced. The claim
declares one passed case and one failed case, with both independent-execution and
source-to-artifact verification gaps intact. Its `demo-story-index-v4` guide opens
the exact retained supplement using its ID and both manifest digests. It also opens
the release and provenance screens. The earlier gap
Passport and all default/v1/v2/v3 definitions and digests remain unchanged.

`--stories canonical-platform-v1` composes the estate profile with a prepared
synthetic agent task and retained lesson retrieval. The normal independent
verifier records `inconclusive / pull_request_not_linked`; no model, provider,
harness, remote branch or PR runs. Its agent identity has no API token. The v3
guide opens the existing Finding task panel and agent management. The original
workflow/estate profiles and their definition digests remain unchanged.

For the offline demo seed/reset CLI, `--stories canonical-workflows-v1` adds
canonical remediation, reviewed/proposed lesson, policy-decision and gap-Passport
stories. This is opt in; the default demo-v1 seed and definition digest do not
change. The option does not expose a seed/reset HTTP operation and does not relax
the existing owned database, evidence bucket or queue checks.

All new records are synthetic and confined to the demo organisation. A distinct
credentialless author and reviewer preserve lesson-review separation. Remediation
verification comes from an attributable clean scan at the submitted fix revision,
followed by an independently retained regression scan. Policy decisions are
computed by the real evaluator. The Passport explicitly displays missing artifact
scan, SBOM and trust evidence; its existence does not assert a passed release.

The successful seed emits a typed audit-backed index containing actual record IDs.
Demo navigation can use that index to open normal detail screens. No accepted
benchmark result, production identity, scanner execution or provider qualification
is implied by these stories.

`--stories canonical-estate-v1` additionally seeds actual synthetic Collector,
inventory and drift records through canonical services for `nova-01` and
`nova-02`. Normal Runtime/Nexus pages can inspect their snapshots and shared image
config identities. The index explicitly reports inventory-only assessment; no
runtime scan or clean/security outcome is invented. One-time heartbeat and
inventory timestamps age normally, and no background Collector is started.
Transient enrollment/Collector credentials are never returned in the story index
or stored in plaintext. Existing demo-v1 and `canonical-workflows-v1` remain
unchanged.

The estate profile's Time Machine links open actual before/after runtime captures
created around the inventory change, with a shared exact scope and normal retained
manifest/source-pin integrity. The guide links to each retained graph and their
comparison. The runtime card opens the recorded seed snapshots individually or
together in Runtime Nexus. Current inventory and the current graph have separate
links. The capture comparison describes changes in the recorded projections.
It does not assert resolved Findings or complete absence when scan coverage is
unassessed, and it never falls back to the current runtime projection.

On the seeded Collectors, the runtime artifact workspace offers a synthetic
OCI index and manifest for a selected demo configuration. The files load into
the ordinary local review and still require an explicit query. Fresh
`canonical-evidence-v1` seeds register a synthetic CycloneDX declaration for
the `nova-02` example's exact OCI index digest. The leaf digest has its own
results. The query uses the same manifest-path checks as manually supplied
files. The example has no registry source.

## Demo dataset

Create synthetic entities such as:

### Projects

- Atlas API
- Northstar Worker
- Horizon Web
- Beacon Gateway

### Findings

Include realistic examples of:

- critical vulnerability
- known-exploited vulnerability
- transitive dependency
- root container
- exposed dummy secret
- insecure IaC setting
- license policy finding

### History

Seed:

- new findings
- resolved findings
- regression
- successful remediation
- failed remediation
- expired exception
- risk escalation

### Supply chain

Seed:

- builds
- container artifacts
- deployments
- SBOMs
- shared vulnerable component
- provenance/attestation examples

### Learning

Seed:

- active lessons
- candidate lesson
- recurrence metrics
- agent task context
- observed outcome improvements

### Agent Lab

Provide at least one fully synthetic challenge comparison.

## UX

Persistent but unobtrusive indicator:

> Demo dataset — synthetic security data

Potentially disable or simulate:

- real remediation execution
- live Gitea writes
- secret management
- integration credential changes

## Safe demo actions

Allowed:

- filter/findings
- inspect graph
- review remediation history
- inspect policy decisions
- browse lessons
- run local simulated workflow
- reset dataset

## Unsafe demo actions

Never allow the public demo to:

- reach internal Gitea
- reach private registries
- reveal hostnames
- expose real API credentials
- proxy arbitrary URLs
- trigger internal runners

## Seed reproducibility

Demo data should be generated from versioned seed definitions.

Benefits:

- screenshots remain reproducible
- UI tests can rely on known scenarios
- public demo can reset cleanly
- portfolio narratives map to stable evidence

## Story-driven scenarios

The demo should support guided narratives without becoming a fake slideshow.

### Scenario 1 — Critical vulnerability

1. Open immediate risk.
2. View risk factors.
3. Explore blast radius.
4. Open previous successful remediation.
5. See verified fix and rescan.
6. Inspect resulting lesson.

### Scenario 2 — Agent learning

1. Show recurring misconfiguration history.
2. Open Security Lesson.
3. Show task where lesson was retrieved.
4. Compare subsequent agent outcome.
5. Open Agent Lab controlled comparison.

### Scenario 3 — Release passport

1. Open release.
2. Inspect SBOM.
3. See policy checks.
4. Verify provenance/signature status.
5. Open evidence hashes.

## Portfolio copy

The public demo should make clear that:

- data is synthetic
- workflows mirror the real product
- integrations can run against a private self-hosted installation
- no private infrastructure is exposed

## Privacy review

Every release of public demo data should have automated checks for forbidden patterns:

- private domains
- internal IP addresses
- real repository names
- usernames
- token formats
- known real project identifiers

Treat demo-data leakage as a security defect.

## v0.1 implementation boundary

The versioned `repocheck_api.demo.dataset` definition contains fictional Northstar
Labs projects Atlas API, Horizon Web, Beacon Gateway and Forge Worker. The seed
uses the production provenance services, V2 ingest, job claim/processing,
correlation and risk evaluation. Atlas has three independent positive/clean/
positive scans producing new, resolved and regressed history. Horizon's explicit
nonfunctional scanner canary is projected before retention. Vulnerability,
misconfiguration and license examples are synthetic. Live intelligence,
remediation, learning and Agent Lab stories remain later milestones.

The Overview's authenticated `GET /api/v1/demo/metadata` is limited to the exact
demo organisation ID, slug and `mode=demo`. It returns bounded host/workload
placeholders labelled synthetic, unobserved and read-only. These definitions do
not create collector observations or represent actual infrastructure. There is
no HTTP seed/reset endpoint. A real organisation receives no demo metadata.

The offline operator CLI is `python -m repocheck_api.demo initialize --offline
--confirm demo-v1` or `reset` with the same explicit switches. It additionally
requires `REPOCHECK_DEMO_OFFLINE=1` and dedicated `REPOCHECK_DEMO_DATABASE_URL`,
`REPOCHECK_DEMO_S3_ENDPOINT_URL`, `REPOCHECK_DEMO_S3_ACCESS_KEY`,
`REPOCHECK_DEMO_S3_SECRET_KEY`, `REPOCHECK_DEMO_REDIS_URL`, and
`REPOCHECK_DEMO_HMAC_KEY_HEX` configuration. The HMAC key is 32 random bytes
encoded as 64 hexadecimal characters. Region is separately configurable through
`REPOCHECK_DEMO_S3_REGION`. The command does not fall back to application database,
storage, queue or HMAC settings. Neither commands nor successful output reveal
credentials. Stop application clients before either operation.

Initialization requires an empty dedicated PostgreSQL database whose actual name
ends `_demo`. It creates the fixed data/control schemas, a generated dedicated
bucket and a matched bucket/database ownership marker. Reset requires the exact
supported version, matching ownership, one demo organisation, known tables,
absence of foreign schema objects and other database clients, and an empty owned
queue. It refuses real-mode data, browser credentials, federation records and
unowned resources before dropping only its data schema. Immutable evidence and
the control marker remain; evidence is reused when content matches. Reset is
never an operation on the private production database.

Reproducibility means the versioned input, lifecycle, synthetic risk and evidence
content semantics repeat. IDs and timestamps generated by the canonical services
may change across reset. No global clock or identity generator is patched.

Managed acceptance uses fresh disposable `_demo` databases and real PostgreSQL,
MinIO and Redis. It exercises the actual CLI, completed jobs, redacted evidence,
repeatable reset, and wrong-version/real-mode/foreign-table refusal. Browser
acceptance is a separate managed check of the seeded public UI. Local definition,
boundary and guard tests do not prove those service/browser checks, and neither
proves a live public demo deployment. Nexus acceptance retains its separate
hardware performance requirement.
