# Initial Database Schema

## Purpose

This is the logical relational schema for the first implementation. It is not a literal migration file; migrations remain the executable source of truth.

## Conventions

- PostgreSQL
- UUIDv7-style IDs where practical
- `created_at` / `updated_at` UTC timestamptz
- immutable domain records avoid mutable `updated_at` where unnecessary
- enums may begin as constrained text/checks to simplify evolution
- JSONB is reserved for versioned snapshots/extensions, not as a substitute for relational modeling

## Identity and tenancy

### organisations

- id PK
- slug UNIQUE
- name
- mode: real/demo
- created_at

### users

- id PK
- external_subject
- display_name
- email nullable
- created_at
- disabled_at

### organisation_memberships

- organisation_id FK
- user_id FK
- role
- UNIQUE(organisation_id, user_id)

### service_identities

- id PK
- organisation_id FK
- name
- kind: ci/collector/agent/integration
- disabled_at

### api_tokens

- id PK
- service_identity_id FK
- token_hash
- scopes[]
- expires_at
- last_used_at

## Inventory

### projects

- id PK
- organisation_id FK
- slug
- name
- criticality
- owner_user_id nullable
- metadata JSONB
- UNIQUE(organisation_id, slug)

### repositories

- id PK
- project_id nullable FK
- organisation_id FK
- provider
- external_id nullable
- canonical_url
- classification: owned/third_party_tracked/external_one_off
- default_branch
- archived
- UNIQUE(organisation_id, provider, canonical_url)

### revisions

- id PK
- repository_id FK
- commit_sha
- committed_at nullable
- metadata JSONB
- UNIQUE(repository_id, commit_sha)

### builds

- id PK
- organisation_id FK
- revision_id nullable FK
- provider
- external_run_id
- status
- started_at
- completed_at
- provenance_evidence_id nullable
- UNIQUE(organisation_id, provider, external_run_id)

### artifacts

- id PK
- organisation_id FK
- build_id nullable FK
- type
- digest_algorithm
- digest_value
- display_reference nullable
- created_at
- UNIQUE(organisation_id, digest_algorithm, digest_value)

### environments

- id PK
- organisation_id FK
- name
- class: development/test/staging/production/external
- criticality
- internet_exposed_default
- UNIQUE(organisation_id, name)

### deployments

- id PK
- organisation_id FK
- artifact_id FK
- environment_id FK
- runtime_workload_id nullable FK
- deployed_at
- retired_at nullable

## Runtime estate

The initial host-contact implementation creates `collectors`,
`collector_enrollments` and `collector_credentials`. The migration is the exact
physical contract. Enrollment and credential rows contain hashes, never raw
tokens; tenant-bound foreign keys prevent credentials from referring to another
organisation's Collector. Enrollment expiry/consumption/cancellation and
credential revocation are retained. `collectors` records the last accepted
heartbeat sequence, body digest and server receipt time; contact status is
derived at read time rather than stored as a permanently healthy flag.

The inventory extension adds `runtime_hosts`, `runtime_inventory_snapshots` and
`runtime_inventory_events`, with tenant-bound historical references. Snapshots
retain canonical projected manifests and their digests; workload and typed image
observations are bounded members of those immutable manifests. Current pages
read a selected complete snapshot. Partial attempts and previous generations
remain visible without replacing the last complete projection. Credential and
enrollment inventory grants are nullable; upgrade does not broaden old tokens.

The logical hosts/workloads/images model below describes the domain; the current
physical observation schema is defined by migration 0031. Heartbeat registration
alone does not populate an inventory or establish a completed scan.

Migration 0032 adds immutable `runtime_scan_profiles`, generation-scoped
`runtime_scan_grants`, `runtime_scan_jobs` and `runtime_scan_attempts`. Public
profiles pin approved scanner/DB measurements; private credentials and lease
tokens are hashed. Jobs bind the host, complete inventory snapshot, typed image
config and profile. Attempts bind issued producer runs, receipts and normal
accepted scans. They do not create a parallel Finding or raw evidence store.
The additive `runtime_image` subject is distinct from registry-manifest/artifact
subjects; historical v1/v2 provenance formats retain their previous semantics.

Migration 0033 adds `estate_evaluations` with tenant/Collector/host/policy/snapshot
references and immutable definition, input, result and digests. An evaluation
retains its actor and activation sequence. Recommendations are derived from that
result or from a current preview, rather than a second mutable queue. Historical
evaluation rows prevent a destructive downgrade. Neither scan nor estate rows
imply ownership of workloads or permission to change them.

Migration 0037 adds `estate_schedules`, `estate_jobs` and
`estate_job_attempts`. One active slot per tenant/schedule prevents a pending
backlog; attempts retain worker identity, hashed lease and claim proof. The
additive nullable job/attempt references on `estate_evaluations` retain existing
human rows unchanged. Scheduled system rows require `actor_id = scheduled_job_id`
and exact tenant/job/attempt foreign-key bindings, plus one evaluation per job.
An accepted evaluation and job completion commit together. Populated scheduled
history prevents destructive downgrade.

Migration 0034 adds assessment profiles, signed executor qualifications and their
retention pins, external assessment jobs and fenced attempts. A qualification
binds one tenant/profile and dedicated issuer/producer identities; hashes replace
raw credentials and lease secrets. Attempts retain immutable provider/SHA/archive/
tree metadata and ordinary evidence/run/scan references. The additive
`assessment_source` subject uses its own immutable lineage and creates no owned
repository, branch or head. Accepted history prevents destructive downgrade;
legacy proof/fingerprint bytes and branch domains retain their prior meanings.

### collectors

- id PK
- organisation_id FK
- stable_identity
- display_name
- version
- status
- last_seen_at
- capabilities JSONB
- UNIQUE(organisation_id, stable_identity)

### runtime_hosts

- id PK
- collector_id FK
- stable_identity
- display_name
- platform
- metadata JSONB
- last_inventory_at
- UNIQUE(collector_id, stable_identity)

### runtime_workloads

- id PK
- runtime_host_id FK
- stable_identity
- workload_type: docker_container
- name
- state
- image_artifact_id nullable FK
- image_reference nullable
- started_at nullable
- discovered_at
- retired_at nullable
- metadata JSONB
- UNIQUE(runtime_host_id, stable_identity)

### runtime_exposures

- id PK
- runtime_workload_id FK
- kind
- protocol nullable
- host_port nullable
- container_port nullable
- exposure_class
- observed_at

## Components and SBOM

### components

- id PK
- organisation_id FK
- purl nullable
- ecosystem
- canonical_name
- version
- supplier nullable
- UNIQUE(organisation_id, purl, version) where purl non-null

### sboms

- id PK
- organisation_id FK
- subject_type
- subject_id
- format
- spec_version
- evidence_id FK
- generated_at

### component_occurrences

- id PK
- sbom_id nullable FK
- artifact_id nullable FK
- component_id FK
- parent_occurrence_id nullable FK
- dependency_path_hash nullable
- direct boolean
- UNIQUE on subject-specific stable occurrence fingerprint

## Evidence

### evidence_objects

- id PK
- organisation_id FK
- sha256 UNIQUE within organisation
- object_key
- content_type
- size_bytes
- evidence_class
- source_identity
- created_at
- retention_until nullable
- immutable boolean

## Scans and observations

### scans

- id PK; organisation_id FK; evidence_id FK
- source_identity; source_kind; scanner_version; adapter_hint; report_format
- report_digest + report_size_bytes: original upload identity
- retained_report_digest + retained_report_size_bytes: actual Evidence bytes
- evidence_transform_version + secret_manifest: nullable, server-owned binding
- target_type; target_identity
- scope_fingerprint + scope_fingerprint_version
- request_digest + request_digest_version
- execution_fingerprint + execution_fingerprint_version, nullable pair
- source_started_at / source_completed_at
- started_at / completed_at for worker processing
- status: accepted/processing/completed/failed
- error_stage; error_code; safe_error_summary
- adapter_id; adapter_version; normalization_metadata JSON, nullable
- created_at
- UNIQUE(organisation_id, id, evidence_id) supports observation tenant/evidence FKs

`normalization_metadata` stores the versioned adapter result summary and
capability/diagnostic snapshot, not the observation collection. Slice 4A
requires `authoritativeTypes` to remain empty.

### scan_ingest_keys

- id PK; organisation_id FK; actor_type; actor_id; endpoint
- key_hash (SHA-256 only; the caller's raw idempotency key is not stored)
- request_digest + request_digest_version; scan_id FK; created_at
- UNIQUE(organisation_id, actor_type, actor_id, endpoint, key_hash)

### scan_processing_jobs

- id PK; organisation_id FK; scan_id FK
- status: pending/processing/completed/failed; attempts; available_at
- lease_token + lease_expires_at nullable pair
- last_published_at; error_code; created_at
- UNIQUE(organisation_id, scan_id)
- claim index on (status, available_at, created_at)

PostgreSQL is authoritative for job state and leases. Redis contains only
disposable job-ID wakeups; loss of Redis data does not remove accepted scans.
The owning worker renews `lease_expires_at` from server time while the exact
token/attempt lease is still unexpired, bounded by the configured maximum
processing time; completion re-validates the live lease under a row lock.

### observations

- id PK; organisation_id FK; scan_id FK; evidence_id FK
- finding_type; rule_id; component_identity nullable; installed_version nullable
- subject_type; subject_identity; location JSON
- scanner_severity; fingerprint_version; fingerprint
- adapter_id; adapter_version; evidence_locator; normalized_payload JSON
- secret_key_id nullable: explicit secret fingerprint key revision lineage
- UNIQUE(organisation_id, scan_id, fingerprint_version, fingerprint)
- composite FK (organisation_id, scan_id, evidence_id) to scans
- composite FK (organisation_id, evidence_id) to evidence_objects
- indexes (organisation_id, scan_id) and (organisation_id, fingerprint_version, fingerprint)

Observations are immutable, tenant-scoped snapshots of normalized scanner
output. Slice 4 persists vulnerability, misconfiguration, license, and safe
secret observations; original secret values never enter normal evidence storage.
The migration enforces both organisation/evidence relationships and the
scan/evidence pairing, so an observation cannot reference a scan from another
tenant or evidence unrelated to that scan.

Migration `20261001_0005_secret_projection` separates original upload identity
from retained evidence identity. Backfill requires existing Scan and Evidence
digests/sizes to agree, including accepted-audit sizes when present. A transformed
Scan requires a server-owned manifest and explicit transformation version.
Downgrade refuses while any transformed Scan exists because an older worker
cannot interpret its retained evidence binding. Request, idempotency, execution,
audit, and existing observation identities remain unchanged.

Migration `20261001_0004_observations` adds the Observation table and the
nullable Scan adapter/normalization metadata. Downgrading it removes the new
Observation history and that Scan normalization metadata. It preserves the
pre-existing Evidence, Scan, job, idempotency-key, and audit rows. Export any
observation history and normalization metadata needed for retention before
rolling back this migration.

## Findings

### findings

- id PK
- organisation_id FK
- type
- fingerprint_version
- fingerprint
- title
- state
- first_seen_at
- last_seen_at
- resolved_at nullable
- current_severity nullable
- owner_user_id nullable
- version bigint for optimistic concurrency
- UNIQUE(organisation_id, fingerprint_version, fingerprint)

### finding_observations

- finding_id FK
- observation_id FK
- PRIMARY KEY(finding_id, observation_id)

### finding_subjects

- finding_id FK
- subject_type
- subject_id
- relation_type
- first_seen_at
- last_seen_at
- active
- composite PK/unique relation

### finding_events

- id PK
- finding_id FK
- event_type
- actor_type
- actor_id nullable
- payload JSONB
- occurred_at

## Threat intelligence and risk

### threat_intel_snapshots

Retained normalised feeds have tenant/provider/id bindings, content digests,
source/fetch timestamps and canonical payloads. Individual
`threat_intel_records` bind exact tenant/provider/CVE/source-time facts to their
snapshot. `threat_intel_provider_states` is the mutable tenant/provider scheduling
projection: last accepted snapshot, daily cache, failure backoff and refresh
lease. It never replaces retained source facts.

Migration 0038 adds `threat_intel_provider_configurations`, keyed by tenant and
one of the two fixed providers. It stores opt-in state, CAS revision, bounded
canonical CVE selection and human updater/time. The updater has a same-tenant
membership FK. Configuration mutation clears an old refresh lease; immutable
snapshots and scheduling backoff remain retained. Missing configuration means
disabled. Populated configuration prevents a destructive downgrade.

Migration 0039 adds `intelligence_risk_cursors`, one bounded worker checkpoint per
tenant. The Finding ID is progress only and has no ownership/retention FK;
`last_pass_at` gives tenants a fair turn. Dropping this rebuildable cursor does
not remove or rewrite canonical contexts, risk evaluations, source pins or audit
records. Exact physical fields and constraints remain defined by the migrations.

### risk_model_versions

- id PK
- version UNIQUE
- definition JSONB
- activated_at
- retired_at nullable

### risk_evaluations

- id PK
- finding_id FK
- risk_model_version_id FK
- score
- band
- input_snapshot JSONB
- contributions JSONB
- evaluated_at

## Governance

### policies

- id PK
- organisation_id FK
- key
- name
- type
- UNIQUE(organisation_id, key)

### policy_versions

- id PK
- policy_id FK
- version
- definition JSONB
- created_at
- active_from nullable
- UNIQUE(policy_id, version)

### policy_evaluations

- id PK
- policy_version_id FK
- subject_type
- subject_id
- decision: pass/warn/block
- result_snapshot JSONB
- evaluated_at

### exceptions

- id PK
- organisation_id FK
- scope_type
- scope_id
- reason
- owner_user_id
- status
- created_at
- review_at nullable
- expires_at
- approved_by_user_id nullable
- version bigint

## Remediation

### remediations

- id PK
- organisation_id FK
- status
- strategy
- actor_type
- actor_id nullable
- repository_id nullable FK
- branch_ref nullable
- pull_request_ref nullable
- started_at
- completed_at nullable
- version bigint

### remediation_findings

- remediation_id FK
- finding_id FK
- PRIMARY KEY(remediation_id, finding_id)

### remediation_evidence

- id PK
- remediation_id FK
- kind
- evidence_id nullable FK
- external_ref nullable
- result
- created_at

### remediation_verifications

- id PK
- remediation_id FK
- result: verified/failed/inconclusive
- verifier
- evidence_snapshot JSONB
- created_at

## Learning and agents

### security_lessons

- id PK
- organisation_id FK
- key
- version
- status
- title
- pattern
- root_cause
- guidance
- applicability JSONB
- confidence
- created_at
- reviewed_at nullable
- UNIQUE(organisation_id, key, version)

### lesson_evidence

- lesson_id FK
- finding_id nullable FK
- remediation_id nullable FK
- evidence_id nullable FK

### agent_tasks

- id PK
- organisation_id FK
- project_id nullable
- repository_id nullable
- task_type
- description_digest
- created_at

### agent_runs

- id PK
- agent_task_id FK
- provider
- model
- harness
- input_revision_id nullable
- output_revision_id nullable
- started_at
- completed_at
- metadata JSONB

### lesson_uses

- id PK
- agent_run_id FK
- lesson_id FK
- lesson_version
- relevance_score
- supplied_at

### agent_security_outcomes

- id PK
- agent_run_id FK
- findings_introduced
- findings_resolved
- regressions
- verification_passed
- evaluation_snapshot JSONB

## Audit

### audit_events

- id PK
- organisation_id FK
- actor_type
- actor_id nullable
- action
- target_type
- target_id nullable
- request_id nullable
- payload JSONB
- occurred_at

Audit rows are append-only at application level.

## Required indexes

At minimum:

- findings(state, last_seen_at)
- findings(organisation_id, type, state)
- observations(scan_id)
- scans(target_type, target_identity, completed_at)
- finding_subjects(subject_type, subject_id, active)
- runtime_workloads(runtime_host_id, state)
- components(purl, version)
- risk_evaluations(finding_id, evaluated_at desc)
- audit_events(organisation_id, occurred_at desc)
- findings(organisation_id, first_seen_at, id) for the Finding Explorer order
- findings(organisation_id, repository_id)
- audit_events(organisation_id, target_id, target_type) for audit proof lookups

Full-text/trigram indexes may be added for finding/package search.

## Deletion model

Migrations `20261108_0037`–`20261108_0041` extend the local build candidate:
0037 adds opt-in estate schedules, fenced jobs/attempts and exact scheduled
evaluation relationships; 0038 adds revisioned fixed-provider intelligence
configuration; 0039 adds a rebuildable bounded risk-refresh cursor; 0040 adds
immutable Lab execution profiles/qualifications, fenced runs/attempts, accepted
results and evidence pins. Their tenant composite keys and restrictive history
references preserve existing records; none establishes native execution proof.

0041 adds `security_passport_evidence_snapshots` and
`security_passport_snapshot_evidence_pins`, with a restrictive exact
organisation/Passport/manifest relationship and pinned evidence references.
Request UUID uniqueness is per tenant. The source Passport manifest remains
unchanged. Snapshots preserve canonical manifest bytes/hash, issuer/time and
retained provenance metadata identity; downgrade refuses populated history.
These migrations and new behavior await the deferred combined validation.

0042 adds revision one to existing organisation memberships and an initially
empty `project_memberships` table with exact tenant/user/project foreign keys.
No legacy human role receives inferred scope. The inline revision constraint
avoids rebuilding the populated membership parent. Local access edits increment
the bounded revision and retain an audit event; downgrade refuses project grants
or revised/audited access history. Federation and browser-session schemas stay
unchanged. PostgreSQL concurrency remains part of final acceptance.

Migration `20261107_0036` adds `nexus_captures`, typed
`nexus_capture_source_pins` and `nexus_capture_prune_events`. Captures bind a
unique organisation/request UUID to immutable manifest/scope/request digests,
actor, read interval and own payload evidence. Eight source-pin kinds have
composite tenant foreign keys and an exact-one matching source-ID constraint.
The migration adds only the missing organisation/ID uniqueness for remediation
verification rows; the historical 0023 agent-outcome constraint remains exactly
once and is preserved by downgrade. Populated capture downgrade is refused.
Pin-release/eligibility rows record no physical-byte deletion claim.

Migration `20261107_0035` adds the local B01 `lab_challenge_versions` table.
The organisation/key/version is unique; canonical manifest, request and starting
tree digests bind immutable challenge content. The source evidence reference is
a composite tenant foreign key with `RESTRICT`. Registration actor/time and
optional paired withdrawal actor/time preserve attribution without changing the
manifest. Populated downgrade is refused. Challenge withdrawal does not delete
source evidence. There are no executor, experiment or accepted-score tables in
B01; those require the separate B02/B03 execution and evidence contracts.

Security history should generally use archival/retention semantics rather than cascading hard delete.

Hard deletion is reserved for:

- synthetic/demo resets;
- legally/privacy-required removal where supported;
- transient non-evidence data.
- governed retirement of expired, wholly unreferenced raw reports: complete
  immutable metadata moves to the disposal ledger and the old FK target is
  withdrawn before external object deletion; referenced evidence is excluded.

Evidence retention policies must not leave dangling references.

Migration `20261116_0043` adds `artifact_evidence_records`,
`security_passport_supplements` and `security_passport_supplement_evidence_pins`.
Tenant-composite restrictive FKs bind exact repository/revision, provenance,
attestation and historical Passport/record digests. Canonical statement/manifest
and metadata hashes, UUID request uniqueness and audit binding preserve replay.
These are authenticated claims, not independent test execution or policy passes.

Migration `20261116_0044` adds `evidence_disposals`. Its evidence identity is
historical metadata, deliberately not an FK to the withdrawn evidence row.
Canonical original metadata/hash and request/policy/actor facts remain retained.
Prepared, started and completed phases are separately durable and attributable;
an apply-start fact permanently fences that tenant/digest. Protected attempts
leave evidence intact; only an unstarted intent may be cancelled/restored.
Both migrations refuse destructive downgrade when their retained history exists.

Migration `20261116_0045` adds `runtime_inventory_history_receipts`, with one
tenant-bound immutable projection per snapshot and a restrictive composite FK.
Source manifest/metadata and canonical projection digests, issuance audit and
original `received_at + 365 days` minimum retention bind normalized history.
Full-record hashes preserve omitted-field change detection without duplicating
raw ports/tags/networks. Ingest writes atomically; explicit bounded backfill
handles older records. Raw manifests remain intact, and retained receipts prevent
destructive downgrade.

Migration `20261116_0046` adds `runtime_inventory_retirements`. Restrictive
snapshot/actor references, exact request/snapshot uniqueness, original
manifest/metadata/projection digests and issuance audit explain the atomic raw
SQL sentinel. Metadata/history remains intact. Migration 0048 permits the opt-in
complete policy; downgrade refuses complete-policy history before narrowing the
constraint. Neither migration rewrites existing receipt identities.

Migration `20261116_0047` adds `lab_candidate_plans` and
`lab_candidate_plan_slots`. Canonical immutable identity envelopes and audit bind
declared candidate metadata, common challenge/profile/scoring pins and all two to
four assigned reservations. Restrictive tenant-composite FKs bind challenge,
profile, creator membership and plan; unique slot request/ordinal/replication
keys prevent double reservation. Run state is derived from the existing run
request UUID rather than copied into mutable slot status. Retained plans/slots
refuse destructive downgrade. These declarations are not generation provenance.

Migration `20261116_0049` adds `evidence_blob_retirements`, separate from orphan
disposal. It retains an exact restrictive tenant/evidence FK and original private
metadata/hash while the evidence identity remains present. Unique request keys,
partial unique active evidence/digest indexes and phase/actor checks bind prepared,
started and final receipts. Every transition has an exact audit; no cancellation
can clear a started digest fence. Retained receipts block destructive downgrade.
