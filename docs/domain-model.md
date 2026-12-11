# Repocheck Domain Model

## Purpose

The canonical model separates **what a scanner observed** from **what Repocheck believes is the durable security issue**.

This distinction is fundamental to scanner-agnostic correlation, history, deduplication, remediation and learning.

## Core entities

### Organisation

Top-level ownership boundary.

Key fields:

- id
- name
- slug
- demo_mode
- created_at

### Project

Logical product/application grouping.

- id
- organisation_id
- name
- description
- criticality
- owner
- tags

### Repository

Source repository linked to a project.

- id
- project_id
- provider
- external_id
- clone/reference metadata
- default_branch
- classification
- archived

### Revision

Immutable source revision.

- id
- repository_id
- commit_sha
- branch/tag context
- author metadata
- committed_at

### Build

Build execution that produced one or more artifacts.

- id
- revision_id
- pipeline/run identity
- builder
- started_at
- completed_at
- status
- provenance reference

### Artifact

Immutable build output.

Examples:

- container image
- binary
- package
- archive

Key identity should prefer a cryptographic digest.

### Environment

Deployment context such as:

- development
- test
- staging
- production

Additional flags may express:

- internet exposure
- business criticality
- data sensitivity

### Deployment

Connects an artifact to an environment at a point in time.

### Component

Normalized software component.

Prefer package URL (purl) when available.

Fields:

- ecosystem
- name
- version
- purl
- supplier
- licenses

### ComponentOccurrence

Represents a component being present in an artifact/SBOM/dependency tree.

This allows the same component version to occur in many artifacts and via different paths.

## Scanning entities

### Scan

One attributable scanner execution.

Fields:

- scanner
- scanner_version
- adapter_version
- target_type
- target_identity
- revision/artifact reference
- started_at
- completed_at
- report_digest
- evidence_object_key
- status

### Observation

Immutable normalized representation of one scanner-reported item.

Observation types include:

- vulnerability
- secret
- misconfiguration
- license
- policy/check result

The raw report remains preserved separately.

### Finding

Durable Repocheck security issue produced by correlation of one or more observations.

A finding includes:

- canonical identity/fingerprint
- type
- title
- description
- severity
- current state
- first_seen_at
- last_seen_at
- resolved_at
- asset/component relationship
- vulnerability/rule identifiers
- risk evaluation
- remediation state

A Finding must never lose its historical observations when scanner output changes.

## Finding lifecycle

Primary state machine:

```text
DETECTED
  |
  v
TRIAGED
  |
  +--> FIX_PLANNED --> REMEDIATING --> VERIFYING --> RESOLVED
  |
  +--> ACCEPTED_RISK
  |
  +--> NOT_AFFECTED
  |
  +--> FALSE_POSITIVE
  |
  +--> SUPPRESSED
```

A resolved finding may return to DETECTED/REGRESSED when evidence shows recurrence.

## FindingIdentity / fingerprinting

The correlation layer must use type-specific fingerprints.

Examples:

### Vulnerability

Candidate identity dimensions:

- vulnerability identifier
- package purl
- component version
- target lineage

### Misconfiguration

- scanner rule identity
- resource identity
- normalized location
- configuration fingerprint

### Secret

Never use the plaintext value.

Use:

- secret type
- location identity
- safe HMAC/fingerprint of canonical value where permitted
- repository/revision context

### License

- component identity
- license expression
- policy identity

Fingerprinting must be versioned so future algorithm changes remain auditable.

## Risk entities

### RiskEvaluation

Immutable evaluation result:

- finding_id
- risk_model_version
- score
- priority band
- input snapshot
- factor contributions
- evaluated_at

### ThreatIntelligenceSnapshot

Stores the intelligence used in the evaluation, rather than only the latest external value.

Possible inputs:

- EPSS
- KEV status
- exploit maturity
- fix availability

Historical decisions must remain reproducible.

## Governance entities

### Policy

Named policy such as:

- Production release gate
- Pull request baseline
- Development warning policy

### PolicyVersion

Policies are immutable once used for a decision.

### PolicyEvaluation

Records:

- policy version
- subject
- evidence
- decision
- rule results
- timestamp

### Exception

Represents an explicitly approved deviation.

Fields:

- finding/policy scope
- reason
- owner
- evidence
- created_at
- expires_at
- review_at
- status

Expired exceptions must never silently remain effective.

## Remediation entities

### Remediation

Tracks one attempt to fix one or more findings.

Fields:

- target findings
- status
- strategy
- actor type
- agent/model/harness when applicable
- source branch/PR
- started_at
- completed_at

### RemediationEvidence

Examples:

- patch/commit
- test run
- build
- rescan
- before/after comparison
- human review

### Verification

Explicit determination that remediation succeeded or failed.

A remediation can only close a finding when required independent evidence is satisfied.

## Learning entities

### CandidateLesson

Proposed abstraction from one or more findings/remediations.

### SecurityLesson

Validated reusable rule or guidance.

Fields:

- stable lesson key
- title
- pattern
- root cause
- preferred remediation
- applicability
- exceptions
- confidence
- status
- version
- supporting evidence
- created_at
- last_reviewed_at

### LessonUse

Records when a lesson was retrieved and supplied to an agent/task.

### LessonOutcome

Links later results to previous lesson use.

This allows effectiveness measurement rather than assuming retrieval equals prevention.

## Agent entities

### AgentTask

A security-aware development/remediation task.

### AgentRun

Captures:

- provider
- model
- harness
- toolchain
- task class
- lessons supplied
- result revision
- cost/latency metadata if desired

### AgentSecurityOutcome

Records introduced, resolved, unchanged and regressed findings attributable to the run's output.

Avoid simplistic leaderboard claims unless tasks are controlled and comparable.

## Evidence entities

### EvidenceObject

Immutable reference to externally stored evidence.

Fields:

- object key
- content type
- SHA-256
- source
- created_at
- retention class

### SBOM

Versioned SBOM metadata and evidence object.

### Provenance

Build provenance statement and verification state.

### Attestation

Typed attestation with signer and verification result.

### SecurityPassport

Release-level aggregation of verified security evidence.

The v1 metadata profile retains its exact release decision and explicit evidence
gaps. A separate `SecurityPassportEvidenceSnapshot` binds that Passport's exact
manifest to point-in-time verification of its retained evidence objects. It may
include redacted build/material claims from only the pinned provenance statement;
it neither changes the earlier decision nor introduces independent build/test
authority. `SecurityPassportSnapshotEvidencePin` retains exact tenant-bound
references. Original evidence-retention deadlines remain distinct from saved
verification metadata. See [the Passport contract](security-passport.md).

## Audit events

All meaningful changes should emit audit/domain events.

Examples:

- scan.ingested
- finding.created
- finding.risk_changed
- finding.resolved
- finding.regressed
- exception.created
- exception.expired
- remediation.started
- remediation.verified
- lesson.promoted
- lesson.revised
- policy.evaluated
- release.blocked
- release.approved

Audit history is append-only from the product perspective.
