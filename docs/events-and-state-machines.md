# Events and State Machines

## Purpose

Security workflow state must be explicit. UI, API, agents and background jobs all use the same transition rules.

## Finding state machine

> Implemented split (T01): scan lifecycle owns detected/resolved/regressed; operational work status (untriaged, triaged, fix_planned, remediating, verifying, closed) is defined in [Finding work status](finding-triage.md). Exception states are defined in [Finding exceptions](finding-exceptions.md).

States:

- detected
- triaged
- fix_planned
- remediating
- verifying
- resolved
- accepted_risk
- not_affected
- false_positive
- suppressed

### Core transitions

```text
detected -> triaged
triaged -> fix_planned
fix_planned -> remediating
remediating -> verifying
verifying -> resolved

detected/triaged -> accepted_risk
detected/triaged -> not_affected
detected/triaged -> false_positive
detected/triaged -> suppressed

resolved -> detected       # regression
accepted_risk -> detected  # exception expired or evidence changes
not_affected -> detected   # VEX/context invalidated
suppressed -> detected     # suppression expired/revoked
```

Resolution requires authoritative evidence, not manual status text alone.

## Remediation state machine

> Implemented (T03) for human attempts on repository Findings in [Finding remediation](finding-remediation.md): `planned -> verification_pending -> verified | failed`, decided only by retained scan evidence. Agent states arrive with A02/A03.

States:

- planned
- preparing
- implementation_ready
- validating
- verification_pending
- verified
- failed
- cancelled

Transitions:

```text
planned -> preparing
preparing -> implementation_ready
implementation_ready -> validating
validating -> verification_pending
verification_pending -> verified
verification_pending -> failed
validating -> failed
planned/preparing/implementation_ready -> cancelled
```

A failed remediation may produce a new remediation attempt instead of mutating history into success.

## Exception state machine

> Implemented (T02) for single-Finding exceptions in [Finding exceptions](finding-exceptions.md): `expired` is derived at read time and never stored; approval makes an exception `active` immediately.

States:

- requested
- approved
- rejected
- active
- expired
- revoked

Typical flow:

```text
requested -> approved -> active -> expired
requested -> rejected
active -> revoked
```

Approval may immediately create active state if effective date is now.

## Lesson state machine

States:

- observed_pattern
- candidate
- supported
- validated
- active
- revised
- deprecated

Promotion is governed by evidence thresholds/review policy.

A revised lesson creates a new lesson version; prior version remains historical.

## External assessment state machine

- queued
- cloning
- scanning
- normalizing
- completed
- failed
- cancelled
- expired

No state executes repository code in default profiles.

## Collector job state machine

- queued
- leased
- running
- uploading
- completed
- failed
- expired
- cancelled

Lease has:

- lease owner collector ID
- leased_at
- lease_expires_at
- attempt number

## Release decision state

A release evaluation itself is immutable.

Possible decision:

- pass
- warn
- block

New evidence/policy creates a new evaluation, not mutation of prior decision.

> Implemented (G01) for pull request evaluations in [Policy evaluation](policy-evaluation.md): evaluations and activations are append-only; rollback is a new activation.

## Domain event envelope

```json
{
  "eventId": "019...",
  "eventType": "finding.regressed",
  "schemaVersion": "1",
  "organisationId": "019...",
  "occurredAt": "...",
  "actor": {
    "type": "system|user|service|agent",
    "id": "..."
  },
  "subject": {
    "type": "finding",
    "id": "..."
  },
  "correlationId": "...",
  "payload": {}
}
```

## Initial event catalog

### Scan

- scan.accepted
- scan.processing_started
- scan.completed
- scan.failed

### Finding

- finding.created
- finding.observed
- finding.triaged
- finding.state_changed
- finding.resolved
- finding.regressed
- finding.risk_changed
- finding.assignment_changed

### Runtime

- collector.enrolled
- collector.stale
- runtime.host_discovered
- runtime.workload_discovered
- runtime.workload_changed
- runtime.workload_retired
- runtime.image_changed

### Assessment

- assessment.created
- assessment.revision_resolved
- assessment.completed
- assessment.failed

### Governance

- policy.version_created
- policy.activated
- policy.evaluated
- exception.requested
- exception.approved
- exception.rejected
- exception.expiring
- exception.expired
- exception.revoked
- release.evaluated

> Implemented (G03): `exception.expiring`/`exception.expired` are recorded once per exception by the worker; see [Release readiness](release-readiness.md).

### Remediation

- remediation.created
- remediation.prepared
- remediation.validation_started
- remediation.verification_requested
- remediation.verified
- remediation.failed

### Learning/agents

- lesson.candidate_created
- lesson.promoted
- lesson.revised
- lesson.deprecated
- lesson.retrieved
- agent.run_started
- agent.run_completed
- agent.security_outcome_recorded

### Evidence/release

- evidence.stored
- attestation.verified
- signature.verified
- release.evaluated

## Event delivery

Internal domain events may initially be stored transactionally and processed by workers.

External webhooks are derived from committed events.

Do not publish external event before transaction commits.

## Idempotency

Consumers record processed event IDs where duplicate processing would be harmful.

## Ordering

Only guarantee strict order where explicitly scoped, e.g. per aggregate/finding version.

Global total ordering is not required.

## Event schema changes

- additive fields allowed;
- breaking payload changes require schemaVersion bump;
- eventType semantics never silently change.

## Audit vs domain events

Domain event: product fact used by workflows.

Audit event: security/accountability record of actor action.

One action may create both.

Neither should be treated as a mutable activity feed row.
