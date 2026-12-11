# Security Learning Engine

## Goal

Repocheck should not merely detect the same security mistake repeatedly.

Its learning engine converts verified operational history into **reusable preventive engineering knowledge** that can be retrieved before future implementation work.

This is operational learning, not automatic model fine-tuning.

## Core loop

```text
Code / configuration change
        |
        v
Security observation
        |
        v
Finding + root cause
        |
        v
Remediation
        |
        v
Independent verification
        |
        v
Candidate lesson
        |
        v
Validation / confidence
        |
        v
Security lesson
        |
        v
Task-time retrieval
        |
        v
Human / coding agent
        |
        +----------- future outcome -----------+
```

## Why lessons are separate from findings

Raw findings are noisy and implementation-specific.

A useful lesson is an abstraction such as:

> Production application containers should run as a dedicated unprivileged user. When building Python services, create the user during image construction, set ownership explicitly and switch USER before runtime.

This can be derived from multiple scanner findings across multiple repositories.

## Lesson lifecycle

```text
OBSERVED_PATTERN
      |
      v
CANDIDATE
      |
      v
SUPPORTED
      |
      v
VALIDATED
      |
      v
ACTIVE
      |
      +--> REVISED
      |
      +--> DEPRECATED
```

Promotion criteria are configurable.

Signals may include:

- recurrence count
- distinct projects affected
- number of successful remediations
- consistency of remediation
- false-positive history
- reviewer approval
- lesson age
- applicability precision

## Lesson schema

A lesson should contain:

- key
- version
- title
- normalized pattern
- problem statement
- root-cause description
- preferred remediation
- implementation examples or constraints
- technology/applicability tags
- exceptions
- confidence
- evidence references
- active/deprecated state
- effectiveness counters

## Retrieval

Before an engineering task, the caller submits task context such as:

- repository/project
- language
- frameworks
- file paths
- artifact type
- task description
- security-sensitive capabilities

The retrieval engine combines:

1. deterministic filters
2. project/global scope
3. semantic similarity
4. lesson confidence
5. recency/review state

The output should be small and high-signal.

Do not dump hundreds of historical findings into the agent prompt.

## Prompt/context contract

A retrieved lesson should be rendered in a compact machine-consumable structure:

```json
{
  "key": "SEC-CONTAINER-004",
  "title": "Run application containers as non-root",
  "priority": "required",
  "appliesTo": ["docker", "python"],
  "instruction": "Create and use a dedicated unprivileged runtime user.",
  "exceptions": [],
  "evidenceCount": 11,
  "confidence": 0.97
}
```

The agent must know whether guidance is:

- required policy
- recommended lesson
- historical context

These categories must not be conflated.

## Outcome measurement

Every retrieval event should be attributable to a later task result where possible.

Metrics:

- lesson retrieved
- lesson acknowledged/used where observable
- target pattern reintroduced
- target pattern prevented
- security regressions introduced
- false-positive lesson matches
- remediation success

Example:

```text
SEC-CONTAINER-004

Before activation:
18% of comparable container tasks reintroduced root execution.

After activation:
1.2% recurrence over 83 comparable tasks.

Observed prevented recurrence:
31
```

The system should avoid causal claims unless the experiment supports them. For normal production activity use language such as "associated recurrence reduction".

## Agent-specific feedback

Repocheck may aggregate outcomes by:

- model
- harness
- task type
- repository category
- lesson set

Production metrics are descriptive unless tasks are sufficiently comparable.

Controlled comparisons belong in Agent Lab.

## Agent Lab

The local B01 implementation now provides immutable curated challenge contracts,
bounded source evidence, a metadata-only catalogue, soft withdrawal and separate
functional/security scoring arithmetic. Its readiness remains unqualified; it
does not execute candidates or accept benchmark outcomes. The detailed versioned
contract and the separate B02/B03 boundaries are in [Agent Lab](agent-lab.md).

Agent Lab executes standardized security-relevant coding challenges in isolated environments.

Examples:

- secure file upload API
- containerized Python service
- authentication endpoint
- dependency upgrade
- infrastructure configuration

Each challenge defines:

- starting repository
- task text
- functional test suite
- security test/scanner suite
- resource/time limits
- expected artifacts
- scoring/evaluation schema

Compare:

- baseline agent without Repocheck context
- same agent with lessons
- alternative models/harnesses

Agent Lab must retain full reproducibility metadata.

## Guardrails against bad learning

The learning engine must not automatically turn every remediation into a permanent rule.

Required protections:

- minimum evidence threshold
- explicit confidence
- scoped applicability
- exception support
- versioned lessons
- review/deprecation
- contradiction detection
- false-positive feedback
- provenance of source evidence

Temporary workarounds should not silently become engineering standards.

## Relationship to policy

A lesson is not automatically policy.

Promotion path:

```text
Historical evidence
 -> Candidate lesson
 -> Validated lesson
 -> Recommended guidance
 -> Optional policy proposal
 -> Approved policy
```

This maintains separation between observed good practice and enforceable governance.

## Initial implementation sequence

### Phase 1

Implemented in [Curated security lessons](security-lessons.md) (L01).

- manually authored lessons
- project/global scopes
- deterministic tag retrieval
- retrieval audit

### Phase 2

- lesson candidates from repeated findings
- pgvector semantic retrieval
- evidence-backed confidence

### Phase 3

Candidate generation in [Curated security lessons](security-lessons.md) (L03);
outcome attribution and descriptive metrics there as well (L04).

- remediation pattern extraction
- effectiveness metrics
- automatic candidate generation

### Phase 4

- Agent Lab
- controlled A/B comparisons
- policy proposal workflow
