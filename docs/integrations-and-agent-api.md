# Integrations and Agent API

## Integration philosophy

Repocheck should be useful as both:

1. an interactive security control plane for people
2. a machine-consumable security intelligence service for CI/CD and AI agents

The API is therefore a first-class product surface.

## Initial integrations

### Trivy

Primary v0.x scanner adapter.

Supported initial ingest classes:

- vulnerability scan
- secret scan
- misconfiguration scan
- license findings
- SBOM-related metadata

Input should preserve the original report as immutable evidence while parsing normalized observations.

### Gitea

Use cases:

- repository identity
- commit/branch/PR linkage
- check/status references
- remediation PR linkage
- release metadata
- CI workflow integration

Write operations should remain scoped and auditable.

Implemented for pull request commit statuses in [Gitea checks](gitea-checks.md) (G02).

### Gitea Actions / runners

Runner flow:

```text
checkout
 -> build/test
 -> trivy
 -> generate SBOM
 -> upload evidence to Repocheck
 -> policy evaluation
 -> continue/warn/block
```

Heavy scans should not necessarily run on every development slice. Policies can distinguish fast PR checks, artifact scans and scheduled deeper scans.

### ProjectBrain

ProjectBrain can act as a higher-level orchestration consumer.

Candidate capabilities:

- query project security state
- include active security constraints in planning
- retrieve lessons before implementation
- identify projects with new regressions
- prioritize verified remediations
- surface release blockers

## External intelligence

Potential enrichment sources:

- vulnerability metadata
- exploit probability/intelligence
- known-exploited catalogs
- fix/version information

External values must be timestamped and cached with provenance.

## Agent API principles

Agent interfaces should be:

- bounded
- structured
- explainable
- idempotent where relevant
- scope-aware
- safe for partial trust

Prefer returning concise machine-readable context over full raw reports.

## Candidate REST resources

```text
/api/v1/projects
/api/v1/repositories
/api/v1/scans
/api/v1/findings
/api/v1/components
/api/v1/sboms
/api/v1/policies
/api/v1/exceptions
/api/v1/remediations
/api/v1/lessons
/api/v1/agents
/api/v1/evidence
/api/v1/releases
```

## Machine-oriented operations

### Get project security summary

```text
GET /api/v1/projects/{id}/security-summary
```

Returns:

- current counts
- immediate/overdue risks
- new regressions
- release gate state
- top actionable findings

### Explain risk

```text
GET /api/v1/findings/{id}/risk
```

Returns deterministic factor contributions and source timestamps.

### Retrieve lessons

```text
POST /api/v1/lessons/search
```

Input:

- project/repository
- task description
- technologies
- paths
- desired maximum count

Output:

- required policies
- recommended lessons
- relevant historical notes

### Prepare remediation context

```text
POST /api/v1/remediations/prepare
```

Produces a bounded context package containing:

- finding evidence
- affected component/path
- accepted constraints
- relevant lessons
- previous remediation references
- required verification
- repository reference

It does not itself imply permission to edit source.

### Verify remediation

```text
POST /api/v1/remediations/{id}/verify
```

Verification is evidence-driven and should normally consume already-completed tests/scans rather than trusting agent prose.

### Evaluate release

```text
POST /api/v1/policies/release/evaluate
```

Returns:

- decision
- evaluated policy version
- failed/warned/passed rules
- evidence references

## Candidate MCP surface

Names are conceptual and may be revised before implementation. The first read-only set is implemented in [Agent API: read-only MCP tools](agent-mcp.md) (A01).

```text
security.project.summary
security.project.changes
security.findings.list
security.finding.get
security.finding.risk.explain
security.graph.blast_radius
security.lessons.search
security.remediation.context
security.remediation.verify
security.policy.evaluate
security.release.evaluate
security.agent.outcomes
security.evidence.get
```

Write-capable tools should be a separate, smaller set.

Potential bounded actions:

```text
security.exception.request
security.remediation.create
security.lesson.feedback
```

High-impact approvals should not be casually exposed as generic agent tools.

## Context package for coding agents

A typical task preflight package:

```json
{
  "project": "example",
  "repository": "example-api",
  "task": "Add a file upload endpoint",
  "requiredPolicies": [
    {
      "key": "SEC-SECRET-001",
      "instruction": "Never commit or embed credentials."
    }
  ],
  "lessons": [
    {
      "key": "SEC-UPLOAD-003",
      "instruction": "Enforce upload size limits and do not trust client MIME type."
    }
  ],
  "knownRisks": [],
  "verificationRequired": [
    "functional-tests",
    "security-scan"
  ]
}
```

## Agent run attribution

When a coding agent produces a change, Repocheck should be able to store:

- agent provider
- model
- harness
- task
- retrieved lesson versions
- input repository revision
- resulting revision/PR
- validation results
- findings introduced/resolved

This enables later effectiveness analysis.

## Webhooks/events

Potential outbound events:

- finding.created
- finding.risk_escalated
- finding.resolved
- finding.regressed
- exception.expiring
- exception.expired
- policy.blocked
- remediation.verified
- release.blocked
- release.approved

Delivery should be signed and retryable.

## Integration adapter contracts

Every scanner adapter should expose normalized functions conceptually equivalent to:

```text
detect(report)
validate(report)
parse(report) -> Observation[]
extract_metadata(report)
adapter_version()
```

The adapter never directly mutates finding lifecycle state. It emits observations; correlation owns findings.

## Versioning

Public APIs and MCP schemas should be versioned conservatively.

Breaking changes require:

- version bump
- migration guidance
- compatibility period where practical

Security evidence schemas should evolve append-only whenever possible.
