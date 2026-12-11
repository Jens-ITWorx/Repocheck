# Source-of-Truth Matrix

## Purpose

When documents overlap, this matrix defines which artifact is authoritative for each subject.

| Subject | Authoritative document |
|---|---|
| Product scope / non-goals | product-specification.md |
| Delivery order | roadmap.md |
| Overall technical architecture | architecture.md |
| Persistent domain concepts | domain-model.md |
| Logical DB schema | database-schema.md |
| Finding identity/deduplication | scanner-normalization.md |
| REST/ingest behavior | api-and-ingestion-contracts.md |
| Human project/repository onboarding, observed branches and verifier controls | repository-administration.md (subordinate to scan-provenance.md, browse-api.md and RBAC) |
| Retained scan comparison read contract | scan-comparison.md (subordinate to canonical finding and provenance contracts) |
| Workflow transitions/events | events-and-state-machines.md |
| Finding work status, assignment and its lifecycle coupling | finding-triage.md (subordinate to canonical finding lifecycle; refines the Finding state machine) |
| Single-Finding exceptions, expiry and separation of duties | finding-exceptions.md (subordinate to risk-and-policy-model.md exception rules) |
| Remediation attempts and evidence-based verification | finding-remediation.md (subordinate to canonical finding lifecycle and scan provenance) |
| SBOM registration, components and occurrences | sbom-components.md (subordinate to adapter-sdk.md and evidence contracts) |
| Software Graph queries: impact, shared components, dependency paths | software-graph.md (subordinate to sbom-components.md) |
| Risk score / policy semantics | risk-and-policy-model.md |
| Policy versions, activation and evaluation (pull request kind) | policy-evaluation.md (subordinate to risk-and-policy-model.md policy sections) |
| Gitea pull request checks, webhook intake and status delivery | gitea-checks.md (subordinate to policy-evaluation.md and integrations-and-agent-api.md) |
| Build provenance and attestation ingest (unverified until E02) | provenance.md (subordinate to security-and-trust.md and release-readiness.md) |
| Attributable artifact source/test claims and additive Passport supplements | artifact-evidence.md (subordinate to security-and-trust.md, provenance.md and security-passport.md) |
| Release readiness per artifact digest and exception-expiry events | release-readiness.md (subordinate to risk-and-policy-model.md and policy-evaluation.md) |
| Retained metadata Security Passport, additive verified evidence snapshots, immutable manifests and exports | security-passport.md (subordinate to release-readiness.md and security-and-trust.md) |
| Curated lessons: lifecycle, review and deterministic retrieval | security-lessons.md (subordinate to security-learning-engine.md) |
| Bounded agent remediation tasks, context packages and agent write tools | agent-tasks.md (subordinate to agent-security-contract.md) |
| Read-only agent tools and MCP transport | agent-mcp.md (subordinate to integrations-and-agent-api.md and security-and-trust contracts) |
| Roles/permissions | rbac-permission-matrix.md |
| Existing local human memberships, project assignments and Finding access metadata | human-access.md (subordinate to RBAC and existing SSO/provider-ceiling contracts) |
| Administrative audit metadata queries and UI | audit-log.md (subordinate to security-and-trust.md and RBAC) |
| General security principles | security-and-trust.md |
| Threat analysis | threat-model.md |
| Agent trust/capabilities | agent-security-contract.md |
| Security lesson lifecycle | security-learning-engine.md |
| External repo safety | external-assessment-sandbox.md |
| Public GitHub assessment job/profile/qualification and source-bound ingest | external-assessment-sandbox.md (additive assessment provenance; subordinate to canonical Finding and evidence contracts) |
| Runtime collector behavior | collector-protocol.md |
| Explicit runtime config-to-artifact content proof query | runtime-artifact-links.md (subordinate to collector-protocol.md, sbom-components.md and security-and-trust.md) |
| Explicit expired incomplete Collector detail retirement | collector-retention.md (subordinate to collector-protocol.md, slo-retention-recovery.md and security-and-trust.md) |
| Host estate policy, periodic schedules, immutable evaluations and action recommendations | risk-and-policy-model.md (host-scoped estate policy; subordinate to Collector provenance and canonical Finding contracts) |
| Scanner extension interface | adapter-sdk.md |
| Deployment/operations | operations-and-deployment.md |
| SLO/retention/DR | slo-retention-recovery.md |
| Explicit unreferenced raw-report preview and physical disposal | evidence-retention.md (subordinate to slo-retention-recovery.md and security-and-trust.md) |
| Referenced operational raw-report bytes and raw-admission fence | referenced-report-retention.md (subordinate to slo-retention-recovery.md, evidence contracts and security-and-trust.md) |
| Versioning/compatibility | release-and-versioning.md |
| UX/navigation | ux-information-architecture.md |
| Visual style | visual-design-language.md + design-tokens.md |
| Nexus semantics | nexus-scene-contract.md |
| Agent Lab challenges, execution and comparisons | agent-lab.md; security-learning-engine.md |
| Nexus renderer architecture | 3d-technical-architecture.md |
| Nexus movement | 3d-motion-system.md |
| Nexus performance | nexus-performance-budget.md |
| Demo safety | demo-mode.md |
| Demo content/story | demo-dataset-spec.md |
| Engineering contribution rules | engineering-standards.md |
| Testing obligations | testing-and-quality.md |
| Major architecture decisions | docs/adr/* |

## Conflict rule

If an implementation discovers contradictory documentation:

1. do not silently choose;
2. use this matrix to identify authoritative source;
3. if contradiction remains inside authoritative contracts, update docs/ADR before implementing;
4. add regression/contract test when appropriate.

## Executable sources of truth

Collector enrollment, heartbeat and projected inventory semantics are defined by [the Collector protocol](collector-protocol.md); management and host observations live under `/runtime`. Host-bound Collector credentials are separate from general API tokens. Baseline enrollment grants heartbeat only; an explicit versioned inventory profile grants only its own host's inventory submission. Neither grants scan or repository access. Snapshot records and migration 0031 define exact typed observations; configuration digests are never silently treated as registry manifests.

Once implementation exists, some executable artifacts become primary for exact syntax/shape:

- DB migration files for physical schema;
- generated OpenAPI for exact REST schema;
- code enums/contracts for exact runtime values;
- tests for validated edge cases.

Documentation remains authoritative for intent and invariants.

Executable artifacts must not silently contradict documented architecture.
