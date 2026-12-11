# Repocheck Documentation Map

This directory is the product/engineering contract for Repocheck.

## Product

- [Product specification](product-specification.md)
- [Roadmap](roadmap.md)
- [UX & information architecture](ux-information-architecture.md)
- [Visual design language](visual-design-language.md)
- [Design tokens](design-tokens.md)
- [Web workspace](web-workspace.md)

## Architecture

- [Architecture](architecture.md)
- [Database schema](database-schema.md)
- [API & ingestion contracts](api-and-ingestion-contracts.md)
- [Project and Findings browse API](browse-api.md)
- [Retained scan comparison](scan-comparison.md)
- [Events & state machines](events-and-state-machines.md)
- [Release & versioning](release-and-versioning.md)
- [Architecture Decision Records](adr/README.md)

## Security domain

- [Domain model](domain-model.md)
- [Scanner normalization & finding identity](scanner-normalization.md)
- [Verified scan provenance](scan-provenance.md)
- [Canonical finding lifecycle](canonical-findings.md)
- [Risk & policy model](risk-and-policy-model.md)
- [Risk v1 implementation and explanation API](risk-v1.md)
- [Threat intelligence snapshots](intelligence-snapshots.md)
- [Versioned risk intelligence contexts](risk-intelligence-context.md)
- [Security & trust model](security-and-trust.md)
- [Threat model](threat-model.md)
- [RBAC & permission matrix](rbac-permission-matrix.md)
- [Administrative audit log](audit-log.md)
- [Release readiness and verified provenance policy](release-readiness.md)
- [Immutable Security Passports](security-passport.md)
- [Compliance/evidence mapping](compliance-evidence.md)

## Runtime and external assessment

- [External assessment & runtime estate](external-assessment-and-runtime-estate.md)
- [External assessment sandbox](external-assessment-sandbox.md)
- [Collector protocol](collector-protocol.md)
- [Operations & deployment](operations-and-deployment.md)
- [SLO, retention & recovery](slo-retention-recovery.md)

## AI / agents / learning

- [Security Learning Engine](security-learning-engine.md)
- [Agent Lab challenges, isolation and comparison contract](agent-lab.md)
- [Agent security contract](agent-security-contract.md)
- [Integrations & agent API](integrations-and-agent-api.md)

## Scanner extensibility

- [Adapter SDK](adapter-sdk.md)

## Repocheck Nexus

- [3D visualizer concept](3d-visualizer-concept.md)
- [3D technical architecture](3d-technical-architecture.md)
- [3D motion system](3d-motion-system.md)
- [Nexus scene contract](nexus-scene-contract.md)
- [Nexus performance budget](nexus-performance-budget.md)

## Quality

- [Testing & quality](testing-and-quality.md)
- [Engineering standards](engineering-standards.md)
- [Implementation readiness](implementation-readiness-checklist.md)
- [Source-of-truth matrix](source-of-truth-matrix.md)

## Demo / portfolio

- [Demo mode](demo-mode.md)
- [Demo dataset specification](demo-dataset-spec.md)

## Reading order for contributors

Before broad implementation work:

1. Product specification
2. Engineering standards
3. Architecture
4. Relevant ADRs
5. Domain model
6. Relevant feature contract(s)
7. Testing & quality
8. Roadmap milestone being implemented

For a narrow task, read only the relevant contracts.
