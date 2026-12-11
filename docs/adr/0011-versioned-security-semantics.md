# ADR-0011 — Security Semantics Are Independently Versioned

Status: **accepted**

## Context

Finding fingerprints, risk formulas, policies, adapters and scene schemas evolve independently of product releases.

## Decision

Security-critical semantics carry explicit versions, including:

- adapter normalization;
- finding fingerprint;
- risk model;
- policy definition;
- ingest schema;
- collector protocol;
- Nexus scene schema.

Historical decisions retain the exact versions used.

## Consequences

- reproducibility and audit improve;
- migrations are more explicit;
- implementation must carry version metadata consistently;
- silent reinterpretation of historical evidence is prohibited.
