# ADR-0006 — Public Demo Uses Isolated Synthetic Data

Status: **accepted**

## Context

Real Repocheck data reveals sensitive infrastructure and security state.

## Decision

Portfolio/demo mode uses a synthetic dataset boundary and never a redacted view over the production dataset.

## Consequences

- public demo can be interactive safely;
- demo fixtures must be maintained/versioned;
- demo integrations that mutate real infrastructure are disabled;
- CI checks guard against production identifiers entering seed data.
