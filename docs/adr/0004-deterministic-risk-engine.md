# ADR-0004 — Authoritative Risk Is Deterministic and Versioned

Status: **accepted**

## Context

AI can explain risk well but opaque model output is unsuitable as the authoritative security priority.

## Decision

Risk scores are calculated by a deterministic, versioned model with stored input snapshots and factor contributions.

AI may summarize or hypothesize but does not silently set the authoritative score.

## Consequences

- scores are reproducible and auditable;
- model changes create new evaluations;
- explanations are straightforward;
- tuning requires explicit model-version changes.
