# ADR-0001 — Start as a Modular Monolith

Status: **accepted**

## Context

Repocheck has many related security domains but initially targets self-hosted deployment and a small engineering footprint.

## Decision

Implement API/business logic as a modular monolith with explicit domain modules and worker entrypoints.

## Consequences

Positive:

- simpler deployment and transactions;
- easier schema evolution;
- lower operational overhead;
- clear future extraction boundaries.

Negative:

- discipline is required to prevent cross-domain coupling.

Microservices may be introduced only when measured scale, isolation or ownership justifies them.
