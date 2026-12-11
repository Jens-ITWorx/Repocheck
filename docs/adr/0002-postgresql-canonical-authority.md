# ADR-0002 — PostgreSQL Is the Canonical Transactional Authority

Status: **accepted**

## Context

Repocheck needs durable relationships across assets, findings, policies, remediations and history.

## Decision

PostgreSQL is the authoritative transactional store.

Redis is ephemeral. pgvector is an index capability. A future graph database may accelerate queries but is not the authority unless a new ADR changes this.

## Consequences

- transactional consistency stays simple;
- backup/recovery has a clear primary state;
- graph features initially use relational modeling/recursive queries;
- secondary stores must be rebuildable or reconcilable.
