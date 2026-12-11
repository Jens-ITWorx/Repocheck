# ADR-0008 — Repocheck Nexus Is a Projection of Canonical State

Status: **accepted**

## Context

The 3D visualizer is a major product surface but must not diverge from operational data.

## Decision

Nexus consumes typed scene/view models derived from canonical API state. It does not own security state or calculate authoritative risk/policy.

Every scene has structured non-3D access to the same facts.

## Consequences

- visual and tabular views stay consistent;
- accessibility/fallback are architectural requirements;
- renderer failures cannot corrupt security decisions;
- scene schemas require versioning.
