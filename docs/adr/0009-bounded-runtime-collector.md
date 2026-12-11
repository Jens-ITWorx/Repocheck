# ADR-0009 — Runtime Collector Is Bounded, Not a Remote Administration Agent

Status: **accepted**

## Context

Docker discovery requires privileged local access. Exposing that privilege through a generic control channel is dangerous.

## Decision

Collector accepts only enumerated inventory/scan job schemas and has no general shell or Docker-control API.

Docker access remains local to the host.

## Consequences

- smaller remote-control attack surface;
- central Repocheck cannot arbitrarily restart/update containers in v1;
- new privileged collector actions require explicit security design/ADR.
