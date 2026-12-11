# ADR-0005 — Canonical Findings Are Separate from Scanner Observations

Status: **accepted**

## Context

Multiple scans/scanners may report the same underlying issue. Scanner output also changes over time.

## Decision

Scanner-specific immutable observations correlate into durable canonical Findings using versioned fingerprints.

Adapters cannot directly resolve findings.

## Consequences

- multi-scanner support is possible;
- finding history survives scanner changes;
- correlation/fingerprint logic becomes critical infrastructure;
- fingerprint migrations must preserve lineage.
