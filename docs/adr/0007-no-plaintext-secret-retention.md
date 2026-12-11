# ADR-0007 — Discovered Secret Plaintext Is Not Retained

Status: **accepted**

## Context

Secret scanners may expose credentials in their output. Persisting them would make Repocheck a credential repository.

## Decision

Repocheck stores secret type, location and safe fingerprint/metadata, not plaintext secret values in normal storage/logs.

Where a keyed HMAC is required for correlation, processing occurs through a dedicated secret-fingerprinting key.

## Consequences

- lower blast radius if Repocheck is compromised;
- raw scanner handling/redaction must be carefully controlled;
- users cannot retrieve a discovered secret from Repocheck, by design.

## v0.1 evidence admission

Until transient redaction and secret fingerprinting are implemented, the public
raw-scan evidence upload accepts only bounded Trivy JSON envelopes and rejects
reports containing detected secrets before object storage or database writes.
Accepted reports retain their exact bytes and verified SHA-256; rejection does
not produce a modified report under the original digest.

This admission check is a format-specific retention boundary, not a general
secret detector. Other evidence classes remain explicitly typed. Additional
scanner formats must define their secret-bearing fields before raw evidence
admission is enabled. Supporting secret observations later requires transient
processing and an explicit digest contract for sanitized retained evidence.
