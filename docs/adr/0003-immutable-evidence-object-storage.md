# ADR-0003 — Raw Security Evidence Is Immutable Object Storage Content

Status: **accepted**

## Context

Raw reports, SBOMs, provenance and attestations can be large and must remain attributable after decisions are made.

## Decision

Store raw evidence in S3-compatible object storage and record SHA-256 plus metadata in PostgreSQL.

Evidence modifications create new objects.

## Consequences

- decisions can reference durable evidence;
- relational DB avoids large blob pressure;
- object storage becomes part of backup/recovery requirements;
- integrity reconciliation is required after restore.
