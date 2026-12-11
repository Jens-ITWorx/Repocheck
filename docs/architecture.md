# Repocheck Architecture

## 1. Architectural approach

Repocheck starts as a **modular monolith**.

This is deliberate. The product has rich domain relationships and strong transactional requirements, while the initial deployment target is self-hosted infrastructure. Premature microservice decomposition would increase deployment, networking, tracing and data-consistency complexity without providing immediate product value.

Domain boundaries should nevertheless be explicit so components can be extracted later if scale or isolation warrants it.

## 2. High-level architecture

```text
                        +----------------------+
                        |    Repocheck Web     |
                        |   Next.js / TS       |
                        +----------+-----------+
                                   |
                                   v
                        +----------------------+
                        |    Repocheck API     |
                        | Python / FastAPI     |
                        +----------+-----------+
                                   |
          +------------------------+-------------------------+
          |                        |                         |
          v                        v                         v
 +----------------+       +----------------+        +----------------+
 | Ingestion      |       | Intelligence   |        | Governance     |
 | & adapters     |       | & correlation  |        | & policy       |
 +----------------+       +----------------+        +----------------+
          |                        |                         |
          +------------------------+-------------------------+
                                   |
                     +-------------+-------------+
                     |                           |
                     v                           v
              +-------------+             +-------------+
              | PostgreSQL  |             | MinIO / S3  |
              | + pgvector  |             | evidence    |
              +-------------+             +-------------+
                     |
                     v
                 Redis/jobs
```

## 3. Backend domains

### Identity and access

- users
- service identities
- roles
- scoped API tokens
- authorization
- audit actor attribution

### Inventory

- project
- repository
- revision
- build
- artifact
- image
- deployment
- environment
- component

### Ingestion

- report submission
- report hashing
- adapter selection
- schema validation
- idempotency
- parser versioning
- raw evidence storage

### Findings

- observations
- canonical findings
- deduplication
- state transitions
- history
- suppression/false-positive metadata

### Risk

- scoring factors
- risk model versions
- explainable score calculation
- contextual escalation/de-escalation
- SLA classification

### Supply chain

- SBOM documents
- dependency relationships
- provenance
- signatures
- attestations
- release passports

### Remediation

- remediation plans
- agent jobs
- patch references
- before/after evidence
- verification
- resolution transitions

### Learning

- candidate lessons
- normalized patterns
- supporting evidence
- embeddings
- retrieval
- confidence
- lesson effectiveness

### Governance

- policies
- policy versions
- evaluation
- release gates
- exceptions
- exception expiry

### Agent interface

- read-optimized security context
- bounded agent actions
- MCP/API contracts
- action authorization
- machine-readable explanations

## 4. Frontend

Recommended starting stack:

- Next.js
- TypeScript
- accessible component primitives
- server-side data loading where useful
- Three.js + React Three Fiber for Repocheck Nexus
- purpose-built semantic scene layouts rather than one generic force graph
- accessible DOM control/inspector surfaces synchronized with the 3D scene
- Web Workers for expensive graph/layout transformations

The frontend should behave as an engineering control plane, not a decorative dashboard.

### Repocheck Nexus

Nexus is a rendering projection of canonical backend state:

```text
Canonical API data
      |
      v
View-model selectors
      |
      +--> Nexus scene model --> Three.js / React Three Fiber
      |
      +--> inspector / tables / accessibility view
```

The renderer never becomes an authoritative security data store.

Core technical requirements:

- stable semantic layouts
- incremental scene diffs instead of full rebuilds
- GPU instancing for repeated objects
- level-of-detail and clustering
- adaptive rendering quality
- bounded particle/edge animation
- reduced-motion profile
- structured 2D fallback
- URL/deep-linkable selection state

See [3D technical architecture](3d-technical-architecture.md).

## 5. Data stores

### PostgreSQL

Authoritative transactional store.

Use relational tables for the canonical security model. Graph relationships should initially remain relational because:

- the graph is still part of the transaction model
- deployment simplicity matters
- recursive CTEs can cover many initial graph queries
- premature graph-database adoption adds a second authority boundary

A dedicated graph store can be introduced if measured query complexity or performance justifies it.

### pgvector

Use for semantic retrieval of validated security lessons and remediation evidence.

Embeddings are an index, not the source of truth.

### MinIO / S3-compatible storage

Store evidence such as:

- raw scanner reports
- SBOMs
- attestation payloads
- provenance statements
- exports

Store content hashes and metadata in PostgreSQL.

### Redis

Use only for ephemeral concerns:

- job queue
- locks
- rate counters
- bounded caching

No authoritative security state should exist only in Redis.

## 6. Ingestion envelope

Every report should be attributable to a source, repository/revision and artifact where applicable.

```json
{
  "source": "trivy",
  "sourceVersion": "x.y.z",
  "project": "projectbrain",
  "repository": "...",
  "revision": "...",
  "buildId": "...",
  "artifactDigest": "sha256:...",
  "environment": "ci",
  "generatedAt": "...",
  "reportFormat": "trivy-json",
  "reportDigest": "sha256:..."
}
```

Requirements:

- idempotent ingest
- explicit schema/version
- report integrity hash
- traceable source identity
- parser version recorded
- untrusted client data remains observation data until normalized

## 7. Security graph

```text
Project
 -> Repository
 -> Revision
 -> Build
 -> Artifact
 -> Deployment

Artifact
 -> contains -> Component
Component
 -> affected_by -> Finding
Finding
 -> observed_by -> Observation
Finding
 -> remediated_by -> Remediation
Lesson
 -> derived_from -> Finding/Remediation
```

## 8. Risk engine

The authoritative score must be:

- deterministic
- versioned
- reproducible
- explainable
- testable

AI can summarize factors but cannot be the sole scorer.

Candidate inputs:

- severity
- exploit probability
- known-exploited status
- exposure
- environment
- criticality
- reachability
- fix availability
- age
- exception state

## 9. Event model

Important transitions create append-only events:

- scan ingested
- finding created
- finding reopened
- finding resolved
- risk changed
- exception granted
- exception expired
- remediation prepared
- remediation verified
- lesson promoted
- policy evaluated
- release accepted/blocked

## 10. Initial deployment

```text
vulnweave-web
vulnweave-api
vulnweave-worker
postgres
redis
minio
```

Optional later:

```text
opa
trivy-server
graph-store
external event bus
```

## 11. Observability

Instrument Repocheck itself with OpenTelemetry.

Minimum signals:

- request traces
- ingestion traces
- job traces
- scan processing latency
- adapter errors
- policy evaluation latency
- queue age
- remediation verification failures
- authentication failures

## 12. Architecture decision records

Accepted cross-cutting decisions live under [docs/adr](adr/README.md).

Current ADRs cover:

- modular monolith;
- PostgreSQL authority;
- immutable evidence storage;
- deterministic risk;
- canonical finding identity;
- isolated synthetic demo data;
- no plaintext secret retention;
- Nexus as a projection of canonical state;
- bounded runtime collector;
- non-executing external assessment;
- independently versioned security semantics.

A new implementation must not silently contradict an accepted ADR.
