# Engineering Standards

## Purpose

These standards reduce architectural drift when multiple humans and AI coding agents contribute.

## Repository layout

Initial target:

```text
/
├─ apps/
│  ├─ web/                 # Next.js
│  ├─ api/                 # FastAPI application
│  └─ collector/           # Repocheck Collector
├─ packages/
│  ├─ contracts/           # generated/shared schemas where appropriate
│  ├─ ui/                  # reusable UI primitives
│  └─ nexus/               # 3D scene/view-model library
├─ services/
│  └─ worker/              # background processing entrypoint
├─ migrations/
├─ fixtures/
│  ├─ scanners/
│  ├─ demo/
│  └─ benchmarks/
├─ docs/
├─ deploy/
└─ scripts/
```

Exact tooling may refine this layout, but domain boundaries must remain clear.

## Backend architecture

FastAPI application is a modular monolith.

Suggested Python package domains:

- identity
- inventory
- ingestion
- findings
- risk
- supply_chain
- remediation
- learning
- governance
- runtime
- external_assessment
- evidence
- agents
- audit

Rules:

- domain logic does not depend on HTTP handlers;
- adapters/integrations depend inward on domain interfaces;
- database models are not casually returned as API schemas;
- long jobs run in worker layer;
- service boundaries remain explicit even in one deployable codebase.

## Frontend architecture

Suggested areas:

- routes/pages
- domain feature modules
- API client
- state/query layer
- shared UI
- Nexus scene/view models
- accessibility fallback surfaces

Rules:

- canonical business state comes from API/query model;
- Nexus renderer receives serializable scene models;
- visual components do not invent security policy/risk logic.

## Type contracts

Use generated or shared OpenAPI/JSON-schema-derived types where practical.

Avoid hand-maintained duplicate enums in Python and TypeScript.

## Database migrations

- every schema change uses migration;
- migrations are reviewed like code;
- no destructive migration without explicit data plan;
- production startup never auto-drops/recreates schema;
- migration tests cover prior representative version.

## Error handling

Domain errors have stable internal codes.

API maps them to safe error responses.

Never expose raw exceptions to client.

## Logging

Structured logs.

Required context where available:

- request_id
- actor_id/service_id
- organisation_id
- job_id
- scan_id
- remediation_id

Never log:

- bearer tokens
- secret plaintext
- private integration credentials

## Configuration

Typed configuration loaded at startup.

Invalid production configuration fails fast.

No hidden production defaults for:

- signing/encryption keys;
- database credentials;
- auth secrets.

## Tests

Minimum expectations for changes:

- domain logic -> unit tests;
- parser/adapter -> golden fixtures;
- API mutation -> authorization/error tests;
- migration -> migration test;
- Nexus semantic change -> deterministic scene test;
- security fix -> regression test when feasible.

## Lint and formatting

Adopt deterministic automated formatters/linters for:

- Python
- TypeScript/JavaScript
- Markdown/YAML where practical

CI is authoritative.

## Dependencies

Before adding dependency consider:

- maintenance health;
- license;
- transitive footprint;
- security history;
- whether standard library/existing dependency suffices.

Pin/lock dependencies reproducibly.

## Commits and PRs

Prefer small coherent commits.

PR must state:

- problem/goal;
- behavior changed;
- migrations;
- security impact;
- validation performed.

AI-authored changes are held to the same review/validation standard.

## Architecture decisions

Cross-cutting irreversible/high-cost decisions require ADR.

Examples:

- changing primary database;
- changing finding identity;
- making a new service authority;
- changing agent trust model;
- changing Nexus rendering architecture.

## Feature flags

Use for risky incremental rollout, not permanent configuration sprawl.

Flags:

- named;
- owned;
- expiry/review date where practical.

## API compatibility

Public API v1 changes follow release/versioning policy.

No undocumented breaking changes.

## Security baseline

Every production-facing component must:

- run non-root where practical;
- have bounded resources;
- use least privilege;
- validate untrusted input;
- expose health/readiness appropriately;
- emit structured audit/observability signals;
- be included in Repocheck's own scanning pipeline.

## AI agent contribution rules

Agents must:

- read applicable architecture/docs before implementation;
- preserve domain boundaries;
- avoid creating new architectural patterns without need;
- not weaken validation to make checks pass;
- add/update tests;
- not mark work complete based solely on generated code.

Where a task conflicts with documented architecture, raise the conflict explicitly.
