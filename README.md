# Repocheck

**Self-hosted vulnerability triage, remediation evidence and software supply-chain visibility.**

Repocheck groups findings from scanners and SBOMs, explains priority in context and ties remediation to fresh evidence. Teams can trace a finding from an affected component through a proposed fix to the scan that verified it.

![Repocheck Findings Explorer showing the synthetic Northstar Labs dataset](docs/screenshots/demo-findings.webp)

- [Why Repocheck](#why-repocheck)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Example workflow](#example-workflow)
- [Development](#development)
- [Deployment](#deployment)
- [Documentation](#documentation)
- [Project status](#project-status)
- [Security](#security)
- [License](#license)

## Why Repocheck

Scanners are good at producing findings. Teams still have to answer the harder
questions:

- Which findings matter most in *our* environment?
- Which repositories, images and deployments are actually affected?
- What changed since the previous scan or release?
- Was a fix independently verified, or only claimed?
- Are the same mistakes being reintroduced by humans or coding agents?
- Can we prove what was scanned, fixed, signed and released?

```text
Software delivery
      |
      v
Scanners / SBOMs / provenance / attestations
      |
      v
Observe -> Understand -> Prioritize -> Remediate -> Learn -> Prove
      |                                                |
      +------------------- feedback -------------------+
```

## Features

**Ingestion and findings**

- Trivy JSON (SchemaVersion 2) adapter for vulnerabilities, misconfigurations,
  licences and secrets — secret values are never stored in plaintext
- CycloneDX and SPDX SBOM ingestion with component inventory and
  adapter-versioned reprocessing
- Canonical Findings with new / unchanged / resolved / regressed lifecycle
  history and retained scan comparison
- Immutable evidence storage with SHA-256 verification

**Prioritisation and workflow**

- Deterministic, explainable Risk v1 with threat-intelligence snapshots and
  versioned risk context
- SLA-driven action queue, portfolio and project posture
- Triage, bulk assignment, expiring exceptions with a separate approver, and
  remediation that only closes on independent scan evidence

**Governance and supply chain**

- Versioned policy evaluation with replayable decisions
- Gitea pull-request checks bound to the exact head SHA
- Release readiness per artifact digest, build provenance and signature trust
- Immutable Security Passports with explicit evidence gaps
- Software graph: dependency paths, shared components and blast radius

**Runtime and assessment**

- Opt-in Collector for Docker host inventory and offline runtime-image scans
- Passive external Git repository assessment

**Learning and agents**

- Curated, versioned security lessons with optional local semantic search
- Read-only MCP tools and bounded agent tasks with scoped identities;
  agent outcomes are verified independently, never self-reported
- Agent Lab for controlled comparison of provided remediation candidates

**Repocheck Nexus** — a 3D security visualizer for the estate, runtime,
blast radius, remediation flow and a Time Machine over captured history, with a
fully structured non-3D fallback.

**Demo mode** — an isolated, deterministic synthetic dataset for safe demos.

## Architecture

Repocheck is a modular monolith with clearly separated domains.

| Component | Path | Technology |
|---|---|---|
| API | `apps/api` | Python 3.14, FastAPI, SQLAlchemy, Alembic |
| Worker | `services/worker` | Durable scan processing (PostgreSQL jobs, Redis wake-ups) |
| Web | `apps/web` | Next.js 16, React 19, TypeScript |
| Nexus renderer | `packages/nexus` | WebGL scene layout and rendering |
| Collector | `apps/collector` | Opt-in runtime inventory agent |
| Assessment | `apps/assessment` | Passive external repository assessment |
| Lab executor | `apps/lab_executor` | Sandboxed Agent Lab execution (off by default) |
| Embedder | `services/embedder` | Optional local embedding service for semantic search |

PostgreSQL 18 is the canonical source of truth, MinIO (S3-compatible) retains
immutable evidence, and Redis only carries disposable job wake-ups — losing
Redis never loses accepted work. See [architecture](docs/architecture.md) and
the [ADRs](docs/adr/README.md).

## Quick start

Requirements: Docker with Compose.

```bash
cp .env.example .env    # optional: local overrides
docker compose up --build
```

| Endpoint | URL |
|---|---|
| Web workspace | <http://localhost:3000> |
| API docs (OpenAPI) | <http://localhost:8000/docs> |
| Health / readiness | <http://localhost:8000/healthz>, <http://localhost:8000/readyz> |
| MinIO console | <http://localhost:9001> |

Starting the stack does not sign anyone in. For local development access, set
`REPOCHECK_WEB_ALLOW_DEV_AUTH=true`, keep `REPOCHECK_ENV=development` and use the
subject from `REPOCHECK_LOCAL_ADMIN_SUBJECT` (default `local-admin`). Never enable
the development gate in production; production uses native OIDC. See the
[web workspace guide](docs/web-workspace.md#connect).

The values in `.env.example` are for local use only. Change every password and
key before exposing an installation. Positive-secret scans additionally require
a dedicated `REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX` (at least 32 random bytes) and
`REPOCHECK_SCAN_SECRET_HMAC_KEY_ID`; see [secret projection](docs/secret-projection.md).

The Collector is opt-in and has no Docker socket access by default:

```bash
docker compose --profile collector up --build
```

See the [Collector protocol](docs/collector-protocol.md) for enrollment and
inventory grants, and [demo mode](docs/demo-mode.md) for the synthetic dataset.

## Example workflow

The [offline demo](docs/demo-mode.md) uses a separate synthetic organization. The workflow stories let you open a finding, inspect the original scan, and compare the fix revision with the clean scan and the subsequent regression check. The demo also shows a release with evidence gaps, so you can see which checks still need to run.

## Development

Pinned toolchain: Python 3.14.7 and Node.js 24.21.0.

```bash
python -m pip install --require-hashes -r apps/api/requirements-dev.lock
python -m pip install --no-deps --no-build-isolation \
  -e apps/api -e services/worker -e apps/collector -e apps/assessment -e apps/lab_executor
npm ci
```

| Check | Command |
|---|---|
| API tests | `make api-test` |
| Lint and format | `make api-lint` |
| Type check | `make api-typecheck` |
| Web tests | `npm run web:test` |
| Web type check | `npm run web:typecheck` |
| Web build | `npm run web:build` |
| Everything above | `make validate` |

Integration tests against real PostgreSQL, MinIO and Redis run in a disposable
Compose project:

```bash
make evidence-test-services
make integration-test
make evidence-test-down
```

Contributions follow the [engineering standards](docs/engineering-standards.md)
and the [testing and quality contract](docs/testing-and-quality.md).

## Deployment

Repocheck is designed to be self-hosted. For a production installation on a
Linux Docker host, follow the [standalone deployment runbook](deploy/standalone/README.md):
pinned images, private services, HTTPS with OIDC, and backup and recovery
([backup tooling](deploy/backup/README.md)). Operational guidance is in
[operations and deployment](docs/operations-and-deployment.md) and
[SLO, retention and recovery](docs/slo-retention-recovery.md).

## Documentation

Start with the [documentation map](docs/README.md). Key entry points:

- [Product specification](docs/product-specification.md)
- [Architecture](docs/architecture.md) and [domain model](docs/domain-model.md)
- [API and ingestion contracts](docs/api-and-ingestion-contracts.md)
- [Scanner normalization](docs/scanner-normalization.md)
- [Risk and policy model](docs/risk-and-policy-model.md)
- [Security and trust model](docs/security-and-trust.md) and [threat model](docs/threat-model.md)
- [Repocheck Nexus](docs/3d-visualizer-concept.md)
- [Source-of-truth matrix](docs/source-of-truth-matrix.md)
- [Roadmap](docs/roadmap.md)

## Project status

Repocheck is pre-1.0 and under active development. The core ingest → findings →
risk → triage → remediation chain runs in a self-hosted production installation
and has been exercised end-to-end on a real repository. Many advanced features
(Collector, governance, provenance, lessons, MCP, Agent Lab) are implemented in
source but still await their own native or provider acceptance. Their presence
in the code does not imply they are production-qualified. The
[roadmap](docs/roadmap.md) tracks what is done and what remains toward v1.0.

## Security

Please report suspected vulnerabilities privately to the maintainer rather than
through a public issue. Design principles that guide the codebase:

1. **Evidence before assertion** — a fix counts only after independent verification.
2. **Explainable decisions** — risk and policy outcomes are deterministic and inspectable.
3. **Scanner agnostic** — observations are normalized into one canonical model.
4. **Humans remain accountable** — AI can prepare changes; policy and audit stay explicit.
5. **No plaintext secret retention** — detected secrets are stored as fingerprints only.
6. **Secure by default** — least privilege, scoped tokens, immutable evidence, audited changes.

## License

Repocheck's own source is licensed under the [Apache License 2.0](LICENSE).
Third-party components keep their own licences; see the
[distribution requirements](docs/release-and-versioning.md#distribution).
