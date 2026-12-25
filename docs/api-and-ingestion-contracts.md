# API and Ingestion Contracts

## Purpose

This document freezes the first implementation contract for machine-to-machine interaction. It exists so backend, collectors, runners, integrations and agents do not invent incompatible payloads during implementation.

## API conventions

Base path:

```text
/api/v1
```

Rules:

- JSON unless a binary/report upload endpoint explicitly accepts multipart/object references.
- UTC timestamps in RFC 3339 format.
- UUIDv7 preferred for server-created public IDs.
- Cryptographic digests use `algorithm:value`, for example `sha256:...`.
- Enumerations are lowercase in JSON.
- Unknown response fields must be ignored by clients.
- Unknown request fields are rejected for security-sensitive endpoints unless a schema explicitly allows extensions.
- Every mutation supports a correlation/request ID.
- Error responses never expose credentials, raw secrets or internal stack traces.

## Standard error envelope

```json
{
  "error": {
    "code": "scan.invalid_report",
    "message": "The supplied report is not a supported Trivy JSON document.",
    "requestId": "req_...",
    "details": {}
  }
}
```

Stable machine-readable `code` values are part of the API contract. Human-readable `message` values may change.

## Pagination

Cursor-based pagination is the default.

Request:

```text
GET /api/v1/findings?limit=100&cursor=...
```

Response:

```json
{
  "items": [],
  "nextCursor": null
}
```

Rules:

- default limit: 50
- maximum standard limit: 250
- deterministic sort required
- cursor is opaque to clients

## Idempotency

All ingest and action-creation endpoints support:

```text
Idempotency-Key: <opaque client value>
```

The server stores:

- caller identity
- endpoint
- idempotency key
- request digest
- resulting resource ID/status

Reusing the same key with a different request digest returns a conflict.

## Authentication classes

### Human session

Interactive UI.

### Service token

Used by:

- CI
- collectors
- scanners
- integrations

### Agent token

A scoped service identity with narrower action rights.

No bearer token is written to audit logs.

## Scan ingest endpoint

```text
POST /api/v1/scans/ingest
```

Initial request is multipart:

- `metadata`: one text field containing the UTF-8 JSON ingest envelope;
- `report`: one file field containing the raw Trivy JSON report.

The request must have exactly these two parts. Duplicate, missing, extra or
type-swapped parts are rejected. The part filename and part `Content-Type` are
untrusted hints and do not select the scanner or validate the report. The
server ignores the filename and validates the report bytes as a bounded Trivy
JSON envelope.

Authentication and ingest authorization run before the server receives body
bytes, invokes the multipart parser or creates a temporary file. Human ingest
roles are Developer, Security Analyst, Project Owner and Administrator.
Service callers require the `scans:ingest` scope; `evidence:write` alone does
not authorize scan creation.

`Idempotency-Key` is required and must contain 1–200 printable ASCII
characters. The server binds it to the organization, caller, endpoint and a
hash of the validated semantic request. The raw key is not persisted. Filename,
multipart boundary and request ID do not participate in that request identity.

Limits are enforced against bytes actually received, regardless of
`Content-Length`: report bytes are capped at the lower of the configured
evidence limit and 100 MiB; metadata is capped at 256 KiB; multipart framing
and headers have a 64 KiB wire-overhead budget, with an independent 16 KiB
header budget. A declared length is only an early rejection hint. A request
that disconnects, exceeds a limit or lacks its final multipart boundary is
rejected, and all temporary files are closed.

Later, large deployments may support pre-signed object upload.

## Ingest envelope v1

```json
{
  "schemaVersion": "1",
  "source": {
    "kind": "trivy",
    "version": "x.y.z",
    "adapterHint": "trivy-json"
  },
  "subject": {
    "type": "repository|artifact|image|filesystem|sbom",
    "projectId": "optional",
    "repositoryId": "optional",
    "revision": "optional 40- or 64-character immutable SHA",
    "artifactDigest": "optional sha256:<64 hex characters>",
    "imageReference": "optional display reference, max 512 characters",
    "externalAssessmentId": null,
    "runtimeHostId": null
  },
  "execution": {
    "runId": "provider-specific optional ID",
    "pipeline": "optional",
    "environment": "ci|development|test|staging|production|external",
    "startedAt": "2026-09-30T00:00:00Z",
    "completedAt": "2026-09-30T00:01:00Z"
  },
  "report": {
    "format": "trivy-json",
    "sha256": "<64 lowercase hex characters>",
    "size": 123456
  }
}
```

The subject type is one of `repository`, `artifact`, `image`, `filesystem` or
`sbom`. A repository or filesystem requires an immutable 40- or 64-character
revision. Artifact, image and SBOM subjects require a `sha256:<64 hex>` digest.
Revision and artifact digest cannot both be supplied. A revision maps to
`git:sha1:<lowercase revision>` or `git:sha256:<lowercase revision>`;
artifact-digest targets map to the lowercase `sha256:<digest>` identity.
`projectId`, `repositoryId`, `externalAssessmentId` and `runtimeHostId` must be
absent or `null` until the API can verify those inventory references.

`runId` and `pipeline` are optional printable values of at most 256
characters. `environment` is one of `ci`, `development`, `test`, `staging`,
`production` or `external`. Both timestamps are required RFC 3339 timestamps
with an explicit timezone; completion cannot precede start. The server
normalizes timestamps to UTC in the semantic request identity. `report.size`
is a strict integer from 1 through 100 MiB (a boolean is not an integer here).
All nested objects reject unknown fields and duplicate JSON keys. Metadata
must be strict UTF-8 JSON, contain only finite JSON numbers and stay within a
64-level nesting and bounded-structure limit. Validation errors do not echo
the submitted metadata.

## Ingest validation

Before accepting:

1. authenticate caller;
2. verify caller may ingest for requested scope;
3. bound and parse the multipart request;
4. validate the strict envelope and immutable subject identity;
5. enforce actual report size and verify the declared SHA-256 against the
   uploaded bytes;
6. admit only the supported Trivy JSON report with its bounded secret-content
   check;
7. atomically create evidence metadata/audit, the Scan, idempotency record,
   durable processing job and scan audit;
8. return the accepted scan resource.

Client-provided severity, state and risk are observations only and never authoritative Repocheck decisions.

For the public ingest route, the report digest is the digest of the exact bytes
retained in immutable object storage. Raw Trivy reports must have an integer
`SchemaVersion` and a `Results` array; a non-empty `Secrets` collection at any
depth is rejected before object or business-row writes. The admission fence is
format-specific, bounded and not a general secret scanner. Unsupported
formats fail closed until transient redaction is available. Accepted reports
are not rewritten.

## Ingest response

```json
{
  "scanId": "019...",
  "state": "accepted",
  "reportDigest": "sha256:...",
  "deduplicated": false
}
```

Possible states:

- accepted
- processing
- completed
- failed

This response describes durable ingest state, not successful parsing or
normalization. Until a server-registered adapter is available, processing must
end in a visible failed state such as `SCAN_ADAPTER_UNAVAILABLE`; an empty
successful result is never fabricated.

## Duplicate handling

A report is the same evidence object when its byte digest is identical.

A repeated idempotency key with the same validated request returns HTTP 200
and the same scan. Reusing a key with a changed valid request returns HTTP 409.
A new key for the same configured execution identity and unchanged request
returns HTTP 200 with the existing scan. A changed request for the same
execution returns HTTP 409. A second target may reuse the same immutable
evidence object while creating a distinct Scan. New scans return HTTP 201;
replays and execution reuse return HTTP 200. Both responses contain only:

```json
{
  "scanId": "019...",
  "state": "accepted",
  "reportDigest": "sha256:<64 lowercase hex characters>",
  "deduplicated": false
}
```

The raw idempotency key, multipart filename, storage key, report contents,
worker job ID and lease are never returned.

## Scan metadata read

```text
GET /api/v1/scans/{scanId}
```

Viewer, Developer, Security Analyst, Project Owner and Administrator may read
scan metadata in their organization. Services with `scans:read` or
`evidence:read` may read organization-scoped metadata. A service with only
`scans:ingest` may read scans whose canonical source identity is its own
`service:<UUID>`. Foreign-organization IDs, unknown IDs and another ingester's
scan all return the same not-found response. A service without any scan/evidence
read grant or ingest ownership grant receives a forbidden response.

The response includes only scan state/stage, source and report metadata,
source/processing timestamps, immutable target/scope identity and safe
processing error fields. It excludes object keys, report bytes, raw-download
URLs, job IDs/leases, idempotency keys and unverified inventory identifiers.
For a verifiable runtime scan, Collector readers also receive optional
`runtimeObservation` with the original Collector, snapshot, image configuration
and inventory manifest digest. The API verifies the retained scan provenance
and original inventory before projecting these identifiers. The link opens the
selected observation for a separate, explicit runtime artifact proof query.
The inventory digest is distinct from the scanner profile manifest digest.
All API errors use the standard `{error:{code,message,requestId,details}}`
envelope and server-generated UUIDv7 `X-Request-ID`; client-provided
correlation IDs are ignored.

## Upload limits

Initial defaults:

- report payload: 100 MiB
- metadata: 256 KiB
- JSON nesting depth: bounded
- decompressed archive size: disabled for v0.1 unless a format explicitly requires archive support

Limits are configurable downwards/upwards with server-enforced hard caps.

## Evidence storage API

Evidence upload accepts the raw request body; it does not use multipart encoding.

```text
POST /api/v1/evidence
Content-Type: application/json
X-Evidence-SHA256: <64 hexadecimal characters>
X-Evidence-Class: raw_scan_report
```

`X-Evidence-SHA256` is required. Uppercase hexadecimal is accepted and stored
as lowercase. The server hashes the streamed bytes and rejects a mismatch.
`X-Evidence-Class` defaults to `raw_scan_report`. Supported classes are
`raw_scan_report`, `sbom`, `attestation`, `provenance` and `export`.

The accepted `Content-Type` values are `application/json`,
`application/octet-stream`, `application/sarif+json`,
`application/vnd.cyclonedx+json` and `application/spdx+json`. The default upload
limit is 100 MiB. Both a declared `Content-Length` and the bytes actually
received are checked against the configured limit.

The API authenticates and authorizes the caller before reading the body.
Human upload roles are Developer, Security Analyst, Project Owner and
Administrator. Service identities require `evidence:write` or `scans:ingest`.
An upload creates an immutable, organization-scoped object. A matching digest
in the same organization reuses the existing evidence ID. New evidence returns
HTTP 201; a duplicate returns HTTP 200. Both responses contain only:

```json
{
  "evidenceId": "019...",
  "sha256": "<hex>",
  "sizeBytes": 123456,
  "deduplicated": false
}
```

The minimal response prevents a caller who uploads duplicate bytes from
learning the original uploader or metadata. Metadata is available separately:

```text
GET /api/v1/evidence/{evidenceId}/metadata
```

The response fields are `evidenceId`, `sha256`, `sizeBytes`, `contentType`,
`evidenceClass`, `sourceIdentity`, `createdAt`, `retentionUntil` and
`immutable`. It omits the object-storage key and provides no raw-download URL.
Viewer, Developer, Security Analyst, Project Owner and Administrator may read
metadata within their organization. Services with `evidence:read` may read organization metadata;
services with only `scans:ingest` may read metadata for evidence they uploaded.
Other organizations' IDs and metadata return the same not-found response as
unknown IDs. The metadata endpoint is read-only.

Every request receives a server-generated UUID in the `X-Request-ID` response
header; errors also include it as `requestId` in the standard error envelope.
Client-provided correlation IDs are ignored. Errors include
stable codes such as `EVIDENCE_INVALID_DIGEST`, `EVIDENCE_DIGEST_MISMATCH`,
`EVIDENCE_TOO_LARGE`, `EVIDENCE_UNSUPPORTED_CONTENT_TYPE`,
`EVIDENCE_UNSUPPORTED_CLASS`, `EVIDENCE_UNSUPPORTED_REPORT`,
`EVIDENCE_SECRET_CONTENT` and `EVIDENCE_STORAGE_UNAVAILABLE`.

For `raw_scan_report`, the current admission fence accepts a bounded Trivy JSON
envelope with an integer `SchemaVersion` and a `Results` array, and rejects a
non-empty `Secrets` collection at any depth; the maximum JSON nesting depth is
64. It retains accepted bytes exactly as received and does not rewrite or
redact them. Other JSON evidence receives the same bounded secret-content
check. `application/octet-stream` is accepted only when its bytes are detected
as JSON-like and pass that check; opaque binary uploads fail closed at this API
boundary. This is a narrow safeguard, not a general secret scanner: callers
must ensure reports are safe to retain, and unsupported formats fail closed
until a later ingestion slice provides transient redaction. Internal typed
adapters may use the object-store interface after their own admission checks.

## Scan processing contract

```text
accepted
 -> validating
 -> parsing
 -> normalizing
 -> correlating
 -> enriching
 -> evaluating
 -> completed
```

Failure at any stage records:

- stage
- stable error code
- safe summary
- adapter version
- evidence reference

A failed scan must not partially mark unrelated findings resolved.

## Resolution semantics

Absence from a scan may only resolve a finding when:

- the scan has completed successfully;
- scope is equivalent to the prior observation scope;
- the adapter declares the finding type authoritative for that scan;
- no exclusion/filter invalidates the comparison.

## Versioning

- API version lives in the URL.
- Ingest envelope has its own `schemaVersion`.
- Adapter parser version is recorded on every observation.
- Finding fingerprint algorithm has its own version.
- Policy/risk versions are independent.

## Core resources

```text
GET    /projects
GET    /projects/{id}
GET    /projects/{id}/security-summary

GET    /repositories
GET    /scans
GET    /scans/{id}
POST   /scans/ingest

GET    /findings
GET    /findings/{id}
GET    /findings/{id}/risk
POST   /findings/{id}/triage

GET    /assets
GET    /components
GET    /sboms

GET    /remediations
POST   /remediations
POST   /remediations/{id}/verify

GET    /lessons
GET    /lessons/catalogue
POST   /lessons/search

GET    /policies
POST   /policies/evaluate

GET    /runtime/hosts
GET    /runtime/workloads

POST   /assessments/external

GET    /evidence/{id}/metadata
```

## Mutation concurrency

### Project SLA and action queue source contract

The source SLA surface uses these versioned resources:

```text
GET    /api/v1/action-queue?projectId=&status=&limit=&cursor=
GET    /api/v1/findings/{id}/sla
GET    /api/v1/projects/{id}/sla-policy
POST   /api/v1/admin/projects/{id}/sla-policy
DELETE /api/v1/admin/projects/{id}/sla-policy
```

Reads require an authorised human read role or the `findings:read` service scope.
Configuration and deactivation require a human administrator, with actor-derived
organisation scope and server audit. Existing browser-session origin/CSRF and
membership-revocation checks apply. Service/agent/scanner credentials cannot
activate policy. The web browse proxy allows only the three read paths; it is
not an administrative mutation proxy.

POST takes an exact `sla-policy-v1` definition with `version`, `criticality` and
all five integer `bandDays` entries. JSON bodies are limited to 8192 bytes;
duplicate/unknown fields and numeric coercion are rejected. Authentication and
role checks precede payload/resource probing. Successful and failed SLA responses
use `Cache-Control: no-store`, safe error messages and server-generated request IDs.
Queue query keys are limited to `projectId`, `status`, `limit` and `cursor`;
unknown/duplicate keys are rejected. The default page size is 50 and maximum 250.

The `finding-sla-v1` response carries `findingId`, optional `projectId`,
`assessedAt`, `firstSeenAt`, `ageSeconds`, `operationalState`, current verified
`risk`, optional pinned `policy`, optional `deadlineAt` and the explicit `status`.
The `action-queue-v1` envelope adds `items` and `nextCursor`; the
`project-sla-policy-v1` envelope describes active or unconfigured policy.
See [SLA semantics](risk-and-policy-model.md#explicit-project-sla-rules-and-action-queue).

These source contracts do not establish a merged or live release. Managed
PostgreSQL migration/concurrency, exact-head FULL/CI, browser/session/accessibility
and deployed acceptance remain release conditions.

### General concurrency

Resources with mutable workflow state expose an ETag/version.

Mutations may require:

```text
If-Match: "<version>"
```

Conflicting updates return HTTP 409/412 rather than silently overwriting security decisions.

## Collector host contact (protocol 1)

The baseline runtime profile covers host enrollment and heartbeat. A separately
granted `docker-list-v1` profile adds immutable projected inventory.
The exact payloads are defined by [Collector protocol](collector-protocol.md)
and the generated OpenAPI schemas. Human administration uses
`POST /api/v1/collectors/enrollments`, `GET /api/v1/collectors`,
`GET /api/v1/collectors/{id}` and `POST /api/v1/collectors/{id}/revoke`.
Machine-only routes are `POST /api/v1/collectors/enroll` and
`POST /api/v1/collectors/{id}/heartbeat`; the browser proxy does not expose them.

Enrollment exchanges a single-use, 15-minute host-bound token for a credential
that can authenticate only its own Collector heartbeat. Versioned inventory
enrollment issues a separate credential and generation, explicitly bound to the
same host and the inventory profile; existing credentials gain no new rights.
Heartbeat sequence
numbers are monotonic; an identical retry does not refresh the original receipt
time. Server receipt time determines contact status. No Docker commands,
inventory rights or scan-ingestion rights are implied by baseline enrollment.

Inventory credentials can additionally submit a bounded, canonical projected
snapshot to `POST /api/v1/collectors/{id}/inventory`. Human readers use that
path and its `snapshots`, `workloads`, `images` and `events` subresources.
Snapshot-bound pagination preserves the selected immutable observation. Partial
attempts preserve the last complete projection and cannot establish absence.
The browser proxy exposes the read routes and administrator enrollment, never
the machine inventory POST. Exact budgets and DTOs are in the Collector protocol.

### Intelligence provider configuration

`GET /api/v1/intelligence/providers` returns `intelligence-management-v1` with the
current organisation, deployment dispatch availability and exactly two ordered
provider rows (`cisa-kev`, `first-epss`). Human `project_owner`,
`security_analyst` and `administrator` roles may read the status. Rows expose
configuration revision, opt-in state, canonical CVE selection, human updater/time,
last successful refresh, next attempt, whether a lease is active, retained
snapshot ID and a fixed provider-error code. Credentials and lease tokens are
not returned. Timestamps use UTC with six fractional digits.

Only a human administrator may change configuration with
`POST /api/v1/intelligence/providers/{provider}/configuration` using
`intelligence-configuration-request-v1`, `expectedRevision`, `enabled` and
`requestedCves`. A missing configuration has revision zero and is disabled. Each
accepted edit increments the revision and returns the same management envelope;
stale edits return `INTELLIGENCE_CONFIGURATION_CONFLICT` (409). Requests are
bounded to 8192 bytes and reject duplicate/unknown fields. KEV requires an empty
selection. EPSS accepts 0–100 sorted unique canonical CVE identifiers within the
2000-character joined bound. Enabled EPSS with an empty selection follows the
active CVE findings of the organisation. It sends the looked-up identifiers to
FIRST; clients cannot supply a URL, provider credential, result or source facts.

The deployment switch defaults off. Demo organisations cannot enable or execute
live feeds. Saving configuration and reading these endpoints never fetches data.
The worker uses the existing provider cache/backoff/lease, with revision guards
before claim and result acceptance. A separate bounded worker consumer applies
accepted facts through the canonical immutable risk-context function. Historical
decisions remain reproducible. No HTTP force-refresh or arbitrary fetch route is
introduced.

### Runtime vulnerability scans and estate decisions

The [Collector protocol](collector-protocol.md#s05-offline-runtime-image-scan-leases)
defines the separately approved profile, host scan grant and bounded machine
lease/upload protocol. Human routes manage `/api/v1/runtime/scan-profiles`,
`/collectors/{id}/scan-grants`, `/collectors/{id}/scans` and
`/collectors/{id}/runtime-findings`. Human readers can resolve an existing job
with `GET /api/v1/runtime/scan-jobs/{jobId}/reference`. It returns the verified
organisation, Collector and job IDs, uses no-store, and returns 404 for an
unknown or foreign job. `GET /api/v1/runtime/scan-attempts/{attemptId}/reference`
uses the same access rules and returns the four verified IDs for a retained
attempt. Browser access never exposes the Collector-scoped machine
`scan-connect` or `scan-jobs` endpoints. Selection accepts at most 512 unique
config digests within a route-specific 64 KiB JSON budget; other small browser
mutations keep their existing 8 KiB budget. Scan reports use the separate bounded
multipart machine route and normal immutable evidence/processing pipeline.

Host estate policy is a separate `estate` policy kind, documented in
[risk and policy](risk-and-policy-model.md). Human readers use
`/collectors/{id}/estate-readiness`, `/estate-actions`, `/estate-evaluations`,
`/estate-evaluations/{evaluationId}` and its `/replay` route. Analyst/admin
`POST /estate-evaluations` records current server-assembled facts; it accepts no
client-authored policy result or inventory. Administrator policy registration
and activation reuse `/policies/versions` and `/policies/activations`. These
decisions assess vulnerability scope only and preserve `overallClean: null`.
Recommendations never execute a workload action or impersonate a release check.

Periodic host evaluations use `/collectors/{id}/estate-schedule` and the paginated
`/estate-jobs` history. Human workspace readers may inspect them; only an
administrator may change the schedule. The schedule mutation uses an expected
revision to reject concurrent edits. It accepts only an enabled flag and bounded
interval, never executable work, policy results or client-supplied facts. The
internal worker claims due work directly through the server domain layer; no
browser, Collector or general service-token claim/complete endpoint is added.
Each completed job links to its immutable estate evaluation. See the periodic
evaluation contract in [risk and policy](risk-and-policy-model.md).

`POST /estate-schedule` accepts `estate-schedule-request-v1` with
`expectedRevision` (zero for an unconfigured schedule), `enabled` and
`intervalSeconds` (3600–604800). A stale edit returns
`ESTATE_SCHEDULE_REVISION_CONFLICT` (409); clients must read and review the current
revision. `estate-schedule-v1` returns the Collector and schedule IDs, revision,
enabled state, interval, next due time and last human updater. An unconfigured
schedule has a null ID and timestamps, revision zero and `enabled: false`.

`estate-job-list-v1` uses the existing `limit`/`offset` bounds. Each job exposes
its schedule revision, due/enqueue/start/finish times, pinned policy and
activation sequence, bounded attempt count, fixed error code, worker instance
and evaluation reference. Lease secrets and scanner payloads are never returned.
Only `completed` jobs carry an evaluation ID. Queued, leased, failed and cancelled
jobs are not successful assessments.

Human evaluation/detail/summary/replay v1 records keep their existing exact
shape. Scheduled records use `estate-evaluation-v2`,
`estate-evaluation-summary-v2` and `estate-replay-v2`, with
`scheduledProvenance` containing `scheduleId`, `scheduleRevision`, `jobId`,
`attemptId`, `workerId`, `scheduledFor` and `enqueuedAt`. Their `evaluatedBy` is
`{actorType: "system", actorId: jobId}`. Existing history and readiness envelopes
can contain either version. Clients must bind scheduled attribution to the job,
and must not display that actor as a human approval. Replay uses the original
stored policy and input, including original exception state.

### Synthetic demo story index

`GET /api/v1/demo/stories` exposes the typed navigation index produced by an
explicit offline demo story profile. It requires the exact demo organisation ID,
slug and `mode=demo`, plus a human `project_owner`, `security_analyst` or
`administrator`. Real organisations receive no demo index; machine identities
cannot read it. Unknown query parameters are rejected. There is no browser seed,
reset, execution or score-submission route.

The workflow index is `demo-story-index-v1` / `canonical-workflows-v1`.
`demo-story-index-v2` / `canonical-estate-v1` adds actual synthetic Collector and
inventory references plus two server-capture references. Both bind a separate
story definition digest and an attributed seed audit event. The reader checks
typed tenant/parent references; it never accepts a URL from the index. The
summaries describe state at seeding, while linked canonical views provide current
records. Inventory remains `inventory_only` with `overallClean: null`. A gap
Passport is not a passed release or qualified executor. Existing
`/demo/metadata` keeps its original v1 contract.

### Public repository assessment

The [external assessment contract](external-assessment-sandbox.md) defines the
public GitHub input, immutable `assessment_source` identity, qualified execution
and normal Finding/evidence bridge. Human readers use
`/api/v1/external-assessments`, `/{jobId}`, `/{jobId}/findings`, `/profiles` and
`/qualifications`. Analyst/admin users may request, cancel or retry an unaccepted
job; administrator profile approval/revocation and signed qualification import
remain separate actions. Qualification import returns a credential once; an
exact retained replay returns `executorCredential: null`. `active` means current
execution authority, independently of whether the record remains retained.

The dedicated machine namespace is `/api/v1/external-assessment-executor` with
connect, claim and fenced job resolve/renew/fail/report operations. It is absent
from the browser proxy. Source acquisition is credential-free public GitHub
HTTPS; no server-supplied command, Git transport or repository executable is run.
Resolve accepts bounded source manifests, issues an exact source-bound producer
run and retains classified metadata. Report acceptance uses the normal immutable
evidence/receipt/ingest/worker pipeline. General scan issuance/ingestion cannot
claim assessment authority. Source identity does not create an owned repository
branch or infer a release-artifact relationship. Human results remain `quick`
scope with `overallClean: null`, including successful empty/unproven reports.

## Agent Lab challenge contracts (local B01)

Human readers use `GET /api/v1/lab/challenges?limit=&offset=` and
`GET /api/v1/lab/challenges/{challengeVersionId}`. Administrator registration
posts `lab-challenge-register-v1` with the fixed definition and bounded UTF-8
JSON source bundle. Administrator withdrawal posts
`lab-challenge-withdraw-v1` to `/{id}/withdraw`. Definitions, suite contract
hashes, source tree/hash metadata, tenant and immutable evidence are verified;
browse never returns source contents. Requests are at most 2 MiB, canonical
source at most 1 MiB. Lists are at most 100 rows; responses are no-store.

The B01 registration DTO retains `LAB_EXECUTOR_UNQUALIFIED`: registration alone
grants no execution or score-submission capability. Exact
schemas, fixed source/path limits, independent scoring arithmetic and later
execution gates are defined in [the Agent Lab contract](agent-lab.md).

## Agent Lab provided-candidate execution (B02 source)

Human readers use `/api/v1/lab/execution-profiles`,
`/execution-qualifications`, `/runs` and `/runs/{runId}`. Lists are tenant-bound
with bounded limit/offset pagination. Analysts and administrators submit
`lab-run-request-v1` to `/runs` with a stable request UUID, retained challenge and
profile IDs and one bounded UTF-8 `app.py`; requests are at most 2 MiB and source
at most 262144 bytes. Exact UUID retries return the same run; different contents
conflict. Cancellation posts `lab-run-cancel-v1` to `/runs/{runId}/cancel`.
The API and ordinary worker never execute this source. No model is called.

Administrators register immutable manifests using
`lab-execution-profile-register-v1`, import independently signed qualification
envelopes using `lab-execution-qualification-import-v1`, and revoke a retained
qualification at `/execution-qualifications/{id}/revoke`. Both profile and
qualification bodies are capped at 65536 bytes. Import returns a machine
credential once; exact import replay returns null. Profile readiness derives
from the default-off operator switch and current qualification/trust/expiry.

The dedicated `/api/v1/lab/executor` namespace supports connect, claim and fenced
`/runs/{runId}/renew`, `/report` and `/fail`. It is excluded from the browser
proxy and does not accept a general API token as executor authority. Each lease
binds attempt UUID, nonce and secret token; renewals and new results recheck
current qualification and challenge authority. Leases last 90 seconds, renew
every 30 seconds and cannot extend the 900-second run bound. Attempts are capped
at three. Accepted exact report replay remains idempotent after a lost ACK.

Only independent fixed-case observations produce server-derived functional and
security scores. Errors/missing cases keep the corresponding score null;
completed is distinct from passed. `GET /runs/{runId}/receipt` returns at most
65536 exact canonical JSON bytes with retained hashes and bindings. Human
metadata/exports exclude candidate code, hidden checks, stdout and raw HTTP.
Lab results do not resolve Findings or authorize releases or lesson activation.
The [Lab contract](agent-lab.md) defines exact isolation and evidence authority.

## Nexus captured history (local V02)

`POST /api/v1/nexus/captures` accepts `nexus-capture-request-v1` with a stable
request UUID and typed current canonical selector. Human analysts and
administrators create captures; existing organisation-bound human security/
project roles read them. Lists use bounded cursors, scene and scope filters.
`/select` returns the nearest capture at or before a supplied UTC time, with
explicit `no_capture` or `expired`; `/{id}` reads retained facts; `/{id}/export`
returns exact canonical manifest bytes; `/diff` compares two same-scope/version
captures. No browser route admits deletion, pruning, machine execution or client
scene upload. The [scene contract](nexus-scene-contract.md#time-machine) defines
identity, coverage, risk and retention semantics.

PostgreSQL capture writes use `SERIALIZABLE`, retain the organisation guard and
retry at most three complete transaction attempts with fresh sessions. Only
known serialization/deadlock aborts and the specific capture request-key
collision qualify; no acknowledgement is returned before commit. Exhaustion
returns `409 NEXUS_CAPTURE_BUSY` for a stable-request retry. The strategy follows
PostgreSQL's [serialization failure handling](https://www.postgresql.org/docs/16/mvcc-serialization-failure-handling.html).
Scripted transaction regressions do not replace the deferred real PostgreSQL
concurrency gate.

## Passport evidence snapshots

An additive `/api/v1/passports/{passportId}/evidence-snapshots` surface verifies
the exact retained evidence behind an existing Passport without changing its
manifest or releasing raw objects. A human security analyst/administrator posts
`security-passport-evidence-snapshot-request-v1` with a stable request UUID.
Admission is bounded per tenant/day and Passport. Exact replay returns the saved
snapshot; a UUID reused under a different Passport conflicts. Missing/tampered
object bytes fail before snapshot/audit persistence.

The same Passport read permissions apply to paginated metadata lists, individual
snapshot detail and `/evidence-snapshots/{snapshotId}/export`. The export is the
exact canonical detail envelope, capped at 2 MiB; its manifest digest binds only
the canonical manifest. It contains hashes and redacted historical
build/material claims, explicit source/tests gaps and verified-at-issuance object
identities. No raw download, URI fetch, latest-provenance fallback or new release
decision is implied. Exact shapes and trust semantics are defined in
[the Passport contract](security-passport.md).

## Local human access and Finding permissions

`GET /api/v1/admin/human-access` and its `/projects` list are administrator-only
bounded metadata. `POST /admin/human-access/{userId}` atomically edits an existing
same-tenant membership with `human-access-change-v1`, expectedRevision, one
existing role and at most 64 explicit project IDs. It does not provision a user,
change an IdP claim, link an account or issue a credential. CAS, local last-admin,
demo-read-only and scope errors are sanitized `ACCESS_*` responses. Existing
provider-role ceilings remain authoritative.

`GET /api/v1/findings/{findingId}/access` returns current `finding-access-v1`
metadata with organisationId, findingId and eight boolean permissions. The web
uses these to present scoped actions, while every mutation repeats the
authoritative check under the organisation lock. Service readers receive no human
mutation permissions. Scope, envelopes and operation-specific constraints are
defined in [human access](human-access.md).

## Audit events

### Attributable artifact evidence and Passport supplements

`/api/v1/artifact-evidence` registers bounded, hash-verified retained attestation
claims and exposes metadata-only list/detail. `/api/v1/passports/{id}/supplements`
issues additive historical supplements; detail/export bind exact canonical parent,
record and evidence identities. Neither replaces old Passport bytes nor supplies
independent execution authority. Requests, permissions, bounds and explicit gaps
are defined by [artifact evidence](artifact-evidence.md).

`POST /api/v1/artifact-evidence/uploads` accepts the exact bounded upload envelope
and original JSON file text, validates source/test ownership before storage and
returns that same metadata DTO. It fixes the claim's evidence class/content type
server-side; the web transport exposes no generic `/evidence` upload. Exact raw
byte/UUID replay, limits and explicit trust gaps are defined in
[direct file registration](artifact-evidence.md#direct-file-registration).

The web inventory transport permits only existing project/repository registration,
branch tracking and repository-bound verifier grant/revoke actions. Registration
does not fetch or verify source. Branch/revision/head creation stays with granted
inventory producers. Exact same-origin paths, normal CSRF/bearer boundaries and
current server permissions remain authoritative; no general V2 proxy is exposed.

### Retirement metadata

The first [orphan-report disposal lane](evidence-retention.md) is an explicit
offline operation, not a REST delete endpoint. After completed retirement,
authorized metadata lookup returns `410 EVIDENCE_RETIRED`; unrelated identifiers
remain 404. Once apply starts, upload of the same tenant/content identity also
returns 410. Pending unstarted disposal returns `409 EVIDENCE_RETENTION_PENDING`.

Referenced operational reports use [metadata-preserving retirement](referenced-report-retention.md).
Their metadata endpoint stays unchanged/readable. The separate read
`GET /api/v1/evidence/{id}/availability` uses the same permissions and ownership
boundary; it returns exact `evidence-raw-availability-v1` with `organisationId`,
`evidenceId`, and `rawAvailability: not_checked|retiring|retired`. It performs no
S3 read and no state change. Success and failure responses are non-cacheable.
New raw-dependent actions return 409/410 respectively; unverifiable retirement
proof returns 503. Historical normalized metadata and policy formulas remain
unchanged. No raw-download or retirement mutation endpoint is exposed.

### Explicit runtime artifact content query

`POST /api/v1/collectors/{id}/inventory/snapshots/{snapshotId}/artifact-links/query`
accepts a bounded ordered original OCI/Docker manifest path and exact artifact/
config digests. Only existing human Collector readers may query. It verifies
raw content hashes and selected descriptor digest/size/media against one complete
verified observed config, then pages current tenant artifact SBOM metadata.
The proof is ephemeral, with no registry fetch, retained binding, domain write,
new trust or change to old runtime/graph/capture/policy schemas. Existing POST
session/CSRF checks and no-store success/error handling apply. See the
[exact content-link contract](runtime-artifact-links.md) and generated OpenAPI.

### Lab descriptions and normalized Collector history

`GET /api/v1/lab/run-comparison` accepts two to four ordered, unique `runId`
selectors and returns all selected same-contract runs, including null results.
Existing human Lab read permissions and receipt integrity checks apply. It is a
live descriptive projection, not an experiment or a score-submission surface.
See [Agent Lab](agent-lab.md#descriptive-provided-candidate-comparison).

`GET /api/v1/collectors/{id}/inventory/history/{snapshotId}` returns the separately
retained normalized receipt under existing human Collector permissions. It does
not return raw ports, names, networks or image tags and does not assert current
raw-byte availability. Creation is internal to inventory admission or explicit
offline backfill; no web write/delete endpoint is added. See the
[Collector history contract](collector-protocol.md#separate-normalized-inventory-history).

`/api/v1/lab/candidate-plans` provides metadata-only bounded creation/listing and
immutable detail. Slots reserve existing run-request UUIDs; the existing
`POST /api/v1/lab/runs` applies universal reservation, exact-candidate and assigned
order checks before normal execution admission. Existing request schemas and
historical hashes are unchanged. See [prospective candidate plans](agent-lab.md#prospective-provided-candidate-plans).

Detailed inventory reads return `410 COLLECTOR_INVENTORY_RETIRED` only when the
atomic retirement sentinel, normalized receipt and issuance proof verify. An
unexplained empty source is an integrity failure. Exact retired Collector retries
retain the original acknowledgment without storing source bytes again.
[Collector retirement](collector-retention.md) is an offline operator lane with
no REST deletion route; normalized history remains available.

### Mutation attribution

Every mutation records:

- actor
- action
- resource
- request/correlation ID
- prior/new version when relevant
- reason field when required
- timestamp
