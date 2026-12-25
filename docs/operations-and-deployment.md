# Operations and Deployment

## Native human sign-in

Human OIDC sign-in is an additive production feature. Machine bearer tokens keep
their scoped API behavior. Enable it only with `REPOCHECK_ENV=production`,
`REPOCHECK_OIDC_ENABLED=true` on the API and `REPOCHECK_WEB_AUTH_MODE=oidc` on the
web. `REPOCHECK_WEB_ALLOW_DEV_AUTH` must remain false. Missing or invalid enabled
OIDC configuration rejects startup; a web/API mismatch denies sign-in. Leaving
OIDC disabled does not provide human SSO or a production identity acceptance.

Configure the exact canonical HTTPS `REPOCHECK_PUBLIC_ORIGIN` (no trailing slash,
default port, query or fragment), exact `REPOCHECK_OIDC_ISSUER`, separate
`REPOCHECK_OIDC_CLIENT_ID`, and one protected secret source:
`REPOCHECK_OIDC_CLIENT_SECRET_FILE` (absolute path) or server-only
`REPOCHECK_OIDC_CLIENT_SECRET`, never both. Give the web the same public origin
and issuer, and its private `REPOCHECK_API_BASE_URL`. The web never receives the
client secret. The optional `REPOCHECK_OIDC_CA_BUNDLE` adds a trusted private CA;
it does not disable certificate verification.

Register the confidential Authentik application with the exact callback
`<public-origin>/api/auth/callback/authentik`, Authorization Code, S256 PKCE and
an RSA signing certificate (RS256). A provider without a signing certificate
uses HS256 and is deliberately rejected. Include the configured role claim in
the ID token; `REPOCHECK_OIDC_ROLE_CLAIM` defaults to `roles` and scopes default to
`openid profile roles`. These scopes and the mapping must exist in the actual
provider. See the [Authentik provider contract](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/).

Before browser SSO acceptance, run the public metadata preflight from the API's
environment with the configured issuer and intended trust bundle.

```text
python -m repocheck_api.identity.oidc_preflight --issuer HTTPS_ISSUER --public-origin HTTPS_PUBLIC_ORIGIN
```

Pass `--ca-bundle` when the deployment uses a private CA. Exit 0 confirms the
issuer, its same-origin HTTPS discovery endpoints and a usable public RS256 key.
Exit 1 signals a failed provider check and exit 2 signals invalid local input.
The probe reads only discovery and signing metadata. Use the browser journey to
verify client registration, callback, session and role mapping.

Provision each human identity explicitly using the offline
`repocheck_api.identity.provision` module with exact issuer, stable subject,
existing organisation ID and canonical membership role. Provisioning is atomic
and idempotent for the same assignment; conflicting assignments or disabled
identities are rejected. It creates no organisation and does not link accounts
by email or convert development subjects. First login cannot grant a membership
or administrator role. Protect issuer/subject inventory as operational data;
never pass a password or provider token to provisioning.

| Verified provider role | Ceiling over current database membership |
| --- | --- |
| Administrator | viewer, developer, security_analyst, project_owner, administrator |
| SupportAgent | viewer, developer, security_analyst, project_owner |
| ReadOnly | viewer |

A provider role never grants a database membership. Unknown/missing roles deny
sign-in. A list must contain only these recognized roles; its strongest role is
the ceiling. A login without an organisation selector requires exactly one
eligible current membership. An explicit canonical `organisationId` on the
sign-in link selects only an already eligible membership. No first-row default
is used. Every session request rechecks identity, account disablement, current
membership and the provider ceiling; membership removal or a role outside the
ceiling immediately denies access.

The browser receives an opaque host-only `__Host-vulnweave_session` cookie with
Secure, HttpOnly, SameSite=Lax and Path=/; its secret is stored only as a hash in
the database. Session expiry is capped by both eight hours and verified ID-token
expiry. Provider tokens are discarded. Cookie mutations require the exact
configured Origin and a session-bound CSRF token held only in browser memory.
Local logout revokes the server record before the web reports success. Invalid
explicit bearer credentials cannot fall back to a browser or development actor.

Keep API, workers, database, Redis and evidence storage private. The web proxies
only fixed read/auth routes and allowlisted Repocheck cookies. Forwarded identity
headers never authenticate a user. Configure ingress callback query redaction,
no access logs containing codes/state/cookies, bounded login traffic and no
external authentication challenge on the callback. The state/nonce/code values
necessarily transit the OIDC authorization/callback URLs; they must not survive
in application links, rendered content, browser storage or logs. The API limits
admitted login starts to 30 in a rolling minute across all instances sharing the
database; changing browser bindings cannot reset this budget. Consumed
transactions retain admission accounting until their ten-minute expiry. Apply
an additional per-client ingress rate limit at the trusted proxy for fairness.

Managed full validation includes a generated TLS CA, signed RSA provider and
actual isolated PostgreSQL/MinIO/Redis data. The fixture is available only to
managed CI and is not a production authentication mode. Passing it does not
prove a registered Authentik client, an approved deployment profile, a live URL,
or production network isolation. Those need separate live acceptance evidence.

## Deployment target

Initial target: self-hosted Docker/Compose deployment suitable for a capable single server while preserving migration paths to larger infrastructure.

The [standalone production runbook](../deploy/standalone/README.md) is the
operator-owned route for installation, release validation, upgrade and
recovery. The Unraid enrollment section describes the optional managed
installation.

### Runtime image and probe contract

API, web and worker images run as numeric UID/GID `10001:10001`. Provision
application-owned writable paths for that identity; never run them as root to
repair a mount-permission error. The web image is built from the repository root
using `npm ci` and the committed workspace lockfile, and runs the traced
`apps/web/server.js` standalone output. Container CI verifies the effective
numeric identity in each built image and the web entrypoint path. It starts the
exact built web image with no network, no published port and a read-only root
filesystem, then verifies Docker health and the no-store liveness payload inside
that disposable container. Image checks use the build's immutable local image ID
so another concurrent build cannot replace their subject through a shared tag.
These checks do not publish a release image or prove its production digest.

The web's anonymous `/healthz` returns only its fixed service/liveness state with
`Cache-Control: no-store`; it does not test the private API or human access.
The API's `/healthz` tests process liveness and `/readyz` tests database access.
The API image's Docker healthcheck uses `/readyz`, so Compose's
`service_healthy` dependency requires database readiness. Container CI starts
the exact API image with a disposable PostgreSQL instance, verifies initial
readiness, stops that database and requires both HTTP 503 and an unhealthy
Docker probe while process liveness remains available. Neither endpoint
currently proves S3 or Redis dependency health.

Before Collector enrollment or an authenticated MCP smoke, run
`python scripts/check_machine_routes.py --api-origin https://YOUR-PRIVATE-API-ORIGIN`
from the intended client network. To check the optional public bridge, add
`--bridge-origin https://YOUR-WEB-ORIGIN`. The script sends fixed requests to
the bootstrap, heartbeat and MCP endpoints and checks their expected application
error codes. Each check identifies its surface and expected status and code,
so the same route on the private API, MCP bridge, Collector contact or
Collector inventory ingress can be distinguished in one report. The probe
uses no credentials, follows no redirects and omits the supplied origins. On
Windows the probe uses the Collector's Windows-root verification profile. A
private API loopback HTTP origin is supported for local checks. The MCP check
observes the authentication boundary, which runs before tool authorization and
the API enable switch. Verify an
authenticated call separately with the intended client and identity.

The readiness request waits at most one second for its database probe. Each API
registers `/healthz` and `/readyz` before the domain routers so their traversal
does not consume the probe's response budget as the domain API grows. Each API
process permits one probe at a time, outside the ASGI event loop, so a stalled
connection or query does not prevent `/healthz` responses or accumulate queued
database checks. An overlapping probe returns 503. A timed-out database call
retains its slot until the driver returns; the HTTP deadline does not cancel
synchronous database I/O. Later probes can succeed after that operation finishes.
Database exceptions are reduced to a failed probe inside the worker, including
errors that arrive after the request deadline. Application shutdown stops new
probe submissions without disposing an engine still used by an in-flight probe.

The worker runs two lanes. The scan lane (main thread) only relays, claims and
processes durable scan jobs. The side-task lane (its own thread, connection
pool, schedule and failure backoff) runs exception-expiry, estate, repository
watch, intelligence refresh, Gitea check/commit-status delivery, notification
and lesson passes, so a slow remote endpoint never delays a scan claim and a
long scan never delays a notification. A side task whose pass fails waits
twice as long before the next pass, up to 120 seconds (or its own interval).
On SIGTERM the scan lane finishes its current attempt; the side lane then gets
five seconds to finish its step before the process exits.

While a scan attempt runs, the worker renews its PostgreSQL lease every third
of `REPOCHECK_SCAN_JOB_LEASE_SECONDS`. Renewal matches only the exact unexpired
lease token and attempt, so it never revives a lease that expired or another
worker reclaimed. `REPOCHECK_SCAN_JOB_MAX_PROCESSING_SECONDS` (default 1800,
never less than one lease) bounds an attempt: the worker stops renewing, the
lease expires and the job is reclaimed as a new counted attempt. A result
commit re-checks the exact live lease under a row lock, so an attempt whose
lease was lost or abandoned commits nothing.

The worker probe is local: `python -m repocheck_worker.health` reads a bounded
atomic marker at `/tmp/vulnweave-worker-health.json`. It binds the marker to the
live Linux process start-time and rejects missing, malformed, stale or reused-PID
state. Its timestamps represent actual loop/claim progress. While processing,
the latest successful lease renewal must be no older than the lease plus 30
seconds and the attempt no older than the processing maximum plus 30 seconds;
after processing completes, a bounded 70-second window allows the next real
claim check. Completion preserves the actual claim/start timestamps rather than
pretending a new SQL check occurred.
Failed durable database claims make it unhealthy. Redis failure with working SQL
polling reports degraded but
remains usable, because PostgreSQL owns the jobs. A side-task lane that has not
reported for 600 seconds (or never reported) also reports degraded: scans are
served, integrations and notifications are not. This probe does not claim
evidence-storage readiness, queue completion or backup integrity. Give a
read-only worker root filesystem a private writable `/tmp`; never share its
health marker directory between worker containers.

For private monitoring, run `python -m repocheck_worker.health --json` inside
each worker container. The `worker-progress-v1` response has the same status
and exit codes as the ordinary health check. A validated live marker adds
the current phase and cumulative process-local claim checks, claim failures,
Redis failures and finished processing attempts, plus a `sideTasks` object
with the side lane's phase, finished passes, failed steps and whether it is
stalled. Finished attempts include unsuccessful attempts. Counters restart
with the worker. An unhealthy response
has `progress: null` and should be treated as a separate failure signal.
The JSON response contains no process, job or tenant identifiers.

Managed FULL validation starts the real production-mode worker against its
isolated schema, evidence bucket and run-specific Redis service. It verifies
all four canonical finding types, retained evidence integrity/redaction, the
live process-bound health CLI and marker cleanup after SIGTERM. The script's
recovery phase seeds a separate scan and lets its first SQL lease expire. It
starts a second worker with a reserved, unlistened loopback port as that child's
Redis endpoint. The worker must reclaim and finish the job through PostgreSQL,
show Redis degradation and finished progress, and preserve the earlier finished
scan. The actual isolated Redis queue stays empty throughout this phase.

The environment guard protects against accidental invocation. Resource isolation
comes from the workflow's verified
per-run Compose network. The harness rejects localhost service configuration and
must not be run against an independently configured Redis instance.

### Managed release evidence

The FULL workflow requires `scripts/dogfood_acceptance.py --release-gate`.
It first scans the exact tracked source with the pinned Trivy tool, uses the
public inventory/run/receipt/ingest APIs and the production worker, verifies
retained evidence, and completes the normal browser flow. The API, web and
worker processes then stop before the same disposable canonical dataset is
backed up and restored into a separately owned database and evidence bucket.
The restore check compares the actual schema, migration revision, table contents
and retained objects, including the intentionally empty foreign tenant.

The candidate artifact check builds all six images from tracked source: API,
worker, web, MinIO, PostgreSQL and Redis. Redis uses a clean pinned Alpine runtime
and only the server and CLI binaries from its separately pinned upstream image;
it runs as UID/GID 10001 and has a credential-safe PING healthcheck. Runtime
dependencies are installed with `apk add --no-cache`. The upstream Redis image
is an immutable build input, not the identity of the resulting service image.
The check scans the exact saved images and records bounded image/config/archive/report/SBOM identities
and scanner/database provenance. `deploy/release/base-images.json` pins reviewed
registry indexes; registry metadata verification does not prove image build or
scan success. Local image/config IDs are not published registry digests.

Only a successful actual managed run can produce the combined public provenance
manifest. Its bounded public JSON is retained in the job log under
`REPOCHECK_PUBLIC_PROVENANCE`, with a separate SHA-256 line, so it remains
reviewable after the disposable workspace is removed. It contains identities,
digests and counts, never the raw reports, database rows or secrets.
Source checks and mock tests do not supply that evidence. These checks
prove a disposable release restore smoke and candidate scanning, not scheduled
production backups, disaster recovery, vulnerability approval, image publication
or a live Unraid deployment. Those remain separate acceptance requirements.

### Unraid enrollment boundary

The production topology requires the following separately verified contracts:

| Service | Network/exposure | Configuration/secret boundary | Acceptance |
| --- | --- | --- | --- |
| web | ingress plus private API network; only public HTTPS upstream | OIDC mode, public origin, issuer, private API URL; no OIDC client secret | liveness, same-origin proxy, human browser flow |
| API | private; no host-published port | production settings, explicit OIDC enablement/client secret, DB/S3/Redis credentials and secret-fingerprint key | DB readiness, migrations, scoped auth/ingest/evidence |
| worker | private; no host-published port | production DB/S3/Redis settings and matching secret-fingerprint key; no OIDC client secret | local progress probe, durable claim/retry/recovery |
| PostgreSQL | private, durable data | separate protected database credential | readiness, empty/upgrade migration and backup/restore |
| MinIO | private, durable evidence | protected storage credentials, least-privilege API/worker keys | bucket/retained-object checks and evidence restore |
| Redis | private, disposable wakeups | protected instance credential/configuration | availability and SQL fallback after loss |

Use immutable, independently recorded image digests for every component and
explicit resource/storage/backup limits. No digest, client registration, initial
operator subject, database organisation or successful deployment is implied by
this matrix. `compose.yaml` remains a development composition with local defaults
and published ports; it is not a production manifest.

Production deployments use the project-owned standalone route described in
[the standalone deployment guide](../deploy/standalone/README.md). It builds
the six-service Compose project from the reviewed source on the target host and
keeps its persistent state, proxy and identity-provider configuration with the
operator. None of these facts proves image publication, deployment or browser
acceptance; record each only when it has actually passed.

After normal migrations, explicitly bootstrap the initial real organisation
with `python -m repocheck_api.identity.organisation_bootstrap --slug <slug>
--name <name>` in the authorized application environment. This production-only
PostgreSQL command creates only the real organisation and its system audit,
returns the committed organisation ID, reuses an exact matching assignment and
refuses conflicts or demo organisations. It grants no identity, membership or
role. Provision the verified immutable SSO issuer/subject separately as above.
PostgreSQL connection, statement and lock timeouts bound the offline operation;
no OIDC secret file is loaded by organisation creation.

The production deployment fixes the six-service graph, per-service image
bindings, network and secret scopes, and runtime checks. Preserve the private
graph, exact per-service digests, secret scopes and current source acceptance
gates. Record a preflight, deployment receipt and browser acceptance only when
each has actually passed.

Native pre-merge qualification uses a separate
`itworx.native-source-qualification/v2` contract. Historical v1 contexts do not
authorize the new demo or dogfood paths. The application checks the immutable
Root-owned context, exact Git snapshot and actual resource mapping; the
qualification executor independently verifies and seals the six-step result. Application
flags, unsigned observations and structural artifact parsing cannot establish
qualification or authorize integration.

The native application probe has no Docker socket. Its scanner inputs and
artifact bytes come from the context-bound readonly bundle at
`/run/itworx/qualification/artifacts/manifest.json`. Live backup and restore use
verified PostgreSQL 18 clients at `/opt/itworx/pg18/bin`, retaining actual
temporary-database, evidence, reconciliation and ownership-bound cleanup checks.
Source-suite inventory hashes remain distinct from actual runtime test counts.
Each native command retains fresh check observations, an exact-byte artifact
sidecar and a context-bound step report under the fixed qualification output
mount. API/JUnit/Node counters are recomputed from the same bytes registered in
that sidecar; replacing a report after validation must fail. Browser counters
observe actual synchronous and asynchronous assertions. They never provide a
default successful count or turn unsigned application observations into authority.
Image qualification consumes actual Docker inspect, archive and scanner/SBOM
bytes from the readonly producer bundle. The PostgreSQL, MinIO and Redis artifact
IDs must equal their context-bound fixture IDs. Root reviews their preparation
build receipts for the exact source, then reuses those immutable images for
archive scanning rather than rebuilding potentially different fixture images.
Every image retains the source revision, tree and source-archive labels.
JSON and CycloneDX report tags may be absent only when an independently validated
Docker-save archive binds the same ImageID/config digest to its actual manifest
tags. The consumer recomputes this internal proof from the archive bytes. Explicit
null, empty, duplicate or conflicting report tags fail; report bytes are never
filled in or rewritten. Finding and coverage checks remain mandatory.
The archive itself must always contain the expected tag. Trivy reports from the
normal tagged archive route retain their tags; this bounded metadata allowance
does not admit an archive saved without that tag.
Native dogfood records the actual detached `HEAD`, bound to the verified commit
and tree; it never invents a branch or inherits legacy dogfood source variables.
Native browser children use the probe's fixed `/opt/vulnweave-browsers` cache.
Screenshots and public provenance use owned temporary storage and fixed output,
leaving the Root-owned readonly Git metadata intact.
The executor, artifact producer and their physical isolation are operated
outside this repository; consumer support alone does not mean that an executable route is available.

Managed validation combines the development composition with
`deploy/validation/compose.override.yaml`. Its PostgreSQL, MinIO and Redis have
`restart: no`, so abandoned test services do not come back automatically after a
host or runner recovery. The workflow still removes its exact run-owned Compose
project and volumes in its cleanup step. This source change does not clean up
older shared-host containers or establish that the official runner handoff passed.

## Initial services

```text
vulnweave-web
vulnweave-api
vulnweave-worker
postgres
redis
minio
```

Optional external services may be reused when already available.

## Configuration

Configuration should follow typed environment/settings models.

Categories:

- base URL
- database
- Redis
- object storage
- auth/session
- encryption/signing
- scanner ingest limits
- external intelligence
- Gitea integration
- observability
- demo mode

Provide an `.env.example` with safe placeholders.

## Secrets

Never commit production secrets.

Use:

- platform secret store
- Docker secrets where appropriate
- protected environment injection

The application should refuse unsafe default secrets in production mode.

## Database

PostgreSQL requirements:

- automated migrations
- startup compatibility check
- backup documentation
- connection pooling
- health/readiness probes

## Object storage

MinIO/S3 stores:

- raw reports
- SBOMs
- provenance
- attestations
- exports

Use lifecycle/retention policies by evidence class.

## Redis

Redis is disposable from an authority perspective.

The source-built image defaults to UID/GID 10001. Before upgrading an existing
local `redis-data` volume created by the former upstream image, inspect its
ownership and retain any needed data; an old UID 999 volume is not automatically
rewritten or removed. Apply an explicitly owned migration or use a new disposable
volume after stopping its service. The production composition already declares
UID/GID 10001 and retains its protected credential/configuration mounts.
Its healthcheck invokes `/usr/local/bin/redis-healthcheck`. That script reads only
the fixed production credential or qualification configuration, passes the
credential through stdin into a cleared child environment, and accepts only an
exact PONG with no stderr. An AUTH error followed by PONG is unhealthy; neither
credentials nor diagnostics are printed. Native fixture readiness independently
performs AUTH/PING even when Docker healthchecks are disabled by the executor.

Loss of Redis must not lose canonical findings, policies or evidence metadata.

## Worker model

Use background jobs for:

- report parsing
- enrichment
- risk recalculation
- graph materialization where required
- notifications
- lesson candidate analysis
- export generation

Jobs should be:

- idempotent where possible
- retryable
- observable
- bounded
- dead-lettered or surfaced after repeated failure

## Scanner deployment

Two practical patterns are supported.

### Runner-local Trivy

Runner performs scan and uploads report.

Advantages:

- simple provenance to CI run
- works without giving Repocheck direct source/image access

### Central Trivy services

Can later be used where shared database/cache behavior improves efficiency.

Repocheck must not require one specific scan execution topology.

## Health model

Expose:

- liveness
- readiness
- dependency health
- queue status

The UI should distinguish:

- Repocheck healthy
- ingestion degraded
- enrichment feed stale
- storage unavailable
- agent integration unavailable

## Observability

Use OpenTelemetry where possible.

Metrics:

- API latency/error rate
- ingest count/failure
- report size
- parser duration
- queue depth/age
- policy evaluations
- enrichment freshness
- remediation verification duration
- object storage failures

Structured logs require correlation IDs.

### Ingestion backlog probe

A monitoring job can poll the private, read-only PostgreSQL probe from the API package.
Provide `REPOCHECK_DATABASE_URL` through the existing protected database
configuration and choose the alert threshold for the environment.
The database login only needs read access to `scan_processing_jobs` and
`scans`.

```sh
python -m repocheck_api.scans.queue_status --max-age-seconds 120
```

The JSON record reports two lanes across the deployment. `due` measures from
a pending job's scheduled availability, and `expiredLeases` measures from
the expiry of a processing lease. Future retries, active leases and terminal
scans are excluded. Each lane has a count capped at 1000 and the age of the
oldest eligible item, or null if empty. A capped count is a lower bound.
Exit 0 means neither lane reached the supplied age threshold, exit 1 means
at least one lane did, and exit 2 means the probe could not assess the queue.
Treat exit 2 as a monitoring failure.

The probe uses the PostgreSQL clock and a bounded, read-only transaction.
It emits no tenant, job or scan identifiers and does not need Redis, S3 or
HTTP access. Run it only on the private operator path. This signal covers
durable report ingestion and is separate from worker liveness and the
normalization completion SLO.

### Collector contact health probe

For the stale-Collector signal, run the API package on the private operator
network with a protected `REPOCHECK_DATABASE_URL`.

```sh
python -m repocheck_api.runtime.collector_status
```

The query needs read access to the Collector ID, contact time, protocol,
capabilities and revocation timestamp in `collectors`. It uses PostgreSQL time
and the same contact-health thresholds as the Collector registry. It excludes
revoked records and outputs only counts. An enrolled host without its first
heartbeat is offline. Inventory freshness and scan progress have separate
signals.

Exit 1 identifies stale, offline or incompatible contacts. Exit 2 signals a
probe failure or an incomplete assessment with no unhealthy contacts found.
Exit 0 means all assessed contacts are healthy. An empty fleet reports zero
assessed contacts. The probe considers up to 1,000 active registrations,
oldest contact first. When `capped` is true, the counts cover only the assessed
registrations. This command requires no public endpoint, host identifier,
Collector credential or storage access.

## Backup

At minimum:

- PostgreSQL dump/base backup
- MinIO/S3 evidence backup or replicated storage
- configuration/integration metadata
- documented restore test

Backups are incomplete until restore is tested.

## Upgrade strategy

Before v1:

- migrations are forward-only by default
- releases document breaking changes
- backup recommended before upgrade

By v1:

- version compatibility matrix
- documented upgrade path
- migration dry-run/preflight where practical

Online PostgreSQL migrations take a transaction-scoped lock for the current
database schema before reading its Alembic version. A concurrent migration
attempt on the same schema exits immediately. Wait for the active migration or
its rollback before retrying. The API starts only after its migration succeeds.

## Resource controls

Security reports can be large or malicious.

Enforce:

- upload limits
- decompression limits
- parser time/memory bounds
- queue concurrency
- per-identity rate limits

## Retention

Configurable retention classes:

- operational scan reports
- release evidence
- audit events
- agent run metadata
- transient artifacts

Deletion must preserve referential/audit semantics where required.

## Scheduled jobs

Examples:

- threat-intelligence refresh
- exception expiry
- stale scan detection
- lesson review reminders
- retention cleanup
- scheduled deep scan imports

## Opt-in vulnerability intelligence refresh

The application switch `REPOCHECK_INTELLIGENCE_REFRESH` defaults to `false`.
Enable it consistently for API and worker only in an environment authorized for
the fixed public CISA KEV and FIRST EPSS lookups. Tenant administrators separately
enable each feed in Settings → Intelligence. EPSS follows the active CVE findings,
or a fixed bounded CVE selection when the administrator enters one; no
browser-supplied endpoint or credential is accepted. Reading a Finding or
refreshing the settings view never performs network I/O.

While both feeds are off, a real Finding scores at most 35 (critical severity
plus an available fix): known exploitation and EPSS stay unknown and add nothing.

The worker reuses the durable provider lease, daily cache and failure backoff;
HTTP fetches happen outside database transactions. Disabling or changing the
tenant configuration fences an earlier in-flight result. The last good snapshot
is retained after failure, with its actual freshness, and historical risk contexts
keep their original inputs. Synthetic demo organisations never dispatch live feed
requests. The UI distinguishes a saved configuration from deployment availability.

Local Compose and the standalone stack pass the switch to both application
services. The standalone stack keeps the worker on its internal data network by
default; live feed egress is a deliberate operator change with a private Compose
override. `standalone_deploy.py` refuses the switch when it differs between API
and worker or when the worker has no outbound network. See
[threat intelligence in the standalone guide](../deploy/standalone/README.md#threat-intelligence)
for the steps, what this opens and how to undo it.

## Outbound notifications

One operator-configured channel tells people when something needs attention:
open work past its planned due date, new work assignments (naming the new
owner; there is no per-user routing yet), exception requests waiting for a
second reviewer, exceptions announced as expiring within 7 days or expired,
failed scans, Gitea commit statuses that could not be delivered and failed or
expired repository-watch assessments.

| Variable | Meaning |
|---|---|
| `REPOCHECK_NOTIFY_URL` | Channel URL. Empty disables notifications: nothing is queued or sent. `https` is required in production; `http` is accepted only in development or for a loopback host. No credentials, query or fragment. |
| `REPOCHECK_NOTIFY_FORMAT` | `json` (default): POST a generic webhook body (`schemaVersion` `repocheck-notification-v1`, `id`, `organisationId`, `kind`, `title`, `message`, `link`, `createdAt`). `ntfy`: JSON publishing to the server root with `topic`, `title`, `message`, `priority`, `tags` and `click`; the topic is the single URL path segment. |
| `REPOCHECK_NOTIFY_TOKEN_FILE` | Optional absolute path to a mounted file holding a Bearer token (at least 16 characters). |

Set the same values for API and worker. The API only reports whether a channel
is configured and lists recent rows; it never returns the URL or token.
Administrators see recent deliveries and can queue a test notification (at most
one per minute) in Settings → Notifications. Links point at
`REPOCHECK_PUBLIC_ORIGIN` when it is set.

The worker turns recent facts (roughly the last 24 hours, so a new install does
not announce history) into rows of the `notification_outbox` table, unique per
organisation and dedupe key, at most 25 new rows per kind per pass. It then
sends at most 10 due rows per pass, one transaction per attempt, without proxy
environment or redirects. Network errors, 408, 429 and 5xx responses are
retried with backoff (30 seconds doubling, at most one hour) up to 6 attempts;
other responses fail at once and need an operator. Messages contain
identifiers, fixed labels, severities and display names only; scanner text,
justifications, URLs and tokens are never sent. Synthetic demo organisations
produce no notifications.

ntfy example (token created in ntfy with publish access to the topic only):

```text
REPOCHECK_NOTIFY_URL=https://ntfy.example.org/repocheck-alerts
REPOCHECK_NOTIFY_FORMAT=ntfy
REPOCHECK_NOTIFY_TOKEN_FILE=/run/secrets/notify-token
```

Mount the token file read-only into both API and worker. The standalone stack
keeps the worker on its internal data network, so reaching an external channel
requires a deliberate network change by the operator, as for intelligence
refresh. Delivery state is visible per row; a channel outage does not affect
scans, triage or checks.

## Repository watches

Repository watches (see `docs/external-assessment-and-runtime-estate.md`,
"Recurring upstream watch") run inside the worker's integrations pass: at most 10
due watches per pass, each queuing at most one ordinary external assessment. They
use the existing external-assessment dispatch switch and executor; no new service
is required.

| Variable | Service | Meaning |
|---|---|---|
| `REPOCHECK_ASSESSMENT_GITEA_ORIGINS` | API, worker, executor | Comma-separated `https://host[:port]` Gitea origins accepted in addition to an `https` `REPOCHECK_GITEA_BASE_URL`. Empty: github.com only. These origins may resolve to private addresses. |
| `REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE` | worker, executor | Optional absolute path to a mounted read-only Gitea token (repository read only). Used for branch lookups and source downloads from allowlisted Gitea origins; never sent elsewhere, logged or returned. |

The worker's branch lookup is what lets a watch skip an unchanged head. The
standalone stack keeps the worker on its internal data network, so without a
deliberate egress change by the operator the lookup fails and every due watch
queues `branch:<name>` at its interval instead: scans still happen, they are just
not skipped. The executor needs egress to github.com or the Gitea origin as for
manual assessments.

## Periodic estate evaluations

Estate schedules are opt-in and stored in PostgreSQL alongside their durable
jobs and attempts. Configure the interval in the host's estate policy screen;
only an administrator can change it. The first due time is one interval after
enabling. The normal worker integration pass processes bounded due work without
a separate browser process, cron service or Redis delivery dependency. A paused
policy evaluator prevents new execution authority. A configured schedule alone
does not demonstrate that a worker is running: inspect its next due time and
recent job states and open the linked retained decision after completion.

After downtime, the server schedules from the current clock and avoids replaying
every missed interval. An abandoned attempt loses authority when its lease
expires; recovery is bounded and uses a new fenced attempt. Changing or disabling
a schedule cancels pending work and fences its running attempt. Previous
decisions remain immutable and replayable. To stop this automation, disable the
schedule; Collector inventory and scan controls remain independent. Job error
codes are metadata and must not include raw database errors or host payloads.

## Opt-in provided-candidate Agent Lab executor

The central API and ordinary worker never execute candidate code. The separate
`apps/lab_executor` package runs only on an explicitly prepared Linux AMD64
rootless Docker/runsc host. Both fixed artifact images must be present at their
immutable profile digests; the executor never pulls an image or substitutes a
runtime. Follow [the executor setup](../apps/lab_executor/README.md) for explicit
environment description, private local profile, stdin credential enrollment and
the foreground polling command. Model/provider calls remain deferred.

`REPOCHECK_LAB_EXECUTION=false` is the default. The API also needs a protected,
purpose-specific public-key trust file at `REPOCHECK_LAB_QUALIFICATION_KEYS` and
an actual signed native qualification imported by an administrator. Local
Compose passes these configuration values but does not create or mount a trust
file. Mount it read-only through the operator's deployment configuration. Do
not put issuer private keys in the application, image or executor state. No
qualification or shared infrastructure has been provisioned by this source work.

The credential is returned once and is scoped to the dedicated machine
protocol. Store it only in private executor state. Keep the state and workspace
with the matching installed source version until cleanup and pending receipt
ACKs finish; changing sources changes the native profile identity. Lease fences
and exact report retries preserve history after network interruptions. A host
restart recovers its own resources before a new claim and does not rerun an old
candidate to reconstruct a missing report. Failed cleanup preserves the active
attempt and prevents another claim. Stop dispatch or revoke qualification to
withdraw new authority; historical accepted receipts remain readable.

Neither candidate nor evaluator has host mounts, network access or control-plane
credentials. The fixed host bridge passes bounded HTTP bytes to candidate-local
loopback. Source enters guest tmpfs via bounded stdin and counts against its
writable budget. Process/guardian code and Docker flags require genuine native
malicious-candidate, resource, cancellation and crash evidence before dispatch;
source fixtures and image-build checks are insufficient.

## Disaster recovery priorities

1. PostgreSQL canonical state
2. evidence objects
3. signing/trust configuration
4. integration configuration
5. ephemeral queues/caches

## Passport evidence snapshots

Passport evidence verification snapshots are additive historical records. Their
issue operation reads only the original Passport's pinned objects (three and
16 MiB at most) and requires a human security analyst or administrator. Failure
leaves no new snapshot. Downloaded JSON contains redacted metadata only. Preserve
the saved manifest and audit together; its verification time says when bytes
were available, not that they still exist. The record neither extends raw-object
deadlines nor changes the release decision. Missing source/revision or artifact
test producers remain explicit gaps.

## Production readiness checklist

Additional source-prepared operator paths are explicitly opt-in:

- [Local semantic overlay](../services/embedder/README.md): isolated existing
  embedder and pinned pgvector image; repeatable check/activation for an existing
  database. This is not a change to the six-service production deployment.
- [Orphan retention](evidence-retention.md): read-only preview and an explicit
  production/PostgreSQL 18 disposal CLI with durable withdrawal/start/completion.
  No ordinary worker enables deletion. Keep started digests fenced, reconcile
  uncertain attempts and preserve the ledger in backups.
- [Artifact evidence and supplements](artifact-evidence.md): authenticated
  source/test claims stay separate from genuine native execution qualification.
- [Collector retirement](collector-retention.md): bounded offline SQL-payload
  preview/apply, preserving normalized receipts and protecting current snapshots,
  references, pins and active jobs. Complete history requires its own opt-in.
  Retain the ledger/receipts in backups; logical retirement is not media erasure.
- [Referenced-report retirement](referenced-report-retention.md): keep evidence
  metadata/normalized scans while retiring eligible raw bytes. Prepared intent
  blocks new raw dependencies; started digests remain permanently fenced.
  Resume uncertain storage outcomes with the exact original request/identity.

Their presence in source is not operational acceptance. Native storage/concurrency,
local model/image builds, existing-data upgrades and live session/consumer checks
remain applicable gates at the separately authorized delivery boundary.

Before first production use:

- TLS
- strong auth
- RBAC tested
- scoped CI token
- secret redaction validated
- backups + restore test
- upload/resource limits
- audit trail
- monitoring
- dependency/container scan
- demo mode disabled on private production deployment unless explicitly configured
