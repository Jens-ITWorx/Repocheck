# Repocheck Collector Protocol

## Implemented S04 boundary: identity, heartbeat and opt-in inventory

The heartbeat-only profile supports enrollment, own-host heartbeat, human reads
and administrator revocation. A separately granted `docker-list-v1` profile adds
explicitly opted-in local read-only discovery and immutable projected inventory.
The separate [S05 section below](#s05-offline-runtime-image-scan-leases) describes
the implemented offline scan-lease and runtime-linked ingest source path, its
additional grants and the remaining native qualification boundary. Heartbeat
and inventory enrollment grant no scan authority. The Collector has no inbound
listener and receives no executable instructions.

All endpoints use the ordinary safe error envelope and server-generated
request ID. Responses and errors use `Cache-Control: no-store`.

### Human administration

`GET /api/v1/collectors?limit=25&offset=0` returns
`{schemaVersion: collector-list-v1, assessedAt, items, nextOffset}`. Limit is
1–100 and offset 0–100000. The optional `hostIdentity` filter matches one exact
stable identity in the caller's organisation, before paging. Unknown/duplicate
query keys are refused.
`GET /api/v1/collectors/{id}` returns one Collector. Security analysts,
project owners and administrators may read; only administrators may mutate.
Other human roles and generic service/agent credentials receive no access.

`POST /api/v1/collectors/enrollments` accepts:

```json
{
  "schemaVersion": "collector-enrollment-request-v1",
  "displayName": "Local Docker host",
  "hostIdentity": "local-stable-identity"
}
```

Host identity is 1–128 characters, starts alphanumeric, and contains only
letters, digits, `.`, `_`, `:` and `-`. Display names are 1–120 printable
characters without leading/trailing whitespace. The 201 response is
`{schemaVersion: collector-enrollment-v1, enrollmentId, hostIdentity,
displayName, enrollmentToken, expiresAt}`. Token lifetime is 15 minutes.
The token is shown only in this response; only its SHA-256 is persisted.
Its format is `vwce_` followed by 43 base64url characters.
New enrollment tokens cancel pending tokens for the same tenant/host.
An active enrolled host cannot receive another enrollment token.

`GET /api/v1/collectors/enrollments/{enrollmentId}` lets an administrator check
the exact issuance in their organisation. The response contains the enrollment
ID, host identity, expiry and one state (`pending`, `exchanged`, `cancelled` or
`expired`). It contains no token or token hash and is served with `no-store`.
In Runtime, **Check enrollment status** works even after the token is cleared.
**Open enrollment status link** opens a bookmarkable view of that exact issuance.
The URL carries only the enrollment ID. The saved view can check status and
review cancellation after the administrator reconnects.
Audit events for issuing and explicitly cancelling that enrollment link back
to the same saved view. The view can open the audit log filtered to that
issuance ID. Collector exchange and heartbeat events retain their host target.
An exchange confirms bootstrap. **Check this host’s heartbeat** uses
`GET /api/v1/collectors/enrollments/{enrollmentId}/heartbeat` to resolve the
registration generation from the retained exchange event. The administrator
read has `no-store` and returns Collector metadata and the accepted sequence
only for that same generation. A later enrollment returns `superseded` for
the old receipt, with no Collector metadata. A missing or ambiguous exchange
reference returns `unavailable`. If the
exchange succeeded but the local command failed, check the local Collector
`status` before deciding whether to recover its access. The registry link
opens the current host and its separate revoke action. Inventory has its own
verification.

After exchange, **Check inventory for this enrollment** uses the admin-only
`GET /api/v1/collectors/enrollments/{enrollmentId}/inventory`. The `no-store`
response binds the invitation and its credential generation and contains
metadata for its latest attempt and last complete observation, when present.
An absent attempt means this enrollment has submitted no inventory. Partial
attempts never stand in for a complete observation. Heartbeat-only, superseded
and unresolvable issuances have distinct states and expose no snapshot.
The snapshot link pins the returned inventory ID and manifest digest.

An administrator can cancel the exact pending issuance through
`POST /api/v1/collectors/enrollments/{enrollmentId}/cancel` with
`{schemaVersion: collector-enrollment-cancel-v1}`. Runtime asks for confirmation
and clears the local token when the terminal status is returned. The server
serializes cancellation with token exchange. If exchange wins, the response is
`exchanged`; use the separate Collector revoke operation for active access.
Repeated cancellation returns the retained status and adds no duplicate audit
event. The status response has the same no-store metadata shape as the GET.

`POST /api/v1/collectors/{id}/revoke` accepts only
`{schemaVersion: collector-revoke-v1}` and returns the Collector. It is
idempotent and immediately disables the Collector service identity, revokes
all its Collector credentials and cancels pending enrollments. History is
retained. An explicit later administrator enrollment for a revoked host reuses
the logical Collector ID but creates a **new** service identity. Earlier
service identities and all their generic API tokens remain permanently disabled.

### Bootstrap and own-host heartbeat

`POST /api/v1/collectors/enroll` exchanges the one-time bootstrap token:

```json
{
  "schemaVersion": "collector-enroll-v1",
  "enrollmentToken": "vwce_<43 base64url characters>",
  "hostIdentity": "local-stable-identity",
  "collectorVersion": "0.1.0.dev0",
  "protocolVersion": 1,
  "capabilities": ["heartbeat"]
}
```

The token determines the organisation and exact host; client-supplied tenant
IDs are forbidden. Token consumption is atomic and single-use. Response 201 is
`{schemaVersion: collector-enrolled-v1, collectorId, hostIdentity, credential,
protocolVersion: 1, heartbeatIntervalSeconds: 60, nextSequence: 1}`.
The credential format is `vwcc_` plus 43 base64url characters. Its hash is kept
in a separate credential table; it is **not** a generic `ApiToken` and cannot
authenticate any other API endpoint, even though the Collector has an auditable
service identity. No `inventory:write`, scan, policy or administrative scopes
are granted.

`POST /api/v1/collectors/{id}/heartbeat` requires that exact Collector's bearer
credential and this body:

```json
{
  "schemaVersion": "collector-heartbeat-v1",
  "hostIdentity": "local-stable-identity",
  "collectorVersion": "0.1.0.dev0",
  "protocolVersion": 1,
  "capabilities": ["heartbeat"],
  "sequence": 1
}
```

Bodies are capped at 8192 bytes; extra fields, duplicate JSON keys, unknown
capabilities and invalid types are rejected. Capabilities are exactly
`["heartbeat"]`. Reported protocol versions 1–999 are retained, with versions
other than 1 displayed as incompatible. No environment values, free-form
health payload, Docker details or arbitrary commands are accepted.

Sequence is an integer from 1 through 9007199254740991. Increasing sequence
numbers may have gaps. The same sequence/body is an idempotent replay and
**does not update** `lastSeenAt`. Older sequences or conflicting bodies at the
same sequence fail with `COLLECTOR_SEQUENCE_CONFLICT` (409). Receipt time is
the server's UTC clock; client clocks never establish freshness.

Collector DTOs have `schemaVersion: collector-v1`, `collectorId`, `displayName`,
`hostIdentity`, `collectorVersion`, `protocolVersion`, `capabilities`, `status`,
`lastSeenAt` (nullable), `lastSequence`, `createdAt`, `revokedAt` (nullable),
`assessedAt`, `heartbeatIntervalSeconds: 60`, `staleAfterSeconds: 180` and
`offlineAfterSeconds: 900`. All list items share the list assessment timestamp.
Server status is `healthy` before 180 seconds, `stale` from 180 seconds and
`offline` from 900 seconds after the last accepted receipt. An enrolled host
without a heartbeat is offline. `revoked` takes precedence over `incompatible`,
which takes precedence over freshness. Browser clocks do not derive status.

Fixed errors include authentication/enrollment invalid (401), human access or
host-scope mismatch (403), inaccessible Collector (404), active host/sequence/
concurrent state conflict (409), and safe unavailable/integrity errors (503).
Audit records cover enrollment issuance, enrollment, health transitions and
revocation, without either plaintext token. Unchanged healthy heartbeats do
not create an unbounded per-minute audit stream. Migration 0030 refuses a
downgrade while any Collector/enrollment/credential history exists.

### Local client setup

The Collector package uses Python's standard library only. First generate its
stable identity in a persistent private state file:

```text
python -m repocheck_collector.main identity --state /private/collector/state.json
```

Create an enrollment in the Runtime UI using the displayed identity. Pass the
one-time token through stdin, never as a command-line argument or environment
variable:

```text
python -m repocheck_collector.main enroll --state /private/collector/state.json --server https://YOUR-COLLECTOR-API-ORIGIN --token-stdin
python -m repocheck_collector.main run --state /private/collector/state.json
```

The enroll command reads one bounded line from piped stdin. At an interactive
terminal it prompts with input hidden and aborts if hidden input is unavailable.
The same rules apply to `scan-enroll`. A successful enroll prints the Collector
ID. The heartbeat-only `run --once` check exits successfully after a `healthy`
response for the exact Collector, host identity and submitted sequence.
Default state path is
`/var/lib/vulnweave/collector/state.json`, configurable using `--state` or
`REPOCHECK_COLLECTOR_STATE`. The configured origin is retained in that file;
only root HTTPS origins are accepted. Cleartext is permitted solely for
explicit local development with `--allow-loopback-http` and literal loopback
or `localhost` (connected directly to 127.0.0.1). Redirects and ambient proxies
are never followed. Connections have a 10-second timeout; responses are capped
at 64 KiB. The run cadence is 60 seconds; SIGINT/SIGTERM interrupts its wait.

Use an operator-provided HTTPS API origin that serves the Collector machine
routes under `/api/v1/collectors`. The Runtime UI is for human administration.
Confirm machine-route reachability from the Collector host before issuing its
one-time enrollment token.
In **Set up the Collector**, enter that approved HTTPS origin to prepare the
probe, enrollment, first heartbeat and continuous start commands for the selected
profile. With Docker inventory enabled, the setup also prepares a one-shot
heartbeat and inventory upload guarded by that origin. Replace the socket
placeholder with the operator-provisioned path. Look for an explicit
`Collector inventory: complete` result. Under **Snapshot history**, paste the
four output lines from the healthy heartbeat through the manifest digest into
**Inventory snapshot ID**, or enter the printed snapshot ID and manifest digest
separately. Then choose **Open snapshot** before starting continuous reporting.
Pasting fills the two fields locally. When supplied, the digest must
match the retained detail or, after explicit raw retirement, the original
manifest digest in verified normalized history. The ordinary exact-ID lookup
also supports older Collector builds that did not print a digest. Acknowledged partial attempts
also print their identities and keep the nonzero one-shot exit status. The
receipt contains no credential or workload details. Use the same private state file
throughout. The commands contain no token. The browser neither executes the
commands nor sends the origin or socket path to the server.

Reveal the issued token in the Runtime UI when ready to transfer it privately
to the host. Switching to another tab hides the token, and expiry or leaving
the screen clears it. After transferring and clearing it, use the exact-host
heartbeat action to check the registration. Inventory is assessed separately.

Run the packaged probe from that host:

```text
python -m repocheck_collector.main probe --server https://YOUR-COLLECTOR-API-ORIGIN
```

The probe checks v1 enrollment and the heartbeat authentication response.
Add `--inventory` to use v2 enrollment and also require inventory authentication.
The probe sends fixed, bounded requests through the Collector's normal TLS
transport. It omits credentials, host identity and inventory data and leaves
the local state untouched. Exit `0` means all
expected refusals were observed. Exit `2` identifies a failed check. The
JSON output reports each route's HTTP status when available. If the Collector
cannot validate the server certificate, it reports
`COLLECTOR_TLS_VERIFICATION_FAILED` before making an HTTP request. Check the
certificate chain, hostname, system clock and trust store on the Collector host.
On Windows the Collector uses server-authentication roots from the Windows
ROOT store. The HTTPS endpoint must supply its intermediate certificates.
For a private CA, trust its root in the Windows ROOT store for the Collector
account or machine. On Linux the Collector uses Python's default trust store.

The web service can optionally forward basic v1 enrollment and heartbeat to its
fixed private API. Set `REPOCHECK_WEB_COLLECTOR_CONTACT=true` on the web service
behind the operator's HTTPS ingress. With that switch enabled,
`REPOCHECK_WEB_COLLECTOR_INVENTORY=true` also admits v2 enrollment and authenticated
inventory submission. Both switches default to off. The bridge accepts only
the corresponding machine POST paths, rejects browser credentials and query
parameters, preserves API authorization and never caches replies. Inventory is
limited to one MiB and requires the inventory credential. The three inventory
time/order/replay error codes needed by the client are preserved with fixed
messages. Runtime scans use the direct operator-provided API origin.
A production deployment passes the switches through its own configuration.

From the Collector host, run `python scripts/check_machine_routes.py
--collector-origin https://YOUR-COLLECTOR-API-ORIGIN` before issuing a bootstrap
token. The probe sends a v1 enrollment request with the token omitted, so the
bridge forwards it and the API rejects it without creating an enrollment. It
also checks that the heartbeat route rejects an unauthenticated placeholder ID.
At the public bridge this heartbeat refusal is produced at ingress. The first
authenticated heartbeat and its API readback verify end-to-end delivery.

For inventory mode use `--collector-inventory-origin` with the same HTTPS
origin. It sends a v2 enrollment request with the token omitted and checks that
the heartbeat and inventory POST routes refuse unauthenticated requests. The bridge reports
disabled v2 enrollment separately. A passing probe establishes route reachability
and the observed authentication refusal. It leaves the authenticated v2
enrollment and retained snapshot checks for the Collector activation itself.

`python -m repocheck_collector.main status --state /private/collector/state.json`
prints a local snapshot containing the host identity, Collector ID, inventory
profile and the presence of enrollment and scan credentials. It can run while
the Collector holds its writer lock. It reads the existing private state
without changing it, makes no network request and prints no credential value.
Add `--expected-server https://YOUR-COLLECTOR-API-ORIGIN` to require the
stored enrollment to match the approved origin before displaying the snapshot.
If the origin differs, the command exits with status 2 and
`COLLECTOR_SERVER_MISMATCH`, without printing either origin or reserving a
heartbeat sequence. Use `python -m repocheck_collector.main --version` to
check the installed package version without opening the state.
Use `run --once` with the writer stopped to verify server contact and use the
Runtime UI to confirm the server's view of the Collector.

Using the existing optional Compose Collector profile and persistent named
volume, the equivalent operator setup is:

```text
docker compose --profile collector run --rm --no-deps collector python -m repocheck_collector.main identity
docker compose --profile collector run --rm --no-deps -T collector python -m repocheck_collector.main enroll --server https://YOUR-COLLECTOR-API-ORIGIN --token-stdin
docker compose --profile collector up -d collector
docker compose --profile collector exec -T collector python -m repocheck_collector.main status
```

The operator supplies the actual HTTPS origin and token on stdin. These are
documented commands, not an assertion that installation was executed. The
image prepares `/var/lib/vulnweave/collector` for UID 10001 with mode 0700;
the named `collector-state` volume must preserve that ownership. A missing
enrollment state makes `run` fail safely rather than pretending to be healthy.

### Standalone heartbeat Collector

For a dedicated Collector host, use `deploy/collector/compose.yaml` to run
the Collector separately from the Repocheck application. Set
`REPOCHECK_COLLECTOR_IMAGE_REPOSITORY` to the qualified image repository and
`REPOCHECK_COLLECTOR_IMAGE_SHA256` to its 64-character manifest digest without
the `sha256:` prefix. The exact image must already be present on the host and
support the configured `REPOCHECK_COLLECTOR_SERVER` origin. Set that variable to
the approved Collector HTTPS API origin. Compose passes it to every command.
Keep the Compose project name stable so bootstrap and service runs share the
same private volume. The base service publishes no port and mounts no Docker socket.

Run from the checkout root before starting the service:

```text
docker compose -f deploy/collector/compose.yaml run --rm -T collector python -m repocheck_collector.main probe
docker compose -f deploy/collector/compose.yaml run --rm -T collector python -m repocheck_collector.main identity
docker compose -f deploy/collector/compose.yaml run --rm -T collector python -m repocheck_collector.main enroll --token-stdin
docker compose -f deploy/collector/compose.yaml run --rm -T collector python -m repocheck_collector.main run --once
docker compose -f deploy/collector/compose.yaml up -d collector
docker compose -f deploy/collector/compose.yaml exec -T collector python -m repocheck_collector.main status
```

Issue the one-time token for the displayed host identity only after the probe
passes. Supply it privately to the enrollment command on stdin. Confirm the
Collector ID and advancing heartbeat in the Runtime UI before accepting the
installation. An explicit `--server` or `--expected-server` must match the
configured origin when that setting is present. Probe and enrollment check it
before network contact. Enrollment checks it before reading the token. The
runner checks the enrolled API origin under the local writer lock before
contact or heartbeat sequence reservation. A mismatch reports
`COLLECTOR_SERVER_MISMATCH` without printing either origin.
If the token exchange fails and local status shows no credential,
use the Runtime UI's exact host identity filter before issuing another token.
If the server already enrolled that host, revoke that enrollment before retrying
with a fresh token and the same local identity. To withdraw the installation,
stop the service and revoke its credential in
the Runtime UI. Keep the private volume for authorized recovery or remove it
using the operator's existing retention procedure. Inventory requires a separate
v2 grant and a scoped daemon endpoint as described below.

### Standalone Docker inventory on a Linux host

Use `deploy/collector/compose.inventory.yaml` alongside the base Compose file
after provisioning a list-only Docker proxy socket at
`/run/vulnweave-collector/docker-list.sock`. The host operator controls access
for UID/GID `10001:10001` and limits the proxy to the three GET requests in
[the adapter contract](#explicit-local-docker-adapter). The overlay mounts only
that socket, requires the host path to exist, and reuses the base project's
private state volume. Socket filesystem read-only mode is not an API permission.

Stop a running Collector before doing one-shot checks against its state. From
the Linux host, use the base file to probe the inventory routes and enroll a new
host with a v2 inventory token. These commands do not need access to the local
socket. If the host already has heartbeat-only enrollment, revoke it and enroll
again with the same stable identity and an inventory grant.

```text
docker compose -f deploy/collector/compose.yaml run --rm -T collector python -m repocheck_collector.main probe --inventory
docker compose -f deploy/collector/compose.yaml -f deploy/collector/compose.inventory.yaml run --rm -T collector python -m repocheck_collector.main probe-inventory-socket --docker-socket /run/vulnweave-collector/docker-list.sock
docker compose -f deploy/collector/compose.yaml run --rm -T collector python -m repocheck_collector.main enroll --token-stdin --inventory
docker compose -f deploy/collector/compose.yaml -f deploy/collector/compose.inventory.yaml run --rm -T collector python -m repocheck_collector.main run --once --docker-socket /run/vulnweave-collector/docker-list.sock
docker compose -f deploy/collector/compose.yaml -f deploy/collector/compose.inventory.yaml up -d collector
```

Run both probes before issuing a new token. The local socket probe uses the same
bounded list adapter as regular collection. It reports only `complete` and a
fixed gap code when unsuccessful. Exit `0` means the socket supplied a complete
projection and exit `2` means it did not. It does not read Collector state, send
any requests to Repocheck or print workload metadata. The probe does not test
authorization for other Docker routes; the operator validates proxy policy.

Start continuous collection only after the one-shot check reports a complete
inventory and its snapshot ID and manifest SHA-256 match in the host inventory.
If the proxy replaces the socket file, recreate the Collector container to
bind the new socket. To return to heartbeat-only reporting, run `up -d collector`
with just the base file and the same Compose project; the receipt and inventory
history stay available. Stopping local collection does not revoke the grant.

### Local state

State contains the credential, so use a trusted local directory. Writes use
an exclusive temporary file, file fsync and atomic replacement; POSIX also
fsyncs its directory. POSIX files are owner-only 0600 and reject writable
foreign parents. Windows files receive and verify a protected native DACL for
the owner and LocalSystem; chmod alone is not treated as privacy evidence.
Unsupported ACL operations fail closed. Symlinks, Windows reparse points and
hard-linked state files are rejected. An OS-held lock prevents concurrent
clients and releases on process exit. Sequence is durably reserved **before**
each network request, so crashes or lost acknowledgments cannot rewind it.
The state path and its parents must remain under the operator's trusted
filesystem ownership; this client is not a sandbox against a compromised OS.
Disconnected heartbeats retain only the newest durable sequence/state, with
no unbounded telemetry buffer and no invented inventory or findings.

## Inventory grant and immutable snapshot profile

Existing v1 enrollment/credentials retain their heartbeat-only rights. To opt in,
an administrator posts `collector-enrollment-request-v2` with the same host/name
fields plus `inventoryProfile: docker-list-v1`; the response is
`collector-enrollment-v2` with that profile. The local client must explicitly
use `enroll --inventory`. It sends `collector-enroll-v2` and the matching profile.
A mismatch is rejected without consuming the token. Heartbeat capabilities
remain exactly `["heartbeat"]` and protocol version 1.

Successful enrollment returns `collector-enrolled-v2`, the v1 response fields,
`inventoryProfile`, `credentialGeneration` (server-issued UUID),
`inventoryIntervalSeconds: 300` and `nextInventorySequence: 1`. Its credential is
`vwci_` plus 43 base64url characters. This separate credential permits only the
same host's heartbeat and inventory submissions; no generic API, scanner, policy
or other-host access. Profile and generation are bound immutably to that
credential. Revocation is immediate. Explicit re-enrollment uses a new service
actor and credential generation, preserving all former identities and history.

### Explicit local Docker adapter

Inventory does not start or discover a Docker daemon. Operators must configure
an absolute local UNIX-socket path, provisioned through their separately governed
Docker/proxy policy. There is no default mount, remote Docker endpoint or
server-chosen path. The adapter is initially UNIX-only and follows no symlinks.
Read-only socket filesystem mounts do not establish read-only daemon authority.

The adapter supports only these fixed GET routes:

```text
/version
/v1.44/containers/json?all=1&size=0
/v1.44/images/json?all=1
```

It requires negotiated `MinAPIVersion <= 1.44 <= ApiVersion`, using the pinned
[Docker Engine API 1.44 contract](https://docs.docker.com/reference/api/engine/version/v1.44/).
No inspect, logs, exec, shell, pull, create, update or delete path exists.
Raw Docker data is projected immediately; Env, Cmd, mounts, health logs and
arbitrary labels never enter the uploaded inventory. Only Compose project/service
labels are retained. Startup/health/restart-policy facts unavailable from this
list-only profile remain unknown. Socket denial, incompatible API, malformed
metadata or budget exhaustion produces a partial attempt, never a clean estate.

Transport uses an absolute 15-second collection deadline, bounded responses
(version 64 KiB; other responses 8 MiB each; 16 MiB total), and at most 512
workloads/1024 images. The projection reserves 4096 bytes of the 1 MiB upload
budget for snapshot metadata. API/client ingestion rejects bodies over 1 MiB.

Operator commands after matching admin/local inventory enrollment are:

```text
python -m repocheck_collector.main enroll --state /private/collector/state.json --server https://YOUR-COLLECTOR-API-ORIGIN --token-stdin --inventory
python -m repocheck_collector.main inventory --state /private/collector/state.json --expected-server https://YOUR-COLLECTOR-API-ORIGIN --docker-socket /operator/provisioned/socket --once
python -m repocheck_collector.main run --state /private/collector/state.json --docker-socket /operator/provisioned/socket
```

The last command schedules heartbeats every 60 seconds and inventory every 300
seconds. Omitting `--docker-socket` performs heartbeat only even with a grant.
With `run --once --docker-socket`, exit 0 requires both a healthy heartbeat and
an acknowledged complete inventory. A partial attempt is still uploaded and
reports `COLLECTOR_INVENTORY_NOT_COMPLETE` with exit 2. Continuous collection
and the standalone `inventory --once` upload retain their partial-attempt
reporting behavior.
The standalone command checks an explicit `--expected-server` or a configured
`REPOCHECK_COLLECTOR_SERVER` against the local enrollment before it reads the
socket or sends inventory.
These commands do not provision socket access or assert Docker qualification.
The API client also interrupts active HTTP header/body I/O at its 10-second
request deadline; a drip-feed cannot indefinitely postpone its heartbeat loop.

### Snapshot shape and identity

`POST /api/v1/collectors/{id}/inventory` requires the `vwci_` bearer and strict
`collector-inventory-v1`: `snapshotId`, `hostIdentity`, `credentialGeneration`,
`sequence`, `collectionStartedAt`, `observedAt`, `complete`, `gaps`, `docker`,
`workloads`, and `images`. All timestamps normalize to UTC with exactly six
fractional digits. Canonical JSON is sorted keys, compact separators, UTF-8,
Unicode preserved and finite numbers only. `manifestDigest` hashes those
normalized canonical bytes, including snapshot identity/sequence/generation.

Docker metadata is `{apiVersion: "1.44", engineVersion}` or null on failure.
Workloads contain concrete lowercase 64-hex `containerId`, safe `name`,
`imageConfigDigest`, enum `state`, nullable `createdAt`, bounded `ports`,
`compose: {project,service}` (nullable identifiers) and `networkNames`.
Ports contain integer `containerPort`, nullable integer `hostPort`, nullable
canonical IPv4/IPv6 `hostIp`, and `protocol: tcp|udp|sctp`.
Images contain `configDigest`, bounded `repoTags`, `repoDigests` and nullable
`createdAt`. Names are identifiers of at most 128 ASCII characters, ports at
most 64, networks at most 32 and reference lists at most 32. IDs/reference lists
are canonical sorted/unique; complete snapshots require every workload image to
appear in the image list. Extra fields and duplicate JSON keys are refused.

Image config digests, repository manifest/index digests and mutable tags remain
different identity classes. RepoDigests and tags are display observations only;
they are never fetched or joined to release/SBOM/Passport artifact evidence.
Container replacement preserves separate concrete IDs; matching Compose labels
does not silently merge instances or establish ownership/source lineage.

Gaps are only `docker_unavailable`, `docker_api_incompatible`,
`inventory_budget_exceeded` and `invalid_docker_metadata`. Partial attempts require
a gap and cannot emit disappearance/change events or replace the current complete
estate. A successful empty complete enumeration can establish disappearance.
No inventory result resolves Findings or proves image/security cleanliness.

### Ordering, retries and reads

Inventory sequences are independent of heartbeat sequences. One exact pending
snapshot and its reserved sequence are durably stored before upload. State is
capped at 1 MiB plus 16 KiB, with the same private-file/ACL/atomic-write protection.
On disconnect, retry that pending snapshot before recollecting. No unbounded
offline queue exists. A rejected expired sample can be compacted; a received
duplicate returns its original acknowledgment even after the age window.
Malformed or mismatched acknowledgments never clear the pending snapshot.

The acknowledgment is `collector-inventory-ack-v1`, with `collectorId`,
`snapshotId`, `credentialGeneration`, `sequence`, `manifestDigest`, original
`receivedAt`, `applied`, `workloadCount`, `imageCount` and `eventCount`.
Same ID/sequence with different contents fails 409. Lower sequences or older
observation times within one generation fail 409. New generations can recover
clock changes. New samples older than 24 hours or over five minutes in the future
are refused; collection windows cannot exceed five minutes. Server receipt time
is separately recorded. Duplicate retries never refresh freshness/audit/events.

Human reads retain the Collector RBAC and tenant/host binding:

- `GET /collectors/{id}/inventory`: `collector-inventory-status-v1`, Collector/host,
  profile, server `assessedAt`, freshness and independent `lastAttempt`/`lastComplete`.
- `GET /inventory/snapshots`: `collector-inventory-list-v1`, Collector/host,
  bounded summaries and `nextOffset`.
- `GET /inventory/snapshots/{snapshotId}`: `collector-inventory-snapshot-v1`,
  Collector/host, summary and verified canonical `manifest`.
- `GET /inventory/workloads` and `/images`: `runtime-workload-list-v1` or
  `runtime-image-list-v1`, Collector/host, selected complete snapshot identity,
  observed/receipt time, paginated items and `nextOffset`.
- `GET /inventory/events`: `collector-inventory-event-list-v1`, Collector/host,
  bounded appeared/disappeared/changed history tied to immutable snapshots.

All abbreviated paths remain under `/api/v1/collectors/{id}`. Page limits are
1–100, offsets 0–100000. Workload/image reads accept optional `snapshotId` to pin
every page to one **own complete** snapshot; otherwise the latest complete is
selected and its ID returned. Unknown/foreign/partial selections fail closed.

Freshness is `never_received` without a complete snapshot, `fresh` only while
both observation and receipt are under 900 seconds old and the matching active
inventory credential generation/service actor remains enabled, otherwise stale.
Re-enrollment cannot make an old revoked generation fresh again. Historical views
verify canonical bytes/hash, host/generation bindings, acknowledgment metadata and
bounded event projections. Tampered/missing retained metadata fails safe 503.
Migration 0031 refuses downgrade while any inventory or inventory-grant history
exists. No delete endpoint is added; retention enforcement remains governed by
the existing 30-day detailed snapshot/one-year normalized history policy and its
separately implemented retention work.

### Separate normalized inventory history

New inventory submissions retain a `RuntimeInventoryHistoryReceipt` in the same
transaction as the snapshot, receipt audit and drift events. An exact submission
retry keeps its original acknowledgment and does not extend retention. Legacy
snapshots use the bounded offline backfill described below. This prepares later
detail retirement; original manifests, identities and raw endpoints remain intact.

The canonical `collector-normalized-history-v1` projection contains:

- `scope`: organisation, Collector, host and credential-generation identities;
- `source`: snapshot identity, original manifest digest and a digest of the
  immutable snapshot envelope/acknowledgment, excluding raw manifest bytes;
- sequence, revision, collection/observation/server receipt times, complete/gaps,
  and the previous complete snapshot identity;
- sorted workloads `{containerId,imageConfigDigest,state,recordDigest}` and
  images `{configDigest,recordDigest}`;
- event count and a digest binding exact retained event identities, kinds,
  subjects, previous snapshot references and occurrence times.

Each `recordDigest` hashes the complete original subject record. Changes to
ports, tags or other omitted fields remain detectable without copying those
details into normalized history. Workload names, ports, networks, Compose labels,
image tags/registry references and Docker engine details are omitted. IDs, hashes
and workload state still require tenant authorization. The projection is bounded
to one MiB and verified against raw source when retained. It does not independently
verify a Collector observation or establish a security assessment.

`GET /api/v1/collectors/{id}/inventory/history/{snapshotId}` uses existing human
Collector read permissions. It returns `collector-normalized-history-receipt-v1`
with `organisationId`, `collectorId`, `snapshotId`, `projectionDigest`, `createdAt`,
`minimumRetentionUntil` and `projection`. Reads verify canonical hashes, immutable
metadata, retained events and the receipt's issuance audit. A missing receipt is
404; corruption fails closed. A normalized read does not assert current
availability or integrity of raw detail bytes.

Minimum history retention is fixed at original `receivedAt + 365 days`, including
backfills; retries do not reset that clock. This is not a hard availability
deadline while data remains retained. Summary/event consumers use a verified
receipt when present, with the existing raw-source path for legacy records only.
A corrupt receipt never permits fallback. Detail/workload/image reads and new
drift admission verify their selected raw data. Predecessor comparisons may use
verified normalized full-record hashes without asserting current predecessor-byte
availability.

`python -m repocheck_api.runtime.inventory_history` provides bounded offline
backfill for an existing tenant and current human administrator. Preview is
read-only; `--apply` explicitly retains missing receipts under the tenant lock.
Pages contain at most 100 snapshots with a stable snapshot-ID cursor. Every
source must pass normal inventory/event checks; corrupt source refuses the whole
transaction. No object store, model, native executor, deletion or remote call is
involved. Migration 0045 refuses to discard retained receipts on downgrade.

Run with the operator's existing production PostgreSQL configuration and backend
environment; this command does not create identities or load credentials from a
request. Substitute the existing tenant and administrator UUIDs:

```text
python -m repocheck_api.runtime.inventory_history --organisation-id <tenant-uuid> --actor-id <administrator-uuid> --limit 25
python -m repocheck_api.runtime.inventory_history --organisation-id <tenant-uuid> --actor-id <administrator-uuid> --limit 25 --apply
```

Use the returned `nextAfterId` as `--after-id` for the next page. Preview validates
source and existing receipts without retaining anything. Apply reports exactly
which missing receipts it created; existing receipts keep their original hashes,
issuance time and retention anchor. Both modes explicitly report that raw payloads
and physical bytes were unchanged. PostgreSQL lock and statement timeouts bound
each transaction; a failed page can be retried without changing existing receipts.

The separate [Collector retirement contract](collector-retention.md) defines an
explicit offline default lane for old, unreferenced incomplete attempts and a
separately selected complete-history policy. Its atomic
retired sentinel preserves snapshot identity, original acknowledgment and
normalized history. It is separate from backfill and from S3 report disposal;
neither a deadline nor receipt creation automatically removes raw detail.

## Purpose

The Collector is a bounded local bridge between Repocheck and runtime environments such as Docker on Unraid.

It is intentionally **not** a general remote Docker administration agent.

## Responsibilities

Collector may:

- discover local Docker hosts/workloads/images;
- resolve immutable image IDs/digests;
- collect safe metadata;
- execute approved local scan profiles;
- upload inventory and evidence;
- report health/capabilities;
- receive bounded scan requests.

Collector may not by default:

- start/stop/restart containers;
- execute arbitrary shell commands;
- modify Compose definitions;
- pull arbitrary images at server request;
- expose the Docker socket remotely.

## Identity and enrollment

Each Collector has:

- server-issued collector ID;
- locally generated private identity key or bootstrap token exchange;
- organisation binding;
- allowed host scope;
- capability set.

Enrollment flow:

```text
Admin creates enrollment token
 -> token shown once
 -> collector presents token + local stable identity
 -> server issues collector credential
 -> enrollment token invalidated
 -> collector begins heartbeat
```

Enrollment tokens expire quickly and are single-use.

## Authentication

Preferred initial model:

- scoped bearer credential stored locally;
- TLS required outside trusted local development;
- credential scope limited to collector endpoints.

Future hardening may use mTLS.

## Heartbeat

```text
POST /api/v1/collectors/{id}/heartbeat
```

Payload:

- collector version
- host identity
- supported capabilities
- Docker engine version where safe
- last inventory timestamp
- queue state
- health flags

No environment variable values.

Default cadence: 60 seconds, configurable.

Server states:

- healthy
- stale
- offline
- incompatible

## Inventory submission

```text
POST /api/v1/collectors/{id}/inventory
```

Inventory snapshot includes:

- snapshot ID
- host stable identity
- observed timestamp
- workloads
- images
- safe network/port metadata
- labels allowlist

The server diffs snapshots to produce discovery/drift events.

## Stable workload identity

Docker container ID is useful but replacement creates a new ID.

Collector records:

- container ID
- name
- Compose project/service labels when present
- image digest
- creation/start timestamps

Repocheck may infer workload continuity using configured orchestration labels, but must preserve concrete runtime instance history.

## Metadata allowlist

Collect by default:

- name
- image reference
- image ID/digest
- state
- health
- restart policy
- published ports
- selected Compose labels
- selected network names

Do not collect by default:

- environment variable values
- mounted file contents
- Docker secrets
- command output containing credentials

## Scan request protocol

Server may create a bounded request:

```json
{
  "jobId": "019...",
  "type": "image_scan",
  "subject": {
    "imageDigest": "sha256:..."
  },
  "profile": "runtime-standard",
  "expiresAt": "..."
}
```

Collector accepts only known job types and profiles.

No arbitrary CLI arguments supplied by the server are passed directly to Trivy.

## Job lifecycle

```text
queued
 -> leased
 -> running
 -> uploading
 -> completed

or -> failed / expired
```

Lease prevents duplicate work.

If connection is lost, lease expiration makes the job retryable.

## Scan profiles

Initial profiles:

### inventory-only

No security scan.

### runtime-standard

- Trivy image vulnerability scan
- configured image misconfiguration/secret checks
- output JSON
- optional SBOM

### runtime-deep

Reserved for scheduled/manual deeper scans.

Profile definition is versioned server-side and mapped to a known local command template.

## Image deduplication

Collector reports immutable digest before scanning.

Server can respond:

- scan required;
- valid fresh scan already exists;
- scan required because intelligence freshness policy expired.

Multiple workloads on one digest reuse scan evidence where scope permits.

## Offline behavior

Collector should continue local discovery and queue bounded outgoing updates while server is temporarily unavailable.

Rules:

- bounded local queue size;
- oldest non-critical telemetry may be compacted;
- completed security evidence is retained until acknowledged or retention threshold reached;
- no security finding is fabricated from missing connectivity.

## Upgrades

For a standalone image upgrade, keep the approved previous image digest,
the Compose project name and its private state volume. Compare the running
Collector's local status with a one-off container from the new immutable
image. In **Set up the Collector**, enter the approved origin and open
**Check an existing Collector before upgrade** to prepare `--version`
and `status --expected-server`. Run them using the new image and the
same volume. Confirm the same host and Collector IDs before
stopping the existing writer. Then run the credential-free probe and one
explicit `run --once` using the existing inventory options, if applicable.
Confirm the heartbeat in the Runtime UI before starting continuous operation.
To roll back, stop the candidate and restore the previous image pin using
that same state volume. Keep the sequence the Collector last reserved.

Collector reports version and capabilities and requires an operator to update it.

## Docker daemon access

Docker socket access is privileged.

Preferred deployment controls:

- Collector isolated from public network;
- no inbound listener required beyond optional local health;
- read-only root filesystem where possible;
- drop Linux capabilities;
- no-new-privileges;
- constrained socket/API proxy if practical;
- dedicated service token;
- resource limits.

A filesystem read-only mount of the socket does not make Docker API access safe/read-only.

## Command construction

Never concatenate server-controlled values into shell command strings.

Use argument arrays and strict allowlists.

Image references/digests are validated.

## Report upload

Collector submits reports through the standard Scan Ingest contract with:

- collector service identity;
- runtime host ID;
- immutable image digest;
- job ID;
- profile version.

## Audit events

Record:

- collector enrolled/disabled;
- host discovered;
- inventory changed;
- workload appeared/disappeared;
- scan requested/leased/completed/failed;
- collector credential rotated;
- collector version incompatibility.

## Threat boundary

The central server treats Collector as authenticated but not omnipotently trusted.

A compromised Collector must not be able to:

- submit findings for another organisation;
- overwrite evidence;
- mutate policies;
- approve exceptions;
- command other collectors.

Server validates all scope identifiers against collector identity.

## S05 offline runtime image scan leases

The `runtime-vuln-offline-v1` profile scans Docker image **config digests** in the
separate `runtime_image` subject namespace. Repo digests and tags remain display
metadata. An administrator approves an immutable public profile containing the
Trivy 0.75.0 binary SHA, pinned release archive/source identity, both offline DB
and metadata hashes/timestamps, and fixed limits. Local binary/cache/socket/work
paths never come from a server lease. Existing heartbeat and inventory credentials
have no scan authority; a separate `vwcs_` grant binds one collector, its current
inventory credential generation and approved profile. Revoking it leaves inventory
and heartbeat independent.

Use `python -m repocheck_collector.main prepare-scan-profile --binary
/usr/local/bin/trivy --cache /private/offline-cache` to produce approval metadata.
The operator prepares the cache independently; jobs never update or download it.
After administrator approval and a host scan grant, `scan-enroll --profile-config
/private/runtime-profile.json --token-stdin` exchanges the one-time displayed scan
credential through stdin. The private local configuration has exactly `manifest`,
`binaryPath`, `cacheDir`, `dockerSocket`, and `workRoot`. `run --scan-profile
/private/runtime-profile.json` opts into the approved local runner. Enrollment alone
does not enable execution. Native execution currently requires Linux amd64; no
Docker socket mount is supplied by the default Compose configuration.

Analyst/admin requests select unique config digests from the host's fresh complete
inventory. Deduplication is restricted to that collector and profile/DB epoch;
canonical finding identity can still coalesce the same config across hosts without
attributing a different host's producer run. A lease binds job, attempt, issued run,
nonce, host, inventory snapshot/generation, config, profile and producer. It lasts
90 seconds, renews every 30, and cannot extend the issued run's 15 minute lifetime.
At most three attempts and one local scanner execute concurrently. Accepted report
replay returns the original acknowledgement; expiry, cancellation and revocation
cannot resurrect an unaccepted attempt.

The runner permits only fixed Docker-source, offline vulnerability scanning, with
300 second process, 16 MiB report, 64 KiB output and 2 GiB image limits. Binary and
DB measurements must match before and after execution. Secret, misconfiguration
and license analyzers are disabled/unproven; runtime findings carry
`assessmentScope: vulnerability_only` and `overallClean: null`.

Reports and execution metadata persist in a private deterministic job/attempt work
directory before return. Client state retains one pending lease/report reference;
restarts recover only validated durable execution metadata, retain lost-ACK uploads,
and delete owned report data after acknowledgement or definitive lease rejection.
Heartbeat and renewal continue while the scanner runs on a worker thread. Raw
Trivy reports may contain image-build environment/history metadata and remain
classified evidence under existing access rules. Public job, grant and runtime
finding DTOs never include raw report metadata, output or diagnostics. Native
Linux/Trivy/Docker/DB qualification remains a separate acceptance gate.

### Local scan setup and recovery

The runtime screen approves the **public manifest**, then the current host
inventory screen creates the separate scan grant. The credential appears once;
scan profile approval alone gives no host permission. The host screen supports
running-image or explicit config-digest selection, job cancellation before ingest,
accepted-scan links, and verified Finding/workload relations. Historical inventory
views remain fixed and link back to current inventory for new requests.
The grant profile selector pages through 25 records at a time and clears its
selection when changing page. Revoked profiles remain in the management history.
The scan request selector uses active grants for the displayed inventory generation.
An observed configuration from the fresh, latest complete inventory can prepare
a scan request with its exact configuration digest filled in. The operator
still selects an active grant and submits the form. Opening that configuration
through retained graph navigation applies the same freshness and snapshot checks.
The receipt links to the exact jobs returned by the request. A scoped,
read-only `GET /api/v1/collectors/{collectorId}/scans/{jobId}` returns the
same metadata as the job list, including the accepted scan ID when available.
The job page can refresh this status independently of the paged job list and
the current inventory selection.
The detail adds the job's complete inventory observation when verifiable.
The link pins the configuration, snapshot and inventory manifest even when the
job was reused in a later request. The accepted scan retains its own provenance.
The detail also includes the job's bounded `attemptHistory`. Each record
exposes its attempt ID, sequence, lease deadline, recorded closure and
report-acceptance times. Lease credentials and execution metadata remain
private. Report acceptance records receipt. Scan processing status is shown
separately by the job.

Keep the local configuration in a private operator-owned file, with this shape:

```text
{
  "manifest": <exact JSON from prepare-scan-profile, approved in the platform>,
  "binaryPath": "/usr/local/bin/trivy",
  "cacheDir": "/private/offline-cache",
  "dockerSocket": "/var/run/docker.sock",
  "workRoot": "/private/runtime-work"
}
```

Use absolute local paths; the JSON above is a shape description, not a runnable
profile. Cache and work directories must be private (0700), the configuration and
state private (0600), and inputs regular files without writable group/public
permissions. Supply the credential to `scan-enroll --token-stdin`; do not place it
in the manifest, command arguments, repository or browser URL. Use
`--expected-server` or `REPOCHECK_COLLECTOR_SERVER` to check the enrolled
origin before the command reads the scan token or profile. The separately
approved DB cache must contain `db/trivy.db`, `db/metadata.json`,
`java-db/trivy-java.db`, and `java-db/metadata.json`. Each metadata file supplies
its database schema version, `UpdatedAt` and `NextUpdate`. Refresh an expired
cache outside the job runner, measure it again, approve the new manifest and
create/enroll its host grant before requesting further scans.

The Collector image packages the pinned Linux amd64 scanner archive and license.
The default deployment still supplies no Docker socket or DB cache; granting local
daemon access is an operator deployment decision. The runner never pulls an image,
updates a DB, accepts a remote Docker endpoint or executes server-supplied argv.
The local helper supervises its own process group with cancellation, independent
deadline, parent-death cleanup and bounded resources. This bounds execution; it
does not certify arbitrary malicious image parsing as a qualified sandbox.

The main loop keeps the exclusive state lock through executor shutdown and final
result persistence. On restart it validates the deterministic job/attempt folder,
exact scope, execution metadata and report hash before upload. Unknown or partial
local output becomes a failed attempt; it is never treated as completed evidence.
An exact accepted upload can be replayed after a lost acknowledgement. Revoking a
scan grant stops further claims/renewals/uploads and cancels its unaccepted jobs;
it preserves accepted evidence, heartbeat and inventory. Disable `--scan-profile`
to return to inventory-only operation without restarting workloads.

## S06 bounded read projections

`GET /api/v1/nexus/runtime` is a read-only human runtime view. It requires
one to five unique `collectorId` query parameters; there is no implicit whole
organisation query. All selected collectors and snapshot references are checked
against the authenticated organisation. Existing human runtime read roles apply;
Collector and executor credentials acquire no Nexus authority.

The `nexus-runtime-facts-v1` envelope contains `organisationId`, one server
`assessedAt`, explicit `scope`, `hosts`, `bounds` and `semantics`. Each host
retains its canonical Collector ID; `runtimeHostId` is null when no RuntimeHost
exists. Workloads and images use the existing typed inventory projections.
`configDigest` remains a Docker image **configuration** identity. Repository
manifest digests and tags are display metadata, never a SoftwareGraph/SBOM join.
Observed published port bindings do not establish internet exposure or
reachability. No raw reports, image environment, arbitrary Docker labels or
scanner diagnostics are included.

Default inventory is the latest verified complete snapshot. `lastAttempt` is
independent, so a partial collection cannot erase complete observations. Inventory
freshness uses the existing server receipt/observation age, current credential
generation and revocation rules. Scan observations are selected only from jobs
attributed to that host's current generation, with exact job, host, config,
issued-run, inventory snapshot and retained provenance binding. Current Finding
operational state is metadata alongside immutable positive scan observations;
it is not a claim about the state at inventory observation time.

Optional `findingId` must match a verified positive observation on a selected
current host or returns `404 NEXUS_NOT_FOUND`. It validates the focus scope;
it does not silently drop unrelated host facts. Optional repeated
`snapshot=<collectorUUID>:<snapshotUUID>` pins one complete historical inventory
per selected Collector. Every explicitly pinned host has `historical: true`,
`inventoryFreshness: stale`, `findingState: unassessed`, and no scan/latest-attempt
or Finding projection. This prevents future scans from appearing to be evidence
at the historical snapshot instant. Other unpinned hosts use
`findingState: current`. Current `lastAttempt`/`lastComplete` metadata remains
separate from `selectedSnapshot`.

In Nexus, changing the host selection preserves the snapshot for each retained
host. The detailed and estate overview scenes link to that exact inventory
snapshot and offer an explicit switch to current inventory for that host.
Opening runtime Finding impact preserves the other hosts' snapshot selections.
Configuration rows in both scenes offer the same inventory and artifact proof
actions as the graph. Each link carries its exact Collector, snapshot, manifest
digest and configuration digest.
The host picker loads 25 Collector contacts per request. The draft can contain
up to five hosts from different pages. Page navigation leaves the scene scope
untouched until the user opens the updated selection.

Each config provides all/running workload IDs, latest attempt, separately retained
completed scan metadata, positive Findings and `findingsComplete`. The latter
only describes verified vulnerability coverage for that config scan. It is false
without a completed attributable scan. Pending, failed, cancelled, revoked,
stale and unknown observations never imply a clean result. Global semantics are
always `assessmentScope: vulnerability_only`, `overallClean: null`, `riskBand:
null`, `reachability: not_assessed`, `exposure: observed_bindings_only` and
`artifactBinding: unavailable`.

That default projection remains unchanged. A separate, explicit
[runtime artifact content query](runtime-artifact-links.md) can check supplied
manifest/index bytes against an exact observed config and list artifact SBOM
metadata. It neither retains a binding nor changes this projection's semantics.

Queries have no history-dependent 1024-job cutoff: relational ranking selects
the latest attempt and latest completed job per current-generation config.
Historical scans and canonical Findings remain retained by their normal APIs;
re-enrollment does not promote their old generation into a current host scan.

The response is bounded to 2 MiB of compact canonical UTF-8 JSON, five hosts,
1000 loaded host/Finding relations, 2000 conservative projected nodes and 5000
conservative projected edges. Pre-deduplication node count is hosts + images +
workloads + loaded Finding relations; edge count is images + twice workloads +
loaded Finding relations. A renderer may converge config/Finding identities, but
cannot interpret these loaded counts as tenant-wide totals. `bounds.partial` is
false and `bounds.reasons` empty on successful complete responses. Overflow
returns fixed `409 NEXUS_BUDGET_EXCEEDED`; no silent truncation or false zero is
returned. The canonical paginated inventory workloads/images and retained scan
routes remain the structured fallback for larger scopes. Invalid selectors return
`400 NEXUS_INVALID_REQUEST`, missing or foreign scoped resources return
`404 NEXUS_NOT_FOUND`, and retained integrity failures return
`503 NEXUS_INTEGRITY_ERROR`. Responses and errors are `no-store`.

These are software projection contracts. They do not qualify real estate
collection, native Docker/Trivy execution, GPU hardware or sustained frame rate.
