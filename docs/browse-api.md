# Project and Findings API

The browse API reads canonical inventory, Finding lifecycle, current risk and
retained scan/evidence links. Real and demo organisations use the same routes
and tenant checks. Browse requests do not seed models, recalculate risk, change
business records or lock rows. Authentication retains its existing token
last-used bookkeeping.

## Resources

All paths are relative to `/api/v1`:

- `GET /projects` and `GET /projects/{projectId}`
- `GET /projects/{projectId}/security-summary`
- `GET /repositories` and `GET /repositories/{repositoryId}`
- `GET /scans`
- `GET /findings` and `GET /findings/{findingId}`
- `GET /findings/export`
- `GET /findings/{findingId}/events`
- `GET /findings/{findingId}/evidence`
- `GET /posture/attention` (Overview attention counts, see below)

Existing scan detail, evidence metadata and risk explanation endpoints remain
the authoritative detail links. A Finding detail response provides links to
its explanation, lifecycle events, evidence and linked scans. Events and
evidence are separate paginated resources so long histories are not silently
truncated in a detail response.

## Authorization and errors

Human readers use the established Viewer, Developer, Security Analyst, Project
Owner and Administrator roles. Services need `findings:read` for projects,
repositories, Findings and project summaries. Scan list access requires
`scans:read` or `evidence:read`. The existing `scans:ingest` permission to read
one's own scan does not grant organisation-wide scan browsing. Overview
attention counts combine Findings, scans and policy checks, so services need
`findings:read`, `policy:read` and `scans:read` or `evidence:read` together.

Authentication and authorization precede query validation and resource lookup.
A missing or cross-tenant resource, including a resource named by a filter,
returns the same safe 404. Invalid queries return 400. Responses use the
standard error envelope and a server-generated `X-Request-ID`; errors do not
echo request values, credentials, stored data or stack traces. OpenAPI exposes
the typed response schemas.

## Filters and pagination

Finding filters are conjunctive:

- `state`: `active`, `resolved`, `historical`
- `severity`: `unknown`, `low`, `medium`, `high`, `critical`
- `type`: `vulnerability`, `misconfiguration`, `secret`, `license`
- `projectId`, `repositoryId`: canonical UUIDs
- `change`: `new`, `regressed`
- `transition`: UTC day, event kind and assessment cutoff for a posture trend cell
- `riskBand`: `low`, `moderate`, `high`, `severe`, `immediate`, `not_evaluated`
- `q`: case-insensitive text (1-128 characters, no leading or trailing
  whitespace, no control or format characters) contained in the rule id
  (the CVE for a vulnerability), the component identity or the title. `%`,
  `_` and `\` match literally.
- `fixAvailable`: `true` when the scanner reported at least one fixed version,
  `false` when it reported none
- `kev`: `true` for a vulnerability whose CVE rule id has a retained CISA KEV
  record of the organisation (the rule of the intelligence lookup); `false`
  for every other Finding. Retained records are never erased by a later feed.
- `minAgeDays`: `1`-`3650`; first seen at least this many days before the read

Repository lists support `projectId`. Scan history supports `projectId`,
`repositoryId`, `findingId` and scan `state` (`accepted`, `processing`,
`completed`, `failed`). Unknown query parameters and duplicate scalar
parameters are rejected.

The Findings Explorer pages through project and repository choices with 25
options per request. A draft project change clears the old repository choice
and starts its own repository list. The results and saved search URL change
when the user applies the form. Choices outside the current picker page remain
selected.

Lists return `{items, nextCursor}`. The default limit is 50, the maximum is
250, and at least one item must be requested. Keep the same filters and limit
when following `nextCursor`. Inventory and scans sort by creation time and ID
descending; Findings sort by first-seen time and ID descending; lifecycle
events sort by their retained sequence and ID descending. These keys give
deterministic pagination without reordering Findings when they are rescanned.

The Findings list also accepts `sort` (`firstSeenAt`, `lastSeenAt`,
`severity`) and `order` (`asc`, `desc`; default `firstSeenAt` `desc`). Every
order ends with the Finding ID; `severity` ranks the scanner severity
(`unknown` lowest, `critical` highest) and orders equal severities by
first-seen time. Other values are rejected. Its page adds `previousCursor`,
which returns the page that ends just before the first item (null on the first
page), and `total`, the number of Findings matching every filter. `total` is
null with `riskBand`, which only verification of each candidate can decide.
Cursors bind the order as well as the filters; the default order keeps the
original cursor form, so existing cursors and links stay valid. A backward
cursor is accepted only where `previousCursor` is offered.

The bounded cursor carries a canonical pagination position, resource,
organisation, filters and limit with a checksum to detect accidental changes.
It is not an authorization token, a signature or encrypted storage. Every
request independently checks its actor, tenant and resource filters. The
secret-detection HMAC key is never used for pagination.

## Projection semantics

Project membership comes from the exact tenant Repository-to-Project
relationship. Immutable image/artifact Findings remain visible with
`projectId: null` when no repository inventory relationship exists. Scan
membership comes from its retained issued-run lineage; arbitrary target
strings do not assign projects. Evidence links retain the exact Observation,
Finding and scan relationship.

Filters on stored values (state, severity, type, project, repository, scan,
change, transition, work status, assignee, overdue, exception, text search,
fix available, KEV, age) and the total run in the database, so a page reads at
most `limit + 1` candidate rows plus one count. `riskBand` is
the verified current Risk and cannot be proven in SQL: its candidates are
streamed in batches and each one is verified, so a corrupt or stale proof among
them fails the read with 500 instead of being filtered out. Related rows and
Risk proofs are read per batch of up to 250 Findings, so the number of queries
of a page, an export or a project summary does not grow with its row count.

`latestTransition` is the highest retained Finding event sequence among
`new`, `changed`, `resolved` and `regressed`. `unchanged` and `historical`
events preserve that transition. The `change` filter queries this evidence;
it does not assert that an event happened within an unspecified recent period.

`GET /api/v1/findings/{findingId}/events` accepts `eventId` and `scanId` as a
pair of canonical UUIDs for an exact retained event read. The event must belong
to that Finding and scan in the reader's organisation. The existing page
envelope returns one item with a null `nextCursor`, or 404 when the relationship
is missing or foreign. The exact lookup refuses a `cursor` with 400. It exposes
the same metadata fields as the regular lifecycle history.

The posture trend links to `transition=YYYY-MM-DD/kind/assessedAt`, where
`kind` is `new`, `resolved` or `regressed` and `assessedAt` is the trend
response's UTC timestamp with six fractional digits and a trailing `Z`.
Each Finding qualifies once when it has an event of that kind on the selected
UTC day at or before the cutoff. The link retains the project filter on
project trends. The filter binds pagination and is echoed in filtered exports.
The list displays current canonical Finding state and project membership.
The cutoff applies to event selection only.

Current risk is the evaluation selected by the exact Finding risk cursor and
verified against the current canonical input. Rows and summaries use this
same interpretation. Missing risk is explicitly `not_evaluated`, with no
invented score or band. Corrupt or stale proof produces a safe integrity error
instead of being counted as missing risk. The existing risk endpoint provides
the reproducible explanation.

Finding responses whitelist safe identity and metadata fields. They do not
return correlation HMACs, secret key IDs, complete identity snapshots, raw
event payloads or object-storage keys. Repository display URLs strip userinfo,
query and fragment, reject unsafe schemes, and are never fetched by the API.
Scanner display text and external links remain untrusted input for clients.

Project summaries reconcile their counts with the same project-filtered
Finding list, including not-evaluated risk. They include the latest scan and
retain at most ten ranked active Findings while aggregating. Project-bound MCP
reads use the same counts and skip the per-Finding detail projection.
Without due-date/policy authority,
overdue status is `unavailable` with a null count and release-gate status is
`not_configured`; neither is a passing security decision.


### Overview attention counts

`GET /api/v1/posture/attention?windowDays=7|30|90` (default 30) returns one
`overview-attention-v1` response for the reader's organisation with
`assessedAt`, the UTC `windowStart` (midnight of the first day, as for
posture) and `staleAfterDays` (7, the posture threshold). It has four
sections; each carries `count`, `freshness` (`current`, `stale` or
`unknown`), `sourceAt` and at most five newest `items` that were counted, so
every number can be checked against its records. `items` always holds
exactly `min(count, 5)` rows.

| Section | Counts | Source for freshness |
|---|---|---|
| `expiredExceptions` | Active Findings whose latest approved exception has `expires_at <= assessedAt` and no other approved exception that expires later (an effective renewal hides it) | Derived from canonical rows at read time: always `current`, `sourceAt = assessedAt` |
| `failedGates` | Open pull requests of enabled Gitea bindings whose policy check for the current head and baseline decided `block` (`evaluated` or `evidence_missing`) | Newest pull request update received from Gitea |
| `failedScans` | Scans with status `failed` created inside the window | Newest scan record of any status |
| `verifiedFixes` | Remediations closed as `verified` inside the window (one per attempt) | Newest completed repository scan, the only evidence that can verify a fix |

A section whose source has no record at all is `unknown` with `count: null`,
`sourceAt: null` and no items; it never reports a reassuring zero. A source
older than `staleAfterDays` is `stale`: the count is still the canonical one,
but it may no longer describe reality (no webhook, no scan). Otherwise a zero
is a real, known zero. Exceptions and gates are current state; failed scans
and verified fixes are window counts.

Archived projects are excluded as in posture and scan history. Every count is
one SQL aggregate scoped to the organisation; another tenant's rows never
count. The query accepts only `windowDays`; anything else is
`400 BROWSE_INVALID_QUERY`. The Overview links each row to its exact record
(exception, check, scan or remediation) and each section to the nearest list:
active Findings without an effective exception, pull request checks, failed
scans and resolved Findings. Those lists are not limited to the window or the
exact attention rule; the rows in the response are.

### Findings observed by a scan

`GET /api/v1/findings?scanId=<canonical UUID>` follows retained tenant-scoped
FindingObservation -> Observation -> Scan links, with distinct canonical Findings.
It combines with project, repository, type, state, severity, change and risk
filters. Cursors bind the scan filter. Missing and foreign scans both return the
same 404; a completed clean scan returns an empty page. These rows show the
**current canonical state** of Findings observed by that scan, not an as-of
reconstruction. Later clean scans can resolve Findings that remain linked to an
earlier positive scan.

Scan detail returns its canonical `evidenceId`. The web evidence link is derived
from this authenticated response; URL parameters cannot override scan lineage.

### Findings export and saved views

`GET /api/v1/findings/export` returns one `findings-export-v1` snapshot of the
Explorer projection for the same conjunctive filters as `GET /findings`.
`limit`, `cursor`, `sort` and `order` are rejected; the export is not a page
and keeps its fixed order. `q`, `fixAvailable`, `kev` and `minAgeDays` are
echoed in `filters` only when used. It uses the same
Finding read authorization, tenant checks and safe projection as the list, so
redaction is identical: secret values, descriptions and raw scanner payloads
are never present. Responses carry `Cache-Control: no-store`.

The envelope explains every count with `exportedAt` (the as-of time), the
canonical `filters`, the fixed `order`, `rowLimit` and `rowCount`. The export
stops at 1,000 rows or a 1.5 MiB serialized item budget, whichever comes
first. A stopped export sets `truncated: true` and `truncationReason` to
`rows` or `bytes`; rows are never dropped silently. The web workspace turns
the envelope into RFC 4180 CSV in the browser, prefixes cells that begin with
`=`, `+`, `-`, `@`, tab or carriage return with an apostrophe so spreadsheets
treat them as text, and accepts only an envelope for the connected
organisation. The browser proxy admits exactly `findings/export` with GET.

Saved Explorer views are a per-viewer browser convenience, not an API
resource. Each view stores only a name (at most 60 characters) and the
canonical filter query (supported filters, order and page size, never a
cursor). Views are keyed by organisation and actor, at most 20 per key, and
are read defensively, so another tenant or user never sees them and corrupt or blocked
storage yields no views. Because they are not shared or server-side, they add
no mutation to the GET-only browser surface.
