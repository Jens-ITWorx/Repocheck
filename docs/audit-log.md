# Administrative audit log

The audit log exposes retained event metadata to human administrators in the
current organisation. It supports investigating who changed access, policy,
exceptions, remediation or release state; it does not establish that a change
was independently verified or deployed.

## Access and projection

`GET /api/v1/admin/audit-events` requires a human `administrator`, enforced by
both the HTTP dependency and the query service. Other human roles, service
tokens, collectors and agents have no access. No new service scope is added.

The response is `audit-log-v1`: `assessedAt`, canonical `filters`, `items` and
`nextCursor`. Each item contains only `eventId`, `occurredAt`, `actorType`,
`actorId`, `action`, `targetType`, `targetId` and `requestId`. The query selects
only those columns; raw `payload`, notes, credentials, names and before/after
objects are neither loaded nor returned. Legacy non-UUID identity/request
references are shown as unavailable. Malformed legacy action/type labels are
projected as `unknown`, without reflecting their original value.

## Query and pagination

All filters are conjunctive and exact: `action` (bounded action code), `actorId`,
`targetId`, `requestId` (canonical UUIDs), and `since` (inclusive RFC3339 instant).
`limit` defaults to 50 and is bounded to 1–100. Unknown/duplicate parameters,
empty values, invalid dates, future `asOf`, reversed ranges and invalid cursors
return a fixed `400` error. Responses and errors use `Cache-Control: no-store`.

Results are newest first by `(occurredAt, eventId)`. The first request fixes
`assessedAt`; subsequent pages pass it as `asOf`. The opaque cursor binds the
organisation, filters, assessment time, page size and position using the existing
browse cursor contract. It grants no authority. First-page navigation keeps the
assessment; Refresh removes `asOf` and `cursor` to include newer events. This is
a bounded time view, not a database snapshot: a transaction committing later
with an earlier occurrence time can appear on a subsequent read.

## Web workflow and fallback

`/audit` is reachable from Administration and the command palette. Filters,
page size, assessment and cursor live in the URL. The date filter starts at
00:00 UTC on the selected date. Known target types link to their existing detail
routes; unknown types remain inert metadata. The API is authoritative for access
to every linked object. Refresh/filter changes clear pagination appropriately.
Selecting an actor, request or target ID action in a row opens the first page filtered by
that exact reference. The link keeps the original assessment time and page
size and drops the other filters so related events are visible. The target
history action also works when the target type has no detail route.
From a verified Collector, runtime scan job, SBOM or Time Machine capture,
human administrators can open the matching target history directly. A capture
event links back to its retained capture in Time Machine.
A runtime scan job event resolves the Collector through a separate reference
read scoped to the current organisation and opens the exact job detail.
An attempt event resolves its job within the same organisation and focuses the
matching record in the job's retained attempts table.
An estate evaluation event resolves the exact Collector and decision digest
through a separate organisation-scoped reference read. The retained decision
links back to audit events filtered to that decision.
For a remediation target, the workspace resolves the attempt's parent Finding
using the separate, organisation-scoped reference read and opens the exact
attempt. Administrators can return to audit events filtered to that attempt.
For service identity creation or rotation, administrators can open the linked
token metadata through a separate identity- and event-scoped read. Events
without a retained token link open an empty result.
The audit projection still contains only the event metadata described above.

The browser can download the admitted page as JSON. The file records the
organisation, applied filters, assessment time, row limit, whether the page
continues an earlier page, and whether further rows exist. It includes only the
displayed page's validated event metadata. Opaque cursors and raw audit
payloads stay out of the file. Downloading makes no additional API request.

This slice adds no schema, mutation, retention operation, raw-payload export or
cryptographic audit-chain claim. Removing the read route/UI preserves all
retained events and existing event writers. PostgreSQL query performance and
managed exact-head FULL remain separate delivery gates.
