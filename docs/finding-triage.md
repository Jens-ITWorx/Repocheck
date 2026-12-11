# Finding work status, assignment and audit (T01)

Status: implemented in T01. This document is the authority for operational
Finding work state. It refines the "Finding state machine" in
[events and state machines](events-and-state-machines.md): that section's
`resolved`, regression and exception states are **not** work states.

## Two layers, one authority each

| Layer | Field | Written by | Authority for |
|---|---|---|---|
| Scan lifecycle | `findings.state`, `findings.operational_state` | canonical correlation only ([canonical findings](canonical-findings.md)) | detected, resolved, regressed, historical |
| Work | `finding_work_items.status`, assignee, due date | people with a triage role, plus the lifecycle hook | who works on it, how far the work is, when it is due |

Work state never resolves or regresses a Finding. A person cannot set
`resolved`, and no work transition changes lifecycle, evidence or Risk.

## Work statuses

`untriaged → triaged → fix_planned → remediating → verifying`, plus `closed`.

Manual transitions (one step at a time):

| From | Allowed manual targets |
|---|---|
| untriaged | triaged |
| triaged | fix_planned |
| fix_planned | triaged, remediating |
| remediating | triaged, verifying |
| verifying | triaged, remediating |
| closed | none |

`untriaged` and `closed` are never manual targets. `verifying` records intent
only; resolution still needs authoritative scan evidence (T03 adds verification
records).

Accepted risk, not affected, false positive and suppression are exceptions with
scope, owner, evidence and expiry, defined in [Finding exceptions](finding-exceptions.md). They are not work statuses.

## Lifecycle coupling

The lifecycle writers call `sync_work_with_lifecycle` after recomputing
`operational_state` (scan correlation and tracked-branch recomputation):

- `operational_state = resolved` and work not `closed` → work becomes `closed`
  with a `lifecycle_closed` system event. Owner and due date are kept.
- `operational_state = active` and work `closed` → work becomes `untriaged` with
  a `lifecycle_reopened` system event. Owner is kept so the regression lands
  with the same person.
- `untracked` and `historical` do not change work.

A Finding without a work row reads as `untriaged`, or `closed` when its
operational state is `resolved`. No row is created until a person acts.

## Changes, versions and concurrency

`POST /api/v1/findings/{findingId}/work` applies exactly one action:

| action | field | effect |
|---|---|---|
| `set_status` | `status` | one manual transition from the table above |
| `assign` | `assigneeUserId` (or `null` to clear) | owner; must be an active member of the same organisation |
| `plan` | `dueOn` (`YYYY-MM-DD`, or `null`) | due date; not in the past (UTC) |

Every request carries `expectedVersion`, the `version` the client last read
(`0` before any change). A different current version returns
`409 WORK_VERSION_CONFLICT` and writes nothing; the client reloads and retries
deliberately. Setting a value that is already set returns `409 WORK_NO_CHANGE`.
The Finding screen checks that the response confirms the requested field at
the next version. After a version conflict or an unverifiable write, it keeps
the draft and requires the operator to review the current state. A fresh read
must confirm the displayed version before editing resumes.
An optional `note` (1–500 characters) is stored on the work event only.

Bodies are strict JSON (`schemaVersion: finding-work-change-v1`, no unknown or
duplicate keys, at most 4 KiB, no query parameters).

## Access

| Actor | Read work and timeline | Change work |
|---|---|---|
| viewer | yes | no |
| developer, project_owner | yes | explicitly assigned repository projects only |
| security_analyst, administrator | yes | yes, organisation-wide |
| service with `findings:read` | yes | no (machine credentials never triage) |

The [RBAC matrix](rbac-permission-matrix.md) grants developer and project owner
triage for their *own projects*. The additive [human access layer](human-access.md)
requires an explicit same-tenant assignment and current enabled membership.
No assignment or no repository/project binding fails closed. Another tenant's
Finding answers `404`. Server-side checks repeat under the organisation lock;
UI permission metadata is not an authorization token.

The Finding work panel can search for eligible assignees through
`GET /api/v1/findings/{findingId}/work/assignees`. This read requires current
human assignment permission for the exact Finding. It returns active
organisation members' display names and user IDs in pages of up to 25. The
optional `q` is a literal, case-insensitive name filter of up to 80 characters.
Use `nextAfter` as `after` with the same filter for the next page. The response
echoes the organisation, Finding, search and cursor. Assignment still submits
the selected user ID and work version through the existing change route.

Browser sessions use the existing cookie CSRF rule: a non-GET request needs the
session's `X-CSRF-Token` and the configured public `Origin`.

## Audit and timeline

Each human change writes, in one transaction:

1. the new work row state with `version + 1`;
2. an `audit_events` row (`finding.work_status_changed`,
   `finding.assignment_changed` or `finding.due_date_changed`) with actor,
   request id, previous/current snapshot and version — never the note text;
3. a `finding_work_events` row whose `sequence` equals the new version, linked
   to that audit row.

System events (`lifecycle_closed`, `lifecycle_reopened`) have no actor and no
audit row; a database constraint enforces both pairings. The timeline
(`GET …/work/timeline`) returns up to 100 events in descending sequence order.
When `truncated` is true, pass the last returned sequence as `before` to read
the next older page. New changes get higher sequences, so they do not shift
older pages. The Finding workspace returns to the newest page after a
successful work change. Work events are append-only by contract: no code path
updates or deletes them, consistent with the other retained histories.

## Work queue and bulk changes (T04)

The Findings Explorer is the daily work queue. Every row (list, detail and
export) carries `work` (`status`, `assigneeUserId`, `dueOn`, `version`,
`overdue`) and `exception` (the exception in effect at read time, or `null`).
`overdue` means a due date before today (UTC) on work that is not `closed`.

Explorer and export filters, conjunctive with the existing ones:

| parameter | values |
|---|---|
| `workStatus` | any work status |
| `assignee` | `unassigned` or a member's user id; the web keeps `me` in URLs and saved views and resolves it to the viewer only in the API call |
| `overdue` | `true` |
| `exception` | `effective` or `none` |

Opening a Finding from Explorer carries the supported filters and pagination
position to its detail page. **Back to filtered Findings** reopens that queue
with current data and the same reader permissions. The link carries no bulk
selection or planned change.

`POST /api/v1/finding-work/bulk` (`finding-work-bulk-v1`) applies one `assign`
or `plan` change to 1–100 distinct Findings. Each item carries the
`expectedVersion` shown on screen, so a stale selection is refused per item
instead of overwriting newer work. Every item runs in its own savepoint with
its own audit row; the response lists `applied` or `refused` (with the code)
for each item in request order. Status changes are not bulk actions: each one
is a deliberate decision on one Finding.

The Explorer can use the same member picker as the Finding work panel for
bulk assignment. The lookup is scoped to one selected Finding. With
project-scoped access and multiple selections, choose a selected Finding
where you have assignment permission. The bulk request checks each selected
Finding independently and reports refusals per row.

The web selection belongs to the displayed response and is cleared when filters,
pagination or the connection change, and after every bulk attempt. Refused rows
remain in the result summary but require explicit reselection after refreshed
versions have been reviewed. Pending changes lock the selection. Leaving the
interaction context cancels the browser request and discards its late response;
it does not roll back changes already accepted by the API. Requests are never
automatically retried.

Work closes and reopens with `operational_state`, which follows tracked
branches. A Finding seen only on untracked branches keeps its work open even
when its scans no longer find it.

## Rollback

`REPOCHECK_TRIAGE_BULK=false` turns off only bulk changes
(`503 WORK_BULK_DISABLED`); single changes keep working.
`REPOCHECK_TRIAGE_WRITES=false` makes every change return
`503 WORK_WRITES_DISABLED`; reads, the timeline, the scan lifecycle and the
lifecycle hook keep working. Migration `20261024_0013` only adds the two tables;
downgrade drops them and leaves canonical Findings untouched.
