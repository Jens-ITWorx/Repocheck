# Finding exceptions and limited decisions (T02)

Status: implemented in T02. This document is the authority for exceptions on
a single Finding. It implements the "Exception state machine" in
[events and state machines](events-and-state-machines.md) and the exception
rules in the [risk and policy model](risk-and-policy-model.md) for the scope
that exists today.

## What an exception is

An explicit, expiring decision that one Finding is acceptable for now:

| kind | meaning | extra requirement |
|---|---|---|
| `accepted_risk` | the risk is known and accepted for a period | compensating controls (text) |
| `not_affected` | the product is not affected (VEX) | one VEX justification code |
| `false_positive` | the scanner result is wrong | — |
| `suppression` | intentional noise, e.g. a test fixture | — |

Every exception has a written justification (1–2000 characters), an owner (an
active member, default the requester), an optional review date and a mandatory
hard expiry at most 365 days ahead. It may link up to 10 retained evidence
objects of the same organisation; the API checks they exist there.

An exception **never** changes the Finding, its lifecycle, its evidence, its
work status or its Risk evaluation. Policy evaluation (G01) will be the first
consumer that applies valid in-scope exceptions, recording both the result
before and after the exception.

## Scope

Exactly one Finding. Rule-, project- or wildcard-wide exceptions do not exist;
the request contract has no scope field and rejects unknown fields. Broader
scopes need the stronger authorization the policy model requires and arrive
with policies.

## States

Stored: `requested`, `active`, `rejected`, `revoked`. Effective status adds
`expired`, computed on every read:

- `requested` or `active` with `expires_at <= now` → `expired`.
- Expiry needs no worker and writes nothing; reads, decisions and revocations
  all apply it. An expired exception cannot be approved, revoked or extended.
  Renewal is a new request, so an expired decision never becomes effective
  again.

```text
requested -> active (approved)   requested -> rejected
requested -> revoked (withdrawn) active -> revoked (ended early, note required)
requested/active -> expired (derived at read time)
```

At most one pending request per Finding. While an exception is effective a
new request is a renewal (`renewsExceptionId`); approving it revokes the
previous one in the same transaction, so at most one exception is effective.

## Who may do what

| Actor | Read | Request / withdraw | Approve / reject / revoke |
|---|---|---|---|
| viewer | yes | no | no |
| developer | yes | assigned projects; withdraw own request | no |
| project_owner | yes | assigned projects | assigned projects; never own request |
| security_analyst, administrator | yes | yes | yes, never their own request |
| service with `findings:read` | yes | no | no |

The requester can never decide their own exception. The API refuses it
(`403 EXCEPTION_SELF_APPROVAL`) and a database constraint makes such a row
impossible. Project-scoped rights from the [RBAC matrix](rbac-permission-matrix.md)
require the explicit assignments and current-role checks in
[human access](human-access.md), as for work status. Missing or nonrepository
project binding fails closed; project labels or scan input cannot grant scope.

## API

- `GET /api/v1/findings/{findingId}/exceptions` returns `effective` (or `null`),
  up to 50 exceptions with history, `assessedAt` and `truncated`. To read
  the next older page when `truncated` is true, pass the last returned
  exception ID as `before`. The anchor must belong to the same Finding and
  organisation. Pages are ordered by request time and ID, newest first.
  The effective exception is returned independently of the history page.
  On the newest page the Finding workspace shows it with its action controls
  even if it is older than the displayed history.
- `GET /api/v1/findings/{findingId}/exceptions/{exceptionId}` reads one record
  with the same permissions. Both IDs must match the organisation-scoped
  record. The exact record includes its retained history and effective status
  at read time. The web detail is read-only.
- `POST /api/v1/findings/{findingId}/exceptions` creates a request
  (`finding-exception-request-v1`; `expiresAt` must carry a time zone).
- `POST /api/v1/exceptions/{exceptionId}/decision` approves or rejects
  (`finding-exception-decision-v1`, `expectedVersion`).
- `POST /api/v1/exceptions/{exceptionId}/revoke` withdraws or ends early
  (`finding-exception-revoke-v1`, `expectedVersion`; a note is required when
  the exception is effective).

Write bodies are strict JSON (no unknown or duplicate keys, at most 8 KiB).
Write routes accept no query parameters. A stale `expectedVersion` returns `409 EXCEPTION_VERSION_CONFLICT`
and writes nothing. Another tenant's Finding or exception answers `404`.
The Finding screen confirms the submitted request or the targeted decision,
actor and next version before reporting success. An unverifiable response
keeps the draft and refreshes the exception list.

## Audit

Each action writes an `audit_events` row (`exception.requested`,
`exception.approved`, `exception.rejected`, `exception.revoked`) with actor,
request id, Finding, kind, status, version and expiry, and a
`finding_exception_events` row linked to it. Justification, controls and notes
stay out of the audit payload. `exception.expired` is not stored: expiry is a
fact of time, visible through `effectiveStatus`.

## Rollback

`REPOCHECK_EXCEPTION_REQUESTS=false` pauses new requests
(`503 EXCEPTION_REQUESTS_PAUSED`). Decisions, revocations and reads keep
working, and expiry still applies. Migration `20261024_0014` only adds two
tables; downgrade drops them and leaves Findings, evidence and Risk untouched.
