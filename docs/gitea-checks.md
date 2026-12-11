# Gitea pull request checks (G02)

Status: implemented in G02, **off by default**. This document is the
authority for how Repocheck turns a Gitea pull request into a commit status.
It builds on [Policy evaluation](policy-evaluation.md) (G01) and refines the
Gitea section of [Integrations and agent API](integrations-and-agent-api.md).

## Flow

```text
Gitea pull_request webhook (HMAC-signed)
  -> record the newest head and merge base of the pull request (bound repository only)
  -> open a check for that exact commit pair, queue "pending"
worker, every 15 s:
  -> completed scan of the head commit AND of the merge base?  -> run active policy (G01)
  -> wait ended without that evidence?                         -> explicit missing-evidence decision
  -> queue the decided status in the outbox
  -> deliver due statuses to Gitea (retried, pausable)
```

G02 does not trigger scans and adds no workflow. Evidence arrives through the
existing provenance-bound scan ingest: an issued run bound to the registered
repository revision. There is no Actions runner for this repository yet. The
standalone source poller is the producer instead. With its optional
`pullRequests` setting, it uses otherwise idle ticks to scan the head and
merge base of waiting checks. See the [automatic repository scan
pilot](../deploy/standalone/README.md#pull-request-evidence).

```text
poller tick, branch backlog empty:
  -> GET /api/v2/repositories/{id}/pull-request-scan-targets (waiting checks, oldest first)
  -> fetch refs/pull/<n>/head read-only; require it to equal the recorded head
     and the merge base to be its ancestor
  -> register the commit, move the dedicated untracked review branch record to it,
     issue a run, scan offline, upload  (one commit per tick: head, then merge base)
worker -> completed scan of that exact revision -> resolve_check finds it
```

The producer route lists open pull requests of active bindings for one
repository whose current pair has a `waiting` check, at most 20. Each entry
contains the number, the fork flag, both SHAs and the profile digests of completed
scans of each commit. It uses the same revision lookup as resolution. Only a
service holding `scan-runs:write` and an active inventory verifier grant for
that repository can read it. It changes nothing.

## Guarantees

| Requirement | How |
|---|---|
| Exact comparison | A check belongs to one pull request, head commit and merge base. Statuses are posted to the head commit. |
| Changed comparison | A changed head or merge base opens a waiting check for a new pair. Stale waiting checks become `superseded`, and queued deliveries for previous pairs are dropped. Earlier decisions remain readable. Returning to the same previously decided pair restores that pair's recorded status. |
| Baseline vs new debt | Target = newest completed scan of the head commit; baseline = newest completed scan of the merge base (same scan profile preferred). G01 judges only what the head introduces. |
| Missing evidence | After `REPOCHECK_GITEA_EVIDENCE_WAIT_MINUTES` (default 120) without both scans, the check is decided as `evidence_missing` (`target_scan_missing` or `baseline_scan_missing`) using the active policy's evidence effect: `pull-request-v1` → `failure`, observe-only → `warning`. |
| Never automatically green | `success` is only queued from a recorded G01 evaluation with decision `pass`. With the same head and a changed merge base, Gitea can still show the previous status until the outbox publishes the new `pending` status. |
| Webhook authentication | `X-Gitea-Signature` = HMAC-SHA256 of the raw body with the shared secret, compared in constant time; anything else is `401`. |
| Replay / idempotency | `X-Gitea-Delivery` is stored once; a redelivery answers `replayed` and changes nothing. Re-sending the current pair answers `duplicate_head`. |
| Out-of-order events | Each pull request keeps Gitea's `updated_at`; an older snapshot answers `ignored_stale` and never moves the head back. |
| Fork and project boundaries | Only a bound Gitea repository (one binding, one organisation, one Repocheck repository) is processed; others answer `ignored_unbound`. Scans are searched only in that repository's registered revisions, so a fork head that was never registered and scanned there ends as `target_scan_missing`. The pull request producer skips fork pull requests. |
| No gate changes | Repocheck only posts commit statuses with context `vulnweave/policy`. It never merges, force-pushes or edits branch protection; making the check required is a Gitea admin decision. |

## Status mapping

| Decision | Gitea state | Description (≤140 chars) |
|---|---|---|
| waiting | `pending` | Waiting for scan evidence of this commit |
| pass | `success` | Pass under `<version>` |
| warn | `warning` | `<n> rules warn under <version>` |
| block | `failure` | `<n> rules block under <version>` |
| evidence missing | per policy | No completed scan of this commit / the merge base; `<version>` blocks or warns |

`target_url` points to `<REPOCHECK_PUBLIC_ORIGIN>/checks/<checkId>` when a public
origin is configured; that page links to the full G01 explanation.

## Delivery

Transactional outbox `commit_status_deliveries`: a decision and its status are
written in one transaction. The worker posts `POST
/api/v1/repos/{owner}/{repo}/statuses/{sha}` without redirects or proxy
inheritance. Outcomes: 2xx → `delivered`; network error, 429 or 5xx → retry
with backoff (30 s doubling, max 1 h, 8 attempts) then `failed`; other 4xx
(token, permission, unknown commit) → `failed` immediately. Only the newest
status of a check is delivered; older queued ones become `superseded`. On
PostgreSQL, each attempt locks its outbox row, pull request and repository
binding through the HTTP request. The worker commits that attempt before
selecting the next delivery in its bounded batch. If one of these rows is busy,
the status stays queued with its attempt counter intact. Each selection
rechecks that the binding is active and the pull request still has that exact
open comparison.

## Configuration

| Variable | Meaning |
|---|---|
| `REPOCHECK_GITEA_INTEGRATION` | `true` enables intake, resolution and delivery (default `false`) |
| `REPOCHECK_GITEA_WEBHOOK_SECRET_FILE` | absolute path to the webhook secret (≥ 16 characters) |
| `REPOCHECK_GITEA_BASE_URL` | Gitea origin, `https` in production |
| `REPOCHECK_GITEA_STATUS_TOKEN_FILE` | absolute path to the status token |
| `REPOCHECK_GITEA_STATUS_PUBLISHING` | `false` pauses delivery; statuses stay queued (fallback) |
| `REPOCHECK_GITEA_EVIDENCE_WAIT_MINUTES` | 1–10080, default 120 |
| `REPOCHECK_PUBLIC_ORIGIN` | origin used for `target_url` |

Narrow credentials: use a dedicated Gitea bot account with write access only to
the bound repositories and a token limited to repository scope; it needs no
admin, organisation or user scopes. Secrets are read from files, never logged,
and never returned by the API. The webhook endpoint must be reachable from
Gitea; exposing it is a deployment step for the operator.

## API

| Route | Who |
|---|---|
| `POST /api/v1/integrations/gitea/webhook` | Gitea (HMAC) |
| `GET /api/v1/integrations/gitea` (configuration flags, outbox counts) | all user roles, services with `policy:read` |
| `GET /api/v1/integrations/gitea/bindings`, `GET …/pull-requests`, `GET /api/v1/policy-checks/{id}` | same |
| `GET /api/v1/integrations/gitea/pull-requests/{id}/checks` | same |
| `GET /api/v1/policy-checks/{id}/deliveries` | same |
| `POST /api/v1/integrations/gitea/bindings` (`gitea-binding-v1`), `POST …/bindings/{id}/disable` | administrator |
| `GET /api/v2/repositories/{id}/pull-request-scan-targets` | the repository's scan producer (`scan-runs:write` and inventory verifier grant) |

Administrators connect and disconnect repositories in Settings → Integrations
([Settings](settings-and-administration.md)). Binding and unbinding are audited (`integration.gitea_bound`,
`integration.gitea_unbound`). A disabled binding ignores webhooks and drops
queued statuses; a Gitea repository can be bound only once.

The pull request list shows 25 rows per page. The page offset stays in the
workspace URL when opening a check or pull request history and when returning
to the list. Incoming PR events can change the list ordering between visits.

The pull request history returns up to 25 retained head checks, newest first
by creation time and check UUID. Use `nextBefore` as `before` to continue.
The anchor must belong to the same pull request and organisation. The
workspace marks the current PR comparison separately and opens each historic
decision for the exact head and merge base recorded on that check.
After upgrading the check identity, the worker schedules a check for any open,
bound PR whose recorded pair has no check yet. Migration 0050 preserves old
records and refuses a downgrade when a head has checks for multiple merge bases.

For an evaluated check, the detail read returns the scan pair retained by its
policy evaluation. The evaluation must match the check's audit reference,
policy version and decision, and each scan must match the check's repository
and exact revision. The workspace links to this pair. Later scans of the same
commit do not replace those references.

The detail also returns the original evaluation SHA-256 in `scanEvidence`.
The digest must match the check-linked audit event. The workspace includes it
in the decision link, and the decision page verifies it against the retained
definition, input and result.

The check detail still shows its 20 most recent deliveries. **Browse delivery
history** reads up to 20 rows per page in descending creation time and delivery
UUID order. The `before` anchor must belong to the same check, tenant and exact
head. A provider acknowledgement records a past successful delivery response.
It does not establish the current status displayed by Gitea. Browsing never
retries or republishes a status.

## Fallback

Pause publishing (`REPOCHECK_GITEA_STATUS_PUBLISHING=false`) or switch the
integration off. A missing required check is never turned green by Repocheck.
