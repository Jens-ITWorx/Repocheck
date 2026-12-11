# Finding remediation with independent verification (T03)

Status: implemented in T03 for repository Findings. This document is the
authority for human remediation attempts and their verification. It implements
the "Remediation state machine" in [events and state machines](events-and-state-machines.md)
for the human flow; the agent-only states (`preparing`, `implementation_ready`,
`validating`) arrive with agent remediation (A02/A03).

## The rule

A remediation is verified only by scan evidence that Repocheck retained, never
by a statement. Opening a pull request, pasting a commit or editing a
dependency file resolves nothing. The caller of "verify" supplies no result;
the server decides.

## Attempt lifecycle

The local `/nexus/remediation?finding=<UUID>` consumer adds a spatial/list
projection of these existing records and independent decisions. It retains
baseline and verification assessments, timestamps, exact revisions, actors,
evidence metadata and regression status. It changes no write or verification
authority. Nested history is bounded explicitly; a budget failure links back to
the canonical Finding instead of hiding older decisions.

```text
planned -> verification_pending      (a fix commit is recorded)
verification_pending -> verified     (server decision)
verification_pending -> failed       (server decision)
planned/verification_pending -> cancelled
```

- One open attempt (`planned` or `verification_pending`) per Finding.
- `verified`, `failed` and `cancelled` are closed and never reopen. A new try
  is a new attempt; failed attempts stay visible.
- While pending, a different fix commit may be recorded; each decision stores
  the commit it checked.
- An attempt can only start for an active repository Finding that a
  profile-bound scan has observed. At start Repocheck records the baseline: the
  newest assessment that observed the Finding, its time and its scan profile.
  It also keeps the fixed versions the scanner reported.

## What counts as evidence

`POST /api/v1/remediations/{id}/verify` looks for retained assessments that:

1. belong to the Finding's repository (any branch) **and** the baseline's scan
   profile, so a weaker scanner cannot verify by not looking;
2. were produced by an issued run at **exactly** the recorded commit, which
   must be a verified revision of that repository;
3. were observed **after** the baseline;
4. are **authoritative** (coverage complete) for the Finding's type.

The newest qualifying assessment decides:

| outcome | reason | effect |
|---|---|---|
| `verified` | `finding_absent_at_fix_revision` | attempt closed as verified |
| `failed` | `finding_still_present` | attempt closed as failed |
| `inconclusive` | `no_attributable_rescan` | nothing changes |
| `inconclusive` | `evidence_older_than_baseline` | nothing changes |
| `inconclusive` | `coverage_incomplete` | nothing changes |

Every decision is stored immutably with its evidence (baseline, assessment,
scan, digests, coverage entry and the Finding's event sequence at that time). A
conclusive result always names its assessment; a database constraint enforces
that.

A regression after verification does not rewrite history: the attempt stays
`verified` and the read model reports `regressedSinceVerification` when the
Finding has a `regressed` lifecycle event after the decision. `regressionEvent`
identifies the first such event by the Finding's retained sequence and includes
the scan ID when its assessment has a linked scan. The workspace can open that
event and compare the verification and regression scans. That comparison uses
its own coverage rules and preserves the original verification decision.

## Out of scope in T03

Image and artifact Findings: a fixed image has a new digest and therefore a
different Finding identity. Matching needs component-level comparison (S01/S05);
the API refuses them with `409 REMEDIATION_UNSUPPORTED_LINEAGE`.

Verification never changes the Finding, its lifecycle, work status,
exceptions or Risk; only scans do.

## Access

| Actor | Read | Plan / record fix / verify / cancel |
|---|---|---|
| viewer | yes | no |
| developer | yes | assigned projects: plan / record fix; cancel own nonterminal attempt; no verification |
| project_owner | yes | assigned projects under the existing evidence/state rules |
| security_analyst, administrator | yes | yes |
| service with `findings:read` | yes | no |

The author of an attempt may ask for verification: the result comes from
evidence, so it cannot be claimed. Project-scoped rights require the current
explicit assignment described in [human access](human-access.md); missing
repository/project binding fails closed. Developers cannot request verification.

## API

- `GET /api/v1/findings/{findingId}/remediations` returns `supported` and the
  newest 20 attempts with decisions and history. `baselineScanId` is the scan
  linked to the Finding's retained baseline assessment, or null when that
  link is unavailable. The Finding UI uses it and the recorded verification
  scan to open a historical comparison. Comparison coverage follows the
  [scan comparison contract](scan-comparison.md).
  When verification is inconclusive because coverage is incomplete, the UI can
  link to the reviewed scan from retained evidence bound to that attempt's
  baseline assessment and checked revision. It labels the scan's coverage as
  incomplete. The decision's `scanId` and `assessmentId` remain null.
  When `truncated` is true, pass the last returned attempt's UUID as the single
  `before` query parameter to read the next older page. Attempts are ordered by
  creation time and UUID, newest first. The anchor must belong to the same
  Finding and organisation. The Findings UI keeps write controls on the newest
  page and displays the exact checked commit for each retained verification.
  Use `remediationId` instead of `before` for an exact attempt. The read returns
  one item with `truncated: false`, or 404 when the attempt is missing or does
  not belong to the requested Finding and organisation. Nexus links open this
  attempt in a read-only view, including when it falls outside the first page.
- `GET /api/v1/remediations/{id}/reference` resolves a canonical attempt ID to
  `findingId` and `remediationId` for readers in its organisation. It accepts no
  query parameters and returns 404 for an unknown or foreign attempt. The audit
  UI uses this reference to open the exact Finding and attempt.
- `POST /api/v1/findings/{findingId}/remediations` with
  `finding-remediation-create-v1` (`strategy`).
- `POST /api/v1/remediations/{id}/fix` with `finding-remediation-fix-v1`
  (`expectedVersion`, `revision` as a full lowercase SHA, optional https
  `pullRequestUrl`).
- `POST /api/v1/remediations/{id}/verify` with `finding-remediation-verify-v1`
  (`expectedVersion` only).
- `POST /api/v1/remediations/{id}/cancel` with `finding-remediation-cancel-v1`
  (`expectedVersion`, optional `note`).

Write bodies are strict (no unknown or duplicate keys, at most 8 KiB). Write
routes accept no query parameters.
The Finding workspace confirms each write against the requested attempt, action
and actor before reporting success. A verification response must contain a new
decision for the same fix revision and the next attempt version.
Each action writes an `AuditEvent` (`remediation.created`, `.fix_submitted`,
`.verified`, `.failed`, `.verification_inconclusive`, `.cancelled`) and a linked
history event; strategy and notes stay out of the audit payload.

## Rollback

`REPOCHECK_REMEDIATION_WRITES=false` pauses new attempts
(`503 REMEDIATION_WRITES_PAUSED`); existing attempts can still be completed,
verified or cancelled, and history stays unchanged. Migration `20261024_0015`
only adds three tables.
