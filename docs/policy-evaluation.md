# Policy evaluation: versions, activation and explained decisions (G01)

Status: implemented in G01 for the pull request kind. This document is the
authority for how Repocheck turns accepted Finding, Risk and exception inputs
into a `pass`, `warn` or `block` decision. It refines the policy sections of
[Risk and policy model](risk-and-policy-model.md) ("Policy engine", "Baseline
PR policy v1", "Policy precedence", "Policy language"). Gitea checks (G02) and
release readiness (G03) will consume these decisions; neither is part of G01.

## Model

| Object | Meaning | Mutability |
|---|---|---|
| Policy version | One typed definition (`vulnweave-policy-v1`) with a `version` name and a SHA-256 digest of its canonical JSON | Never changes. Built-in versions are global; registered versions belong to one organisation |
| Activation | "From now on, this organisation uses version X", with sequence, previous version, administrator and audit event | Append-only; the highest sequence is active |
| Evaluation | One decision: exact version and digest, the recorded input, the result, both decisions, actor, time and audit event | Never changes; replayable |

There is no external policy engine. Definitions are internal, exactly typed
and evaluated by a pure function (`governance/policy_core.py`) that reads no
database, clock or environment.

## Definition (`vulnweave-policy-v1`)

Every rule is present; nothing is implied by omission. Each finding rule has an
`effect` (`off`, `warn`, `block`) and `waivable` (whether a valid exception
for that Finding waives it).

| Rule | Violated by an introduced Finding that … |
|---|---|
| `newSecrets` | is a secret |
| `newKnownExploited` | has `known_exploited = true` in its current verified Risk context |
| `newCritical` / `newHigh` | is a vulnerability or misconfiguration with scanner severity critical / high |
| `newImmediateRisk` | has Risk band `immediate` |
| `unknownIntelligence` | is a vulnerability whose KEV status is unknown (`kev_unknown`) or that has no Risk evaluation (`risk_not_evaluated`). Absence of intelligence is never proof of safety |
| `expiredException` | has an approved exception that expired at the evaluation instant |
| `evidence` | scan-level: target or baseline scan not completed, comparison not authoritative, target evidence older than `maxAgeHours`, or more than 1,000 introduced Findings (`input_truncated`). Effect `warn` or `block` only; it can never be switched off and is never waivable |

"Introduced" means classified `new` or `regressed` by the retained
[scan comparison](scan-comparison.md). Unchanged and changed Findings are
baseline debt: they are not policy input and never block. Licenses are
recorded but only `newImmediateRisk` applies to them in v1. Scanner confidence
is not modelled yet, so `newCritical` uses severity alone.

Built-in versions:

| Version | Intent |
|---|---|
| `pull-request-v1` (default) | Baseline PR policy v1: block new secrets (not waivable), new known-exploited, new critical, new immediate-risk, expired exceptions and missing/stale evidence (168 h); warn new high and unknown intelligence |
| `pull-request-observe-v1` | Same checks as warnings only, for rollout; unknown intelligence off |

Administrators may register further versions (`POST /api/v1/policies/versions`
with `schemaVersion: policy-version-registration-v1`). A version name is unique
across built-in and the organisation's own versions.
In the web workspace, Settings → Policies designs a version from the active
one and registers (and optionally activates) it
([Settings](settings-and-administration.md)).

## Evaluation

`POST /api/v1/policy-evaluations` with `policy-evaluation-request-v1`,
`targetScanId` and `baselineScanId` (both in the caller's organisation):

1. determine the active version (no activation yet: `pull-request-v1`,
   `activationSequence: 0`);
2. record the input (`policy-input-v1`): instant, both scan states, target
   completion time, comparison status and reasons, and per introduced Finding
   its type, classification, severity, current Risk band and evaluation id,
   KEV status and the exception that decides it;
3. evaluate raw rules (pre-exception);
4. apply only valid in-scope exceptions: approved, unexpired at the recorded
   instant, and only to waivable rules;
5. store both decisions; the final decision is the strongest rule outcome.

The input stores identifiers and classifications only; no secret value,
fingerprint or report content. A waived violation stays listed with
`waivedByExceptionId`, so waivers remain visible. Each rule lists at most 100
violations and always reports `violationCount` and `waivedCount`.

When a displayed violation refers to a Finding with a recorded risk evaluation,
the web decision links to that exact evaluation in Finding detail. The link opens
the existing scoped risk read with `evaluationId`. An unavailable evaluation is
shown as unavailable, with an explicit link back to current risk.

Exception choice per Finding: the approved exception with the latest expiry
that is still valid; otherwise the most recently expired approved one (which
then triggers `expiredException`). Requested, rejected and revoked exceptions
never apply. Because expiry is compared with the recorded instant, a stored
decision does not change when the exception later expires; a new evaluation
does.

## Reproducibility and integrity

`inputDigest` is the SHA-256 of the canonical input; `evaluationDigest` binds
definition digest, input digest and result. Every read re-verifies the stored
definition, input and result against their digests and fails closed with
`500 POLICY_INTEGRITY_ERROR` on a mismatch. `GET
/api/v1/policy-evaluations/{id}/replay` re-runs the evaluator on the stored
version and input without writing and reports `reproducible`, both decisions
and both digests. An older version stays reproducible after any later
activation.

The web decision page verifies the returned definition, input and result before
showing evidence or enabling replay. It shows the retained introduced Findings
in pages of 25, including those without a violation, and flags truncated input.
Risk and exception links identify the recorded records. Unknown exploitation
and risk remain visible. Links from policy history, scan comparison
history, Gitea check detail and newly recorded decisions include the evaluation
digest. Legacy or audit links that carry only the ID still verify the returned
content.

`GET /api/v1/policy-evaluations` lists retained decisions newest first within
the caller's organisation. The optional `targetScanId` narrows the list to
one target. Add `baselineScanId` with a distinct target to select an exact
ordered pair. The server applies both filters before `offset` and `limit`.
An accessible list with no matching decisions returns an empty page.

## Activation and rollback

`POST /api/v1/policies/activations` (`policy-activation-v1`,
`policyVersionId`, `expectedSequence` = the current sequence, 0 before the
first activation). A stale sequence answers `409 POLICY_ACTIVATION_CONFLICT`;
activating the active version answers `409 POLICY_ALREADY_ACTIVE`. Rollback is
activating the previous version as a new audited activation; earlier
evaluations are never changed. Audit actions: `policy.version_created`,
`policy.activated`, `policy.evaluated` (no free text).

## Access and fallback

| Actor | Read policies, activations, evaluations | Evaluate | Register / activate |
|---|---|---|---|
| any user role | yes | security analyst, administrator | administrator |
| service | with `policy:read` | with `policy:evaluate` | no |

`REPOCHECK_POLICY_EVALUATION=false` pauses new evaluations (`503
POLICY_EVALUATION_PAUSED`); reads, replay and activation stay available. Other
tenants' ids answer `404`. Downgrading the migration refuses while recorded
evaluations exist.

## Not in G01

Release and estate policies, Gitea status publishing (G02), dashboards and
exception-expiry events (G03), runtime or SBOM inputs, and scanner confidence.
Missing runtime or SBOM inputs are not guessed; they are simply not inputs of
`pull-request-v1`.
