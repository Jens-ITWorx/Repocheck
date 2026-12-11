# Release readiness and exception expiry (G03, prepared part)

Status: implemented for artifacts with accepted scans. This document is the
authority for release readiness of one immutable artifact digest and for
exception-expiry events. It refines "Production release policy v1",
"Exceptions" and "Policy reevaluation triggers" in
[Risk and policy model](risk-and-policy-model.md) and reuses the versioning,
activation and replay rules of [Policy evaluation](policy-evaluation.md).

The estate policy (running workloads, upgrade candidates) needs runtime image
binding from collectors (S04/S05) and is **not** part of this slice.

## Subject

Readiness is always about one `sha256:<64 hex>` artifact digest. Tags and
other mutable references are refused (`400`). Evidence is:

- the newest **completed, provenance-bound scan** whose target is that digest
  (`image` or `artifact`), with its verified per-type coverage and the
  Findings it observed;
- the **current SBOM** registered for that artifact digest;
- per Finding: the current verified Risk band and KEV status, and the T02
  exception that decides it (valid approval, else the most recently expired
  one).

## Policy kind `release`

Definitions use `vulnweave-release-policy-v1`; versions and activations share
the policy tables with the pull request kind but keep their own activation
sequence (`GET /api/v1/policies?kind=release`, `…/activations?kind=release`;
activating a version picks its kind).

| Rule | Violated when | `release-v1` | `release-observe-v1` |
|---|---|---|---|
| `secrets` | the scan observed a secret (never waivable) | block | warn |
| `knownExploited` | a Finding is known exploited | block, waivable | warn |
| `immediateRisk` | a Finding has Risk band `immediate` | block, waivable | warn |
| `expiredException` | a Finding's approved exception has expired (never waivable) | block | warn |
| `sbom` | no current SBOM for the digest | block | warn |
| `evidence` | no completed scan, scan older than 168 h, incomplete vulnerability or secret coverage (where the target type supports it), or more than 1,000 Findings | block | warn |
| `provenance`, `signature` | v1 keeps both rules `off` and `assessed: false`; opt-in v2 assesses retained E02 verification and current trust as described below | off | off |

Evaluation order matches the pull request kind: raw rules, then only valid
waivers on waivable rules; both decisions and every waived violation are kept.

## Preview and records

`GET /api/v1/releases/readiness?artifactDigest=…` evaluates **now** from
current evidence and does not store anything. Because exception expiry is
compared with the evaluation instant, an expired waiver stops counting the
moment it expires, even if no worker has run. The response also contains:

- `recorded`: the newest recorded decision for the digest;
- `changedSinceRecorded`: the evidence (everything except the instant), the
  active version or the decision differs from that record;
- `exceptionsExpiringSoon`: waivers in the input that expire within 7 days.

`POST /api/v1/releases/evaluations` (`release-evaluation-request-v1`) records an
immutable decision with `inputDigest`, `evidenceDigest` and
`evaluationDigest`, audited as `release.evaluated`. Reads re-verify the record
and fail closed on tampering; `…/{id}/replay` re-runs the stored version on the
stored input. New evidence never edits a record: record again.

The web workflow uses `/releases?artifactDigest=…&offset=…` for a shareable
artifact selection and bounded recorded-decision pagination. Links between
readiness and the Security Passport list carry the selected digest. Repeated
digest parameters disable artifact queries. A repeated or invalid offset
opens the first page. `/releases/{id}`
shows the retained decision, policy activation, source scan/SBOM links and
policy/input/evidence/evaluation digests. Replay is checked against that exact
record, not just a successful response. A mismatched or malformed replay is
shown as an error and clears any previous success. Current readiness is a
separate preview; recording re-evaluates the latest evidence and may differ
from an earlier preview. The web does not approve or deploy a release.
Both readiness and retained decisions keep the exact artifact digest in their
SBOM links.
The catalogue accepts a continuation only after a full page of 25 decisions
and at the exact next offset. At the offset limit it keeps the last verified
page visible and reports when more decisions exist beyond the available pages.

Links from readiness, history, recording and a Security Passport include the
retained evaluation digest. The browser recomputes the input digest, the
evidence digest without the evaluation instant, and the evaluation digest
before showing the decision, replay and Passport controls. The response from
recording a decision undergoes the same checks before the browser offers its
link. ID-only links still verify the returned contents against their digests.
Decisions opened from Release readiness also carry the originating artifact
filter and page. **Back to recorded decisions** restores that catalogue view.
**Current readiness** opens the verified decision's own artifact preview.

The Releases screen also exposes the server-assessed expiry window and its
100-item bound. Rule displays retain waiver counts and explicit truncation;
unassessed provenance/signature rules are never presented as passed.
Waivers and expiry entries link to the exact Finding exception record. That
record shows the current status. The retained release decision still shows
the policy outcome at its recorded evaluation instant.

Separation of duties for overrides is the T02 exception rule: the requester can
never approve their own exception, and only security analysts and
administrators decide. Release readiness has no override of its own.

## Exception expiry events

The worker records each approved exception once as `exception.expiring`
(within 7 days) and once as `exception.expired` (audit events plus an
`exception_expiry_notices` row, unique per exception and kind).
`GET /api/v1/releases/exception-expiry` lists approved exceptions expiring
within 7 days or expired in the last 30. The notices only make the moment
visible; they never change an exception or a decision.

## Access and fallback

Reads: all user roles and services with `policy:read`. Recording: security
analysts, administrators and services with `policy:evaluate` (for a CI release
job). `REPOCHECK_POLICY_EVALUATION=false` pauses recording; previews and reads
continue. Removing the Releases screen does not remove any decision history;
the migration downgrade refuses while release history exists.

## Verified release policy v2

`release-verified-v2` is an additional built-in, explicitly activated by a
human administrator from the Releases screen. The default `release-v1` and
both historical v1 definitions and digests remain unchanged. Activation uses
the existing organisation/kind sequence and audit trail; concurrent changes
return a conflict, and rollback means activating a previous version.

The new definition schema `vulnweave-release-policy-v2` permits `off`, `warn`
or `block` for the non-waivable `provenance` and `signature` rules. Its strict
built-in blocks on both, in addition to the existing production rules:

- provenance requires the **newest registered statement** for this exact digest,
  retained evidence metadata, a statement-bound subject and an identified builder;
- signature consumes that same statement's newest E02 `dsse-key-v1` verification.
  It requires a valid trusted signature, the same signing key and builder, and
  a currently active organisation-owned root allowed to vouch for that builder;
- revocation, expiry, not-yet-valid keys, missing roots, unverified or unsupported
  results and uploader-only artifact binding cannot silently pass;
- a newer unverified statement does not fall back to an older trusted statement.
  Only one statement/verification/root is selected, keeping queries bounded.

`signature` means a trusted DSSE signature over provenance that names the
artifact digest. It does not claim a separate signature over image bytes,
keyless/Fulcio/Rekor support or release approval.

A v2 decision stores `release-input-v2`: the existing release input plus a
bounded `trust` snapshot (or null). It includes statement/evidence IDs and
SHA-256 digests, subject/builder, exact verification ID/profile/time/result,
signing root/key and root state/builder/key-match facts at evaluation time.
The backend builds these facts from tenant-owned records; clients cannot
supply a claimed trust result. E02 remains the cryptographic verifier. A
preview does not create verification or audit records or fetch signing data
from the network. Retained immutable evidence and E02 verification are reused;
root state is reassessed on every new preview/recording.

The result retains the `release-result-v1` shape. Both trust rules now have
`assessed: true`, explicit violations and no waiver path. Input, evidence and
evaluation digests include the snapshot. Key revocation/expiry changes current
readiness and `changedSinceRecorded`; replay of an earlier decision uses the
captured facts and remains independent of later trust changes. V1 inputs stay
byte-compatible and contain no trust field. Cross-version input/definition
pairs are rejected. No schema migration or automatic policy activation occurs.

The Releases screen offers version review/activation, shows the trust facts
used in current and retained decisions and links to provenance/evidence.
Verification history remains separate from the current policy's trust decision.
Retained decisions also expose the bounded Finding inputs in pages of 25.
Each row uses the stored scanner severity, risk evaluation, exploitation fact
and exception from that decision. The screen validates the input shape and
digests before showing the rows. Finding links open current detail, and the
risk and exception links select the recorded IDs.

Policy listing also returns bounded `builtinVersions` separately from the
100-entry history, so newly available built-ins remain selectable when
`truncated` is true. The active version is always assessed independently of
that bounded history.
