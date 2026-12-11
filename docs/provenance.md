# Build provenance ingest (E01)

Status: implemented (E01 ingest, E02 signatures and trust). This document is
the authority for registering build provenance and attestation statements for
artifact digests and for deciding whether a key the organisation trusts signed
them. The opt-in verified release policy assesses provenance and signature trust;
historical v1 policies keep these rules unassessed
([Release readiness](release-readiness.md)).

## Accepted input (explicit allowlist)

Retained evidence of class `provenance` or `attestation`, at most 4 MiB,
strict JSON (duplicate keys refused, nesting ≤ 64):

| Layer | Accepted |
|---|---|
| Envelope | a bare in-toto Statement, or a DSSE envelope with `payloadType: application/vnd.in-toto+json` (signatures are kept in the evidence, not verified) |
| Statement `_type` | `https://in-toto.io/Statement/v1`, `https://in-toto.io/Statement/v0.1` |
| `predicateType` | `https://slsa.dev/provenance/v1`, `https://slsa.dev/provenance/v0.2` |

Anything else answers `422 PROVENANCE_UNSUPPORTED`; malformed input
`PROVENANCE_INVALID`; too large or too deep `PROVENANCE_LIMIT_EXCEEDED`. The
evidence itself is never changed or deleted.

## Stored fields (parser `provenance-v1`)

Subjects (name, sha256; ≤ 200 kept, all counted), builder id, build type,
invocation id, build start/finish, materials (`resolvedDependencies` for v1,
`materials` for v0.2; uri and sha256, ≤ 500), the SHA-256 of the statement
bytes (the DSSE payload when enveloped), envelope kind and evidence link.
External parameters, environment and BuildKit metadata stay in the raw
evidence only. Empty builder ids (local BuildKit) are stored as unknown, not
invented.

## Binding to an artifact

`POST /api/v1/provenance` (`provenance-registration-v1`: `evidenceId`,
`artifactDigest` as `sha256:<64 hex>`):

| Statement subjects | Result |
|---|---|
| include the digest | `subjectBinding: statement_subject` |
| empty (BuildKit image attestations: the attestation manifest carries the reference) | `subjectBinding: uploader_declared` — only as strong as the uploader's claim |
| non-empty without the digest | `409 PROVENANCE_SUBJECT_MISMATCH` |

Registering the same evidence for the same digest again answers
`409 PROVENANCE_ALREADY_REGISTERED` (replay changes nothing).

## Reads, access, fallback

`GET /api/v1/provenance[?artifactDigest=]` and `GET /api/v1/provenance/{id}`;
release readiness shows a count and the latest statement as information.
The list returns at most 100 statements. A filtered response repeats its exact
artifact digest, including when empty. Artifact SBOM detail links to this
filtered list, where any reported signature trust belongs to the individual
provenance statements.

The web catalogue uses `GET /api/v1/provenance/catalogue` to open older
statements. It accepts `limit` from 1 to 100 (default 25), optional exact
`artifactDigest` and an optional `cursor`. Feed `nextCursor` back with the same
filter and page size. The cursor is checked against the current organisation,
resource and query. Pages are ordered by registration time and statement ID,
newest first. They expose statement and latest verification metadata. Refresh
starts at the newest page. The original list keeps its existing response format.
Register: security analysts, administrators, services with
`provenance:ingest`. Read: all user roles, services with `provenance:read`.
`REPOCHECK_PROVENANCE_INGEST=false` pauses registration; reads continue.
Downgrading migration 0024 drops only the parsed projection; evidence stays.

## Fixtures

`apps/api/tests/fixtures/provenance` holds unmodified BuildKit v0.34.0 output
(SLSA v1 and v0.2, file and image subjects); see its README.

## Signatures and trust (E02)

Verification is deterministic and offline (`dsse-key-v1`). It checks a DSSE
envelope's signatures over the DSSE pre-authentication encoding against the
organisation's **trust roots**: public keys an administrator added in Settings
→ Trust (`POST /api/v1/provenance/trust-roots`, `provenance-trust-root-v1`).

- Supported keys are ECDSA P-256 with SHA-256 (DER signatures, as cosign
  produces) and Ed25519.
- Private keys, RSA and other curves are refused (`PROVENANCE_TRUST_KEY_INVALID`).
- The key id is the SHA-256 of the DER SubjectPublicKeyInfo.
- A root may name the builder ids it vouches for; with no names it vouches for
  any builder.
- A root may carry a `validUntil`.
- Roots are immutable apart from revocation. Rotation means adding the new key
  and revoking the old one.

`POST /api/v1/provenance/{id}/verifications` (`provenance-verify-v1`) re-reads
the retained evidence and appends one decision. Cryptographic validity
(`signatureValid`) and trust are reported separately:

| Result | Reason | When |
|---|---|---|
| `trusted` | `trusted_key` | a valid signature from an active root that may vouch for the statement's builder |
| `untrusted` | `builder_not_allowed` | valid signature, but the root names other builders |
| `untrusted` | `key_revoked`, `key_expired`, `key_not_yet_valid` | valid signature from a root that may not vouch now |
| `untrusted` | `no_trusted_key` | no signature matches any root (unknown key or tampered signature) |
| `untrusted` | `statement_changed` | the signed payload is not the registered statement |
| `unverified` | `not_signed`, `no_signatures` | a bare statement, or an envelope without signatures |

Rules:
- There is no fallback from unknown to trusted.
- Validity is judged at verification time.
- Decisions are append-only: revoking a key never rewrites an earlier
  `trusted`, and a new attempt shows the new state.
- Statement reads include `latestVerification` and the last 20 decisions.
- `GET /api/v1/provenance/{id}/verifications` lists up to 20 recorded decisions
  newest sequence first under the same read permissions. Pass the returned
  `nextBeforeSequence` as `beforeSequence` to open the next older page. A new
  verification does not move an older page's boundary. The UI opens each
  history entry by its exact verification ID. Browsing history reads no raw
  evidence and performs no new verification.
- The catalogue and release-readiness summary load at most one stored
  verification per listed statement, selected by its verification sequence.
- A statement read with `?verificationId=<UUID>` returns only the exact
  `selectedVerification` for that statement, even outside the latest 20.
  Missing or mismatched statement and verification references answer `404`.
  Release trust details link to this historical record.
- Analysts, administrators and `provenance:ingest` services may verify;
  administrators manage trust roots.
- The audit actions are `provenance.trust_root_added`,
  `provenance.trust_root_revoked` and `provenance.verified`.
- Keyless signing (Fulcio/Rekor) needs online transparency proof and is not a
  supported profile.
- Migration 0027 refuses to downgrade while roots or decisions exist.

## Use in release policy v2

The opt-in [verified release policy](release-readiness.md#verified-release-policy-v2)
consumes the newest retained E02 decision and reassesses its root's current
state and builder/key binding. An old `trusted` verification cannot override a
later revocation or expiry in a new release decision. Historical provenance
verification and release records remain immutable; neither is rewritten.
