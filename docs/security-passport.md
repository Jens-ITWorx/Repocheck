# Security Passport: retained metadata profile

The E03 metadata profile issues one immutable, tenant-scoped Passport from one
verified retained release evaluation, supporting `release-input-v1` and
`release-input-v2`. It does not recalculate current readiness. Duplicate issuance
for the same organisation/evaluation returns the existing Passport, preserving
its timestamp, actor, manifest and single `passport.created` audit event.

`POST /api/v1/passports` accepts only
`{"schemaVersion":"security-passport-request-v1","evaluationId":"<uuid>"}`.
Security analysts and administrators can issue; services require
`policy:evaluate`. All established human read roles can read; services require
`policy:read`. Agents receive no Passport privileges from their actor type.

`GET /api/v1/passports` accepts optional exact `artifactDigest` and
`evaluationId`, `limit` (1–100,
default 25) and `offset` (0–100000, default 0). Duplicate/unknown query parameters
are rejected. The `security-passport-list-v1` envelope contains `items` and
`nextOffset`. Summaries contain `passportId`, `artifactDigest`, `evaluationId`,
`createdAt`, `manifestDigest`, `decision`, policy `version` and `gapCount`.
The browser catalogue accepts a continuation only from a full 25-item page
and only at the next offset for the selected digest. At the offset limit it
keeps the last verified page visible and reports when more Passports exist.
Links to release readiness
carry that digest. Opening a Passport from the catalogue keeps the selected
digest and page in its return link. The return context is browser navigation
data with a fixed catalogue destination.
An evaluation-filtered list repeats the evaluation ID even when empty. The
release workspace uses that scoped read to link an existing Passport for the
decision and exposes issuance when there is no existing Passport and the actor
has write permission.

Links from the Passport list and release decision include the Passport ID and
the recorded manifest digest. If a supplied digest is malformed, duplicated or
differs from the retained manifest digest, the workspace withholds the detail
and its export. Existing ID-only links remain supported.

`GET /api/v1/passports/{id}` returns `security-passport-v1`, with `passportId`,
`artifactDigest`, `evaluationId`, `createdAt`, `createdBy` (`actorType`, `actorId`),
`manifestDigest` and `manifest`. The manifest has schema
`security-passport-manifest-v1`, `organisationId`, exact `artifactDigest`,
`issuance` (the immutable envelope actor/time/id), `evaluation` (the verified
retained release DTO including exact input/result/policy references),
`policyDefinition`, `sections`, `gaps`, `rawEvidenceAvailability` and
`evidenceReferences`. No current scan, SBOM, signature or key state replaces a
retained evaluation fact.

Sections are `scans`, `sbom`, `provenance`, `trust`, `source`, `build`,
`materials`, `tests`, and `exceptions`. Each has `state: retained|unknown`.
Retained scan/SBOM/provenance sections bind an exact tenant-owned record and
artifact digest to evidence metadata. The browser's retained SBOM link carries
that reading ID, digest and evidence ID and checks all three when it loads the
reading. Trust captures the evaluation's complete
v2 trust snapshot, including verification/key/root identity and historical
state. Exceptions contain only the finding/id/expiry facts retained in the
input, without current justifications or private evidence. Source/build/materials
are unknown because release input v1/v2 does not retain those facts. Tests are
unknown because this profile has no retained attributable test model. Gaps use
`{section,reason}`; truncated findings stay explicitly marked. At most 1000
retained evaluation findings and three evidence references are supported.

Evidence references expose only `evidenceId`, `digest`, `sizeBytes` and
`evidenceClass`. They omit object keys, scanner payloads, source contents,
discovered secrets and private exception prose. Composite tenant foreign keys
retain the release evaluation and referenced EvidenceObjects with `RESTRICT`.
Detail/list/export reads verify canonical manifest bytes/hash, envelope binding,
the retained evaluation, policy definition digest, linked metadata identity and
artifact, evidence metadata and the exact pin set. Missing references fail
closed (`PASSPORT_METADATA_MISSING`, 409); integrity mismatches fail closed
(`PASSPORT_INTEGRITY_FAILED`, 503); inaccessible identifiers return
`PASSPORT_NOT_FOUND`, 404. Invalid requests are 400; simultaneous duplicate
constraint conflicts are 409. No update/delete API exists. Migration 0029
refuses downgrade while any Passport history exists.

## Canonical export and integrity boundary

`GET /api/v1/passports/{id}/export` returns the **complete detail envelope** as
canonical JSON: UTF-8 without BOM or final newline, sorted object keys, compact
separators, Unicode preserved, and nonfinite numbers forbidden.
`manifestDigest` is `sha256:` plus the lowercase SHA-256 of those canonical
**manifest** bytes, excluding the envelope. It is not the digest of the entire
download. Recipients can hash the canonical `manifest` field independently.
The fixed attachment name is `security-passport-<uuid>.json`; content type is
`application/json`; reads and errors use `Cache-Control: no-store`. Detail/export
and list envelopes are capped at 2 MiB; oversized issuance rolls back both the
Passport and audit event (`PASSPORT_TOO_LARGE`, 409).
The browser hashes the canonical manifest and its policy definition before
opening a Passport from a detail or issuance response. It shows the evidence
links only after both digests match. The download also checks the exact canonical
envelope against the loaded Passport. The web checks the linked release evaluation before
displaying or downloading an evidence snapshot.

To check an original download offline, use the installed API Python environment:

```text
python -m repocheck_api.passports.verify_export --file security-passport.json --expected-manifest-digest sha256:<recorded-manifest-digest>
```

Use a manifest digest recorded independently from the file being checked. The
command accepts the canonical Passport, evidence-snapshot and supplement exports,
using the corresponding record's own digest. It checks the exact bytes,
manifest hash and matching envelope identities. The result describes the digest
match. It does not authenticate an issuer, consult retained records or verify
availability of the raw evidence. Output contains a fixed result code.

To verify an evidence snapshot or supplement together with its parent Passport,
add `--parent-file security-passport.json` and
`--expected-parent-manifest-digest sha256:<recorded-passport-manifest-digest>`.
Supply both options. The command verifies each file against its own recorded
digest and checks that the child binds the same Passport, organisation, artifact
and release evaluation. For an evidence snapshot, it also compares the exact
evidence references, retained provenance identity and historical trust with the
parent. The availability marker must match the snapshot's issuance time.
For a supplement, its attributed record must also match
the provenance statement retained in that Passport and share its exact
organisation and artifact identity.

`rawEvidenceAvailability: not_checked` is immutable and explicit; a corresponding
gap is included when evidence is referenced. This profile checks metadata and
retention pins, without fetching raw object storage bytes. It does not assert
raw evidence availability or refreshed blob integrity. A full evidence bundle
with verified raw objects remains outside this metadata profile's acceptance.
A Passport is technical evidence, not certification, legal compliance, a
vulnerability-free claim or an SLSA level.

## Additive verified evidence snapshot

The Passport, evidence snapshot and supplement link their retained evidence
references to the existing evidence metadata screen. The screen requires the
same evidence ID and SHA-256 before displaying metadata under its ordinary
access checks. Opening a reference does not read or verify the raw bytes.

The separate `security-passport-evidence-snapshot-v1` adds an immutable point-in-time
verification to an existing Passport without modifying its v1 manifest, retained
decision or `rawEvidenceAvailability: not_checked`. Human security analysts and
administrators create a snapshot; the same Passport readers read its metadata.
No route exports raw object contents or gains a broader evidence-read capability.

`POST /api/v1/passports/{passportId}/evidence-snapshots` accepts exactly
`{schemaVersion:"security-passport-evidence-snapshot-request-v1",requestId:"<uuid>"}`.
Exact request UUID replay returns the original record without repeating object
reads or changing its timestamp; reusing it for another Passport conflicts.
At most 32 snapshots per tenant per UTC day and 32 per Passport are admitted.
Creation verifies all exact retained Passport evidence references, at most three
objects and 16 MiB total. Missing, oversized, changed or inaccessible bytes fail
closed before snapshot/audit persistence. No URL is fetched. A verified object
at issuance does not promise future availability or extend its raw retention.

Detail/list/export endpoints are respectively
`/evidence-snapshots/{snapshotId}`, `/evidence-snapshots?limit=&offset=` and
`/evidence-snapshots/{snapshotId}/export` under that Passport. The detail envelope
contains schemaVersion, snapshotId, passportId, organisationId, artifactDigest,
passportManifestDigest, createdAt, createdBy, manifestDigest and manifest.
The canonical `security-passport-evidence-manifest-v1` binds that exact Passport
ID/digest, artifact, issuer/time, sorted verified evidence references, historical
release trust and build/material claims from only its pinned provenance statement.
The historical trust projection preserves every field except `builderId`, which
is replaced by `builderIdDigest` (SHA-256 of its exact UTF-8 bytes, or null).
The original Passport trust remains unchanged; this projection avoids echoing a
credential-bearing builder URI into the new metadata export.
Both manifest and export envelope are capped at 2 MiB. Export is canonical JSON
with no-store, a fixed UUID attachment name and no raw bytes, object keys,
stdout, source contents, unredacted URIs or credential-bearing free text.

Build metadata retains exact statement/provenance identities and hashes of its
builder, build-type and invocation strings, plus nullable observed build times.
Materials retain count, truncation state and ordered `{uriDigest,sha256}` entries
from the bounded parser. Nullable SHA-256 values stay unknown. URI hashes are
identities of declared metadata, never repository bindings or fetch targets.
The snapshot reparses verified raw provenance, checks its statement digest and
every retained normalized field, then labels these as `provenance_claims` with
the evaluation's historical trust. A trusted signature authenticates a claim;
it does not independently prove that the build ran. Newer provenance cannot
replace the exact record bound by the old evaluation.

Source/revision binding and attributable artifact test results remain unknown
where their own retained producer models are absent. Lab challenge scores do not
fill artifact-test gaps. A snapshot with no provenance explicitly retains that
gap. Readers verify canonical bytes, envelope/Passport binding, exact reference
set and retained provenance metadata; they do not silently refresh raw bytes or
rewrite an earlier snapshot. The immutable snapshot has same-tenant restrictive
foreign keys to its Passport and evidence. Downgrade refuses populated history.

**Open evidence snapshot link** pins the original Passport manifest and the
selected snapshot ID and manifest digest. Opening that link loads the exact
snapshot independently of the history page and checks its pinned digest
before displaying it. Incomplete or repeated selectors leave the detail closed.

The existing offline demo reset drops/recreates only its previously validated
isolated demo schema. Its schema cascade includes Passport pins and Passports;
it does not run a shared-tenant row-delete cleanup or remove production history.

## Attributable source and test supplements

The separate [artifact evidence producer and Passport supplement](artifact-evidence.md)
adds exact registered source/test metadata and verifies its additional attestation
object at issuance. It keeps the original Passport and evidence-snapshot-v1
byte-identical. Authenticated registration claims retain explicit independent
build/source/test-execution gaps and never override a release-policy decision.

**Open supplement link** pins the original Passport manifest and specifies the
supplement ID and manifest digest together. The screen opens the selected record
independently of the history page, validates its parent binding, and hashes its
manifest before showing the evidence. An incomplete or repeated supplement
selector does not trigger a detail request.
