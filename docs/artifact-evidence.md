# Attributable artifact evidence

The `artifact-test-evidence-v1` producer retains an authenticated source/test
claim for one exact artifact. It does not independently prove build execution,
the source-to-artifact relationship, a passing release, or a resolved Finding.
No scanner trust grant, Lab score or signature on another statement supplies
that authority. Existing release policies and historical Passports are unchanged.

## Local pytest JUnit producer

The opt-in `pytest-junit-artifact-v1` conversion profile produces the existing
`artifact-test-evidence-v1` statement from one caller-selected pytest xunit2 XML
report. It executes nothing, performs no network/storage/API call, and grants
no producer qualification. Both independent-verification gaps remain unchanged.

Run with the installed API Python environment:

```text
python -m repocheck_api.supply_chain.artifact_test_junit --report api-junit.xml --binding artifact-test-binding.json --output artifact-test-evidence.json
```

The binding file has exactly `schemaVersion: "pytest-junit-artifact-v1"`,
`reportSha256` (lowercase `sha256:` plus the exact XML byte hash), and the
existing statement's `artifactDigest`, `repositoryId`, `repositoryRevisionId`,
`provenanceId`, `executionId`, `startedAt`, `finishedAt`, `suiteVersionDigest`.
All bindings are caller claims, validated using the existing statement contract.
The suite digest identifies the reviewed test suite, not the generated report;
times are supplied explicitly in UTC rather than inferred from XML local times.
The report hash prevents accidentally converting another file; the existing
statement schema does not retain that separate input hash or authenticate it.

The supported XML profile has one `testsuites` wrapper and one named
`testsuite`, 1–10,000 direct `testcase` children and exact integer `tests`,
`failures`, `errors`, `skipped` totals. Nested/merged suites, namespaces,
unknown elements/attributes, duplicate case identities, contradictory multiple
outcome markers and count mismatches are refused. A case with one `failure`,
`error` or `skipped` marker maps to that outcome; an otherwise valid unmarked
case maps to `passed`. An empty report cannot become a passing test claim.
Unsupported reports must be fixed at the producer, not silently simplified.

Case IDs are `junit-` plus SHA-256 of the canonical JSON tuple
`["pytest-junit-artifact-v1", suiteName, className, caseName]`. Cases are sorted
by that ID. Suite/class/case names, messages, file paths, properties and captured
stdout/stderr never enter the statement. Hashes are pseudonymous identities,
not a promise that guessable names cannot be recovered. The parser accepts
UTF-8 XML only, refuses DTDs/entity declarations and bounds input to 8 MiB, depth to eight,
elements to 50,000 and each identity component to 4,096 characters.

Use regular input files. Output is the existing canonical statement JSON, at
most one MiB. The command writes and flushes a temporary file in the destination
directory before publishing it under the new output name. Use a private
directory on a filesystem that supports hard links. Existing files are never
overwritten. A process interrupted before publication may leave a temporary
`.vulnweave-proof-*` file. Diagnostics contain fixed codes only.
Use the normal file-registration review below, followed by the separate
Passport supplement review. This utility neither submits evidence nor changes
release policies, historical Passports, CI acceptance or model execution.

The profile is deliberately narrower than [pytest's JUnit output options](https://docs.pytest.org/en/stable/how-to/output.html#creating-junitxml-format-files).

## Direct file registration

`POST /api/v1/artifact-evidence/uploads` closes the bounded file-to-registration
flow without exposing a general evidence upload capability through the browser.
Its exact JSON envelope is `{schemaVersion:"artifact-evidence-upload-v1",
requestId,provenanceId,statementUTF8}`. The final field is the original UTF-8 JSON
document as a string, at most one MiB; the enclosing body is bounded to two MiB
plus 8192 bytes for JSON escaping and metadata. Existing registration roles,
current membership/service checks and the provenance-ingest pause flag apply.

The server rejects duplicate/unknown fields, malformed or oversized documents,
invalid times/cases and mismatched tenant/revision/provenance subject bindings
before storage I/O. It refuses an existing content-addressed object whose class,
content type or size conflicts. Under the organisation mutex it retains exact
file bytes as JSON `attestation` through central evidence ingestion and uses
ordinary artifact-evidence registration and verified readback in the same SQL
transaction. The response is the existing `artifact-evidence-v1` DTO; issuer
identity comes from authentication. No arbitrary evidence class, URL, command,
object key or caller-supplied issuer is accepted.

Exact request replay verifies original record/audit metadata, provenance,
canonical statement digest and raw file SHA-256/size without opening storage.
Changing whitespace or other raw bytes under the same UUID is a conflict. SQL
rollback cannot remove an object already written before an unexpected storage or
commit failure; existing immutable-ingest recovery semantics remain. Deterministic
format/ownership checks precede that side effect.

The Passport control reviews file identity, source/test counts and claim authority
before submission. It preserves original file text for server duplicate-key
validation, verifies returned metadata against the reviewed statement, and
explicitly selects the registered record. A Passport supplement still requires
its own separate review. Registration does not execute tests or close either
independent-verification gap.

## Registration and reads

`POST /api/v1/artifact-evidence` accepts exactly
`{schemaVersion:"artifact-evidence-registration-v1",requestId,evidenceId,provenanceId}`.
UUIDs are canonical. Administrators/security analysts and service identities of
kind `ci` with `provenance:ingest` may register. Readers are existing human read
roles and services with `provenance:read`; agents receive no implicit authority.
The authenticated actor is the issuer, never a caller-supplied identity.

The service verifies the retained `attestation` evidence bytes, SHA-256 and size,
then parses strict JSON (one MiB, depth 32, no duplicate or unknown fields).
Its exact fields are `schemaVersion`, `artifactDigest`, `repositoryId`,
`repositoryRevisionId`, `provenanceId`, `executionId`, `startedAt`, `finishedAt`,
`suiteVersionDigest`, and `cases`. Digests are lowercase `sha256:` identities;
times are UTC, ordered, and may not claim a future completed execution. Cases
are at most 10,000 unique `{caseId,outcome}` pairs. IDs contain only bounded ASCII
letters, digits, dots, underscores and hyphens; outcomes are
`passed|failed|error|skipped`. There are no logs, URLs, arbitrary commands,
credentials or caller-supplied summary/verification fields. Counts are computed.

Repository/revision, evidence and provenance must belong to the authenticated
tenant. The revision belongs to that exact repository. Provenance must name the
artifact as a statement subject; `uploader_declared` cannot satisfy this binding.
The document's provenance ID must match the registration. A verified inventory
revision is an observed revision, not independent proof of its artifact contents.

An immutable `ArtifactEvidenceRecord` retains canonical statement bytes/digest,
metadata digest, typed references and issuer/time. The metadata digest pins the
record and exact immutable revision, provenance and evidence metadata; mutable
retention deadlines and current issuer/verifier enablement are not historical
proof inputs. Exact request replay returns
the existing record; a different registration under that request conflicts.
`GET /api/v1/artifact-evidence` supports exact `artifactDigest` and
`provenanceId` filters before applying `limit` and `offset`. A
provenance-filtered page repeats the provenance ID, including when empty.
The Passport supplement picker uses both filters. The list and
`GET /api/v1/artifact-evidence/{id}` return metadata only. Reads verify
canonical bytes, computed counts, references, metadata and audit binding. No raw
attestation route or update/delete API is added. Downgrade refuses retained data.

The current provenance detail offers a paged, on-demand list for its exact
statement and artifact. A saved claim link carries the record ID and metadata
SHA-256. The detail verifies both plus tenant, provenance and artifact before
rendering. Retained Passport supplements link directly to this claim view.
Historical signature decisions do not include today's claim catalogue.

All projections say `authority: authenticated_registration_claim` and retain
`source_artifact_link_not_independently_verified` and
`test_execution_not_independently_verified` gaps. No policy consumes a claim as
independently verified evidence.

## Additive Passport supplement

`POST /api/v1/passports/{id}/supplements` accepts exactly
`{schemaVersion:"security-passport-supplement-request-v1",requestId,artifactEvidenceId}`.
Only human security analysts and administrators issue; existing Passport read
permissions apply to list/detail/export. The selected record must match the
parent artifact and the parent's historically retained provenance ID. Missing
parent provenance is a refusal, not permission to select a newer statement.

The supplement retains the exact parent ID/manifest digest/evaluation, artifact
record ID/metadata digest, computed test summary, source revision identity,
authenticated issuer and the two independent-evidence gaps. Issuance verifies and
pins the extra attestation object. Raw integrity is `verified_at_issue`, separate
from execution authority. The manifest and complete export are canonical JSON
with independent SHA-256 identities; no raw object key or content is exported.
Reads verify the complete manifest, exact typed references, audit and pin set.
Creation is UUID-idempotent and limited to 32 per parent and tenant UTC day.

`GET /api/v1/passports/{id}/supplements`, `.../{supplementId}` and
`.../{supplementId}/export` read only immutable retained metadata. Existing
Passport and evidence-snapshot-v1 bytes, pins and unknown sections are unchanged.
The supplement provides attributable evidence; genuine independent runner/build
qualification remains necessary to close its explicit verification gaps.
