# Secret projection contract

Slice 4B implements this contract. Its acceptance requires the positive-secret
ingestion and worker paths, replay and integrity checks, and the real-service
canary tests to pass together. This document alone is not validation evidence.

## Original and retained reports

The submitted report digest and size identify the original upload. They remain
the inputs to `scan-request-v1`, idempotency conflicts, and execution aliases.
The API's `reportDigest` continues to identify those original bytes.

For a new report with positive Trivy secret findings, ingestion creates a safe
projection before calling the evidence store. The Evidence object SHA-256,
size, and immutable object key identify only the retained projection. Scan
records preserve both identities and the transformation version. A matching
replay returns the existing Scan and evidence without transformation, including
when the active fingerprint key has been removed or rotated. Conflicting
requests never reuse an existing result.

Generic evidence ingestion continues to reject positive secret reports. A
client marker is never proof that evidence was sanitized. The server-owned
manifest binds the organization, Scan, Evidence, original and retained digest
and size, transformation version, key ID, and safe secret records. Evidence
deduplication does not confer authority on first-uploader metadata.

## Safe representation

The pipeline treats Trivy's `Match` as exact, opaque text. It does not execute
scanner regexes. A dedicated external key produces an organization-scoped,
domain-separated HMAC-SHA256. Keys stay outside reports, database rows, adapter
contexts, errors, and logs. Key IDs identify immutable key revisions; operators
must assign a new ID when changing key material.

Secret records contain bounded rule/category, severity, source location hints,
keyed digest, and key ID. Display text is fixed. Match values, code, source
context, dynamic secret text, and unknown fields are excluded from retained
evidence. Secret observations refer explicitly to manifest records; an original
source locator is bound to the original report digest and does not claim that
the removed finding exists in the retained JSON.

Trivy's class-secret result target identifies the lexical source file, including
files inside an image. The image-configuration pseudo-file uses the image's
display name instead; when that target equals the report's `ArtifactName`, the
image observation omits the path and uses the immutable image subject. Mutable
display tags therefore do not become secret identity. This convention follows
the pinned upstream [secret result construction](https://github.com/aquasecurity/trivy/blob/3683d7d497b60084057f8b332176a32b75cb473a/pkg/scan/local/service.go#L261-L296).

Candidate limits are 16–4096 UTF-8 bytes per Match, 4096 findings, and 1 MiB of
aggregate unique candidate bytes. Reports retain the existing byte and JSON
complexity bounds. Missing, malformed, short, oversized, or ambiguous secret
records fail with fixed safe errors before persistence. A bounded exact-match
reflection check covers decoded retained string values, object keys, and the
validated envelope, safe record metadata, and configured key ID. A candidate in
a required retained field causes rejection. Known retained fields also require
their expected scalar or structured shapes before storage.
This detects direct reflections of reported candidates; it is not a general
secret detector or a guarantee against arbitrary encodings.

Workers verify retained object bytes and the Scan-owned manifest binding before
normalization. Completion revalidates provenance under the current database
lease and commits observations, normalization metadata, completion, and audit
atomically. Retries need the saved keyed digests, not the active HMAC key.
Capabilities remain nonauthoritative, so an empty result cannot resolve a
previous finding.

## Transient processing and rollback

Original uploads exist transiently in multipart buffers and process-owned
spools. Spools can spill to the operating system's temporary storage; cleanup
must close them on success, failure, disconnection, and cancellation. Python
does not guarantee zeroization of strings or buffers. A deployment that also
requires no plaintext temporary files needs encrypted temporary storage or
tmpfs and an independently verified operational policy.

The normal persistence boundary is PostgreSQL, object storage, audit, API
responses, logs, and error messages. Reported candidate values must be absent
from all of these. A database failure may leave an immutable object-store
orphan, but that object must already be a safe projection.

Migration backfill accepts historical reports only when existing Scan and
Evidence identities agree. Downgrade refuses to discard transformation
metadata while transformed Scans exist: an older worker would otherwise
mistake the original digest for the retained object digest.

## Required acceptance evidence

- Positive synthetic secrets and mixed finding types normalize end to end.
- Canary values in matches, source context, unknown fields, keys, paths, URLs,
  and envelope metadata disappear through projection or cause safe rejection;
  retained objects, database records, audits, DTOs, logs, and errors contain none.
- Missing or malformed key configuration rejects new positives without durable
  writes; unchanged nonsecret reports and exact replays remain usable.
- Rotation and removal preserve old replay results and manifests.
- Spoofed markers, altered manifests, digest/size mismatches, and foreign-tenant
  evidence cannot produce observations.
- Deduplicated safe evidence never transfers manifest authority between Scans.
- Expired leases write nothing, and injected SQL failures roll back completion
  and observations together.
- Populated migration upgrade and guarded downgrade run on PostgreSQL and
  SQLite; all app-owned spools close on failure and cancellation.
- The canonical full `pull_request` validation runs at the reviewed exact head
  without service skips, and every CI job passes before the protected merge.
