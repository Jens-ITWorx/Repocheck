# SBOMs, components and occurrences (S01/S02)

Status: implemented for CycloneDX JSON (S01) and SPDX JSON with
adapter-versioned reprocessing (S02). This document is the authority for SBOM
registration and the component inventory. The [adapter SDK](adapter-sdk.md)
notes that CycloneDX/SPDX are inventory adapters, not scanner findings.

## Rule

A component listed in an SBOM is **inventory**. It creates no Finding and is
not evidence that vulnerable code is present in an executed path or reachable.

## Flow

1. Upload the document as evidence (`POST /api/v1/evidence`,
   `X-Evidence-Class: sbom`). The bytes are retained immutably with their
   SHA-256, as for every evidence object.
2. Register it against exactly one subject:
   `POST /api/v1/sboms` with `sbom-registration-v1`:
   - `{"artifactDigest": "sha256:<64 lowercase hex>"}`, or
   - `{"repositoryId": "<uuid>", "revision": "<40|64 lowercase hex>"}`; the
     commit must be a verified revision of that repository in the same
     organisation.
3. Repocheck reads the evidence back through the verified reader (size and
   SHA-256 checked), recognises the format from the document, parses it with
   the current adapter version for that format and stores the projection in
   one transaction. The same evidence for the same subject returns the current
   projection (`200`); a new pairing returns `201`.

Registration is synchronous and bounded (below). Reprocessing of retained
documents is an explicit API action or an operator job (see Reprocessing).

## Supported input and adapter versions

| Format | Versions | Adapter versions (newest first) | Proven by |
|---|---|---|---|
| CycloneDX JSON | 1.4, 1.5, 1.6 | `cyclonedx-json-v2`, `cyclonedx-json-v1` | `tests/fixtures/cyclonedx` (`cyclonedx-py` 7.2.1, Syft 1.33.0) |
| SPDX JSON | SPDX-2.2, SPDX-2.3 | `spdx-json-v1` | `tests/fixtures/spdx` (Syft 1.33.0) |

Any other version, XML, tag-value SPDX or an unrecognised document is refused
(`SBOM_UNSUPPORTED_VERSION` / `SBOM_UNSUPPORTED_FORMAT`).

- `cyclonedx-json-v1` (S01) uses the PURL exactly as written and stores every
  component, including `type: file` entries.
- `cyclonedx-json-v2` (S02) differs in exactly two ways, so CycloneDX and SPDX
  of the same software meet: PURLs are canonicalised (lower-case type,
  qualifiers sorted by lower-cased key, PEP 503 pypi names) and `type: file`
  components other than the root are ignored and counted (`ignoredCount`).
- `spdx-json-v1` maps packages to components (purl `externalRef`, canonicalised
  as in v2, else name/version), `DESCRIBES` to roots, `DEPENDS_ON` (a -> b) and
  `DEPENDENCY_OF` (a is a dependency of b, so b -> a) to edges, and
  `licenseDeclared`/`licenseConcluded` to licences unless `NOASSERTION` or
  `NONE`. Every other relationship (`CONTAINS`, `OTHER`, ...) is not a
  dependency and is ignored; files are counted in `ignoredCount`.

For the real Syft fixtures of one environment, CycloneDX 1.6 (v2), SPDX 2.2 and
SPDX 2.3 give identical identities, edges, licences and root; the tests assert
it.

| Situation | Result |
|---|---|
| duplicate JSON keys, NaN/Infinity, invalid UTF-8 | refused (`SBOM_DUPLICATE_KEY` / `SBOM_INVALID_JSON`) |
| duplicate `bom-ref`, or a dependency entry listed twice | refused (`SBOM_DUPLICATE_REF`) |
| unknown version | refused (`SBOM_UNSUPPORTED_VERSION`) |
| > 16 MiB, > 20,000 components, > 100,000 edges, nesting > 16, JSON depth > 64, oversized or control-character fields | refused (`SBOM_LIMIT_EXCEEDED`) |
| malformed PURL, invalid scope or SPDX id | refused (`SBOM_INVALID_COMPONENT`) |
| component with neither PURL nor name | skipped, counted, warning `component_missing_identity` |
| dependency to an unknown `bom-ref` | edge skipped, warning `dependency_unknown_ref` |
| dependency cycle | kept, counted (`cycleCount`), warning `dependency_cycle` |
| file entries (v2, SPDX) | not components; counted (`ignoredCount`), warning `file_components_ignored` |
| SPDX package with several purls | first in sorted order, warning `package_multiple_purls` |

A refusal stores nothing except the evidence that was already uploaded.

## Reprocessing and history

Every `sboms` row is one reading of one document with one adapter version.
`POST /api/v1/sboms/{id}/reprocess` (`sbom-reprocess-v1`) reads the retained
document again with the current adapter version and adds a **new** row whose
`supersedesSbomId` points at the previous one. Nothing is rewritten: the
previous row, its components and its graph stay readable, and
`GET /api/v1/sboms/{id}/versions` lists all readings, exactly one marked
current. Lists and component usage show current readings only.

- Only the current reading can be reprocessed (`409 SBOM_SUPERSEDED`), and
  only when a newer adapter version is enabled for its format
  (`409 SBOM_ALREADY_CURRENT`).
- Registering the same evidence and subject again returns the current reading;
  it never upgrades implicitly.
- Operator job (bounded, idempotent, resumable, one transaction per SBOM):
  `python -m repocheck_api.supply_chain.reprocess --organisation <uuid>
  [--limit 100] [--dry-run]`. It reports candidates and outcomes as JSON.

The SBOM detail page exposes the same explicit reprocessing action to human
security analysts and administrators. It sends only `sbom-reprocess-v1` to the
fixed reading route; the server chooses the enabled adapter. The browser does
not register documents, accept adapter overrides, fetch source URLs or proxy raw
evidence. Ingestion pause and all normal API authorization/retention checks stay
authoritative. A repository reading must retain its exact repository identity
before the control can operate; a commit hash alone is insufficient.

Success must bind a different new reading to the exact old evidence, subject,
repository, format/specification and `supersedesSbomId`, with a different adapter
selected by the server. The page keeps showing the old reading and graph, with
an explicit link to the new record. Already-current is an informative no-op;
superseded, failed or unverified replies refresh document/history metadata
without inventing a new projection. Session/organisation/actor/role/reading
changes discard action state and late callbacks. The action creates no Findings,
trust assessment or runtime-execution evidence.

`REPOCHECK_SBOM_ADAPTERS` (comma-separated, default
`cyclonedx-json-v2,cyclonedx-json-v1,spdx-json-v1`) lists the enabled adapter
versions. Removing a new version makes registration and reprocessing fall back
to the previous one; readings it already produced stay as history. A format
without an enabled adapter is refused (`503 SBOM_ADAPTER_UNAVAILABLE`).

## Model

- `sboms`: one reading of one document for one subject (`artifact` digest or
  `repository_revision` as `git:<sha1|sha256>:<rev>`), with format, spec
  version, adapter version, counts (including `ignored_count`), warnings and
  `supersedes_sbom_id`. Unique per (evidence, subject, adapter version); a
  reading is superseded at most once.
- `components`: tenant-wide identities. An exact PURL is the identity;
  without a PURL the identity is group/name/version and the ecosystem is
  `unknown`. PURLs are compared exactly, not canonicalised.
- `component_occurrences`: one entry per `bom-ref` in one SBOM, with
  `isRoot` (the `metadata.component`), `direct` (true/false only when the
  document has a root whose dependencies are declared, otherwise unknown),
  scope and up to 10 declared licence ids or expressions.
- `component_dependencies`: declared edges between occurrences of the same
  SBOM.

## Reads

- `GET /api/v1/sboms`: newest 100 current readings.
- `GET /api/v1/sboms/catalogue?limit=&cursor=&artifactDigest=`: additive current-reading
  catalogue, default 25 and maximum 100 per page. It returns
  `sbom-catalogue-page-v1`, the authenticated `organisationId`, `items` using
  the existing summary shape and nullable `nextCursor`. Continuation is bound
  to organisation, resource, page size and the optional exact artifact digest.
  When supplied, the digest must be canonical SHA-256 and the response repeats
  it, including on empty pages. Only readings registered for that exact artifact
  are returned. A cursor grants no access. Unknown or
  duplicate parameters and malformed/mismatched cursors are refused.
- `GET /api/v1/sboms/{id}/versions`: all readings of the same document and
  subject (newest 20), oldest first.
- `GET /api/v1/sboms/{id}`: summary, serial number and ecosystem counts.
- `GET /api/v1/sboms/{id}/components?offset=&limit=` (≤ 500): root first, then
  by name, with depends-on and used-by counts from the whole declared graph for
  each occurrence on the returned page. The browser uses 100-component pages
  with a shareable URL and verifies the reading ID, offset, row count and
  continuation against the retained document before showing rows.
- `GET /api/v1/components?purl=`: which retained SBOMs list that exact PURL
  (newest 200).

Provenance detail links to the exact digest in the browser catalogue. This joins
registered subject identities without changing provenance or signature decisions.
The browser uses the catalogue in pages of 25, ordered by creation time then
reading ID descending. Previous/next controls retain only the positions, and
refresh starts again at the newest page. A session or actor change discards
positions and results. This is a live catalogue, not a frozen snapshot:
registration or reprocessing can add a current reading or supersede one between
pages. Refresh to see the latest set; historical readings remain directly
readable. Neither catalogue paging nor metadata validation verifies raw document
bytes or establishes scan, signature or runtime trust. The legacy list and
agent tool contracts remain unchanged.

The runtime proof, digest-scoped catalogue and Security Passport link to a
reading by SBOM ID, expected artifact digest and evidence ID. Release
readiness and recorded decisions supply the SBOM ID and artifact digest.
The browser checks every supplied selector before showing the reading or
requesting its component pages and versions. Component pagination and history
links keep the selectors. A plain SBOM ID remains a valid reading link.

## Access

| Actor | Read | Register |
|---|---|---|
| any user role | yes | security_analyst, administrator (also reprocess) |
| service with `sboms:read` | yes | no |
| service with `sboms:ingest` | no | yes, and reprocess (with `evidence:write` to upload) |

All reads and writes are organisation-scoped; another tenant's SBOM, evidence,
repository or component answers `404` or is absent from lists. The browser has
no registration route: CI registers SBOMs through the API.

## Rollback

`REPOCHECK_SBOM_INGEST=false` stops registration and reprocessing (`503
SBOM_INGEST_PAUSED`); reads and the retained source documents stay available.
Removing an adapter version from `REPOCHECK_SBOM_ADAPTERS` disables just that
version without touching its readings. Migration `20261024_0016` adds four
tables; `20261024_0017` widens the format checks and adds `ignored_count` and
`supersedes_sbom_id`, and its downgrade refuses while SPDX or reprocessed
readings exist.
