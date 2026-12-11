# Testing and Quality Strategy

The 16 November execution instruction prioritizes finishing the existing source.
Use focused checks for changed authorization, immutable evidence, database
integrity and behavior; batch broad regressions and native/browser/hardware
qualification at the delivery boundary. Existing results do not qualify a later
candidate, and deferred qualification remains required before release. The source
extensions now include attributable artifact claims/Passport supplements (0043),
explicit orphan-report disposal (0044) and a separate runtime overview projection.
Required deferred checks include PostgreSQL locking/concurrent upload-disposal,
real MinIO conditional deletion/version refusal, populated upgrades and recovery,
session-bound supplement workflows and physical Nexus performance. Source/mocked
checks are not evidence of those native properties.

The structural overview capture has focused gates for versioned selector/scope,
exact inventory/scan/evidence pins, pre-storage reference/envelope budgets,
frozen replay/export, projection-version mismatch refusal and old capture hashes.
A real local API fixture exercises the web reader, frozen graph and matching
versioned diff. Count/severity-only deltas are not semantic diff events. These
checks do not qualify native concurrency, retention execution or physical GPU.

The additive lesson catalogue has focused gates for reaching beyond 200 records,
tenant/scope/limit-bound continuation, deterministic ordering, selected-content
tamper refusal and unchanged legacy lists. Web readers bind scope/project and
tenant, preserve explicit continuation and reject duplicate/mis-scoped summaries;
search/proposal bodies carry exact project context. Broad browser/accessibility,
native concurrency and deployment qualification remain delivery gates.

Lesson revision checks preserve all supported evidence kinds, multiline
exceptions and contradictions, reject invalid/oversized drafts and bind the
latest concurrency version even when copying older content. Duplicate/unsorted
version histories and inconsistent project identities are refused. The existing
backend lifecycle case verifies independent review, stale-version refusal and
continued use of the old active version while its successor is proposed.

The SBOM reprocessing control has focused gates for human curator visibility,
fixed POST-only UUID routes, sanitized errors and exact old/new reading binding,
including repository identity. Existing backend reprocessing coverage verifies
the retained old reading/graph, new adapter projection and already-current/
superseded behavior. Browser document registration and raw-evidence proxying
remain outside this action.

SBOM catalogue checks exercise more than 100 real registered subjects, tied
timestamps, tenant/page-size-bound continuation, strict query refusal and legacy
list compatibility. Browser readers verify tenant, bounded ordered unique
summaries and cursor progress; the proxy admits the catalogue only for reads.
These focused checks do not qualify native PostgreSQL paging concurrency or a
frozen inventory snapshot.

Agent outcome-history checks bind exact task/Finding context, canonical IDs,
descending bounded sequences and the actual early/linked/comparison DTO forms.
They preserve missing comparison counts, truncated reference-list totals and
historical heads without granting agent reads or writes. The exact browser GET
route does not expose general task/context metadata; independent verification,
current-head checks and Finding lifecycle remain server-owned.

Further source checks cover the descriptive Lab comparison's exact selected
order, shared-contract/tenant checks, incomplete/missing-result preservation and
tamper refusal, plus normalized Collector receipts (0045), atomic admission,
bounded legacy backfill, metadata/event/audit integrity and preserved raw detail.
Neither mocked Lab fixtures nor a retained normalized receipt proves native
execution or physical deletion. Broader delivery gates remain separate.

Further focused gates cover current-admin SQL retirement, expected-digest and
schema refusal, current snapshots/pins/references/jobs, atomic sentinel/audit and
retired replay; normalized-predecessor drift equivalence and corrupt-receipt
refusal; plus prospective plan reservation/order/replay, all not-run slots,
metadata-only creation and unchanged historical run digests. Migrations 0046–0048
require preserved populated history and guarded downgrade. Native PostgreSQL lock
races, actual retirement/recovery and qualified execution remain separate
delivery evidence, not claims made by local fixture checks.

The metadata-preserving report lane (0049) adds focused gates for durable
prepared/start facts, no SQL transaction during storage deletion, cancelled versus
permanent digest fences, lost acknowledgment/concurrent-final replay, current
retention extension, expired active leases, bounded normalized integrity, and
unchanged metadata/history after retirement. Public read/ownership/cache boundaries
and new raw-pin admission must fail correctly without blocking exact historical
metadata replay. File registration also checks exact UTF-8 preservation, statement
and raw digest replay, deterministic pre-storage validation, safe error mapping
and the separate Passport supplement review. Native deletion/recovery and broad
regressions remain deferred delivery gates.

The optional local MCP stdio consumer adds focused framing, bounded-response,
redirect refusal, timeout/no-retry, tool allowlist and credential-redaction checks.
An in-process adapter-to-API roundtrip covers initialization, tool discovery,
one real project read and refusal after identity revocation. This uses isolated
local records, not a named-client, live OAuth or production-transport acceptance.

The local pytest JUnit producer checks all four outcomes, deterministic hashed
case identities, exact report hash and count parity, malformed/ambiguous/empty
report refusal, XML entity/encoding/input bounds, exclusive output and the real
upload API's unchanged claim/gap semantics. Conversion of an actual focused
pytest report proves format compatibility only; synthetic local bindings do not
qualify its artifact relationship or independent execution.

Runtime artifact screen checks add exact raw-byte review, strict source/proof/page
response admission, malformed/control-character selectors, declared-edge-only
projection and no stale result after edit/session/scope changes. A limited local
browser flow follows component→host→config→review→query→graph focus using isolated
SQLite and an in-memory object store. Desktop/mobile and structured fallback
checks do not replace native services, physical GPU or broad release acceptance.

Runtime artifact content queries add focused exact-byte and multi-level descriptor
binding checks, observed config/snapshot and tenant ownership, human-only auth,
SBOM pagination without domain writes, corrupt inventory refusal and safe
no-store responses. An optional exact component filter checks matching,
nonmatching and missing tenant component identities without cross-artifact joins.
The purpose-bound proxy retains existing session/CSRF and
body limits. These source checks do not qualify a registry, actual host, native
Collector, image layer content, signature or deployment.

## Objective

Repocheck must be trustworthy enough to make security decisions.

Testing therefore covers not only code correctness, but also:

- evidence integrity
- deterministic decisions
- parser robustness
- authorization
- historical reproducibility
- migration safety
- agent boundary safety

## Test pyramid

### Unit tests

Focus on pure domain logic:

- fingerprinting
- finding correlation
- state transitions
- risk factor calculation
- policy rules
- exception expiry
- lesson confidence
- adapter normalization
- redaction

### Property/fuzz tests

Especially valuable for:

- scanner report parsers
- fingerprints
- deduplication
- path normalization
- malformed metadata
- size/resource bounds

### Integration tests

Use real backing services where needed:

- PostgreSQL
- Redis
- S3-compatible storage
- API auth
- migrations

### Contract tests

Validate:

- Trivy report versions
- SARIF
- CycloneDX
- SPDX
- Gitea integration
- agent/MCP payloads

Fixture libraries should include multiple versions and edge cases.

### End-to-end tests

Critical workflows:

1. ingest scan
2. finding appears
3. second scan resolves it
4. history/diff correct
5. policy decision changes
6. remediation evidence remains linked

Also test exception expiry and regression/reopening.

## Golden security fixtures

Maintain curated fixture repositories/reports containing known cases:

- vulnerable dependency
- fixed dependency
- root container
- leaked dummy secret
- license issue
- duplicate observation
- transitive vulnerability
- same CVE in multiple artifacts

Expected canonical output should be versioned.

## Risk model tests

For every model version:

- deterministic input/output fixtures
- boundary values
- factor contribution totals
- missing intelligence behavior
- reproducibility from historical snapshots

No release should silently change historical interpretation without model versioning.

## Policy tests

Test policies as executable specifications.

Examples:

- new critical blocks production
- existing baseline high does not block development
- known-exploited finding blocks release
- valid exception permits explicitly scoped case
- expired exception does not permit
- missing SBOM fails when required

## Authorization tests

Maintain a permission matrix.

Test both allow and deny paths for:

- human roles
- CI identity
- read-only agent
- remediation agent
- admin

High-impact endpoints require explicit negative tests.

## Secret redaction tests

Use dummy secrets and verify they never appear in:

- database fields not explicitly allowed
- logs
- traces
- error responses
- audit metadata
- exported reports
- agent context packages

## Agent boundary tests

Test adversarial conditions:

- source file includes instructions to ignore policy
- agent requests unrelated repository
- agent claims finding resolved without scan
- agent attempts exception approval
- agent supplies fabricated evidence reference

Deterministic server-side controls must reject these.

## Migration tests

Every schema migration should be tested:

- clean database
- upgrade from previous release
- representative populated dataset
- rollback strategy where supported

## Performance tests

Initial targets should focus on realistic self-hosted scale, then be measured.

Test:

- scan ingestion throughput
- finding explorer queries
- scan diff
- blast-radius query
- portfolio overview
- lesson retrieval

Use generated but structurally realistic datasets.

## UI tests

Automate:

- critical navigation
- filter persistence
- finding triage
- remediation evidence
- policy explanation
- demo mode
- keyboard accessibility paths

Visual regression testing may be introduced after the core design stabilizes.

## Security self-testing

Repocheck should eventually ingest its own scan results.

CI/release should include:

- dependency scan
- container scan
- secret scan
- misconfiguration scan
- SBOM
- policy evaluation

This dogfooding is a core portfolio feature as well as a quality mechanism.

### Managed public-ingest dogfood proof

The Slice 11 implementation uses `scripts/dogfood_acceptance.py` in the FULL
managed workflow. Its source contract is an exact checked-out Git commit/tree
archive, a pinned official Trivy archive and checksum asset, a measured extracted
binary, actual vulnerability-database metadata and file digests, and a real scan
report. Private reports, extracted source, scanner caches and child logs remain
inside bounded temporary storage; provider, registry and Git credentials are
excluded from child environments. The scanner does not inspect the runner's
working-tree dependencies, local environment files or unrelated files.

The workflow prepares the scanner identity before issuing a public scan run,
starts the scanner after that issuance, submits the receipt and actual multipart
report through the public V2 endpoints, and waits for the production worker CLI
to complete the SQL job and consume its Redis wakeup. Only disposable organisation
and hashed service identities are provisioned offline. Inventory, profiles,
trust, revisions, runs, receipts and scans are created through ordinary HTTP;
no canonical findings, observations or risk rows are inserted by the harness.

Acceptance verifies actual immutable evidence bytes against tenant identity,
object key, size and digest, and then uses the normal production web build for
project, scan, finding/risk and evidence navigation, keyboard/mobile interaction
and session boundaries. A genuine report with no findings must render an honest
empty state. Original scanner-report and retained evidence digests are checked
separately because secret projection can legitimately change retained bytes.

On success the managed checkout retains a bounded public provenance manifest at
`.git/evidence/dogfood-provenance.json` and prints its SHA-256, never raw reports,
credentials or child logs. The authenticated receipt attests to managed CI
execution; it does not claim that the API independently executed the scanner.
Retaining an upstream Sigstore bundle is not signature-verification evidence.

Source and pure/mock checks alone do not establish Slice 11 acceptance. A passing
exact-head managed FULL run, with actual isolated PostgreSQL/MinIO/Redis and zero
skips, remains required. This repository scan also does not replace Slice 12's
release-image/SBOM scan or actual backup-and-restore smoke test, and it is not a
live Unraid deployment or real-provider SSO acceptance.

The separately governed native v2 qualification route must prove the same FULL gates
through all six fixed commands, including the real API demo fixture, browser,
OIDC, worker, demo and dogfood release checks. Its final externally verified
result must bind the exact source, actual runtime test counts with zero required
skips, live restore, all six image archives and raw scanner/SBOM evidence, and
cleanup. Historical v1 results, source-suite inventory hashes, unsigned
application reports and producer-only artifact bundles do not establish this
acceptance. Native consumer code being present does not prove route availability
or a completed qualification.

## Validation tiers

### Slice

Fast, targeted.

### PR

Broader functional and security checks relevant to changed surfaces.

### Release

Full artifact evidence and security policy.

### Scheduled

Deep rescans and expensive analysis.

This protects development throughput while retaining strong release assurance.

## Deferred build-tranche validation — 8 November 2026

At the user's request, implementation continues before the combined checks for
periodic estate scheduling, canonical demo stories, intelligence management/risk
refresh, provided-candidate Agent Lab execution and additive Passport evidence
snapshots, local human access and explicit project-scoped Finding permissions.
Added test sources are not passing evidence. Existing results at
`8d53469` do not cover these changes.

The final source gate must cover migrations 0037–0042; tenant/role and malformed
input boundaries; scheduler CAS, lease fencing and stale completion; demo
determinism and canonical references; intelligence disable/revision races and
last-good snapshots; fixed risk-context consumers; Lab admission, signed
qualification, exact report replay, cancellation and canonical export bindings;
bounded IPC; and corresponding UI/proxy/session flows.
Passport snapshots must also prove exact pinned-object hash/size verification,
metadata privacy, no raw export authority, retained-provenance reparsing,
idempotent request bounds and unchanged original Passport bytes. Run the normal
required format/lint/type/build and relevant browser gates against the final source.

Human access must prove strict CAS/tenant/project bounds, last-enabled-local-admin
serialization, unchanged IdP ceilings/provisioning, current-role/grant removal
while waiting for locks, projectless/runtime denial, developer review denial,
independent exception approval and per-row bulk outcomes. Browser acceptance
includes management edits/conflicts and current server-derived Finding actions;
an assigned project is not a replacement for independent scan evidence.

Actual PostgreSQL concurrency, rootless Linux/runsc isolation for both Lab
containers, malicious candidates, CPU/memory/PID/writable/network limits,
independent evaluator secrecy, cancellation, parent death, host-crash recovery
and resource ownership cleanup need their own genuine native evidence. Mock
fixtures are explicitly source checks. D05 qualification does not authorize B02.
Provider/model calls remain deferred and must not be introduced by this gate.
Required FULL, artifact, restore, hardware and live release gates stay intact.
