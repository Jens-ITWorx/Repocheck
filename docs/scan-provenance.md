# Verified scan provenance

Slice 5A introduces the prerequisites for canonical finding lifecycle decisions.
This document describes the scan provenance contract and its trust boundary.
The [canonical finding lifecycle](canonical-findings.md) describes Slice 5B
correlation, presence, resolution and regression.

Existing schema-version-1 uploads retain their request, execution and scope
identities. They remain observations without authoritative absence coverage.
Version-2 ingestion binds a report to an issued run and an immutable receipt.
The original upload digest and size are verified independently of retained,
potentially secret-projected evidence bytes.

## Trust boundary

A registered integration verifies inventory and a registered runner attests its
execution. Repocheck authenticates those identities, checks their explicit tenant,
repository, profile and run grants, and verifies report-byte bindings. This is an
authenticated trusted-runner attestation. It does not mean Repocheck independently
fetched Git history or executed the scanner.

Provisioning scopes are separate from ordinary `scans:ingest`. A report uploader
cannot grant itself inventory-verification or receipt-production authority.
More generally, a service identity never grants trust to itself: an inventory
verifier grant, or a scan profile trust whose issuer, uploader or receipt
producer is the granting service, is refused with `PROVENANCE_SELF_GRANT` (403)
before any record changes. Administrators may grant any identity. Automation
therefore uses a provisioner identity that grants a separate runner identity.
The server-side runtime scan and external assessment flows create their trust
from an administrator-created runtime scan grant or assessment qualification;
the audit event names that record as `authorized_by_grant`. No public route can
supply it.
Issued runs explicitly bind their issuer, permitted uploader and receipt producer.
These may be distinct service identities. The execution fingerprint identifies
the registered receipt producer; upload authentication identifies the permitted
uploader separately. An uploader cannot substitute its identity for the producer.
Credentials are not stored in provenance snapshots. Receipt and profile identity
belong to the Scan, rather than deduplicated Evidence or its first uploader.

## Ordering and coverage

Verified branch-head updates use a compare-and-swap generation. Issued runs retain
that source generation and an assessment sequence. A later upload of an older
revision cannot masquerade as a newer branch head. Finding presence will remain
branch-specific; a clean feature branch cannot resolve an issue present on main.

Profiles pin the scanner artifact and versions, supported analyzers, target scope,
filters, exclusions and configuration. Successful receipts explicitly attest
analyzer outcomes. Missing finding collections do not imply complete coverage.
Trivy can omit clean secret collections, so a recognized nonempty report shell is
a global structural check, while the trusted receipt supplies per-type coverage.
Empty, missing or unknown report shells, restrictive configurations, filters,
partial execution and disabled required analyzers cannot prove clean absence.

Slice 5A records candidate coverage and keeps existing adapter authority empty.
The lifecycle consumer in Slice 5B must require successful processing, equivalent
coverage scope and current source ordering before resolving anything.

## Replay and integrity

Accepted exact replay uses stored immutable provenance after normal authentication
and scope checks. Profile retirement or run expiry does not rewrite accepted
history. Invalid credentials still cannot authenticate. Changed request metadata
or original bytes conflict with the accepted request identity.

Workers verify retained object bytes and the stored run, receipt, profile, report
shape and coverage bindings. Completion rechecks those facts under the existing
live lease fence and commits observations, scan state, job state and audit effects
atomically. Secret reflection checks cover new durable provenance metadata too.
The worker also recomputes the execution fingerprint from the issued run and
checks the provenance digest captured at load against the digest at completion.
A changed proof cannot commit observations under an earlier verified context.

## Provisioning sequence

Source targets require a project, repository, registered inventory verifier,
verified revision and branch-head event. The verifier advances the branch head
with its expected generation; registering the same head does not advance it.
The profile provisioner registers the immutable scan profile and an explicit
trust binding for its issuer, uploader and receipt producer. The issuer requests
a run against a recorded branch-head event, and the producer submits its receipt
before the permitted uploader calls `/api/v2/scans/ingest` with the run and receipt
IDs and original report bytes.

Immutable image, artifact and SBOM targets instead require trust for the exact
target type and digest. Their issued runs carry no inferred repository or branch
lineage. Assessment sequences for these targets are scoped to the exact tenant,
profile digest and immutable target for new digest-counter-bound runs. Existing
per-profile-ID runs retain their original proofs and sequences; their absence of
a digest-counter binding makes them historical evidence for canonical lifecycle
purposes. Equivalent profile keys cannot safely order those older sequences.

The public profile, run, receipt, proof and provenance digests use 64 lowercase
hexadecimal characters. Immutable artifact identities, scanner artifact digests
and stored original-report digests use the `sha256:` prefix. The receipt's
`reportSha256` field contains the unprefixed hash of the original upload, even
when the retained evidence has undergone secret projection.

Profile provisioning uses `scan-profiles:write`; inventory uses `inventory:write`;
run issuance uses `scan-runs:write`; receipt production uses
`scan-receipts:write`; report upload uses `scans:ingest`. Service bearer tokens
support this sequence without development user-header authentication.

## Validation requirements

The PostgreSQL migration tests exercise populated legacy upgrades, tenant and
lineage constraints, receipt byte bindings and guarded downgrade. Concurrency
tests exercise branch-head CAS, assessment allocation, receipt replay and
issuance while retirement or revocation holds the conflicting row lock.
Worker integration tests process all four finding types from secret-projected
MinIO evidence and check rollback when the verified provenance context changes.

These service tests require `REPOCHECK_TEST_SERVICES=1` with disposable PostgreSQL,
MinIO and Redis. Local collection or skipped execution does not establish their
behavior. Merge requires the full managed pull-request validation on the exact
commit, with all service tests executed and no skips, plus every CI job green.

### Runtime image producer binding

S05 adds `runtime_image` for a Docker config SHA, independent of registry manifest
subjects. Runtime runs are issued only by the collector lease bridge, never by
public generic issue/ingest authority. The retained `runtime-scan-provenance-v1`
snapshot additionally binds run/attempt/job, tenant, collector/host, inventory
snapshot and credential generation, approved profile, config and producer. Worker
verification rechecks these historical relations before normal ingest results are
published. Existing non-runtime proof snapshots and fingerprint bytes are unchanged.
Receipts and report evidence are accepted atomically with the attempt-to-scan link;
exact replay returns the retained acceptance, while changed metadata or bytes fail.
Profile and generation revocation affect new work immediately without rewriting
historical producer attribution.

### External assessment source lineage

`assessment_source` is a separate immutable namespace: its digest binds GitHub
provider repository ID, provider-asserted immutable SHA and exact extracted tree.
No synthetic owned branch/head is created. `assessment-scan-provenance-v1` adds a
conditional `assessmentBinding` to the normal profile/run/receipt/report proof,
binding assessment job/attempt, imported signed qualification digest, qualified
producer, source manifests and their pinned evidence, profile and execution digest.
Generic issuance/receipt/ingest cannot manufacture this authority. Accepted proof
verification is historical and does not substitute current mutable credentials for
retained attribution. Older subject proof dictionaries and canonical bytes remain
unchanged.
