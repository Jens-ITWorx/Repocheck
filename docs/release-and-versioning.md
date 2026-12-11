# Release and Versioning Policy

## Product version

Repocheck uses Semantic Versioning after v1.0.

Before v1.0, minor versions may include breaking changes but must document migrations.

## Versioned surfaces

Independent versions exist for:

- product release;
- REST API major version;
- ingest envelope schema;
- scanner adapter;
- finding fingerprint algorithm;
- risk model;
- policy definitions;
- Nexus scene schema;
- collector protocol/capabilities;
- demo dataset;
- evidence/attestation schema where relevant.

Do not overload product version for every contract.

## Git strategy

Default branch:

```text
main
```

Changes enter through reviewed/validated PRs.

Release tags:

```text
v0.1.0
v1.0.0
```

## Release classes

### Patch

Bug/security fixes without intentional breaking public-contract change.

### Minor

Backward-compatible product features.

### Major

Intentional public contract incompatibility after v1.

## Pre-v1 milestones

Roadmap milestones may map to:

- v0.1.0 ingestion;
- v0.2.0 risk/diff;
- etc.

Release only when the milestone's vertical slice is actually usable; do not version empty scaffolding as complete capability.

## API compatibility

Within API `/api/v1`:

- additive response fields allowed;
- new optional request fields allowed;
- existing enum expansion requires tolerant clients or explicit compatibility review;
- removing/renaming fields is breaking.

## Database migrations

Every product release documents:

- migration required;
- estimated data transformation class;
- whether downgrade is supported;
- backup recommendation.

Schema migration version is not public API version.

For a candidate upgrade, compare the exact source commit of the supported
installed baseline with the proposed commit:

```sh
python scripts/check_upgrade_path.py PREVIOUS_FULL_COMMIT CANDIDATE_FULL_COMMIT
```

The command reads local Git objects, checks that the candidate retains every
baseline migration byte-for-byte, and describes the linear path to its
Alembic head. Keep its JSON with the rehearsal evidence. A changed historical
migration, disconnected graph, or revision that is not descended from the
baseline requires review before rehearsal.

Use the read-only check against the restored backup before running the
candidate there. Supply `REPOCHECK_DATABASE_URL` through protected
configuration. The reader needs access to the active schema's
`alembic_version` table.

```sh
python scripts/check_upgrade_path.py PREVIOUS_FULL_COMMIT CANDIDATE_FULL_COMMIT --check-database-upgrade
```

Exit 0 requires an exact baseline schema match. This includes a candidate
with no schema changes. Exit 1 identifies an already upgraded, intermediate
or unfamiliar schema, or an unverified source path. Exit 2 means the database
revision could not be verified. Keep the JSON with the rehearsal evidence.
Record the fresh-install result separately from the upgrade of populated
baseline data. Retain representative data checks and the rollback or restore
outcome alongside the source-path report.

## Adapter compatibility

Each stored observation records adapter version.

A new adapter version may parse the same evidence differently, but historical observations are not silently rewritten.

Reprocessing creates new normalization/correlation activity with audit trail.

## Fingerprint version

Finding identity changes require new fingerprint version.

Migration must:

- compute new identities;
- map predecessor/successor findings;
- preserve history;
- detect splits/merges;
- never silently lose accepted-risk/remediation associations.

## Risk model versions

Risk model activation creates new evaluations.

Historical evaluations remain.

UI can compare old/new scoring if needed.

## Policy versions

Policy version used for a release decision is immutable.

Editing policy creates a new version.

## Collector compatibility

Server advertises supported collector protocol/capabilities.

Collector states:

- supported
- upgrade_recommended
- incompatible

Server refuses unsafe unsupported job types rather than guessing.

## Nexus schema compatibility

Frontend and API negotiate/ship compatible scene schema with same product deployment.

Public API consumers should not depend directly on internal scene schema unless documented.

## Release evidence

Each production release should eventually generate:

- source revision;
- test result references;
- SBOM;
- scan evidence;
- policy evaluation;
- image/artifact digest;
- provenance/signature/attestation where enabled.

### Standalone release signing

Use the project-owned `vulnweave-release` Ed25519 key in Vault Transit for
standalone release provenance. Keep the key non-exportable and restrict signing
to the release identity and its dedicated Transit key. Register the versioned
public key as a builder-scoped Repocheck trust root. The release identity uses
the exact OCI manifest digests as the provenance subjects.

The Security Passport records Repocheck's verification decision for the signed
provenance. A signed export, when distributed, carries a separate signature
over the exact canonical Passport export bytes. Keep the signature and the
public key fingerprint with the export. Rotation requires enrolling the new
public key and preserving the earlier evidence for verification.

## Distribution

The repository's Apache License 2.0 applies to Repocheck's own source.
Redis 8 and MinIO run as separately licensed services. When distributing the
project's MinIO and Redis images, include their applicable license notices and
the corresponding source and build instructions for the exact distributed
versions, including downstream changes. Use Redis 8's AGPLv3 option for its
open-source distribution. Keep the third-party notices and corresponding source
with the immutable image references and SBOMs.

## Changelog

Release notes grouped:

- Added
- Changed
- Fixed
- Security
- Migration
- Deprecated
- Removed

## Deprecation

After v1, public API deprecations should provide at least one minor release migration window where practical.

Security-critical removals may be faster with explicit notice.

## Rollback

Check an image-only rollback with the same two exact source commits and a
read-only `REPOCHECK_DATABASE_URL` supplied through protected configuration:

```sh
python scripts/check_upgrade_path.py PREVIOUS_FULL_COMMIT CANDIDATE_FULL_COMMIT --check-image-rollback
```

Run from the authorised operator environment with the PostgreSQL driver
installed. The role needs SELECT on the Alembic version table in the active
schema. The probe accepts an explicit PostgreSQL host and database and an
optional `connect_timeout` of one to five seconds.

- Exit `0` confirms that the observed schema matches the target commit's
  migration head. Image identity, preserved data and rollback authorization
  remain separate checks.
- Exit `1` blocks the image-only rollback on schema mismatch or an invalid
  source path. When the database is ahead, rehearse the documented downgrade
  or restore the verified pre-upgrade recovery point.
- Exit `2` means no trustworthy database observation was obtained.

## Branch artifacts

Development images use immutable commit digest/tag.

Production references should resolve to immutable digest.

## Demo version

Public demo shows:

- Repocheck version;
- demo dataset version.

This keeps screenshots/scenarios reproducible.
