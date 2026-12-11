# Scanner Normalization and Finding Identity

## Purpose

Scanner output is evidence, not the durable domain model.

This document defines how Repocheck converts scanner-specific observations into stable findings and how findings survive rescans, path changes and runtime fan-out.

### Slice 4 boundary

The v0.1 scan-ingest endpoint validates uploaded report bytes, creates scan
metadata and a durable processing job, and returns the accepted scan state.
Reports with positive secrets are safely projected before evidence storage.
Slice 4 adds a server-registered Trivy JSON SchemaVersion 2 adapter that reads
the verified retained bytes and atomically stores normalized
observations, adapter metadata, scan completion, job completion, and audit
state. It does not correlate observations into Findings, calculate Repocheck
risk, evaluate policy, or resolve findings.

The public raw-report admission fence supports a bounded Trivy JSON envelope
with an integer `SchemaVersion`; `Results` may be absent or an array. The
scan admission and adapter accept exactly `SchemaVersion: 2`. The adapter
reports an unsupported-version error for other integer versions supplied
directly to the SDK. Generic evidence admission rejects positive
`Secrets` collections. Scan ingestion handles positive SchemaVersion 2 secret
reports through the bounded [secret projection contract](secret-projection.md)
before object storage. Unchanged reports retain their exact bytes; transformed
reports preserve their original upload digest/size separately from the retained
evidence digest/size. Unsupported or unsafe input fails closed. These checks
handle reported candidate values and do not claim general secret detection.

An empty or missing `Results` collection may finish successfully with no
observations, but the adapter records `coverage_unproven` (and
`results_missing` when applicable) and declares no authoritative finding types.
That state cannot be treated as evidence that previous findings were fixed.

## Pipeline

```text
Raw report
  -> Adapter validation
  -> ScannerObservation
  -> NormalizedObservation
  -> Fingerprint
  -> Correlation
  -> Canonical Finding
  -> Risk / policy evaluation
```

Adapters never directly resolve or close findings.

## Normalized observation

The persisted normalized observation contains:

- finding type, scanner rule ID, optional component and installed-version identity;
- server-bound subject identity and normalized location;
- scanner severity, title, safe description, fixed versions, and validated references;
- fingerprint version and SHA-256 value;
- evidence ID and locator into the retained raw report;
- adapter ID and version.

Trivy vulnerability observations retain the first 20 distinct, validated URLs in
lexicographic order, including after duplicate observations are merged. The input
still has a separate bound of 512 advisory references and 513 total entries
including the primary URL. The complete reference list remains in the retained
report. Reference projection does not remove observations or alter coverage.

The Scan stores versioned normalization metadata: adapter/scanner identity,
supported, observed, and authoritative finding types, plus safe diagnostics.
The SDK and worker currently require authoritative types to be empty; the
database stores that capability snapshot as metadata without a separate JSON
constraint.

## Finding types

Initial canonical types:

- vulnerability
- secret
- misconfiguration
- license

Future types may be added without changing the identity rules of existing types.

## Observation fingerprint v1 (Slice 4A)

Slice 4A fingerprint input is the canonical UTF-8 JSON object below. Nullable
values are explicit JSON `null`, keys are sorted, separators are `,` and `:`,
Unicode is emitted directly, and non-finite numbers are disallowed. The stored
fingerprint is lowercase SHA-256 of those bytes.

```json
{
  "version": "vulnerability-v1",
  "findingType": "vulnerability",
  "ruleId": "CVE-...",
  "componentIdentity": "purl:pkg:...",
  "installedVersion": "...",
  "subject": {"type": "repository", "identity": "git:sha1:..."},
  "location": {"path": "...", "resource": null}
}
```

Vulnerability, misconfiguration, and license observations use this canonical
field layout with their own version labels. Secret observations use the
organization-scoped `secret-v1` identity described below. `startLine` and `endLine`
remain location hints in the observation payload but are excluded from the
fingerprint.

For a vulnerability, the identity includes the immutable subject and
normalized location (including package path when available) and excludes:

- scanner-specific severity
- mutable image tag
- line ranges
- display title
- current fix version

This is the identity of one immutable-subject observation snapshot. It is not
the later canonical Finding identity used to correlate observations across
revisions, scans, or scanners.

## Canonical Finding identity and correlation

Canonical Finding matching is a separate worker layer, described in
[Canonical finding lifecycle](canonical-findings.md). It uses logical
subject lineage so related observations on different commits or scanners can
be correlated without changing their immutable evidence context. Canonical
vulnerability inputs are finding type, canonical vulnerability ID, canonical
PURL or ecosystem/package identity, affected version, and logical subject
lineage. Do not include scanner severity, mutable image tags, display title,
or current fix version. Package identity normalization must remain
ecosystem-specific and versioned.

For an immutable image, canonical lineage anchors to its digest. For a verified
repository dependency scan, lineage includes the server repository ID and
identity includes manifest or lockfile location. License observations use the
versioned scanner-license observation policy identity. Evaluated license policy
decisions remain a later policy capability.

## Runtime fan-out

One vulnerable image digest running in ten containers creates:

- one artifact/image-level finding;
- ten affected runtime relationships.

Do **not** create ten independent CVE findings for the same image digest.

Runtime-specific exposure contributes to risk through affected Deployment/Workload relations.

## Component identity

For Trivy v1, vulnerability identity prefers:

1. valid canonical PURL (an explicit PURL version must match the installed version);
2. encoded ecosystem and exact package name.

Trivy identity fields preserve their decoded source spelling; the PURL type,
qualifiers, and percent encoding are canonicalized. Mutable report tags never
replace the server-provided immutable subject identity.

Trivy license records do not supply the installed package version consumed by
this adapter, so license observations store a null version and do not imply a
versioned component identity. Package-scoped license records require both an
ecosystem and package name; file-scoped records require an explicit file path.

## Secret observation fingerprint v1

The `secret-v1` recipe uses:

- organization identity and rule/category;
- immutable subject type and identity;
- exact lexical source path/resource;
- organization-scoped HMAC-SHA256 of the exact scanner-supplied Match bytes;
- explicit immutable key revision ID.

The dedicated key remains outside the database and adapter context. Safe keyed
digests and key IDs persist in a server-owned Scan manifest. The worker verifies
that manifest against the original and retained report identities. Secret
observations use fixed display text and a `manifest:/records/<index>` evidence
locator, with a separate original JSON source locator and original digest.

Line numbers are hints, not sole identity, because surrounding edits move lines.

## Misconfiguration fingerprint v1

Slice 4A misconfiguration observation fingerprints include:

- rule ID;
- immutable subject identity;
- target path and resource where supplied.

Start/end lines are retained as location hints, but do not change the
fingerprint.

## License finding fingerprint v1

Slice 4A license identity uses the license name as the rule ID, together with
the immutable subject and either the package component identity or file path:

- package-scoped records use ecosystem and exact package name;
- file-scoped records use the explicit file path and no component identity.

The parser does not evaluate a license policy or treat the scanner license
text as trusted policy input.

## Observation correlation

A new observation matches an existing open finding when:

- finding type matches;
- fingerprint version matches;
- fingerprint value matches;
- tenant/organisation scope matches.

If the fingerprint algorithm changes, a migration/reconciliation job explicitly links old/new identities.

## Scan scope identity

Resolution depends on comparing equivalent scope.

Examples:

### Equivalent

- image digest A scanned twice with same scanner capability profile;
- repository commit scanned twice with the same manifest scope.

### Not equivalent

- repository scan vs built image scan;
- scan with secrets disabled vs previous full scan;
- partial directory scan vs full repository scan.

Each Scan stores a `scopeFingerprint`.

## Finding transitions based on scans

### New

Observation fingerprint has no matching active/historical finding in the relevant lineage.

### Unchanged

Same finding observed again with materially identical context.

### Changed

Same finding remains but metadata changed, such as:

- scanner severity
- fixed version
- exploit intelligence

This creates new observation/risk history without a new finding.

### Resolved

Previously active finding is absent from a successful equivalent authoritative scan.

### Regressed

A previously resolved finding is observed again in the same logical lineage.

The existing finding is reopened where identity is stable; a regression event is recorded.

## Branch/commit semantics

A finding may simultaneously exist on multiple branches.

The canonical issue may be grouped at repository/component level, but revision-specific presence must remain explicit.

Do not mark the entire repository finding resolved because one feature branch fixed it.

Default operational state should normally follow configured tracked branches/environments, such as main and production.

## Image tag semantics

Tags are mutable and never stable security identity.

Always resolve:

```text
image:tag -> immutable digest
```

History records tag-to-digest mappings separately.

## Deduplication across scanners

Two scanners may report the same CVE/package pair.

They should correlate into one canonical Finding with multiple observations when normalized identity is equivalent.

Conflicting scanner severities remain separate observation metadata. Repocheck risk is evaluated independently.

## False merges

When correlation is ambiguous, prefer separate findings over silently merging unrelated issues.

Support later manual/system merge linkage without destroying source evidence.

## Split findings

If a prior fingerprint was too broad, a reconciliation migration may split one canonical finding into multiple successor findings.

The original history remains linked.

## Adapter confidence

Adapters may emit identity confidence:

- strong
- moderate
- weak

Weak identities should not drive aggressive automatic resolution.

## Trivy JSON mapping v1

Only SchemaVersion 2 is accepted. The adapter supports vulnerability records
for `os-pkgs` and `lang-pkgs`, failing `config` misconfigurations, and package
or file license records. PASS and EXCEPTION misconfiguration records are not
emitted as observations.

### Vulnerabilities

Map:

- `VulnerabilityID` -> canonical vulnerability ID
- package fields -> normalized component
- installed version -> vulnerable version
- fixed version -> remediation metadata
- `PkgPath`, or a safe non-OS package `Target` fallback -> location
- severity -> scanner severity

The subject itself comes from trusted scan context, not `ArtifactName`,
`RepoTags`, or report target labels.

### Secrets

Positive Trivy `Secrets` collections enter the scan-only projection pipeline.
Their Match, Code, dynamic text, and unknown context are removed before evidence
persistence. Candidate reflections in required retained fields or the validated
envelope cause safe rejection. The adapter creates secret observations only from
typed, server-owned manifest records. Generic evidence uploads and raw positive
Secrets supplied directly to the adapter remain fail-closed.

### Misconfigurations

Only `FAIL` records map to observations. `AVDID` (or `ID`) supplies the rule
ID; target, resource, and line range provide location. PASS and EXCEPTION
records do not create observations.

### Licenses

Map package or file license metadata into a license observation. Full license
text is not retained, and the observation does not itself make a policy decision.

## Golden fixtures

Current normalization is protected by static versioned goldens covering:

- representative repository and image vulnerability records;
- config FAIL/PASS/EXCEPTION and package/file license records;
- absent, empty, null, unsupported, malformed, and duplicate collections;
- duplicate/reordered records and unusual package paths/PURLs;
- exact lexical identity values and mutable image display tags;
- synthetic positive secrets that require safe projection, and unsafe secret
  inputs that must be rejected without being echoed.

These fixtures are sanitized synthetic Trivy-shaped input, not output from an
executed scanner. Any intentional identity behavior change requires
fingerprint-version review.

Future canonical-correlation acceptance cases include the same image digest
running in ten containers, findings resolved and later regressed, a partial
scan that must not resolve a full-scope finding, cross-scanner observations of
one issue, and secret line movement. These are roadmap cases, not Slice 4A
tests or behavior.

### Runtime config subjects

Runtime scans use the separate `runtime_image` subject type with an immutable
Docker config digest. This value is not a registry manifest digest. Ordinary
Trivy normalization and v1 fingerprint rules remain unchanged, so identical
config findings coalesce across independently attributed host scans. Runtime
workload joins require a matching current complete host inventory and accepted
runtime provenance; tags and repo digests confer no authority. The first approved
profile enables only OS/library vulnerabilities. Disabled analyzers remain
unproven and no overall-clean runtime result is emitted. Raw Trivy image metadata
can contain build environment/history values; it is retained only as classified
evidence and is excluded from public runtime DTOs.

### Public assessment subjects

Filesystem assessments normalize into the distinct `assessment_source` immutable
lineage, not an owned repository or registry artifact. The v1 Finding fingerprint
formula is unchanged; repeated scans of the same provider repository/SHA/tree can
coalesce without fabricating branch history. Quick profiles enable OS/library
vulnerability, filesystem secret and common misconfiguration analyzers; licenses
remain disabled/unproven. Existing mandatory secret HMAC projection and original
versus retained evidence identities remain authoritative. Empty `Results: []`
reports complete with zero findings and unproven coverage; `Results: null` is rejected.
No completion or absence claim implies an overall-clean assessment.
