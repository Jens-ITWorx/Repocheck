# Security and Trust Model

## Objective

Repocheck manages sensitive software security metadata and must be designed as a high-trust control plane.

A security platform that leaks secrets, accepts forged scan evidence or gives overpowered agents write access would undermine its purpose.

## Primary security properties

Repocheck must provide:

- confidentiality of internal security information
- integrity of scan/evidence records
- strong actor attribution
- least-privilege authorization
- reproducible policy/risk decisions
- safe handling of discovered secrets
- auditable automation
- separation of production and demo data

## Trust boundaries

Primary boundaries:

1. Browser/client to Repocheck API
2. CI runner/scanner to ingestion API
3. Repocheck to Gitea/source provider
4. Repocheck to object storage
5. Repocheck to AI/agent harness
6. Worker execution boundary
7. Demo/public presentation boundary
8. External threat-intelligence feeds

Each integration must have its own scoped credential and authorization model.

## Identity

Support:

- human user identity
- service identity
- agent identity
- CI/runner identity

Every mutation should record the actor type and identity.

## Authorization

Initial RBAC roles may include:

- Viewer
- Developer
- Security Analyst
- Project Owner
- Administrator
- Service/Agent role

Important actions may require additional capabilities:

- create exception
- approve exception
- change policy
- trigger remediation
- accept release
- manage integrations
- expose demo data

Avoid a single broad "agent" permission.

## API tokens

Tokens should be:

- scoped
- revocable
- hashed at rest
- optionally expiring
- last-used tracked
- tied to one service identity

Example scopes:

- scans:ingest
- findings:read
- lessons:read
- remediation:prepare
- remediation:verify
- policies:evaluate

## Secret finding handling

Never persist discovered secret plaintext as normal application data.

Preferred representation:

- secret class/type
- source location
- masked preview only if demonstrably safe
- HMAC/fingerprint for correlation
- scanner metadata
- remediation status

Logs, traces and exception messages must apply the same redaction rules.

## Evidence integrity

Raw security evidence should be content-addressed.

For each stored object record:

- SHA-256 digest
- size
- content type
- source identity
- received timestamp
- immutable object key/version

Later modifications produce a new evidence object.

## Ingestion authenticity

CI ingestion should support:

- authenticated service identity
- scoped token
- timestamp
- idempotency key
- report digest
- optional request signing

Artifact/revision identity supplied by the client should be correlated with known repository/build metadata where possible.

## Agent safety model

AI agents are consumers and bounded actors, not trusted administrators.

Principles:

- read-only by default
- explicit action scopes
- repository/project bounds
- deterministic policy checks around agent actions
- no direct finding resolution based solely on agent assertion
- independent scan/test evidence required
- full audit of supplied lessons/context and resulting action

## Remediation verification

Never mark a finding resolved because:

- an agent says it fixed it
- a PR was opened
- code changed
- dependency version text appears updated

Require evidence appropriate to the finding type.

For scanner-detected vulnerabilities this generally means a fresh attributable scan of the changed subject.

## Risk scoring trust

Risk scores must record:

- model/formula version
- exact input snapshot
- contribution per factor
- output score/band

External intelligence values should be timestamped.

AI-generated prose is explanatory only and not the authoritative score.

## Demo mode isolation

Demo mode must not be produced by simply hiding fields from production rows.

Preferred options:

- separate organisation/tenant with hard boundary
- dedicated database/schema where practical
- synthetic seed generator
- explicit demo deployment configuration

A sanitizer is useful for exports but is not the primary isolation mechanism.

## Audit

Audit events should be append-only in application semantics.

Capture:

- actor
- action
- target
- before/after or relevant state reference
- timestamp
- correlation/request ID
- evidence references

High-value audited actions:

- policy changes
- exception creation/approval
- integration changes
- remediation trigger
- release decision
- lesson promotion/deprecation
- permission changes

## Encryption and transport

- TLS for network communication
- database encryption/storage-layer encryption where available
- encrypted object storage volumes
- secrets stored in dedicated secret mechanism/environment, not repository
- secure cookie/session settings

## Threat scenarios to test

1. Forged CI report claims a vulnerable artifact is clean.
2. Duplicate report causes inconsistent finding state.
3. Malicious report attempts parser/resource exhaustion.
4. Scanner output contains secret values that leak into logs.
5. Compromised agent attempts out-of-scope repository access.
6. User attempts to approve their own restricted exception when separation is required.
7. Demo mode accidentally resolves production identifiers.
8. Old exception remains effective after expiry.
9. Risk engine changes and silently rewrites historical decisions.
10. Evidence object changes after a release decision.
11. SSRF/path traversal through report metadata.
12. Prompt-injection-like content from source files reaches an AI remediation agent.

These scenarios should become automated security tests where feasible.

## Security headers and web controls

The web application should implement standard controls including:

- strict CSP appropriate to the UI
- frame protections
- HSTS in production
- secure cookies
- CSRF protection for cookie-authenticated mutations
- input/schema validation
- rate limiting
- bounded uploads
- safe file/content handling

## Retention

Not all evidence needs identical retention.

Define classes for:

- raw scan reports
- audit events
- SBOMs
- release evidence
- agent transcripts/context
- temporary job artifacts

Security and privacy considerations should inform retention duration.

Normalized Collector history is a separate immutable projection, not permission
to erase detailed inventory. Its metadata/event/audit hashes bind issuance to the
verified source; full-record hashes preserve change identity while omitting names,
ports, networks and tags. Reads still require the same human tenant/Collector
scope. A normalized read does not verify today's raw bytes or a host's current
state. Corruption refuses the projection rather than falling back to raw data.
Explicit legacy backfill rechecks a current administrator under the tenant lock;
preview remains read-only. See the [Collector contract](collector-protocol.md#separate-normalized-inventory-history).

Detailed SQL payload retirement has its own [offline admission contract](collector-retention.md),
default-incomplete policy and explicit complete-history opt-in. It drains source
readers and preserves current snapshots, typed references, Nexus pins and active
estate work before committing the sentinel with its audit. Only verified
retirement is 410; corruption remains an integrity error. Full-record predecessor
receipt hashes preserve drift without claiming current raw-byte availability.
This does not erase PostgreSQL history, backups or other evidence classes.

Referenced raw reports retain their evidence FK identity through a separate
[blob retirement ledger](referenced-report-retention.md). Prepared intent blocks
new raw promises; start permanently fences tenant/content uploads before S3 I/O.
All new raw pins use organisation-first admission, including Passport issuance;
active processing jobs protect input carried outside SQL transactions. Metadata
and historical formulas remain readable, with raw status explicitly `not_checked`,
`retiring` or `retired`, never inferred as available. Conditional storage deletion
runs outside SQL locks and uncertain outcomes remain resumable. Old orphan
withdrawal guarantees and historical manifest bytes are not weakened.

Passport evidence snapshots may verify exact retained object bytes internally
without granting a raw-object download capability. Their public projection
contains evidence identities/hashes, historical trust and hashed build/material
identifiers; it omits object keys, source bodies and credential-bearing URIs.
Saved verification is explicitly at issuance, not current availability. A
provenance signature authenticates its issuer's claims and does not independently
prove execution. Source/revision and artifact-test gaps cannot be filled by
unrelated Lab scores or current records substituted into historical evidence.

Artifact test evidence is a separate authenticated registration claim. The server
checks exact tenant, artifact, revision, statement-subject provenance and retained
bytes, derives case counts and pins immutable metadata. This is not independent
execution qualification. Passport supplements bind that record to the parent's
historically retained provenance, keep both independent-verification gaps and
grant no new release-policy or remediation authority.

The optional local pytest JUnit converter is an unqualified producer of that
same claim format. Its exact report hash, strict counters, bounded streaming XML
parser and hashed case identities prevent accidental report substitution,
ambiguous results and raw log disclosure. DTDs/entity declarations and unknown structures
are refused. Caller-supplied artifact, source, suite and execution bindings are
not independently authenticated by conversion. The existing API still checks
tenant/provenance bindings and derives authenticated registration authority.

The explicit runtime artifact content query checks each supplied manifest's raw
hash and every selected index descriptor's digest, size and media type before
linking an observed config to exact artifact SBOM metadata. It fetches no URLs
and retains no proof or domain state. Existing human/tenant/CSRF and raw inventory
integrity checks remain authoritative. Content equality is not signature trust,
independent execution, SBOM accuracy or current runtime presence; historical
snapshots and policy/capture contracts remain unchanged.

## Backup and recovery

Back up:

- PostgreSQL
- object storage evidence
- signing/verification configuration as appropriate

Recovery procedures must preserve evidence hashes and audit continuity.

## Security development lifecycle

Repocheck should scan itself.

Minimum self-checks:

- dependency vulnerability scan
- container scan
- secret scan
- IaC/config scan
- lint/tests
- security-sensitive unit/integration tests
- SBOM generation
- release evidence

The platform should eventually dogfood its own ingestion and release passport.
