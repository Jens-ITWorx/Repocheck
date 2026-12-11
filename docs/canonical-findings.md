# Canonical finding lifecycle

The worker correlates immutable scanner Observations into tenant-bound Findings
in the same transaction as scan completion. Adapter output remains evidence;
adapters do not decide absence or resolve Findings. A failed lease fence or
correlation error rolls back observations, lifecycle state, events and completion
audit together.

## Identity and presence

Each finding type has a versioned canonical fingerprint. Verified source scans
anchor identity to the server repository ID, independently of revision, branch
and scan profile. Image, artifact and SBOM identity uses the exact immutable
target digest. Legacy uploads retain their exact observed target identity and
cannot acquire verified repository lineage from scanner metadata.

Vulnerability identity includes rule, component, installed version and lexical
location. Misconfiguration identity includes rule and location. License identity
includes component or file, supplied version and the scanner-license observation
policy identity; it does not claim that a policy evaluation occurred. Secret
identity includes tenant-bound HMAC, key revision, rule, category and location.
Secret key rotation creates a separate identity until an explicit reconciliation
exists. Secret plaintext is not stored in canonical snapshots or event payloads.

Presence belongs to a coverage scope, independently of canonical identity. Source
scopes distinguish branch and profile digest; immutable scopes distinguish target
type, target digest and profile digest. Equal profile configurations registered
under different keys share a digest and scope. A clean scan in one scope cannot
automatically resolve presence in another scope.

## Ordering and absence

Source lifecycle decisions require the verified current branch generation and
server-issued assessment sequence. Upload and completion timestamps do not order
scans. Historical branch results retain observation links and events without
rewinding current presence or metadata.

New immutable runs allocate their signed assessment sequence from a counter
shared by the tenant, profile digest and exact target. This replaces the earlier
per-profile-ID ordering domain for lifecycle decisions. Existing runs and their
proofs remain unchanged. Pre-cutover immutable runs without the new digest-counter
binding remain verifiable historical evidence and cannot activate or resolve
current presence: their sequences are not comparable across equivalent profiles.

Only successfully processed, eligible, complete coverage advances a per-type
cursor. A complete clean scan records a cursor even if no finding existed yet;
an older positive scan arriving later cannot reopen that absence. Partial positive
observations can establish presence, while partial absence cannot resolve it.
Newer partial positives are protected from older clean scans. Missing or empty
report shells confer no absence authority; unsupported report classes can fail
processing before correlation.

Lifecycle events record new, unchanged, changed, resolved, regressed and historical
assessments. Exact replay returns the existing assessment and creates no duplicate
observations, links or events. Events retain safe IDs, state transitions and
digests rather than secret values.

### Operator reconciliation after adding OS coverage

The local production operator command
`python -m repocheck_api.findings.profile_reconciliation` can reconcile a
bounded set of repository vulnerability findings with three retained scans:

1. An earlier verified scan that actually observed the Findings with the
   library-only profile on the same tracked branch.
2. A clean scan under that exact profile at the current, verified fix revision.
   This is the ordering anchor inside the original presence scope.
3. A clean authoritative scan of the same branch head and revision using the
   same profile settings except for the addition of the OS vulnerability
   analyzer. It must follow the anchor immediately in the branch's issued order,
   with no newer run issued.

The operator supplies the organisation, the three scan IDs, the exact revision
and the expected SHA-256 of the authoritative report. Preview is the default.
Apply under the local production DB role with `--apply-plan-sha256` set to the
preview digest. The command rechecks both reports for absence, verifies all raw
objects against retained evidence, and writes the lifecycle, finding work and
risk changes together with an audit event. It preserves the original
observations and both profiles. Findings present elsewhere remain active under
the normal aggregation rule. Later verified positives can reopen the finding.

The resolved event keeps its weak ordering anchor and separately exposes the
authoritative scan, assessment, evidence and report digest as `resolutionProof`.
The original scan comparison has unchanged per-profile coverage rules and
never treats the anchor itself as authoritative. This command is limited to the
local operator channel and adds no HTTP mutation or service permission.

## Operational state and validation

Source operational state considers explicitly tracked branches. Tracking changes
recompute this projection and create a configuration audit event, without inventing
a scan lifecycle event. Aggregate metadata comes from current active presence
before resolved or historical presence, with deterministic tie breaking.

Local tests establish identity, lifecycle and migration behavior within their
tested environment. Merge requires full validation on the exact pull-request
head, including actual PostgreSQL, MinIO and Redis service tests without skips
and all required checks passing. Use the independent
[standalone validation](../deploy/standalone/README.md#prepare-images-and-evidence)
for the standalone installation. Retain the source revision, logs and exit
status with the review. Production acceptance additionally requires live
evidence from the intended deployment.
