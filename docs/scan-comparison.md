# Retained scan comparison

The initial v0.2 comparison slice compares two completed scans within the
authenticated organisation. It is a read-only projection of retained
FindingScanAssessment, FindingObservation, Observation and FindingEvent records.
It does not reconstruct current risk, mutate lifecycle state, infer ordering from
timestamps, or present current Finding metadata as a historical snapshot.

## Request and access

`GET /api/v1/scan-comparisons?baselineScanId=<UUID>&targetScanId=<UUID>` uses the
existing browse roles for human readers. Services require `findings:read` and
either `scans:read` or `evidence:read`. Authentication and authorization precede
query and resource validation. `limit` defaults to 50 and is bounded to 1–250.
The optional `cursor` binds the organisation, ordered scan pair and limit.
Unknown or duplicate scalar parameters are rejected by the HTTP adapter.
The web workspace checks the response against the selected pair and page
size before opening evidence links or presenting a policy action. It checks
that each snapshot belongs to its corresponding scan and that any proven
row has comparable coverage for its finding type and a retained event.
Expanding a retained target event in a comparison row reads its lifecycle
metadata for the exact Finding, event and target scan. The event remains
available when newer history pages omit it, and its details do not change the
comparison's classification or coverage.
Opening a Finding from a comparison keeps the selected pair and page in a
return link. The Finding screen offers the same on-demand target event read
when an event was recorded and displays current Finding work separately.

From a completed scan, the workspace can keep that scan as the comparison target
while the reader filters and pages through scan history to choose a different
completed baseline. Project and repository from a history row seed the search
filters when available. These filters guide selection only. The comparison API
still resolves the exact ordered pair and determines scope and coverage.
**Swap baseline and target** reverses the pair in the current URL, keeps its
page size and opens the first page for the new order. Browser Back returns to
the previous ordered pair and cursor. Reversed results use the API's own
coverage and lifecycle classification.

Identical scans and scans that have not completed return the fixed browse 400.
Missing and foreign scans return the same fixed browse 404. Invalid cursors
return 400. Missing assessments, corrupt provenance, inconsistent coverage,
observations or event relationships return the fixed browse integrity 500.
These errors never echo submitted values or retained sensitive data.

## Historical authority

Comparison order requires the same retained scope and a forward server-issued
assessment order. Source scope includes repository, branch and profile digest;
source order uses branch generation and assessment sequence. Immutable scope
includes exact subject and profile digest, and order requires the retained
digest-counter binding. Legacy observational scans and pre-cutover immutable
ordering domains cannot establish authoritative absence.

The retained provenance is independently verified against its immutable run,
profile and receipt. Assessment coverage is checked against that proof and the
eligibility recorded when correlation ran. Later branch-head movement or later
Finding updates cannot invalidate an otherwise valid historical comparison.
Historical-head assessments retain their historical eligibility limitation.

Scope mismatch, unproven order and reversed order return `observed_only` with,
respectively, `scope_mismatch`, `order_unproven` and
`target_not_after_baseline`. This permits inspection of actual observations
without inventing lifecycle conclusions across incomparable scopes.

Each of the four finding types has baseline and target coverage with `status`,
bounded reason codes and an `authoritative` boolean. Status is one of
`unproven`, `disabled`, `partial`, `failed`, `complete_candidate`. Per-type
`comparable` requires forward same-scope order and complete authoritative
coverage on both sides. Missing or empty report shells and partial scans cannot
prove absence. Top-level `authoritative` means all four types are comparable;
otherwise top-level `observed_only` can coexist with proven rows for individual
types. It never means a passing policy or release decision.

## Rows and classifications

Rows are the union of canonical Findings actually observed by either selected
scan, sorted by canonical Finding UUID ascending. A clean pair returns no rows;
coverage still explains whether absence is authoritative. Findings resolved
before both scans, with no observation in either selected scan, are outside this
bounded observed-set comparison.

Each row returns `findingId`, `type`, `classification`, `reasons`, optional
`baseline` and `target` snapshots, and a nullable target `eventId`. Snapshots
contain only scan/evidence IDs, the first 100 sorted observation IDs,
the exact `observationCount`, an `observationIdsTruncated` flag, lower-case scanner
severity, rule ID, component identity and installed version. Canonical identity
is verified; current Finding state, metadata and risk never supply row values.
Secret HMACs, key IDs, normalized payloads and raw event payloads are excluded.
Scanner display fields remain untrusted text for clients.

For comparable types:

- Positive observations on both sides are `unchanged` or `changed` by their
  immutable canonical metadata digests, with retained nonhistorical events.
- Baseline-only observations are `resolved` only with the actual target
  resolution event and authoritative coverage.
- Target-only observations are `new` or `regressed` only when the actual target
  event establishes that transition and baseline absence has full authority.
- Other cases remain `observed_only`, using `coverage_not_authoritative` or
  `transition_not_proven`. Pair-level limitations also appear on each row.

These labels compare the selected historical observations. An intervening scan
may affect lifecycle event semantics, so a target-only observation whose target
event is merely `unchanged` remains `observed_only` even with a clean baseline.
A resolved row does not assert that the Finding is currently resolved.

When several observations map to one Finding, all retained observations are
validated and the representative is chosen deterministically by highest scanner
severity, then canonical metadata digest, then observation UUID. This agrees
with correlation's canonical metadata choice.

## Bounds and verification

This first tranche loads at most 10,000 observations and 10,000 links per scan.
Events are restricted to the union of Findings observed in either selected scan
(at most 20,000 IDs), so unrelated historical resolutions do not consume a
report-sized event cap. The observation ID list is bounded to 100 per Finding,
with an explicit truncation flag and exact count; this never truncates the
observations used for verification or classification. It fails
closed with the fixed integrity error when those limits are exceeded; it never
silently drops rows or claims a truncated result is clean. Queries use explicit
tenant predicates, fixed bounds and no row locks. A cursor checksum detects
accidental alteration; every page independently checks tenant and evidence.
Its constant timestamp-shaped component is only a cursor-format sentinel, not
ordering evidence.

Local regression tests exercise real provisioning, ingestion and correlation
fixtures with SQLite and in-memory evidence. They cover historical stability,
new/change/resolution/regression, negative tenant and pair cases, cursors,
coverage limitations and corrupt retained data. Such checks prove only their
local environment. Required real PostgreSQL/MinIO/Redis, HTTP/UI, managed FULL
and P09 acceptance gates remain independent delivery requirements. Local source
preparation does not claim D01 acceptance, publication or production release.

Managed browser acceptance must still exercise the real authenticated workflow:

- Select baseline and target scans, then verify the comparison against retained evidence.
- Open its deep link; reload and use browser Back without losing the selected pair.
- Follow Finding and evidence links and confirm their authenticated resources.
- Swap scan order and inspect partial coverage; neither path may suggest a clean result.
- Follow pagination, then change the pair and verify cursor reset.
- Check mobile layout and keyboard navigation, including coverage reasons and evidence links.
- Log out, then log in under another organisation and verify tenant isolation.

Browser acceptance and actual PostgreSQL/MinIO/Redis checks remain unrun locally;
they belong to the required managed gates. Local frontend tests and builds do
not substitute for those acceptance results.
