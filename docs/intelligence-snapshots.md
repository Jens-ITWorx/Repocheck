# Threat intelligence snapshots

Repocheck retains bounded public CISA KEV and FIRST EPSS projections separately
from scanner observations and risk evaluations. Provider failures, omitted CVEs
and empty responses never erase an earlier fact or turn missing data into zero.
This source tranche prepares D02; it does not establish a deployed feed scheduler
or complete production acceptance.

## Provider boundary

The two server-owned HTTPS endpoints are fixed. Provider URLs, credentials,
proxy settings and request filters cannot come from scanner reports, models or
the browser. The owned HTTP client verifies TLS, ignores environment proxies,
refuses redirects and compression, and limits each request to 30 seconds.
Responses are streamed with 8 MiB/10,000-record KEV and 1 MiB/100-record EPSS
limits. JSON duplicate keys, excessive nesting, nonfinite numbers, duplicate
CVEs, inconsistent counts and unsupported envelopes are rejected with a fixed
safe error. Only typed facts and provenance enter the snapshot; external
descriptions, notes and URLs are not retained or rendered.

KEV uses the [official CISA feed schema](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json).
Catalog release time is the source time; a CVE's date-added value is not a feed
refresh time. A retained listed CVE means known exploited. An absent entry stays
unknown and never establishes safety.

EPSS uses the [FIRST lookup API](https://api.first.org/epss/), with one batch of
at most 100 canonical CVEs and a comma-separated query of at most 2,000
characters. An administrator enters a fixed selection or leaves it empty. An
empty selection follows the active CVE findings of that organisation: the worker
sends at most one lookup an hour, and only when an active CVE was not looked up
in the last day. The CVEs that waited longest go first, so an estate above 2,400
active CVEs refreshes in turns instead of leaving the same CVEs out. A lookup
also includes a CVE that FIRST scored before, when there is one, because an
answer without any score counts as a provider failure. FIRST receives these CVE
identifiers and the deployment's network address, nothing else. Scores and
percentiles are canonical exact decimal strings in `[0,1]`; omitted requested CVEs stay unknown. A truncated result is rejected.
The API version is retained as such, without claiming it identifies the EPSS
model version. FIRST's [data guidance](https://www.first.org/epss/data) reserves
the API for small lookups and points bulk synchronization to daily downloads.
This implementation does not crawl or synchronize the complete EPSS population.

## Storage and refresh

Migration `20261014_0010` follows the accepted browser-identity schema `0009`.
`threat_intel_snapshots` binds organisation, provider, canonical payload digest,
source time and first fetch time. Snapshots are append-only in application
semantics. Raw-response digests record the fetched bytes; canonical snapshot
digests protect the typed projection and its provenance. Historical reads verify
both the projection and its retained relational binding.

`threat_intel_records` retains per-CVE bindings ordered by source timestamp.
Newer same-day catalogs can affirm an existing KEV fact without replacing its
earlier snapshot. Conflicting same-day facts are rejected. An older arrival does
not displace a newer CVE record. Partial EPSS batches cannot replace records for
other CVEs. No timestamp-based inference changes Finding lifecycle.

`threat_intel_provider_states` is a mutable scheduling projection, with a daily
success cache (hourly while EPSS follows active findings), fixed failure code
and exponential retry delay from 60 seconds to one day. Its 120-second refresh lease is claimed under the organisation lock;
the trusted clock is sampled after acquiring that lock. Provider HTTP runs after
the claim transaction commits. Completion checks the token and expiry after
reacquiring the lock, so late workers cannot publish or penalize a newer owner.
Snapshot retention and scheduling updates commit atomically.

The trusted `intelligence.refresh.refresh_provider` operation fetches one
configured tenant/provider. It has no HTTP mutation endpoint and does not run
at API or worker startup. Activation and daily scheduling require deployment
configuration and managed acceptance. An unknown tenant or invalid provider/CVE
configuration fails before external lookup. There are no integration credentials
for these public endpoints, and no application credential is forwarded to them.

Downgrade refuses to discard retained snapshots, CVE history or provider state.
There is no automatic deletion or history rewrite. Retention and references from
future risk contexts must be implemented before snapshot pruning is enabled.

## Read API and Finding screen

```text
GET /api/v1/findings/{finding_id}/intelligence
GET /api/v1/findings/{finding_id}/intelligence?snapshotId={snapshot_id}
```

Existing human reader roles or a service with `findings:read` may read. Permission
checks precede identifier/query validation. Missing, foreign-tenant and wrong-CVE
snapshots return the same 404. The CVE comes from the retained Finding, not a
browser-provided arbitrary query. A non-CVE rule has `cveId: null` and no provider
facts. Reads never contact a provider, create records or recalculate risk.

The response has `schemaVersion: intel-lookup-v1`, Finding/organisation identity,
`cveId`, `asOf`, and two ordered provider entries. Each entry exposes its snapshot
ID/digest, source/first-fetch/last-success timestamps, next attempt, fixed failure
code, typed fact and `fresh`, `stale` or `missing` status. Freshness requires a
successful check within 48 hours of the read and a source that is not too old:
48 hours for EPSS, which FIRST publishes daily, and 14 days for KEV, which CISA
publishes only when it adds a vulnerability (from January 2025 to December 2026
the longest pause was 12 days). Recent fetching alone cannot rejuvenate older
source data. Missing data is not a confirmed
negative. Historical snapshot selection does not mix in the other provider's
current facts. Responses use `Cache-Control: no-store`.

The Finding screen distinguishes current provider data from the retained risk
explanation. Stale values retain their warning and provenance; provider failures
are visible. Unknown and not-applicable states never become green safety labels.
Session-scoped queries discard results when the identity changes. The web proxy
permits only the fixed Finding intelligence read route.

Feed storage and reads do not change risk evaluations. The
[versioned risk context source tranche](risk-intelligence-context.md) adds exact
immutable snapshot references and explicit trusted recalculation. Merely reading
a fresh feed does not retroactively change the context used in an earlier risk
decision; live activation remains a separate release gate.

## Acceptance remaining

Pure domain, mocked transport, SQLite storage/migration/lease, authorization and
web parser checks verify source behavior. PostgreSQL row-lock/concurrency and
migration execution, canonical exact-head FULL/CI, browser session/accessibility
flows, activated scheduling and real provider-failure/recovery evidence remain
release gates. No live deployment or complete D02 acceptance follows from local
checks alone.
