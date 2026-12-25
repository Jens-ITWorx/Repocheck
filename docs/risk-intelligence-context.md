# Risk intelligence context versions

This D03 source tranche binds trusted recalculation to exact retained intelligence
snapshots. It extends the existing Risk v1 engine without changing its weights,
thresholds, scanner observations or Finding lifecycle. SLA policy configuration
and action queues are subsequent D03 work; this contract does not invent deadlines.

## Versioned inputs and provenance

Existing `risk-context-v1` and `risk-input-v1` records remain reproducible with
their original digests. A new `risk-context-v2` retains the same typed factors,
with an additional canonical `intelligenceContextId`. Its `sourceDigest` binds
the canonical payload of an immutable, tenant/Finding-scoped context version.
The input contains this nested versioned context; numeric Risk v1 evaluation
continues to use the existing formula.

The retained context stores the CVE, exact selected factors and bounded provider
snapshot identities/digests, source/fetch/last-success timestamps and freshness
at selection. Relational source bindings reference the same tenant/provider
snapshots with restrictive foreign keys. Unrelated previously trusted runtime
and asset-criticality factors remain unchanged, with their base source digest
retained. A provider does not establish runtime exposure or project criticality.

Current and historical risk reads verify the context version, tenant, Finding,
CVE, digest, source bindings and factor values against the evaluation inputs.
Missing or corrupted bindings fail closed; they do not silently become a legacy
context. Provider state at read time never rewrites captured provenance.
`contextSources` in the risk explanation describes that exact retained version;
legacy evaluations expose no invented snapshot references.

## Trusted recalculation

`risk.intelligence_context.apply_finding_intelligence_context` is an explicit
server-owned operation. There is no new browser mutation endpoint, automatic
startup recalculation or implicit provider scheduling in this tranche. It locks
the organisation using the existing `FOR NO KEY UPDATE` mutex, locks the Finding
and samples the trusted clock after acquiring those locks. It derives the CVE
from that Finding and reads verified local snapshots, without provider HTTP.

Only fresh applicable provider facts update factors. A missing, stale or failed
feed never clears an earlier known-exploitation or EPSS value. Prior bound facts
remain attributable and can be labelled `stale_retained`; a stale feed without a
prior trusted factor remains unknown. With no applicable fresh facts, the
operation leaves the current context and evaluation untouched. Non-CVE Findings
remain outside these provider semantics. Real intelligence is not mixed into a
synthetic demo context.

Identical captured inputs reuse the context version and evaluation. Application
wall-clock time alone does not cause a new digest, and neither does a later
successful check that confirms the same snapshots. Changed selected facts or
provenance create a new immutable version and evaluation, then atomically move
the existing current cursor. Earlier versions, scores and model inputs remain
retained. Failure rolls back version/source rows, context projection, evaluation
and cursor together.

The existing trusted context setter can explicitly replace a valid V2 context
with a valid V1 context as a new decision. It must first verify the previous V2
binding; corruption never authorizes fallback or repair. Such a deliberate
server-owned replacement does not delete earlier provenance or evaluations.

Freshness labels in the risk panel mean **when selected for this evaluation**.
The separate current-feed panel describes today's available provider data.
Reading or reloading either panel does not recalculate risk.

## Release gates

Migration 0011 follows the source-only intelligence schema 0010; downgrade must
refuse to discard context/source history. Required evidence includes populated
upgrade, deterministic scores, V1 compatibility, idempotence, stale/failed feed
retention, historical reproduction, tenant/CVE boundaries, integrity failures
and rollback. Actual PostgreSQL migration/concurrency, managed exact-head
FULL/CI, browser/session/accessibility and explicit live activation remain
required before release. Local source checks do not establish those gates.
