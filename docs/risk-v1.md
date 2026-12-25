# Risk v1 implementation

Repocheck keeps scanner severity, contextual risk and workflow/policy state
separate. The `additive-bounded-v1` engine evaluates an immutable model
definition against a stored input snapshot. Every result preserves the model
version and digest, input digest, score, band and all six factor contributions.
Recalculating a Finding retains earlier evaluations.

The default `risk-v1` model follows [the risk and policy model](risk-and-policy-model.md):

| Factor | Contribution |
| --- | --- |
| Scanner severity | UNKNOWN/LOW 5, MEDIUM 12, HIGH 22, CRITICAL 30 |
| Confirmed known exploitation | 25 |
| EPSS | Below .01: 0; .01–.05: 3; above .05–.20: 6; above .20–.50: 10; above .50: 15 |
| Runtime exposure | Not running 0, development/test 3, production internal 7, production external 15 |
| Asset criticality | Low 0, normal 3, high 7, critical 10 |
| Reported fix available | 5 |

The total is capped at 100. Bands are low (0–24), moderate (25–49), high
(50–69), severe (70–84) and immediate (85–100). Multiple runtime contexts
contribute the highest applicable weight. EPSS is represented as exact decimal
text, so floating-point rounding does not move values across thresholds.

The reachable score depends on the available context. Severity and a fix alone
give at most 35 (moderate). The intelligence feeds raise that to at most 75
(severe). The remaining 25 points come from runtime exposure and asset
criticality. Real Findings have no input route for those two factors yet, so the
immediate band is currently reachable only in the synthetic demo.

Initial scan completion uses current canonical Finding severity and reported
fixed versions. Fix availability is a scanner-reported placeholder; it does not
claim that a patch has been independently verified. KEV, EPSS, runtime exposure
and asset criticality remain explicitly unknown until a trusted server-owned
context is supplied. Report fields, image tags and pipeline names do not establish
those facts. An unknown contextual factor contributes zero and remains visibly
unknown. A confirmed negative value is distinct from missing data. Synthetic
context is labelled synthetic and is permitted only in a demo organization.

The [intelligence snapshot source tranche](intelligence-snapshots.md) adds a
separate current-feed read surface. Feed storage and reads do not recalculate
scores. The [versioned context source tranche](risk-intelligence-context.md)
adds explicit trusted recalculation with exact retained snapshot references.
Existing V1 context/input digests remain unchanged; new V2 contexts preserve
the original formula and extend its reproducible input provenance.

## Persistence and recalculation

Global `RiskModelVersion` definitions are immutable. Registering different weights
under an existing version fails. A new model version may tune factor weights and
EPSS thresholds; this engine retains the documented score cap and band ranges.
Model activation is scoped to an organization and has append-only activation
history. Activating a version recalculates that organization's Findings within
the same transaction.

`RiskEvaluation` records are immutable. `FindingRiskCursor` selects the exact
current evaluation for the same organization and Finding; timestamps are display
metadata, not ordering authority. `FindingRiskContext` and the organization's
model selection are current projections. Earlier evaluations retain copies of
the context and model inputs used at the time.

Worker completion correlates Observations, then evaluates affected canonical
Findings before committing the existing lease-fenced transaction. Clean-scan
resolution also produces current risk inputs. A late historical scan uses the
current Finding aggregate and cannot replace its severity with old incoming
metadata. Failure during risk evaluation rolls back the completion, Observations,
Findings, events, scores and completion audit together.

Changing explicit branch tracking refreshes operational-state inputs without
creating artificial scan lifecycle events. It does not erase the underlying
numeric priority. At API startup, explicit idempotent server recalculation gives
preexisting migrated Findings a current evaluation; migration itself does not
invent past evaluations. Accepted risk and VEX remain separate policy/workflow
decisions and do not silently overwrite scores.

## Explanation API

```text
GET /api/v1/findings/{finding_id}/risk
GET /api/v1/findings/{finding_id}/risk?evaluationId={evaluation_id}
```

The first request reads the current cursor. The second reads an exact retained
evaluation for that Finding and organization. Both reproduce the stored model,
inputs, contributions, score and band before returning them. A current read also
checks that the cursor matches current Finding/context/model inputs. Reads do not
create evaluations or repair corrupted records.

Human readers use the existing Viewer, Developer, Security Analyst, Project Owner
or Administrator roles. A service token needs explicit `findings:read`.
`scans:ingest`, `scans:read` and `evidence:read` do not by themselves grant access
to aggregate Finding risk. Authentication and permission checks precede resource
lookup. Missing, malformed and foreign tenant/Finding identifiers return a uniform
404; a known Finding without an evaluation returns `RISK_NOT_EVALUATED` (409).
Integrity failures return a fixed safe error rather than stale data or stack traces.

The response includes `evaluationId`, `organisationId`, `findingId`, `modelVersion`,
`modelDefinitionDigest`, `inputDigest`, `evaluationDigest`, `score`, `band`,
`inputSnapshot`, `contributions`, `evaluatedAt` and `isCurrent`. External digests
use `sha256:` prefixes at the top level and timestamps are UTC. The canonical
`inputSnapshot` retains its exact stored bare digests for hash reproduction.
Inputs contain safe canonical IDs,
metadata digests and typed factor facts, excluding titles, descriptions, raw
reports and secret values or HMAC identities.

Migration 0008 adds exact tenant/Finding/model-digest bindings and seeds the
canonical default model. Downgrade checks all risk records before changing the
schema and refuses to discard history or changed/nondefault model definitions.
Existing Finding, Observation and scan-provenance records retain their identities.
