# Risk and Policy Model

## Objective

Repocheck separates:

1. scanner severity;
2. contextual risk;
3. policy decision.

These are related but not interchangeable.

A scanner may call something CRITICAL while a release policy still allows it under a scoped exception, or a MEDIUM issue may become operationally urgent because it is known exploited and internet exposed.

## Risk score v1

Risk score is deterministic, versioned and reproducible.

Range:

```text
0–100
```

Bands:

- 0–24: low
- 25–49: moderate
- 50–69: high
- 70–84: severe
- 85–100: immediate

The score is a prioritization aid. Policy may still block based on a binary rule independent of numeric score.

## Factors

### Base severity — max 30

Suggested mapping:

- unknown: 5
- low: 5
- medium: 12
- high: 22
- critical: 30

### Known exploited — max 25

- confirmed in configured KEV/known-exploited source: +25
- otherwise: +0

### Exploit probability — max 15

EPSS or equivalent is transformed into a bounded contribution.

Initial v1 mapping should use explicit thresholds rather than opaque AI:

- <0.01: +0
- 0.01–0.05: +3
- >0.05–0.20: +6
- >0.20–0.50: +10
- >0.50: +15

Thresholds are tunable only through a new RiskModelVersion.

### Runtime exposure — max 15

Examples:

- not observed running: +0
- development/test runtime: +3
- production internal: +7
- production with published/external exposure: +15

If multiple affected deployments exist, use the highest context plus occurrence metadata rather than blindly summing to infinity.

### Asset criticality — max 10

- low: +0
- normal: +3
- high: +7
- critical: +10

### Fix availability — max 5

- known practical fix available: +5
- no known fix: +0

This increases prioritization because remediation is actionable. It is not meant to claim the vulnerability itself is more exploitable.

## Modifiers

### Not affected / strong VEX

Authoritative accepted not-affected decision may remove the finding from operational risk queues without deleting evidence.

### Accepted risk

Does not rewrite the score. It changes workflow/policy treatment for the approved scope/time.

### Reachability

When high-confidence reachability exists, a future model may add a modifier. Do not infer reachability from package presence alone.

## Missing data

Missing intelligence contributes zero to that factor and is explicitly displayed as unknown.

Do not interpret absence of EPSS/KEV data as proof of safety.

## Risk explanation

`GET /api/v1/findings/{id}/risk/history` lists verified retained evaluation
summaries in the same finding and organisation scope as the risk detail.
Results are newest first, with `limit` from 1 to 25 and bounded `offset` from
0 to 100000. Each summary contains the evaluation ID, time, model version,
score and band. A retained evaluation is not an assertion about current risk.
The Finding workspace opens a selected evaluation through the exact risk read
with `evaluationId`. A known Finding without evaluations has an empty history.

Every evaluation stores:

```json
{
  "modelVersion": "risk-v1",
  "score": 87,
  "band": "immediate",
  "factors": [
    {"key":"severity","value":30,"source":"scanner"},
    {"key":"known_exploited","value":25,"source":"kev"},
    {"key":"exploit_probability","value":10,"source":"epss"},
    {"key":"runtime_exposure","value":15,"source":"runtime"},
    {"key":"asset_criticality","value":7,"source":"project"},
    {"key":"fix_available","value":0,"source":"advisory"}
  ]
}
```

## Policy engine

Policies produce:

- pass
- warn
- block

A policy evaluation records exact version and evidence snapshot.

Implemented for the pull request kind in [Policy evaluation](policy-evaluation.md) (G01).

## Baseline PR policy v1

Intent: prevent new security debt without freezing legacy projects.

Suggested rules:

- block new secrets;
- block new critical vulnerabilities when scanner confidence is strong;
- block new known-exploited vulnerabilities;
- warn new high vulnerabilities;
- do not block solely on pre-existing baseline highs;
- block expired required exceptions;
- require successful relevant scan.

## Production release policy v1

Implemented as policy kind `release` in [Release readiness](release-readiness.md) (G03); provenance and signature rules stay unassessed until E01/E02.

Suggested rules:

- no unresolved new secrets;
- no known-exploited vulnerability unless valid explicit exception;
- no immediate-risk finding unless valid explicit exception;
- no expired exception affecting release;
- required SBOM present;
- required scan evidence fresh;
- artifact digest immutable;
- provenance/attestation required when feature enabled;
- artifact signature required when feature enabled.

## Scheduled estate policy

For third-party/runtime estate, policy should not pretend Repocheck owns the upstream code.

Examples:

- immediate risk on running production workload -> alert/action queue;
- stale scan older than threshold -> warn;
- known fixed newer image available -> upgrade candidate;
- excluded workload -> retain visibility with explicit exclusion reason.

## Exceptions

Exception includes:

- exact scope;
- reason;
- owner;
- requested by;
- approved by where required;
- created at;
- review date;
- hard expiry;
- evidence/compensating controls;
- applicable policy/finding IDs.

Rules:

- expiry is mandatory for security exceptions;
- expired means ineffective immediately;
- exception never deletes finding/risk;
- broad wildcard exceptions require stronger authorization;
- renewal creates a new review event/version.

## Policy precedence

Evaluation order:

1. determine policy version;
2. evaluate raw rules;
3. apply only valid in-scope exceptions;
4. produce final decision;
5. record both pre-exception and post-exception result.

This keeps waivers visible.

## Policy language

Initial implementation may use internal typed policy definitions.

OPA/Rego is optional later when complexity justifies it.

Do not make an external policy engine authoritative before Repocheck can explain/version decisions consistently.

## Risk recalculation triggers

Recalculate when:

- new observation;
- finding resolved/regressed;
- threat intelligence changes;
- runtime exposure changes;
- asset criticality changes;
- fix availability changes;
- risk model version activated.

Historical RiskEvaluation rows are immutable.

### Opt-in intelligence producer and risk consumer

The fixed CISA KEV and FIRST EPSS refresh pipeline is activated only by the
deployment's `REPOCHECK_INTELLIGENCE_REFRESH` switch and an administrator's
revisioned tenant/provider configuration. EPSS follows the active CVE findings or
uses a fixed bounded CVE selection; KEV uses its fixed catalogue. The worker
reuses the existing provider lease, daily cache, backoff, immutable snapshots and parser budgets. Fetching
happens outside database transactions. Configuration changes clear the old lease
and a configuration-revision guard rechecks authority before accepting success
or failure. No read or configuration HTTP request performs provider I/O.

Feed settings can inspect the retained snapshot behind a provider's last
successful refresh. The read verifies the exact tenant, provider, snapshot ID
and stored digest before showing source and fetch times and source freshness
at the server's assessment time. An EPSS source older than 48 hours, or a KEV
catalogue older than 14 days, remains stale after a successful refresh. The read
returns metadata only and does not change a Finding's intelligence or risk.

A separate bounded worker consumer applies accepted facts through
`apply_finding_intelligence_context`, rather than inventing another scoring
formula. Each pass selects one real tenant and at most 25 vulnerability Findings;
a durable cursor gives later Findings and other tenants a turn. Fresh applicable
facts produce the existing immutable context/evaluation versions. Missing or
stale facts retain prior factors under that function's contract. Runtime context,
asset criticality and historical decisions remain intact. Each Finding has a
savepoint so corrupt evidence cannot commit a partial context or prevent later
Findings in the batch from being considered. Failed records are revisited in a
later cursor cycle.

The cursor is rebuildable progress, not score authority or a retention pin.
Changed or failed batches emit a bounded system audit containing counts; no-op
passes do not flood the audit log. Synthetic demo tenants never fetch live feeds
or enter this consumer. Disabling deployment refresh stops both producers and
this automatic consumer without deleting retained facts or past evaluations.

In the Finding workspace, a captured provider input can be read from its exact
retained snapshot. The browser checks Finding and organisation identity, CVE,
provider, snapshot digest and captured observation values. The read confirms the
stored observation without updating the evaluation or its captured freshness.

## Explicit project SLA rules and action queue

An SLA rule is an operator decision, separate from the numerical risk model.
There is no automatically active default. The `sla-policy-v1` definition names
an immutable version, explicit project criticality and integer deadlines in days
for each risk band (`low`, `moderate`, `high`, `severe`, `immediate`, 1–3650 days).
All bands are required. Criticality records the operator's SLA context; it does
not silently alter the retained asset-criticality contribution or intelligence
context of a RiskEvaluation. Trusted risk-context changes remain separate,
versioned recalculations under the risk contract.

Policy versions and activation records are organisation/project bound, retained
and audited. The current selection is a projection over those activations.
Identical current configuration is idempotent; a version cannot acquire different
content. Deactivation preserves definitions, history, Findings and risk scores.
Reads never activate a policy or recalculate risk.

SLA settings list projects in cursor pages of 25. Inspecting a project loads
its policy on demand. Only a verified policy response opens configuration
controls, including an explicit response that no policy is active. The
browser reports a save as successful only after the response matches the
project and submitted targets.

For an operationally active, project-scoped Finding with an evaluated risk and
an active SLA policy, the deadline is its original `firstSeenAt` plus the days
configured for its current verified risk band. Rescans, reopening and configuration
activation do not reset the starting clock. The deadline is `overdue` at equality,
`due` within the next 24 hours and `on_track` beyond that. All comparisons use a
trusted UTC assessment time. The response pins the policy version/digest and risk
evaluation ID; it is a current SLA projection, not a new historical risk decision.

Missing project, policy or risk is reported as `unscoped`, `not_configured` or
`not_evaluated`; inactive Findings remain inspectable outside the active queue.
Missing or corrupt retained risk/policy proof fails closed, rather than assigning
a convenient deadline. No runtime exposure is inferred. A disabled SLA policy
does not create a security exception or suppress a Finding. Approved per-Finding
exception/pause semantics require the separate T02 producer and are not invented
by this source tranche.

The active action queue orders by original first-seen time and Finding ID, with
tenant/filter/limit-bound keyset pagination. A cursor freezes the assessment time,
expires after 24 hours and cannot authorize another tenant or a future time.
It freezes the comparison clock, not a historical database snapshot: current
Finding or policy inputs may change between pages. Restarting at the first page
begins a new assessment; every returned row carries its actual input references.
Each page examines at most 1000 candidates and returns at most 250 items. A
filtered page can be empty while supplying a progress cursor; clients must allow
continuation. Queue DTOs contain canonical links/IDs and SLA/risk metadata,
without raw scanner content. Database and performance acceptance remain required.

The queue can download the currently loaded page as CSV. Rows keep their
server assessment time, exact Finding and project IDs, SLA decisions and
their risk and policy references. Unknown values remain empty; the associated
status is explicit. The download contains at most the 250 loaded rows and
includes no cursor or raw scanner content. It does not fetch additional pages.
From a Finding, the queue opens with its verified project and active SLA status.
An inactive Finding keeps its project without selecting an active SLA status.
The Findings Explorer link from the queue carries the project filter. These
links start at the first page.
A Finding opened from the action queue carries the queue's project, SLA and
risk filters, page size and cursor. **Back to action queue** reapplies them
through the usual authenticated queue request. A rejected or expired cursor
uses the existing first-page recovery.
The action queue and Finding SLA panel link to the exact retained risk
evaluation named by their response. The evaluation opens in a new tab and
uses the existing Finding and organisation checks. A later current score
does not replace that recorded assessment. The link and links to other retained
evaluations preserve the validated return to the originating queue or Explorer.
Both surfaces can also verify the recorded SLA targets by reading the
immutable policy version for the same project. The browser checks the
version and hashes the returned targets against the assessment's digest
before showing them. Replacing or deactivating the current policy leaves its
earlier version available for that verification.
Known overdue, due and missing-policy counts in project posture link to the
matching project queue. If the aggregate is withheld, the links to the queue
and active Findings remain scoped to the project.

The portfolio summary, project rows and project detail link nonzero active,
risk and SLA metrics to the matching action queue. Those active counts follow
operational state. A missing or zero count remains plain text. The queue's
optional `riskBand` filter combines with its project and SLA filters and uses
the same verified risk band as the posture
aggregate. `not_evaluated` selects active findings without an evaluation.
Risk-filtered cursors bind that filter. Each drill-down starts a new assessment,
so the result can reflect changes since the posture count was read.
Queue links from Overview or project posture preserve their original scope and
7-, 30- or 90-day window. **Back to posture** uses that selection even after
filter changes, pagination or a Finding round-trip. The API receives only the
queue filters and cursor.

SLA read transactions acquire a shared organisation row lock before reading
selection, activation, audit and risk/context proofs. Policy/context writers use
the existing organisation `FOR NO KEY UPDATE` mutex. This prevents a normal
concurrent activation from appearing as corrupted mixed-version data; readers
remain compatible with one another. Transactions perform no network calls.
The active first-seen keyset has a supporting database index. Actual PostgreSQL
race and representative latency evidence must still pass the managed gates.

## Policy reevaluation triggers

- relevant finding/risk change;
- exception create/expire;
- new scan/evidence;
- artifact/release change;
- policy version activation.

## Validation fixtures

Maintain examples for:

- critical not running;
- medium known exploited internet-facing;
- high production internal;
- same finding with/without fix;
- valid exception;
- expired exception;
- legacy baseline high vs newly introduced high.

## Host estate policy v1 (G03)

Estate policy uses kind `estate` and schema `vulnweave-estate-policy-v1`, managed
through the existing immutable policy-version and activation API. The initial
`estate-v1` policy warns on incomplete evidence, known exploitation, critical
vulnerabilities, immediate risk, unknown intelligence and expired exceptions.
Evidence is mandatory (`warn` or `block`), with a versioned scan-age threshold;
unknown intelligence and expired exceptions cannot themselves be waived.

`GET /collectors/{id}/estate-readiness` computes an explicitly unrecorded preview
next to the latest retained evaluation. `POST .../estate-evaluations` records the
exact policy, host/inventory facts, scan attribution, Finding/risk/exception facts,
result and digests. History, detail and replay use the stored input and evaluator,
never today's evidence. New evidence or policy activation changes later evaluations
only. The browser recomputes the retained definition, input, evidence (without
the assessment instant) and result digest before exposing the outcome or replay.
History, recording and verified scheduled jobs link to the decision ID and digest.
Audit targets use the human-only `GET /api/v1/runtime/estate-evaluations/{id}/reference`
to resolve the exact host and evaluation digest within the organisation.
The linked decision verifies the loaded content and offers a return to filtered
audit history for administrators. `GET .../estate-actions` derives a paginated current recommendation queue;
there is no workload-control side effect or implied ownership of upstream code.
The current queue carries its own policy reference, complete inventory snapshot
ID and manifest digest. Current and retained actions pass both values when
opening the inventory and Docker configuration used for the assessment.
They also link to the scan, Finding and exception when present. The current
host and its scan controls remain a separate destination.

The retained decision shows all recorded configurations in 25-row pages,
including those without recommendations. Each row links to the exact inventory
configuration and, when present, the scan used by the decision. It shows the
recorded workload count, vulnerability coverage and Finding count. Without a
retained scan, the coverage and Finding count are unknown.
The Finding count opens the retained inputs for that configuration in 25-row
pages. The view preserves unknown exploitation and whether risk was current at
assessment time. The risk link binds the recorded evaluation ID and digest. The
Finding screen refuses an evaluation whose digest does not match that link.

Only the host's verified complete inventory maps running containers to Docker
config digests in the `runtime_image` namespace. Accepted scans must have that
host's S05 issued-run/lease/provenance binding; registry manifest digests, tags,
release artifacts and another host's scans are never substituted. A newer failed,
cancelled or incomplete attempt does not erase retained findings or establish
absence. Collector/generation revocation, stale or missing inventory and stale or
incomplete scans produce explicit evidence actions. Historical accepted scan
attribution remains historical after a scan grant is revoked; it grants no new
execution authority.
Current previews select scans and latest attempts only from the active inventory
credential generation. Re-enrollment requires new scan evidence even for the same
config digest. Retained decisions continue to replay their original generation.

The preview assesses waiver expiry and scan age at server read time, so an expired
waiver stops applying immediately even without a scheduler. Existing separately
approved exceptions apply only to the same canonical Finding and the version's
waivable rules. Both pre-exception and final outcomes and waived violations are
retained. No new estate override or host-wide wildcard waiver is introduced.

Facts are bounded to the inventory protocol limits, 1000 Findings and 1000 actions;
canonical detail responses are at most 2 MiB. Overflow and provenance/input/result
tamper fail closed. Runtime metadata and identifiers are included; raw Trivy report
metadata, image-build environment/history, stdout/stderr and secrets are excluded.
Reads require existing human workspace roles; recording requires analyst/admin and
policy changes require admin. Collector credentials and general service actors
cannot record estate decisions.

The assessment is `vulnerability_only`, with `overallClean: null`. Missing/stale
risk intelligence is explicit; policy does not recalculate risk or invent production
context, internet exposure, reachability, upgrade availability or workload exclusions.
Those remain unassessed. Host-context management remains separate work.

### Periodic estate evaluation contract

Periodic evaluation is an opt-in server capability for the same vulnerability-only
policy. An administrator manages one revisioned schedule per Collector; schedules
start disabled and use intervals from one hour to seven days. Enabling a schedule
does not grant inventory access, scan execution or workload control. A disabled
schedule cannot create new work. Pending work must be rechecked against its
schedule revision before execution; disabling or changing the schedule cannot
silently run an obsolete request.

The server enqueues a bounded due slot with its exact policy version, definition
digest and activation reference. It does not replay every missed interval after
downtime. A worker uses a fenced, expiring lease and bounded retry budget. A paused
or changed policy cannot be substituted silently for the enqueued policy. Evidence
is assembled at actual execution time; the due time is never presented as the
assessment time. Successful evaluation and job completion commit atomically, with
one retained evaluation per job even if a response or worker acknowledgement is
lost.

A retained scheduled decision can verify its exact job directly by ID,
independently of the recent jobs page. Collector reader roles use the same
tenant and host checks as job history. The screen shows job execution details
after matching the job, policy activation, schedule, worker and evaluation.

Scheduled records attribute the internal system worker and its job, rather than
fabricating a human request. Public human evaluation routes retain their existing
role checks; neither Collector credentials nor general API service tokens gain
scheduling or worker capabilities. Existing human records keep their original
format, retained inputs, digests and replay semantics. Automation produces the
same recommendations and preserves `overallClean: null`; it cannot mark a Finding
resolved, recalculate risk, broaden an exception or establish unassessed coverage.
