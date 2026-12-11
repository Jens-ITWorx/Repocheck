# Agent Lab contract

## Purpose and authority

Agent Lab evaluates standardized coding challenges. Its functional and security
results are separate from canonical Findings, remediation decisions, release
policy and descriptive learning outcomes. A benchmark score cannot resolve a
Finding, approve a lesson or pass a release. The core delivery boundaries are
B01–B03 in [the roadmap](roadmap.md#5-external-assessments-lessons-agent-integrations-and-agent-lab); the learning boundary is
defined in [the learning engine](security-learning-engine.md).

## B01: immutable challenge versions

The first profile is `python-http-upload-v1`: a Python standard-library HTTP
service with a bounded in-memory text store. The curated public fixture is
`fixtures/benchmarks/python-http-upload-v1/registration.json`. Its starter is
deliberately incomplete and is never a production service. Only `app.py` is an
allowed candidate output. The public task defines route behavior, path and JSON
validation, request/content/storage limits and safe text response headers.

A challenge version retains its public task, starting source identity,
functional/security suite contracts, limits, allowed outputs, expected artifacts
and scoring version. Functional and security case IDs are distinct. A suite's
contract digest binds `lab-suite-contract-v1`, suite ID/version, sorted case IDs
and service contract. It does not assert that a hidden evaluator has run or that
an executable evaluator artifact has been qualified. Executable harness,
evaluator and isolation identity belong to B02.

Registration accepts a JSON source bundle with relative paths and UTF-8 text.
Limits are 128 files, 64 KiB per file, 1 MiB canonical bundle, depth sixteen and
512 bytes per path. Absolute/traversal paths, backslashes, ambiguous Windows
names, case collisions, file/directory collisions, binary content and executable
file types are rejected. Raw registration is bounded to 2 MiB before parsing;
the canonical source bound remains smaller. Source is stored as immutable
tenant-scoped evidence, pinned by the challenge version. Human browse returns
file names, sizes and hashes, not file contents or hidden evaluator material.

The canonical source bundle, source file facts, starting tree and manifest each
have their own domain/schema-bound identity. Source facts are not an attestation
that source code is safe to execute. Reads verify the retained manifest and raw
evidence. Missing or tampered evidence is an integrity error, not an empty or
qualified challenge. Re-registering the same organisation/key/version and exact
contents is idempotent; different contents conflict. Withdrawal is soft and
idempotent, and never removes historical evidence.

Human routes are `/api/v1/lab/challenges`, `/api/v1/lab/challenges/{id}` and
`POST /api/v1/lab/challenges/{id}/withdraw`. Administrators register and withdraw;
existing human security/project roles browse within their organisation. Machine
credentials are not accepted. Lists use limit 1–100 and offset 0–100,000; all
responses are no-store. The web catalogue is `/lab/challenges`.

B01 readiness is always `unqualified / LAB_EXECUTOR_UNQUALIFIED`. Registering a
challenge does not dispatch a job. There is no human score-submission endpoint.
`lab-case-counts-v1` defines independent functional and security counts for fixed
case IDs. Missing, errored or not-run cases keep assessment incomplete; absence
of a positive failure never becomes a passing result.

## Local implementation evidence

At the local B01 delivery boundary on 7 November 2026, 77 focused API/core/
migration cases passed without skips. The combined web suite passed 297 cases;
the production build includes both catalogue/detail routes and the new retained
workflow scenes. Standard Ruff passed for 417 files and mypy for 376 source
files, with Next type generation and TypeScript passing. The production
Next → proxy → API/SQLite browser flow registered the actual curated fixture,
verified metadata-only browse, then withdrew the version while preserving its
manifest digest. Proof files are under `.data/release-trust-checks/lab-*`.
These are local contract/flow checks, not native candidate execution, evaluator
qualification or accepted benchmark results.

## B02: provided-candidate execution boundary

The first execution lane is `provided_candidate`: a human analyst or
administrator submits one UTF-8 `app.py` for the retained upload challenge.
Model/provider generation remains explicitly deferred. Candidate code is data
at the API boundary; the central API and ordinary worker never execute it. A
run retains request UUID, challenge/profile/candidate identities and every
attempt. Exact retries are idempotent, including an accepted result after a lost
acknowledgement. Different contents under the same request UUID conflict.

The profile is `python-http-upload-isolated-v1`, command template
`lab-upload-relay-v1`, isolation `docker-runsc-separated-v1`. It pins separate
candidate/evaluator OCI image digests, executor/relay/evaluator source digests,
isolation environment and B01 functional/security suite contracts. The operator
switch `REPOCHECK_LAB_EXECUTION` defaults off. Profile readiness distinguishes
disabled dispatch, missing qualification and current execution availability.
The legacy B01 registration DTO remains registration-only; a source registration
does not grant execution authority. Current B02 readiness belongs to its
execution profile and qualification endpoints.

Candidate code and the hidden black-box evaluator require separate disposable
sandboxes. Candidate code must not import the evaluator or receive provider,
control-plane or production credentials. Evaluator requests cross only a bounded
protocol to a fixed guest service; no candidate-supplied host, argv, source URL or
shell command is accepted by the control plane. CPU, memory, PIDs, total writable
storage, wall time, output, network and artifact budgets must be enforced, with
fenced attempts, cancellation, reap and ownership-checked crash cleanup.

A new purpose-specific native qualification must bind the exact candidate and
evaluator images, executor/harness/bridge, isolation environment, independent
evaluator separation and failure/escape/resource/cleanup evidence. D05 offline
assessment qualification does **not** authorize project-code execution. An
administrator checkbox or a source unit test cannot substitute for authentic
qualification. Dispatch stays off until that boundary is proven.

Both sandboxes use `--runtime=runsc`, `--network=none`, a read-only root,
numeric non-root identity, dropped capabilities, no-new-privileges and bounded
CPU/memory/PIDs/writable storage. No network, filesystem or PID namespace is
shared. gVisor's loopback is private to a sandbox, so the trusted supervisor
forwards bounded evaluator request frames through a fixed candidate-side
`docker exec` relay to **only** `127.0.0.1:8080`. The evaluator receives HTTP
responses, not candidate files. Neither sandbox receives executor/control-plane
credentials. There is no host networking, exposed port, arbitrary relay target
or fallback to a different runtime. See the primary
[gVisor networking contract](https://gvisor.dev/docs/user_guide/networking/) and
[Docker run options](https://docs.docker.com/reference/cli/docker/container/run/).

Neither container has a host mount. Before starting the candidate, the fixed
supervisor copies at most 262144 source bytes through stdin into `/tmp/app.py`
inside its guest tmpfs. This source consumes the same bounded writable budget;
it is not an extra host filesystem or writable volume. Candidate launch uses
that fixed path. Each case starts a fresh candidate, including the quota case.

The immutable profile caps wall time at 600 seconds, candidate source at
262144 UTF-8 bytes, each output/frame at 65536 bytes, HTTP response at 32768
bytes, each sandbox at one CPU, 256 MiB, 64 PIDs and 16 MiB writable space, and
evaluator output at 256 frames. The fixed relay preserves raw HTTP request bytes
so invalid JSON, duplicate keys, request-length and traversal cases reach the
candidate unmodified. It never interprets a request as a host URL or command.
Only the separate evaluator emits case observations. The supervisor derives
the receipt after ownership-checked cleanup, and the API derives both scores
from the fixed case IDs. Missing/error/not-run evidence leaves the relevant score
null. A completed execution is not a passing test or a clean Finding.

Native qualification uses the separate signed
`lab-native-execution-qualification-v1` purpose and protected
`REPOCHECK_LAB_QUALIFICATION_KEYS` trust file. Its immutable evidence pins bind
the exact images, sources, environment and independently observed isolation,
resource, malicious-candidate, cancellation, crash and cleanup checks. Merely
setting Docker flags or passing mocked process tests is not native evidence.
The scoped executor credential is accepted only under `/api/v1/lab/executor`;
it cannot act as a general service API token. New claims/results recheck
qualification and lease authority. Historical accepted receipts remain retained
and exportable as exact canonical bytes, with no candidate source, stdout,
raw HTTP bodies or hidden evaluator expectations in human responses.

The coding provider/harness also needs a fixed approved protocol, immutable model
and pricing/context metadata and a hard pre-call cost reservation. Actual usage,
estimated cost and verified billed cost are separate; unavailable cost is null,
not zero. No provider calls, keys, provisioned sandbox or native qualification
are supplied by the B01 fixture.

## B03: independent results and controlled comparisons

An immutable experiment plan must retain all variants, assigned order, seeds or
unsupported seed state, replications, exact challenge/context/lesson versions,
model/harness/profile and cost metadata. Every planned run remains in the
comparison, including failures, cancellations, incomplete and not-run attempts.

The qualified independent evaluator submits fixed-case observations, never an
agent's claimed score. The API derives separate functional and security counts
under the pinned scoring version, binding candidate, context, evaluator,
qualification and fenced attempt evidence. Accepted replay is idempotent;
expired/revoked/cancelled authority cannot introduce a new result.

Comparisons retain small-sample and missing-evidence limits. Production learning
metrics are descriptive and do not become randomized experiment evidence.
Passing this upload challenge does not establish general security,
authentication, dependency safety, reachability or production readiness.

### Descriptive provided-candidate comparison

`GET /api/v1/lab/run-comparison` accepts two to four unique canonical `runId`
query parameters in the desired display order. No other selectors are accepted.
Existing human Lab readers may compare their own tenant's runs. Every selected
run must share the exact challenge version and manifest digest, execution profile
digest and scoring version. Missing/foreign runs refuse the whole request;
incompatible contracts return `409 LAB_RUN_COMPARISON_INCOMPATIBLE`. Corrupt or
unavailable evidence refuses the whole comparison rather than dropping a row.

The `lab-run-comparison-v1` response contains `organisationId`,
`authority: descriptive_provided_candidate`, `observedAt`, `compatibility`,
`limitations` and the selected verified `lab-run-v1` records. Compatibility pins
`challengeVersionId`, `challengeManifestDigest`, `profileDigest` and
`scoringVersion`. The fixed limitations are `selected_runs_only`,
`not_a_controlled_experiment`, `small_sample`, `live_states_can_change` and
`no_general_security_claim`. `observedAt` records when observation began; live
run states may advance during or after the request. This is not an immutable
result snapshot. Responses are bounded to 256 KiB.

Candidate, challenge, qualification and accepted receipt integrity use the same
checks as individual run reads. Existing per-object limits and the four-run
ceiling bound source reads. No raw candidate, evaluator expectations or secrets
are returned. Completed runs keep separate functional/security counts and
incomplete-suite state; failed, cancelled, queued and leased runs remain visible
with their null result. Missing results never become zero scores. The comparison
does not rank candidates, aggregate away failures, infer lesson effectiveness or
claim randomized experiment evidence. It creates no experiment plan, run,
credential, execution authority or model call; the prospectively assigned B03
experiment and provider-attribution contracts remain separate unfinished work.

### Prospective provided-candidate plans

Candidate plans fix a small exercise's denominator before any run is admitted.
`POST /api/v1/lab/candidate-plans` accepts `lab-candidate-plan-create-v1`, an
idempotency request UUID, exact retained challenge/profile IDs, one or two
replications and two distinct declared candidate identities (`baseline` and
`variant`). Each identity contains `app.py`, byte count, content SHA-256 and the
server-recomputed candidate-manifest digest. Labels are bounded plain text.
Only current human analysts and administrators may create; normal human Lab
readers may list and inspect plans. Planning requires valid retained definitions,
not an enabled executor, and never grants execution authority.

The server freezes the complete tenant/plan/request/creator/time envelope,
challenge/profile/scoring pins, variants and all two to four slots in a canonical
manifest. Replication one assigns baseline then variant; replication two assigns
variant then baseline. This fixed `counterbalanced_rotation_v1` order is not
randomization. Every slot gets a server-reserved run-request UUID before any run
exists. Plans and slots are immutable; a changed design is a new plan. Creation
is bounded to 32 per tenant UTC day and 1024 retained plans per tenant.

`GET /api/v1/lab/candidate-plans` is paginated and
`GET /api/v1/lab/candidate-plans/{planId}` returns the verified
`lab-candidate-plan-v1` manifest and **all** slots. A slot remains `not_run` until
its reserved request is actually admitted. Queued, leased, failed, cancelled,
completed and incomplete-result runs remain visible in assigned order. Missing
results and unsupported metrics are null, never zero. `observedAt` is sampled
after plan/slot observations have been materialized; it is not an atomic
historical snapshot. Observations are live;
the immutable plan is not rewritten when a run advances.

The plan detail can download the verified view as canonical JSON in the same
`lab-candidate-plan-v1` shape. The file contains the plan manifest and digest,
the observation time, and all assigned slots and admitted run metadata. A run
may reference the digest of a retained receipt. Candidate source, evaluator
material and receipt bytes are omitted. The manifest digest covers the immutable
declarations; the exported slot states are the observations from that view.

The existing `POST /api/v1/lab/runs` schema stays unchanged. To admit a planned
slot, the client supplies its reserved request UUID and reuploads the exact
reviewed candidate. A universal admission guard verifies plan/slot integrity,
candidate bytes/hash/identity and exact challenge/profile pins under the existing
organisation mutex. Only the next unsubmitted slot is admitted after earlier
admitted runs are terminal. Normal current executor qualification, quotas and
challenge/profile withdrawal checks still apply. Refusal creates no fake run.
Exact historical run replay preserves the existing replay contract; arbitrary
old runs cannot be attached to a plan retrospectively.

The authority is `prospective_provided_candidate`. Provider, model, generation
harness, context, lesson versions, seed, actual usage, estimated cost and verified
billed cost are explicitly unsupported/null. A declared candidate identity is not
generation provenance or proof of lesson use. This version has no scheduler,
provider call, model experiment, causal conclusion or general-security claim.
It closes the prospective-denominator/replication foundation while the full B03
model/lesson experiment and native acceptance remain separate unfinished work.
