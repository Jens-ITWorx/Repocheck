# Repocheck Threat Model

## Method

This document uses explicit trust boundaries and STRIDE-style threat categories.

It supplements, rather than replaces, the Security and Trust Model.

## Assets to protect

### High sensitivity

- integration credentials;
- service/collector tokens;
- secret fingerprints/HMAC key;
- private repository metadata;
- raw scan reports;
- internal vulnerability inventory;
- policy/exception decisions.

### High integrity

- evidence digests;
- scan target identity;
- finding state;
- risk evaluations;
- policy evaluations;
- remediation verification;
- release passports;
- audit events.

### Availability critical

- ingestion API;
- database;
- object storage;
- worker queue;
- collector communication.

## Trust boundaries

### TB1 Browser -> Web/API

Threats:

- session theft;
- CSRF;
- XSS through scanner/repository metadata;
- IDOR;
- privilege escalation.

Controls:

- secure sessions;
- CSRF controls;
- output escaping;
- CSP;
- server-side RBAC;
- scoped resource checks.

### TB2 CI/Scanner -> Ingestion API

Threats:

- forged reports;
- cross-tenant submission;
- replay;
- oversized/parser bombs;
- falsified target metadata.

Controls:

- scoped service identity;
- idempotency;
- digest verification;
- upload/resource limits;
- target scope validation;
- immutable evidence;
- adapter sandboxing.

### TB3 Collector -> API

Threats:

- compromised collector submits false inventory;
- collector escapes host scope;
- remote command channel abuse;
- credential theft.

Controls:

- per-collector identity;
- narrow endpoints;
- no arbitrary commands;
- server validation;
- token rotation/revoke;
- local-only Docker access.

The initial heartbeat-only implementation uses a separate credential namespace
and host binding. Bootstrap tokens are single-use and expire after 15 minutes;
only hashes are stored centrally. Replayed heartbeats do not refresh contact
time. Re-enrollment creates a new service actor so old credentials cannot regain
access when a host is registered again. The local state is private, atomically
replaced and protected by a process lock. No Docker socket or machine command
endpoint is added by this phase.

The inventory extension requires a new explicit administrator grant and a local
socket opt-in. It uses a separate credential profile and generation, fixed GET
routes and typed metadata projection. A partial or failed observation cannot
remove workloads or resolve Findings. Docker configuration digests are not used
as registry-manifest or release-artifact identities. No socket is automatically
mounted; a socket mount itself does not restrict Docker's authority. The approved
adapter limits requests, rejects redirects and keeps commands, environment,
mounts, arbitrary labels and logs out of retained payloads.

### TB4 Collector -> Docker daemon

Threats:

- collector compromise implies Docker-host impact;
- socket misuse;
- container escape adjacency.

Controls:

- minimal hardened collector;
- optional constrained Docker proxy;
- no public inbound control interface;
- no arbitrary Docker actions;
- dedicated service identity;
- host hardening.

Residual risk: Docker API visibility remains privileged and must be treated accordingly.

### TB5 External repository -> Assessment sandbox

Threats:

- RCE via build/install scripts;
- SSRF/submodules;
- parser exploitation;
- resource exhaustion;
- malicious filenames/symlinks;
- prompt injection in source.

Controls:

- no execution by default;
- strict URL policy;
- isolated ephemeral workspace;
- resource limits;
- no Docker socket;
- no metadata network;
- scanner configuration restrictions;
- sanitized UI rendering.

### TB6 Object storage

Threats:

- evidence overwrite;
- unauthorized download;
- object key traversal;
- stale/mismatched digest.

Controls:

- server-generated keys;
- digest verification;
- scoped credentials;
- immutable/versioned objects;
- DB metadata authority.

### TB7 AI/Agent harness

Threats:

- prompt injection;
- overbroad repository access;
- fabricated evidence;
- policy bypass;
- agent changes tests/policy to manufacture pass.

Controls:

- typed context classes;
- capability allowlist;
- independent verification;
- evidence ID validation;
- policy outside agent authority;
- scoped repository tools;
- audit.

### TB8 External threat intelligence

Threats:

- stale feed;
- poisoned/incorrect data;
- availability failure;
- identifier mismatch;
- disclosure of the estate's CVE identifiers to a lookup provider;
- outbound network access of the worker, which also parses untrusted reports.

Controls:

- source attribution;
- timestamped snapshots;
- bounded parsing;
- multiple sources where warranted;
- missing data shown as unknown;
- historical risk reproducibility;
- no feed and no worker egress until an operator and an administrator opt in.

KEV is downloaded as a whole and discloses no finding. EPSS lookups disclose CVE
identifiers, without organisation, repository or package names. The standalone
worker reaches the internet only through an explicit operator override. Docker
does not limit that network to the two provider hosts; an operator who needs that
limit enforces it in the host firewall.

The opt-in production caller uses fixed providers, an administrator-owned
revisioned configuration and the existing durable lease/backoff. A configuration
change clears the old lease; a tenant mutex and revision guard run before claim
and before accepting success/failure. No transaction spans the provider HTTP
read. Browser reads and configuration writes cannot fetch, provide endpoints or
publish feed results. Demo tenants are excluded from live dispatch and automatic
risk application. The bounded risk consumer uses canonical source validation and
per-Finding savepoints, retains prior factors when evidence is missing/stale and
preserves immutable historical contexts. Its cursor is progress, not trust proof.

### TB9 Nexus renderer

Threats:

- XSS via labels;
- GPU/resource denial through huge graph;
- external asset injection;
- visual deception.

Controls:

- inert text only;
- schema/size bounds;
- no untrusted external asset URLs;
- semantic contract;
- structured fallback;
- renderer never authoritative.

## STRIDE summary

### Spoofing

- stolen API token;
- fake collector;
- forged agent identity.

Mitigations:

- hashed scoped tokens;
- enrollment;
- rotation/revocation;
- future mTLS option;
- actor attribution.

### Tampering

- modified evidence;
- altered report after decision;
- manipulated risk inputs.

Mitigations:

- SHA-256;
- immutable evidence;
- versioned evaluations;
- DB constraints/audit.

### Repudiation

- user denies approving exception;
- agent action not attributable.

Mitigations:

- append-only audit semantics;
- request/correlation ID;
- actor identity;
- approval history.

### Information disclosure

- vulnerability inventory leak;
- secret leakage from report/log;
- private repo metadata leak.

Mitigations:

- RBAC;
- redaction;
- retention;
- demo isolation;
- raw evidence permissions.

### Denial of service

- huge report;
- parser bomb;
- graph explosion;
- repeated external assessment.

Mitigations:

- size/time/resource caps;
- queues;
- rate limits;
- LOD/aggregation;
- per-identity quotas.

### Elevation of privilege

- Developer approves exception;
- Agent edits policy;
- Collector accesses other hosts.

Mitigations:

- server-side permission matrix;
- separation of duties;
- explicit capabilities;
- scoped identities.

## Abuse cases

### AC-01 Fake clean scan

Attacker submits a fabricated clean scan to resolve real findings.

Defense:

- authenticated target scope;
- provenance/CI correlation where possible;
- equivalent authoritative scope checks;
- policy may require trusted scanner identity.

### AC-02 Suppression abuse

User creates broad suppression to hide findings.

Defense:

- scoped exceptions;
- expiry;
- approval;
- audit;
- dashboards show waived risk separately.

### AC-03 Agent self-verification

Agent modifies code and claims success.

Defense:

- independent test/scan evidence;
- verification engine outside agent.

### AC-04 Malicious public Git repository

Repository attempts to execute code or access internal network.

Defense:

- clone-only non-executing sandbox;
- network policy;
- no project hooks/builds;
- resource bounds.

### AC-05 Docker estate pivot

Compromised central API sends arbitrary Docker commands through collector.

Defense:

- collector accepts enumerated job schemas only;
- no arbitrary shell/Docker action endpoint.

Periodic estate evaluation adds no Collector command. Administrators configure
only a revisioned enabled flag and bounded interval. The server pins the policy
when it enqueues a due slot, assembles facts at execution and checks the schedule,
policy pause and lease fence before committing. Revoked or superseded attempts
cannot publish a later decision. Only one active slot per schedule and a bounded
retry budget prevent downtime from generating an unbounded backlog. Scheduled
decisions bind the system actor to the retained job and attempt; public service
or Collector tokens cannot impersonate that internal worker. Human decisions
retain their original immutable format and replay contract.

### AC-06 Demo data leakage

Production identifiers accidentally enter public demo.

Defense:

- isolated synthetic dataset;
- forbidden-pattern CI;
- no production connector credentials.

## Security testing derived from model

Required automated suites over time:

- authz matrix;
- ingest fuzzing;
- secret-redaction tests;
- malicious repo fixtures;
- collector command schema rejection;
- agent prompt-injection scenarios;
- evidence tamper tests;
- Nexus untrusted-label/size tests;
- exception expiry tests.

## Review triggers

Nexus capture admission accepts selectors, not client-authored security facts.
The server binds tenant, actor, read interval, projection version, typed source
references and coverage into immutable verified manifest bytes. Reads and exports
verify their own payload; relevant source proofs are retained without evaluating
today's risk or policy into the historical state. PostgreSQL serializable writes
and bounded whole-transaction retries protect quota/idempotency from a snapshot
acquired before a waiting row lock. Missing/partial/expired captures do not become
clean current scenes. Raw inventory/report pin deadlines remain separate from
normalized-history availability; no global physical pruning is asserted.

The local B01 challenge boundary treats task/source JSON as inert untrusted
content: bounded raw input and canonical UTF-8 files, strict path/collision
checks, immutable tenant-bound source evidence and metadata-only browse.
Registration cannot execute code or submit an accepted score. Functional and
security contract arithmetic is separate from outcome authority. Future Lab
execution requires a new purpose-specific qualification and independent
candidate/evaluator isolation; D05 offline scanner qualification is insufficient.
See [Agent Lab](agent-lab.md). No provider credentials or hidden evaluator
material belongs in a candidate's context.

B02's provided-candidate lane adds an explicit code-execution trust boundary.
The central API stores bounded source as immutable evidence and never runs it.
The separate Linux executor accepts only the fixed manifest and fenced lease;
new work/results require purpose-specific signed native qualification. A
rootless Docker daemon with runsc runs the candidate and hidden evaluator in
different network-none, read-only, non-root sandboxes. The candidate receives
only its single source file through bounded stdin into guest tmpfs, never a
host mount, evaluator, socket or API credential.
Bounded HTTP frames reach only candidate-local loopback through a fixed relay.
Candidate-controlled HTTP cannot become evaluator observations or control-plane
commands. Fresh candidate sandboxes isolate cases, including quota state.

Durable ownership metadata precedes resource creation. Parent-death supervision,
an independent credential-free guardian, fixed resource names/labels and strict
image/resource inspection bound cancellation and crash cleanup. Cleanup never
uses candidate-supplied paths or removes unrelated resources. Pending cleanup
retains the durable active attempt and prevents another claim. A report is
persisted before submission and exact accepted retries avoid re-execution.
Mocked process tests and source flags do not establish native containment;
malicious-candidate, limits, crash and cleanup evidence remain a required gate.
Model generation and provider calls are deferred by the user.

The selected-run comparison introduces no evaluator or score-write authority.
It reuses retained qualification/receipt verification and preserves failed,
cancelled, queued and incomplete selections. Exact challenge/profile/scoring
binding and explicit descriptive authority prevent heterogeneous runs or selected
successes from becoming controlled-experiment or general-security claims.

Collector normalized history freezes reduced, tenant-bound observations and
full-subject hashes after raw/event verification. Metadata/event-set/issuance
audit checks protect against substituting a different snapshot, generation or
event set. Omitted raw fields remain omitted, and corrupt receipts do not trigger
legacy fallback. The original receipt time anchors retention even on backfill.
Separate payload-retirement admission requires current-admin authority, exact
snapshot/digest identities, live schema/reference checks and atomic SQL
ledger/audit publication. Organisation→Collector→exclusive source-table locks
drain source readers. Queued/leased estate jobs remain protective because their
worker can stage source between transactions. Latest attempt and latest complete,
retained scan/evaluation references and unreleased Nexus pins prevent retirement.
Only explicit complete-policy selection uses normalized predecessor hashes; bad
receipts never fall back to raw data. A retired sentinel without valid proof is
corruption, not planned unavailability. No media, MVCC, WAL or backup erasure is
claimed.

Referenced-report retirement preserves the evidence row, so FK existence alone
cannot authorize new raw promises. The separate ledger and org-first raw-admission
guards close that gap. Prepare protects new pins/uploads; durable start permanently
fences same-key resurrection before storage I/O. Pending/processing jobs protect
out-of-transaction scanner input and all non-operational/release references remain
pins. Observation budgets cover every associated scan's population before content
verification, preventing corrupted cross-evidence records from bypassing bounds.
Storage calls hold no SQL transaction; lost acknowledgments and concurrent resumes
preserve the first final receipt. Metadata/audit corruption or excessive history
fails unavailable, never silently `not_checked`. Current raw byte availability is
not asserted by normalized policy or historical Passport metadata.

The optional runtime artifact query treats original OCI/Docker JSON as untrusted
bounded input. Exact raw hashes and selected descriptor digest/size/media checks
prevent tag, wrong-child or reformatted-byte substitution. Duplicate keys/paths,
ambiguous descriptors, unknown structures and invalid config/media identities
refuse the query. Caller metadata/URLs never trigger a fetch or leave the read
projection. Exact tenant/snapshot/config checks prevent cross-host attribution;
retired or corrupt raw inventory cannot be replaced by guessed current facts.
The supplied path is ephemeral, not a retained or independently trusted capture.

Threat model review required when:

- enabling execution of external repositories;
- adding new collector control actions;
- adding hosted/multi-tenant service;
- introducing new privileged integration;
- changing evidence authority;
- allowing autonomous merges/releases;
- adding runtime behavioral security sensor.
