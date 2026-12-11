# External Assessment and Runtime Estate

## Purpose

Repocheck should cover security beyond software developed inside the connected organisation.

Two additional operating modes are first-class product capabilities:

1. **External Repository Assessment** — point Repocheck at a remote Git repository and assess it without importing it into the normal development workflow.
2. **Runtime Estate** — discover existing Docker workloads on infrastructure such as an Unraid server, inventory the images actually in use, and assess selected or all production workloads.

Together these modes answer two different questions:

- "Is this third-party/open-source project safe enough for me to adopt?"
- "What security exposure exists in the software I am already running?"

---

# 1. External Repository Assessment

## User experience

The user can choose:

> Assess external repository

and provide:

- repository URL
- optional branch, tag or commit
- assessment profile
- optional recurring rescan schedule

Example targets:

- public GitHub repository
- private GitHub repository through a scoped integration
- GitLab
- Gitea
- other compatible Git endpoints where supported

## Scan behavior

For a public repository, the preferred execution flow is:

```text
Repository URL
      |
      v
URL validation
      |
      v
Resolve immutable commit
      |
      v
Ephemeral isolated workspace
      |
      v
Trivy repository scan
      |
      +-- vulnerabilities
      +-- secrets
      +-- misconfigurations
      +-- licenses
      +-- SBOM
      |
      v
Repocheck ingest
      |
      v
External Assessment
```

The resolved commit SHA is part of the assessment identity so later results remain reproducible.

## Important security rule: do not execute untrusted project code

Repository assessment treats source as **data** by default.

Do not automatically:

- run install scripts
- execute package lifecycle hooks
- run project build scripts
- launch containers from the repository
- execute arbitrary tests

Those operations require a separate opt-in sandbox profile.

This prevents a malicious public repository from turning the scanner into a remote-code-execution path.

## Public repositories

Public repositories can be assessed ad hoc without storing provider credentials.

Repocheck should support:

- repository URL
- branch/tag/commit selector
- current default-branch assessment
- history of repeated assessments
- comparison between two commits/releases

## Private repositories

Private source requires an explicitly connected provider identity.

Prefer:

- GitHub App where available
- fine-grained scoped token
- read-only repository scope

Credentials remain in the integration secret store and are never passed to browser clients or persisted in reports.

## Assessment profiles

Suggested profiles:

### Quick assessment

- vulnerabilities
- secrets
- basic misconfiguration

### Adoption review

- vulnerabilities
- secrets
- misconfiguration
- licenses
- SBOM
- dependency inventory
- repository hygiene signals

### Deep assessment

Adds later scanners such as:

- Semgrep
- CodeQL/SARIF
- richer policy checks

## External project classification

External repositories must be distinguishable from owned projects.

Example classes:

- OWNED
- THIRD_PARTY_TRACKED
- EXTERNAL_ONE_OFF

This avoids confusing an external vulnerability with something the user is expected to remediate directly.

## Adoption view

A dedicated result should help answer whether a dependency/project deserves deeper review.

Show:

- latest assessed commit/release
- finding totals
- known-exploited vulnerabilities
- secrets detected
- license concerns
- stale/unmaintained indicators when reliable data is available
- fix/update availability
- assessment freshness
- security history across assessed releases

Do not reduce this to a simplistic "safe/unsafe" claim.

## Recurring upstream watch

A tracked external project may optionally be reassessed when:

- a new release/tag appears
- the tracked branch changes
- a scheduled refresh is due
- vulnerability intelligence changes materially

This becomes useful for open-source software already relied upon by local infrastructure.

### Implemented: scheduled branch watches

The first slice covers the tracked-branch and scheduled-refresh triggers.
Administrators and security analysts add a repository from a project
("Add repository": URL, branch, interval between 6 hours and 7 days, default
daily, and an approved assessment profile). The URL must be public github.com or
an operator-allowlisted Gitea origin. Adding a URL that is not yet in the
project's repository inventory registers it, which requires the administrator
inventory permission; analysts may watch repositories already registered.
Project owners, developers and viewers can read watches but not change them.
Every change is audited (`external.watch_created`, `external.watch_updated`,
`external.watch_removed`, `external.watch_scan_requested`).

A watch never scans by itself. On each worker integrations pass, at most 10 due
watches are evaluated and each one either records a skip or queues an ordinary
external assessment through the same idempotent job, queue limit, profile check,
executor claim and Finding ingest path as a manual request:

- skip while the watch's previous assessment is still queued or running;
- look up the branch head with one bounded metadata request (no redirects, no
  proxy environment, 256 KiB cap); if it equals the last completed assessment's
  SHA and that assessment is younger than 7 intervals, skip as unchanged;
- otherwise queue the exact SHA, or `branch:<name>` when the head could not be
  read (lookup failure never suppresses a scan);
- a revoked or outdated profile, a no-longer-allowed origin or a full queue is
  recorded as the watch's last decision instead of a job.

Each slot uses the idempotency key `watch:<id>:<revision>:<due time>`, so a
repeated or concurrent pass cannot queue the same slot twice. "Scan now" queues
the branch at once unless an assessment is still running. Paused watches and
archived projects are not scheduled; when dispatch is disabled the pass records
nothing. A watched assessment that fails or expires produces one
`assessment_failed` notification (identifiers and error code only).

Watched findings remain external-assessment findings bound to their
`assessment_source` subject, as for manual requests: the watch links the
assessment to the project's repository record for navigation, but does not create
owned repository revisions, branches or release evidence. Release-triggered and
intelligence-triggered reassessment remain future work.

---

# 2. Runtime Estate

## Goal

Discover what is actually running in Docker environments and correlate runtime inventory with image security.

This is particularly useful for self-hosted environments where many production containers were not developed by the operator.

Example:

```text
Unraid
  |
  +-- ProjectBrain API
  +-- Gitea
  +-- Redis
  +-- PostgreSQL
  +-- Jellyfin
  +-- Sonarr
  +-- Radarr
  +-- third-party containers
           |
           v
   Repocheck Collector
           |
           v
   image inventory + metadata
           |
           v
      Trivy image scans
           |
           v
      Runtime Estate
```

## Repocheck Collector

The core web/API service should **not** directly receive unrestricted Docker daemon access.

Run a small local collector on each Docker host.

Responsibilities:

- enumerate containers
- resolve image IDs/digests
- collect safe runtime metadata
- determine running/stopped state
- map labels/Compose stacks where available
- execute or orchestrate local image scans
- generate/upload SBOM evidence when configured
- upload inventory and scan results to Repocheck
- report collector health

The collector should not expose a general remote Docker-control API.

## Docker access security

Docker daemon access is highly privileged.

A read-only filesystem mount of the Docker socket does not by itself create a safe read-only Docker API.

Design rules:

- keep Docker access local to the collector
- never expose the daemon socket through the Repocheck API
- run the collector with a minimal image and hardened runtime settings
- drop unnecessary Linux capabilities
- use read-only filesystem where practical
- use `no-new-privileges`
- scope collector API credentials only to inventory/scan ingestion
- consider a constrained Docker API proxy if it materially reduces privileges
- record every discovered host with a stable collector identity

## Discovery model

For every container collect only useful metadata such as:

- host/collector ID
- container ID
- display name
- image reference
- immutable image digest / image ID
- running state
- created/started timestamp
- restart policy
- Compose project/service labels where present
- selected network/exposure metadata
- published ports
- health state
- application/project mapping when known

Do not collect environment variable values by default because they may contain secrets.

## Image scanning

The default security unit is the **image digest**, not the mutable tag.

If ten containers run the same image digest:

- discover ten runtime instances
- perform one security assessment for the digest
- correlate the finding back to all ten instances

This prevents redundant scanning.

```text
10 containers
      |
      v
same sha256 image digest
      |
      v
1 image scan
      |
      v
10 affected runtime instances
```

## Scanning third-party production containers

A container does not need to originate from an owned repository.

Examples:

- vendor image
- Docker Hub image
- GitHub Container Registry image
- LinuxServer.io image
- locally imported image
- internally built image with no Repocheck source record

Repocheck creates an asset record for the observed image and links source metadata later when available.

## Inventory UI

Add a **Runtime** or **Estate** view.

Example:

| Workload | Host | Image | State | Risk | Critical | High | Last scan |
|---|---|---|---|---:|---:|---:|---|
| Gitea | tower | gitea/gitea@sha256:... | Running | 72 | 1 | 8 | 2h |
| Jellyfin | tower | linuxserver/jellyfin@sha256:... | Running | 43 | 0 | 5 | 2h |
| Redis | tower | redis@sha256:... | Running | 18 | 0 | 1 | 2h |

Supported actions:

- scan selected
- scan all running
- scan all discovered images
- exclude image/workload
- assign criticality
- mark internet-facing
- map workload to project
- open findings
- compare image revisions

## Runtime-aware prioritization

Runtime discovery adds context that repository scanning alone cannot provide.

Examples:

- vulnerable image exists only in cache, not running
- vulnerable image powers an active production container
- same vulnerable image runs in four services
- affected service publishes an external port
- fixed newer image is already available but not deployed

This context feeds the Risk Engine.

## Drift detection

Runtime Estate should identify drift such as:

- container still runs an older vulnerable image after a newer image was pulled
- tag points to a newer digest but running instance has not been recreated
- expected production workload disappears
- untracked workload appears
- image changed outside normal deployment workflow

## Upgrade intelligence

For third-party containers, Repocheck can later correlate:

```text
Running image
   |
   v
Current digest/version
   |
   +--> vulnerabilities
   |
   +--> newer upstream image
   |
   +--> comparative scan
   |
   v
Upgrade candidate
```

The platform should not auto-upgrade third-party production containers by default.

## Runtime scan profiles

### Inventory only

Fast, no vulnerability scan.

### Running estate

Scan unique images referenced by currently running containers.

### Full host image inventory

Scan all locally available unique images.

### Critical workloads

Scan only selected business-critical workloads.

### Scheduled fleet scan

Periodic scan of running unique image digests, with cache/deduplication.

## Image vs live runtime

Trivy image assessment analyzes the image and its configuration.

That is not identical to behavioral runtime security monitoring.

Repocheck must clearly distinguish:

- **image security state**
- **container runtime metadata**
- future runtime-security integrations

A clean image does not prove a running service is uncompromised.

## Optional root filesystem assessment

Advanced profiles may assess an exported/live filesystem where justified, but this is distinct from normal image scanning and may be more expensive.

Use it only when the added evidence is useful.

---

# 3. Unified asset model

External source and runtime discovery fit the same asset graph:

```text
External Git repository
       |
       +---- assessment ----> Findings

Owned repository
       |
       v
Build -> Image digest
          |
          v
       Container
          |
          v
       Deployment

Third-party registry image
          |
          v
       Container
          |
          +---- runtime discovery
          |
          +---- image assessment
```

This allows one Repocheck installation to answer:

> Which vulnerabilities exist anywhere in the software I develop, depend on, or actively run?

---

# 4. Correlation opportunities

When a runtime image can be linked back to source:

```text
Running container
 -> image digest
 -> build/provenance
 -> source revision
 -> repository
 -> findings
 -> remediation
```

When it cannot:

```text
Running container
 -> third-party image
 -> registry/source metadata
 -> findings
 -> upstream tracking
```

Both are valid first-class assets.

---

# 5. Product navigation impact

Add:

- **Assess** — one-off/tracked external repository assessments
- **Runtime** — Docker hosts, workloads and image estate

Suggested primary navigation becomes:

```text
Overview
Projects
Findings
Assess
Runtime
Assets
Software Graph
SBOM
Remediation
Policies
Exceptions
Intelligence
Agents
Agent Lab
Evidence
Reports
Integrations
Settings
```

---

# 6. Delivery plan

## v0.2 candidate — External Repository Assessment MVP

- public Git repository URL
- immutable commit resolution
- isolated temporary workspace
- Trivy repo scan
- scan profile
- findings/history
- assessment deletion/retention

## v0.4 candidate — Runtime Collector MVP

- collector registration
- Docker host inventory
- container/image discovery
- image digest normalization
- scan selected/running/all unique images
- runtime-to-image correlation
- basic Runtime UI

## Later

- private GitHub App integration
- upstream release watch
- image update intelligence
- drift detection
- multiple Docker hosts
- Kubernetes/containerd collectors
- registry inventory
- controlled sandboxed build assessment
