# External Repository Assessment Sandbox

## Objective

Repocheck may assess repositories that are completely untrusted.

The default assessment environment therefore treats repository contents as hostile data and does not execute project code.

## Supported initial targets

- public HTTPS Git repository
- public GitHub repository
- private provider repository through explicit read-only integration

SSH clone and arbitrary custom Git transports are not required for v1.

### First public-source fetch implementation

The bounded public-source component in `apps/assessment` initially accepts only
`https://github.com/<owner>/<repository>` (optional `.git`). Ref selection is
separate: default branch, `branch:<name>`, `tag:<name>`, or an exact 40-character
lowercase commit SHA. Embedded credentials, custom ports, query/fragment data and
alternate Git transports are rejected. This implementation fetches GitHub source
archives rather than invoking Git or repository hooks.

The fetcher constructs GitHub API and codeload requests itself, pins public DNS
addresses and the actual numeric peer, preserves TLS hostname verification and
does not use ambient proxy settings. Redirects remain within the operation's
approved host, with bounded hops and an absolute deadline. Canonical GitHub
repository ID, requested ref, resolved SHA and archive hash/size are retained in
`github-public-fetch-v1`. SHA-to-archive binding is explicitly
`provider_asserted`: a tarball hash alone does not prove a Git commit.

Extraction creates a fresh private workspace. It admits only ordinary files and
directories, including bounded GitHub PAX metadata. Links, devices, sparse files,
traversal, duplicate/casefold/Unicode-colliding paths and incomplete archives fail
closed. Initial fixed limits are 64 MiB compressed, 256 MiB extracted, 16 MiB per
file, 20,000 files, depth 32 and path length 512 bytes. `assessment-tree-v1` binds
sorted paths, sizes and content hashes. Failure cleanup verifies its own workspace
identity/marker; the caller owns cleanup after successful extraction.

### Self-hosted Gitea source

Self-hosted Gitea repositories are accepted only from origins the operator lists:
`REPOCHECK_ASSESSMENT_GITEA_ORIGINS` (comma-separated `https://host[:port]`, DNS
host names only) plus `REPOCHECK_GITEA_BASE_URL` when it uses `https`. Set the same
value for the API, the worker and the executor; an unlisted origin is refused
before any request (`EXTERNAL_PROVIDER_NOT_ALLOWED`) and an invalid explicit entry
fails the configuration closed. Repository URLs have the form
`https://<origin>/<owner>/<repository>`; credentials, query, fragment, IP literals
and extra path segments are rejected, and github.com is never treated as Gitea.

The executor resolves the requested ref through the Gitea API
(`/api/v1/repos/<owner>/<name>`, `branches/<ref>` or `tags/<ref>`, then
`git/commits/<sha>`), checks that owner, name and canonical URL match the request,
and downloads `/api/v1/repos/<owner>/<name>/archive/<sha>.tar.gz` with the same
size, time, redirect and extraction limits as GitHub. Because these origins were
explicitly administrator-allowlisted for self-hosted Git, their DNS answers may be
RFC1918/ULA addresses; loopback, link-local, metadata and other reserved ranges
remain refused, and every other origin keeps the public-only rule. The result is
retained as `gitea-fetch-v1` with the origin, Gitea repository ID, resolved SHA,
archive hash/size and whether the fetch was authenticated; the source identity
digest adds `provider: gitea` and the origin, so a Gitea and a GitHub repository
with the same owner/name never share a subject. The API rejects a resolve whose
manifest provider does not match the job's repository (`EXTERNAL_SOURCE_MISMATCH`).

`REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE` optionally names an absolute path to a
mounted read-only Gitea token (8–512 printable characters, at most 4096 bytes,
no symlink). It is sent as `Authorization: token …` to allowlisted Gitea origins
only, never to GitHub, never logged and never returned by the API. Without a
token, a repository reported as private fails closed. Private GitHub
repositories remain out of scope.

These source components do not grant an executor permission or qualify a scanner
sandbox. The complete assessment job, isolated executor, ordinary Finding ingest
and native qualification remain separate delivery requirements.

## URL policy

Before clone:

1. parse URL using strict URI parser;
2. require supported scheme/provider;
3. reject embedded credentials;
4. resolve host;
5. enforce provider/host policy;
6. protect against SSRF and private-network pivots;
7. revalidate redirects.

For generic external Git URLs, deny:

- loopback;
- link-local;
- RFC1918/private destinations unless explicitly administrator-allowlisted for self-hosted Git;
- metadata service ranges;
- non-HTTP(S) schemes.

## Immutable revision

Assessment identity always resolves to an immutable commit SHA.

Input may be:

- default branch
- branch
- tag
- explicit commit

Result stores both requested ref and resolved SHA.

## Clone controls

Initial defaults:

- shallow clone where compatible;
- fetch only required ref;
- maximum repository byte budget;
- maximum file count;
- maximum individual file size for scanner input;
- timeout;
- no credential persistence after job;
- temporary isolated workspace.

## Submodules

Default v1 behavior:

- do not initialize submodules automatically.

Reason: submodules introduce additional network origins and trust boundaries.

Later optional profile may support submodules with the same URL/SSRF policy per submodule.

## Git LFS

Default:

- metadata allowed;
- large LFS object download disabled unless assessment profile explicitly requires it.

## No-execution guarantee

Default external assessment must not run:

- package managers;
- install hooks;
- build scripts;
- tests;
- Docker builds;
- Compose;
- Makefiles;
- repository-provided executables.

Trivy and other scanners operate against files as data.

## Scanner isolation

Run assessment worker with:

- non-root user;
- read-only base filesystem;
- ephemeral writable workspace;
- no Docker socket;
- no host mounts;
- CPU/memory/PID limits;
- timeout;
- outbound network disabled after clone where scanner permits;
- no cloud metadata access.

## Scanner configuration trust

Do not automatically honor arbitrary repository-provided scanner configuration that can:

- alter network destinations;
- load plugins/templates remotely;
- execute commands;
- suppress organisational policy without disclosure.

Supported config ingestion must be explicitly reviewed/allowlisted.

## Private repository credentials

Provider credentials:

- stored in integration secret store;
- injected only into clone operation;
- read-only;
- scoped to selected repository/installation;
- redacted from process/log output;
- removed with workspace.

Prefer GitHub App installations/fine-grained credentials over broad personal access tokens.

## Assessment profiles

### quick

- dependency vulnerabilities
- secret scan
- common misconfigurations

### adoption

- quick profile
- license inventory
- SBOM
- richer dependency inventory

### deep

May add more scanners but still remains non-executing unless an explicit separate sandboxed-build capability is introduced.

## Malicious repository defenses

Protect against:

- path traversal
- symlink escapes
- decompression bombs
- huge sparse files
- parser bombs
- deeply nested directories
- Unicode/path ambiguity
- malicious Git attributes
- scanner-output injection into logs/UI

## Workspace lifecycle

```text
create
 -> clone
 -> resolve/verify revision
 -> scan
 -> upload evidence
 -> destroy workspace
```

Failed jobs also destroy workspace.

No reuse between unrelated external repositories.

## Retention

Store:

- immutable resolved source metadata;
- scan evidence;
- normalized findings;
- optional SBOM.

Do not retain cloned source indefinitely by default.

## Tracking mode

A one-off assessment may be promoted to tracked third-party project.

Tracking records:

- canonical repository URL;
- selected branch/release policy;
- last assessed SHA;
- last successful assessment;
- assessment profile.

Scheduled or release-triggered reassessment is separate from the clone sandbox contract.

## Future executable assessment

If Repocheck later builds/tests untrusted repositories, that must be a separate capability with:

- stronger sandbox/VM boundary;
- no host Docker socket;
- constrained network;
- disposable environment;
- explicit user opt-in;
- separate threat model.

It must not silently extend the default repository assessment path.

## Public GitHub assessment source pipeline (D05)

The first implementation accepts only public GitHub HTTPS repositories and the
fixed `external-quick-offline-v1` profile. Requests retain the requested ref; a
qualified executor resolves the provider repository ID and immutable SHA, downloads
the bounded archive, safely extracts it, and binds canonical fetch/tree manifests
before any scan run is issued. The archive hash proves downloaded bytes, not a
cryptographic Git-object relationship. Attribution is explicitly `provider_asserted`.

The immutable `assessment_source` identity hashes the canonical
`assessment-source-v1` document containing provider `github`, numeric provider
repository ID, resolved SHA and tree digest. It creates no owned repository,
revision, branch or head. Fetch/archive evidence and tree-manifest evidence are
separately retained and pinned to the attempt. The assessment lease bridge alone
may issue runs and admit receipts/reports for this subject; a user-supplied
`externalAssessmentId` gives generic ingest no authority. Normal evidence ingestion,
secret projection, worker processing and canonical Finding identities are reused.
Results do not establish authoritative cross-commit branch lifecycle.

Profiles bind an immutable scanner OCI image, scanner binary/source/archive pins,
offline vulnerability/Java DB bytes and metadata, executor bundle digest, fixed
command, exact isolation-environment digest and fixed source/process/output limits.
The scanner is filesystem-only: no Docker socket or host mount inside its container,
no network, no project execution and no repository-directed scanner configuration.
The trusted executor stages owned source/cache/report volumes outside the scanner;
source fetching is a separate bounded phase. Normal license coverage stays unassessed.

Dispatch defaults off. Profile approval is preparation, not execution qualification.
An administrator may import a detached Ed25519 qualification envelope only when its
issuer public key is independently pinned in protected operator configuration for
purpose `external-assessment-native-qualification-v1`. Signing bytes are
`Repocheck external assessment native qualification v1` followed by a NUL byte and
canonical UTF-8 payload JSON. The signed payload binds tenant, exact approved
profile/manifest/executor, Linux amd64, execution/expiry times and verified immutable
evidence references. Required native checks include real executor operation,
isolation, resource limits, cancellation, cleanup, host-crash bounds, malicious
source defenses, ordinary ingest and secret projection. All checks must be explicit
booleans true. An admin checkbox, agent claim or test fixture cannot qualify native
execution. This local implementation supplies the verifier, not an authentic issuer
or native qualification evidence.

Trust configuration has schema `assessment-qualification-trust-v1` and `keys` with
`keyId`, `algorithm: ed25519`, unpadded base64url `publicKey`, the purpose above, and
boolean `revoked`. The absolute configured file and ancestors must be protected
against untrusted replacement, with no symlinks. The initial permission verifier
supports POSIX; Windows native dispatch remains unqualified. No keys are provisioned
by this feature. `REPOCHECK_EXTERNAL_ASSESSMENT_QUALIFICATION_KEYS` selects that file;
`REPOCHECK_EXTERNAL_ASSESSMENT_DISPATCH_ENABLED=true` additionally opts into dispatch.
Configured secret-projection HMAC key and key ID are mandatory; findings are never
silently stripped to avoid that requirement.

Successful import returns an `vwae_` credential once, bound to one tenant, profile,
qualification and dedicated producer. It cannot authenticate to ordinary API routes.
Leases use distinct `vwal_` secrets, 90 second expiry and 30 second renewals, at most
three attempts and a 15 minute attempt budget including source acquisition. Resolve
replay must match the original source binding. Accepted upload replay returns the
original scan; expired, cancelled or revoked unaccepted work cannot revive. Raw
reports remain private classified evidence; human job and Finding DTOs expose only
bounded identifiers and normalized summaries. Completed empty reports are usable
execution results with unproven coverage, never an overall-clean claim. Native
Docker/Trivy qualification remains a separate unmet gate until authentic proof is
imported.
