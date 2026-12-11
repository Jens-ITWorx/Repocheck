# Repocheck Lab executor

This package implements the offline `provided_candidate` lane. A human supplies
one UTF-8 `app.py` for a registered challenge. A separate candidate container runs
that file; an independent evaluator container produces bounded case observations
through the fixed relay protocol. The API derives the functional and security
scores from accepted observations. Completion is not a clean-security assertion.

There is no model client, hosted-provider integration, API-key configuration or
automatic candidate generation in this package. Candidate content and issuer
private keys are not part of either image.

## Install for source development

From the repository root with Python 3.14.7 and a private virtual environment:

```bash
python -m pip install --disable-pip-version-check --require-hashes -r apps/api/requirements-dev.lock
python -m pip install --disable-pip-version-check --no-deps --no-build-isolation -e apps/lab_executor
```

The repository's CI editable-install steps include this package. `scripts/validate.py`
includes it in Ruff and Mypy targets, `mypy.ini` resolves its source directory,
and the developer `make api-lint` / `make api-typecheck` targets include it.
Existing required test, security, service and release gates still apply.

## Separate artifact images

Both Dockerfiles use repository-root build context and the existing immutable
Python 3.14.7 Alpine base digest:

```bash
docker build -f apps/lab_executor/Dockerfile.candidate -t vulnweave-lab-candidate:local .
docker build -f apps/lab_executor/Dockerfile.evaluator -t vulnweave-lab-evaluator:local .
```

The candidate image contains only the fixed `hold.py`, `launch.py` and `relay.py`
artifacts under `/opt/lab`. The evaluator image contains only `hold.py` and
`evaluator.py` there. Both run as `10001:10001` and start the bounded holder with
`python -I -B -S /opt/lab/hold.py`. The candidate's submitted application is supplied
through bounded stdin into guest tmpfs at `/tmp/app.py`; it is never mounted
from the host or copied from the repository into an image.
No source repository, credential, qualification key or submitted candidate is
included by these Dockerfile copy instructions.

The distinct role labels and artifact sets keep the images separate. Operator
profiles require distinct immutable `@sha256:` candidate and evaluator image
references; local development tags are not qualification identities. CI image
build smoke checks only build the artifacts. They do not exercise or qualify the
Linux executor lane.

## Operator prerequisites

Native execution requires a separately prepared Linux AMD64 environment with
rootless Docker and the `runsc` runtime for **both** containers. The profile binds
the exact candidate/evaluator images, executor/relay/evaluator artifact digests
and isolation-environment digest. It also fixes one CPU and 256 MiB memory per
container, bounded writable space and PIDs, a 600-second execution budget and the
fixed separate evaluator/relay protocol. Runtime isolation, resource limits,
network denial, cancellation, cleanup and host-crash bounds must be measured in
that exact environment; an image build or mocked protocol test does not prove them.

Execution is disabled by default: `REPOCHECK_LAB_EXECUTION=false`. An operator
must separately configure the protected public issuer-key file through
`REPOCHECK_LAB_QUALIFICATION_KEYS`. The issuer must have the dedicated
`lab-native-execution-qualification-v1` purpose. Obtain real signed native
qualification evidence from that independent qualification process and import its
envelope through Lab administration. Neither registering a manifest nor checking
an operator box produces this evidence. Do not place issuer private keys in the
web app, local executor configuration, state file or images.

After server acceptance, an administrator receives a one-time `vwle_` executor
credential scoped to that qualification. It is not a general workspace API token.
Current expiry, revocation, trust and the global execution switch remain
authoritative for new work. Historical accepted receipts remain historical.

The protected public trust file uses
`{"schemaVersion":"lab-qualification-trust-v1","keys":[]}` as an empty,
non-authorizing starting shape. Each approved issuer entry has `keyId`,
`algorithm:"ed25519"`, an unpadded base64url 32-byte `publicKey`,
`purpose:"lab-native-execution-qualification-v1"` and boolean `revoked`.
The API rejects writable/unowned or symlinked trust paths. Populate this only
with independently approved issuer public keys; an empty file grants no
execution. Do not copy the D05 purpose or generate self-approved qualifications.

## Local profile and enrollment

Prepare an absolute-path JSON configuration, with exactly these fields:

| Field | Value |
|---|---|
| `schemaVersion` | `lab-executor-local-v1` |
| `profileId` | Actual registered profile UUID |
| `manifestDigest` | Actual registered `sha256:` manifest digest |
| `manifest` | Complete registered manifest object, unchanged |
| `dockerBinary` | Absolute operator-owned Docker executable path |
| `dockerSocket` | Absolute explicit rootless Docker socket path |
| `workRoot` | Absolute private executor workspace path |
| `ownerId` | Dedicated local executor-owner UUID |

The installed source fingerprint and relay/evaluator artifact hashes must match
the manifest. Paths must not traverse symlinks. Use an operator-owned private
directory for the profile, state and work root; do not share state with another
executor or repoint it at another daemon. The CLI does not discover a Docker
socket or provide native qualification.

Before authoring a manifest, collect actual source and isolation-environment
metadata explicitly on that host:

```bash
python -m repocheck_lab_executor describe \
  --docker-binary /usr/bin/docker \
  --docker-socket /run/user/1000/docker.sock \
  --home /home/lab/private/describe
```

This performs bounded Docker/runtime metadata reads and local file hashing. It
does not create a container, run a candidate or qualify an environment. Its
`nativeQualification` is null. Use actual immutable image references from your
separate artifact build; the description does not invent them. Freeze installed
executor sources before issuing the manifest and native qualification: changing
any package source changes `executorArtifactDigest`.

For example, in Bash on the separately prepared executor host, provide the
one-time credential through stdin rather than argv or an exported environment
variable:

```bash
read -r -s -p 'Qualification-scoped executor credential: ' lab_executor_credential
printf '\n'
printf '%s\n' "$lab_executor_credential" | python -m repocheck_lab_executor enroll \
  --state /home/lab/private/lab-state.json \
  --server https://vulnweave.example.invalid \
  --profile-config /home/lab/private/lab-profile.json \
  --token-stdin
unset lab_executor_credential
```

Replace the example origin and private paths with the actual operator-provisioned
values. Enrollment validates the local profile and qualification-scoped server
binding. State contains the machine credential and must remain private.

Process one queued provided candidate, or remain in the explicit polling loop:

```bash
python -m repocheck_lab_executor run --state /home/lab/private/lab-state.json --once
python -m repocheck_lab_executor run --state /home/lab/private/lab-state.json
```

`--allow-loopback-http` is an explicit local-test option, not a production HTTPS
replacement. No process starts until the operator runs the CLI. Use normal Lab
run cancellation or terminate the executor with SIGINT/SIGTERM; preserve its
private state for recovery and exact receipt retry. Do not delete an active
workspace or state file to force another claim.

This README describes source interfaces and required operator setup. Protocol
fixtures, source tests and container build smoke results are not native
qualification, accepted benchmark evidence or release approval.
