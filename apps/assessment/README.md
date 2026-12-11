# Public repository assessment executor

This package fetches public GitHub source as hostile data and runs the fixed
`external-quick-offline-v1` scanner inside a separately qualified Linux amd64,
rootless Docker environment. It uses the existing API evidence/ingest/worker
pipeline. The human workflow is available at `/assessments`.

Native dispatch requires authentic purpose-specific signed qualification, retained
native evidence and configured secret-projection HMAC material. The default
`EXTERNAL_EXECUTOR_UNQUALIFIED` state is intentional until that evidence exists.
Source tests, protocol fixtures and an approved profile do not supply it. The
complete trust contract is in
[the external assessment specification](../../docs/external-assessment-sandbox.md).

The API's operator trust file must be mounted read-only at its configured absolute
path. `deploy/assessment/compose.api.override.json` is an optional reviewable
Compose overlay for that API-only configuration; set its public trust-file source
through the deployment owner's supported profile transition. The host executor
runs separately. No Docker socket or daemon credential belongs in the API service.
The overlay keeps dispatch false unless explicitly configured after qualification.

## Prepare the measured profile

Run the host executor as a non-root Linux user. Install this package in its own
Python 3.14 environment. Prepare a supported rootless local Docker daemon with
cgroups v2, memory/CPU/PID limits and seccomp. The socket must belong to that user.
The operator's private work/config directories must have mode 0700; configuration
and state files have mode 0600. Absolute paths cannot traverse symlinks.

The scanner image is built from this directory with the pinned Python and Trivy
artifacts in `Dockerfile`. Supply `offline-cache/db/{trivy.db,metadata.json}` and
`offline-cache/java-db/{trivy-java.db,metadata.json}` in the build context. This
directory is ignored by Git. The image contains those measured read-only inputs
and fixed configuration; it has no Docker client/socket, host mounts or API
credentials. Distribute the image through the existing release workflow and use
its immutable repository manifest digest, not a tag or image-config digest.

```sh
python -m pip install ./apps/assessment
python -m repocheck_assessment.main prepare-profile \
  --image-reference registry.example/assessment-scanner@sha256:REPLACE_WITH_MANIFEST_SHA256 \
  --binary /private/measured/trivy \
  --cache /private/measured/offline-cache \
  --docker-binary /usr/bin/docker \
  --docker-socket /run/user/10001/docker.sock \
  --work-root /private/assessment/work \
  --local-config /private/assessment/config/profile.json
```

The command measures the local Docker binary and daemon through read-only
requests, plus the scanner binary, offline DBs and executor source bundle. The
public manifest goes to stdout; local paths go only into the private config.
Replace the example paths and digest with the operator's actual measured inputs.
Approve that public manifest in the platform, then import authentic qualification
for its exact manifest and environment. This package creates no signing keys.

## Enroll and run

After successful qualification import, transfer the once-displayed executor
credential through stdin. Keep credentials out of arguments, source, manifests,
URLs and logs.

```sh
python -m repocheck_assessment.main enroll \
  --state /private/assessment/config/state.json \
  --profile-config /private/assessment/config/profile.json \
  --server https://security.example --token-stdin

python -m repocheck_assessment.main run \
  --state /private/assessment/config/state.json \
  --profile-config /private/assessment/config/profile.json
```

Use `--once` for a single queued attempt or an idle check. An exclusive state lock
remains held through cancellation, thread completion and final cleanup. The main
loop renews the lease while the separate worker fetches and scans. Revocation,
qualification expiry, source mismatch or a stale attempt cannot authorize a new
upload. Accepted lost-ACK uploads replay the original receipt.

The fetcher validates public GitHub API/codeload DNS, numeric peers, TLS, redirects
and deadlines. Extraction rejects unsafe paths, collisions, links, sparse files
and resource overflows. The fixed scanner uses offline inputs, source read-only
in an owned named volume, a 32 MiB tmpfs output volume and 64 MiB private noexec
scratch. A trusted 600s holder keeps the tmpfs volumes mounted through report
collection; the scanner has its own 300s watchdog. A separate parent-death guardian
owns failure cleanup without any API credential. Resource names and labels are
journaled before creation; cleanup checks the exact daemon environment and local
job/attempt ownership. A changed environment requires operator recovery rather
than deleting resources on an unrecognized daemon.

The source/archive/transfer files are removed after an attempt. Only bounded
private report/manifest material remains while upload acknowledgement is uncertain.
Restart validates those artifacts before replay; corrupt output fails the original
attempt and cannot establish clean coverage. An acknowledged/rejected terminal
state also recovers after its workspace was already removed. Scanner output and
source are never printed as diagnostics. The quick profile leaves license,
build/test and reachability assessment unproven.

The fixed flags follow the pinned
[Trivy 0.75 filesystem contract](https://trivy.dev/docs/v0.75/guide/references/configuration/cli/trivy_filesystem/).
Misconfiguration checks fall back to the checks embedded in that measured binary;
runtime downloads remain disabled. See the
[pinned built-in-checks documentation](https://trivy.dev/docs/v0.75/guide/scanner/misconfiguration/check/builtin/).
Real Docker/Trivy/adversarial-source and parent-death qualification remains a
separate acceptance gate; the current local build does not claim that gate passed.
