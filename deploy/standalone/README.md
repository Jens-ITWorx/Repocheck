# Standalone production deployment

## Automatic repository scan pilot

The standalone source poller processes the first-parent commits of one approved
branch in order. It updates verified inventory, issues a repository-scoped
Trivy run, and advances its cursor after the worker completes the scan or after
the commit is [recorded as failed](#daily-rescan-and-failed-commits).
Assessment is limited to passive dependency observations. The poller has no
Git write, merge, or deployment permission.

Run the poller under the project owner's scheduler every minute. Keep the
state directory root-owned with mode `0700` on the persistent stack share.
Install `scripts/standalone_source_poll.py`, `source-scan.sh`,
`source-db-refresh.sh` and the manifest-pinned Trivy binary there. Install
`source-schedule.sh` as a dedicated scheduled entry on the host (for example the Unraid User Scripts plugin). It checks
the database every ten minutes and refreshes the official copy when less than
four hours remain. Both operations use the same local lock.
The scanner needs Linux mount, PID and network namespaces and runs Trivy in an
unprivileged offline chroot. Its JSON output is restricted to 16 MiB.

Use the ordinary inventory and scan APIs to create the branch record and a
repository-bound Trivy profile trust. Grant exactly one dedicated Collector
identity inventory verification and the scopes `inventory:write`,
`scan-runs:write`, `scan-receipts:write` and `scans:ingest`. Retire the separate
profile provisioner credential after setup. Put the Collector token in
`producer-token` with mode `0600`. Use a repository read-only deploy key for a
private Gitea source. Put it in `source-key` with mode `0600` and install the
trusted Gitea host key in `known-hosts`. The process does not load workstation or
host Git credentials.

The root-owned `config.json` contains the following fields.

| Field | Binding |
|---|---|
| `schemaVersion` | `standalone-source-poll-v1` |
| `remote`, `ref`, `anchor` | Approved Gitea clone URL, exact `refs/heads/…` and starting full commit SHA |
| `organisation`, `project`, `repository`, `branch` | Exact Repocheck inventory UUIDs |
| `actor`, `trust`, `profileDigest` | Dedicated Collector UUID, repository-scoped trust UUID and profile digest |

Use an uninitialized Repocheck branch record and choose the existing Gitea head
as the anchor. The first new commit starts the first scan. Keep the anchor in
the branch history and prevent branch rewrites. The poller refuses an unrelated
history, more than 100 pending commits, a changed binding, or a head changed by
another verifier. The profile uses only `vulnerability_library` and
`vulnerability_os` analyzers, whole-repository coverage and empty filters. Its
artifact digest is the SHA-256 of the installed scanner binary.

```sh
/usr/bin/python3 -IB "$root/standalone_source_poll.py" "$root"
/bin/bash -p "$root/source-db-refresh.sh" "$root"
```

### Daily rescan and failed commits

New advisories also apply to code that did not change. When the branch has no
new commits and its last completed scan is 24 hours old, the poller issues a new
run for the same branch head. A commit that arrives during that scan is scanned
right after it. A journal without a scan time, such as one from an earlier
release, is due at once.

A commit gets three scan attempts. After the third, or after a terminal worker
failure, the poller records the commit, the cause and the time under `failure`
in `status.json` and under `failed` in the journal, and continues with the next
commit. Every scan covers the whole tree, so the next completed scan also covers
the changes of the failed commit. A failed branch head is tried again every six
hours. `failure` is cleared by the next completed scan; `failed` keeps the last
50 commits that have no completed scan since. Integrity errors, such as a
rewritten branch or a head moved by another verifier, still stop the poller.

`--health` reads `status.json` without taking the lock. It prints one line and
exits with status 1 in these cases:

- no tick has finished for two hours, for example because `PAUSED` was left
  behind, the scheduler entry is gone or the host is short of memory;
- the most recent scan failed;
- every tick has failed for 30 minutes;
- the last completed scan is older than 36 hours.

```sh
/usr/bin/python3 -IB "$root/standalone_source_poll.py" "$root" --health
```

Call it from the scheduled [health check](#operator-alerts), not from the
poller's own schedule: a poller that no longer runs cannot report itself.

### Pull request evidence

The same poller can produce the scans that
[Gitea pull request checks](../../docs/gitea-checks.md) compare. It is off
unless `config.json` contains the optional field below. Without the field, the
poller behaves as before and its journal binding is unchanged. The binding also
ignores this field, so enabling it keeps the existing journal and cursor.

| Field | Binding |
|---|---|
| `pullRequests.enabled` | `true` to scan pull request commits, `false` to stop |
| `pullRequests.branch` | UUID of a dedicated, untracked Repocheck branch record of the same repository, such as `refs/pull/*/head` |

Create the extra branch record with the ordinary inventory API
(`isTracked: false`) and leave it uninitialized. Its head records each
pull request commit that the poller scanned, so its findings stay out of the
tracked branch roll-up. The configured branch head never moves to a pull
request commit. The Collector needs no additional scope or Gitea token.

The poller only considers pull requests when the branch backlog is drained and
no branch scan or daily rescan is pending or due. It then reads the oldest 20 waiting checks of the
bound repository from `GET /api/v2/repositories/{id}/pull-request-scan-targets`.
That route requires `scan-runs:write` and the inventory verifier grant for the
repository. For each check, it scans the head commit first and then the merge base.
It skips a commit that already has a completed scan with the configured profile,
fork pull requests, and commits that failed in this lane before. It fetches at most three
`refs/pull/<n>/head` refs per tick with the read-only deploy key. It uses a
commit only when Gitea's pull ref still equals the recorded head and the merge
base is an ancestor of that head. A moved head waits for the check opened by
the next webhook. At most one pull request commit is scanned per tick, with
the same issued run, offline scan, journal and replay rules as the branch.

A revision keeps the provenance of its first registration. The pull request
head is registered with `refs/pull/<n>/head`, and a commit already reachable
from the configured branch uses that branch's ref. The journal records commits
first registered through a pull ref. If such a commit later reaches the branch,
for example by a fast-forward merge, the branch scan reuses that registration.
A worker failure or exhausted retries of a pull request commit are recorded
under `pullRequests.failed`; that check then ends as missing evidence while
other pull requests continue. A branch record moved by another verifier is
refused with `pull_request_branch_drift`. `status.json` names the pull
request number, role (`head` or `baseline`) and commit of pull request scans.

The journal and any pending report are written before submitting the receipt
and upload. A restart consults issuer-scoped scan status and resumes the same
run or replays the same upload. Uncertain issuance waits out the lease before
retry. Check `status.json` for the latest completed scan and evidence
IDs. For a live recovery rehearsal, create `PAUSED`, acquire the producer lock
to confirm the current tick has ended, and push test commits. Remove `PAUSED`
and verify the scheduler drains the commits in order and preserves completed
scan IDs. Disabling the schedule or restoring the previous app release leaves
the cursor, pending report, and accepted evidence intact.

Repocheck can be installed and operated directly on a Linux/amd64 Docker host.
The deployment uses a private Compose project, an operator-managed HTTPS
reverse proxy and a confidential OIDC client. The release host can be separate
from the build and validation host. The Compose project, persistent state,
registry, proxy and identity-provider configuration belong to the operator.

## Prepare images and evidence

Check out the reviewed release commit on an isolated Linux build host. Install
the pinned Python and Node dependencies as described in the repository README
and run `bash scripts/standalone_validate.sh`. This starts isolated disposable
PostgreSQL, MinIO and Redis instances and runs the repository's `full` profile.
With Playwright and its Chromium executable installed, run
`bash scripts/standalone_validate.sh --browser` to add both the workspace and
the isolated TLS/OIDC browser journeys before the test services are removed.
Use `bash scripts/standalone_validate.sh --worker` to add the production-mode
worker, evidence verification and recovery of an expired job without Redis.
From a regular Git clone, use `bash scripts/standalone_validate.sh --demo` to
seed and exercise the synthetic demo in a disposable, loopback-only Compose
project. The run writes the Overview screenshot to `.git/evidence/demo-overview.png`.
Use `bash scripts/standalone_validate.sh --release` in a regular Git clone to
run the full profile, workspace and OIDC browser journeys, worker acceptance
and demo in one disposable Compose project. Configure the pinned Playwright
runtime before the run. The script stops on the first failure and reports a
failed cleanup as an error.
Retain the Git revision, logs and exit status. For the production image set,
build and scan the exact images and retain their IDs, SBOMs and scan reports.
Build the six repository recipes with `bash scripts/standalone_build.sh FULL_GIT_COMMIT`.
The builder exports only the selected Git tree, labels each Linux image with
its commit and tree, and prints the six image entries for the private
[environment file](stack.env.example) after the complete build. API and worker
are built without cache, because they take their Alpine fixes from an unpinned
`apk upgrade`. The other images pin exact package versions. Alpine removes
superseded versions, so a build that cannot install a pin needs that pin raised.

| Image | Dockerfile | Build context |
|---|---|---|
| API | `apps/api/Dockerfile` | `apps/api` |
| Web | `apps/web/Dockerfile` | repository root |
| Worker | `services/worker/Dockerfile` | repository root |
| PostgreSQL | `deploy/postgres/Dockerfile` | `deploy/postgres` |
| Redis | `deploy/redis/Dockerfile` | `deploy/redis` |
| MinIO | `deploy/minio/Dockerfile` | `deploy/minio` |

Use Buildx with `--platform linux/amd64 --load` when producing local Docker
images. Record `docker image inspect --format '{{.Id}}' IMAGE` after the build.
Use repository digests when publishing to a registry, or transfer reviewed
Docker archives and verify their checksums and loaded image IDs on the
deployment host. Import the images before starting the stack. The operator
command takes immutable registry references or full local image IDs and checks
the loaded image platform, running image IDs and all six health checks.

Run the real browser and OIDC login journey, a representative Trivy ingest and
worker result, the release self-scan and the isolated restore rehearsal before
production acceptance. Keep the results for the same source revision and image
set. The basic repository check does not run the live acceptance journeys.

## Prepare configuration and data

- Copy [stack.env.example](stack.env.example) outside the checkout with mode
  `0600`. Set the absolute state path, image references, HTTPS origin, issuer and
  confidential client ID. Set dedicated database, Redis and MinIO application
  credentials. Generate and retain the persistent scan fingerprint key with
  its key ID. Preserve both when moving an existing installation.
- Create `postgres/`, `minio/` and `secrets/` under `REPOCHECK_STACK_DIR`. The
  data directories must be writable by UID/GID `70:70` and `10001:10001`
  respectively. Keep the host-side state directory private. Prepare the six
  read-only secret files listed below. Give the indicated container UID read
  access and prevent access by unrelated accounts.
- Register the exact redirect `https://<public-origin>/api/auth/callback/authentik`
  with Authorization Code, S256 PKCE, RS256 and the `roles` claim. Follow the
  [OIDC and proxy contract](../../docs/operations-and-deployment.md#native-human-sign-in)
  for issuer, roles, callback redaction and session controls. Route only the
  web service through HTTPS. A host proxy can connect to
  `http://127.0.0.1:3000` or the selected loopback port. If the proxy itself is
  a container, attach only that proxy to the standalone `ingress` network and
  use `http://web:3000`. Keep the API, worker and storage networks private.

| File in `secrets/` | Reader | Contents |
|---|---|---|
| `postgres-admin-password` | 70 | PostgreSQL administrator password |
| `minio-root-user` | 10001 | MinIO administrative access key |
| `minio-root-password` | 10001 | MinIO administrative secret key |
| `redis-server-configuration` | 10001 | Private Redis server configuration |
| `redis-health-credential` | 10001 | The same Redis password used in the configuration and application URL |
| `oidc-client-secret` | 10001, API only | Confidential OIDC client secret |

Use a private Redis configuration with these directives, replacing the
password with a random hex token. Redis is a disposable wakeup queue.

```text
bind 0.0.0.0
protected-mode yes
port 6379
requirepass REPLACE_WITH_PASSWORD
save ""
appendonly no
maxmemory 128mb
maxmemory-policy noeviction
dir /tmp
```

## Install

Use the same explicit Docker context, environment file and project name for
all operator commands. Run these from the release checkout.

```sh
python3 scripts/standalone_deploy.py --env-file /etc/repocheck/stack.env check
python3 scripts/standalone_deploy.py --env-file /etc/repocheck/stack.env data-up
```

On a new PostgreSQL data directory, initialise the application role from an
interactive administrator session on the private database container:

```sh
docker compose -f deploy/standalone/compose.yml --env-file /etc/repocheck/stack.env exec postgres psql -U postgres -d repocheck
```

```sql
CREATE ROLE repocheck_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
\password repocheck_app
GRANT CONNECT ON DATABASE repocheck TO repocheck_app;
GRANT USAGE, CREATE ON SCHEMA public TO repocheck_app;
```

Use the same password in the environment file's database URL. For an existing
restored installation, inspect and retain the application role and object
ownership before migrating. Reconcile conflicting role or schema state
explicitly.

On an empty object store, use a verified MinIO client on the project's
`data_private` network. Configure an administrator alias to
`http://minio:9000` in the operator's private client configuration. Create
the `repocheck-evidence` bucket, create a dedicated application user, then
attach [the bucket policy](evidence-policy.json). The matching commands
are `mc mb`, `mc admin user add`, `mc admin policy create` and
`mc admin policy attach ... --user=...`. Use a private operator session and
protected credential input. The API and worker receive the dedicated user,
and their readiness checks require access to this bucket. For an existing
MinIO snapshot, retain its bucket, IAM state and matching credentials.
See the [MinIO user and policy procedure](https://github.com/minio/minio/blob/master/docs/multi-user/README.md).

Start and verify the full stack:

```sh
python3 scripts/standalone_deploy.py --env-file /etc/repocheck/stack.env up
python3 scripts/standalone_deploy.py --env-file /etc/repocheck/stack.env status
```

Host-specific settings, such as memory limits or attaching only the web
service to an existing proxy network, belong in private Compose override
files next to the environment file. Pass each with `--override FILE` (mode
`0600`, no symlink) to every command, in the same order. The command
validates the merged configuration, so an override cannot publish the API,
worker or storage services.

API startup applies the packaged migrations. Create the first organisation and
provision the first administrator using the offline commands documented in
[operations](../../docs/operations-and-deployment.md#native-human-sign-in).
Run those commands using `docker compose exec api` and the same Compose file.
Open the configured HTTPS origin and verify the actual SSO login, role and
organisation assignment. The operator may opt in to Collector contact,
Collector inventory and scoped MCP by setting the corresponding switches.
Use [Collector acceptance](../../docs/collector-protocol.md) and
[MCP acceptance](../../docs/agent-mcp.md) with scoped identities.

## Threat intelligence

Without threat intelligence a Finding scores at most 35: known exploitation (CISA
KEV) and exploit probability (FIRST EPSS) stay unknown. Enabling it takes three
deliberate steps:

1. Give the worker an outbound network with a private override (mode `0600`),
   for example `/etc/repocheck/feeds.json`:

   ```json
   {
     "services": {"worker": {"networks": ["feed_egress"]}},
     "networks": {"feed_egress": {}}
   }
   ```

2. Set `REPOCHECK_INTELLIGENCE_REFRESH=true` in the environment file, then run
   `check` and `up` with `--override /etc/repocheck/feeds.json` after the
   existing overrides. The command refuses the switch without an outbound worker
   network. Keep the override in every later command.
3. Sign in as administrator and enable both feeds in Settings → Intelligence.
   Leave the EPSS selection empty to follow the active CVE findings.

The worker then downloads the KEV catalogue from `www.cisa.gov` once a day and
looks up CVE identifiers at `api.first.org`, at most once an hour. FIRST sees the
CVE identifiers and your address. The worker updates scores in small batches
after a successful refresh; Settings → Intelligence shows the last success and
error.

The override opens general outbound access for the worker, including your LAN: a
Docker network cannot be limited to two host names. Use the host firewall if you
need that limit. PostgreSQL, MinIO and Redis stay on the internal network.

To undo it, disable the feeds, set the switch to `false` and remove the override.
Retained scores and snapshots stay. Before rolling back to a release from before
this section, disable EPSS or give it a fixed selection: that release reports an
empty enabled selection as invalid. It also accepts KEV catalogues of at most 48
hours old, so Findings that were scored with an older catalogue fail their
integrity check there until you return to this release.

## Release retention

Each staged release directory holds a source checkout, an image tarball and
a Trivy scan cache, about 2 GiB in total. `prune-releases.sh` keeps the live
release, its rollback target (the revision in the live release's
`previous.env`) and the newest `--keep` releases (default 3). It removes all
other release directories and the scan cache of every kept release except
the live one. It holds `.release.lock`, refuses to run when the live release
directory is missing, and only deletes with `--apply`:

```sh
deploy/standalone/prune-releases.sh --stack-dir /srv/repocheck-standalone
deploy/standalone/prune-releases.sh --stack-dir /srv/repocheck-standalone --apply
```

Run it after a release is accepted.

## Operator alerts

[`alert.sh`](alert.sh) sends a notification to an ntfy topic when a check
changes state: once when it starts failing, again every six hours while it
keeps failing, and once when it recovers. Copy
[`alert.env.example`](alert.env.example) to `/etc/repocheck/alert.env`
(mode `0600`), point it at a write-only ntfy user and a private password file,
and send a test notification:

```sh
deploy/standalone/alert.sh --test
```

Call it from every scheduled check with the check name and its outcome, for
example `alert.sh health fail "api unhealthy"` or `alert.sh backup ok`. Use
the same names for the health check (every five minutes), the daily backup
and the weekly restore test so that each has its own state. A failed
delivery exits with status 3 and keeps the previous state, so the next run
retries. Subscribe with a separate read-only ntfy user.

If the source poller is installed, let the health check report it under its own
name. `$poller` is the poller's state directory:

```sh
if problem=$(timeout 20 /usr/bin/python3 -IB "$poller/standalone_source_poll.py" "$poller" --health); then
  alert.sh source-poller ok
else
  alert.sh source-poller fail "${problem:-The source poller health check did not run.}"
fi
```

## Hide or restore projects in the active portfolio

Use the production API container's offline project archive command with a
private JSON file containing an array of exact `{"id":"…","name":"…"}` pairs.
Run `python -m repocheck_api.browse.project_archive archive --organisation-id ID
--targets FILE` first. Review the tenant, target file and number of changes.
Apply the identical request with `--apply-plan-sha256` set to the returned
digest. The command refuses changed project identities or archive states and
audits each transition. Use `restore` with the same target file and a newly
reviewed plan to return the projects to the active portfolio.

Restore remains possible because the project, repositories, scan runs,
findings and evidence retain their identities. Existing captures and audit
events remain historical records. Review any separately configured scan
schedules before changing visibility.

## Update, restore and move an installation

Take an encrypted database and evidence backup using [the existing backup
tools](../backup/README.md) before an update or cutover. Set `PG_CONTAINER` to
the exact PostgreSQL container ID from `docker compose ps -q postgres`, set
`EVIDENCE_DIR` to the standalone MinIO bind directory and point
`REPOCHECK_BACKUP_ENV` to a protected operator file. Keep the key separately
from the backup. Use the same backup configuration for the restore test and
retain its passing receipt. Set `RESTORE_VERIFY_API_IMAGE` to the reviewed
digest or full loaded image ID for evidence-byte verification. Schedule the
backup and the read-only freshness probe using the host's local scheduler.

For an update, save the previous private configuration, verify
`scripts/check_upgrade_path.py` for the two revisions, and rehearse the
upgrade against a restored copy before changing the production environment
file. Import the exact new images, update their pins and run `up` and
`status`. Verify HTTPS, SSO, persisted data, live ingest and worker behavior
against the new release. Retain the previous commit in the operator's Git
checkout, its image pins and its private environment file.

To return to the previous images using the same Compose project and state
directory, use the saved configuration:

```sh
python3 scripts/standalone_deploy.py --env-file /etc/repocheck/previous.env rollback
```

The command compares the actual PostgreSQL and MinIO mounts with the saved
configuration and reads PostgreSQL's migration revision through a read-only
session. It starts the prior images only on the same storage and compatible
schema. Keep the project release lock for the entire rollout or rollback. If
the schema has advanced, restore the verified pre-upgrade snapshot to clean
storage as described below.

To leave an existing installation in place while preparing a replacement, set
up a separate state directory and Compose project. Rehearse on a copy of the
backup. Use the restore test to verify the encrypted dump and the MinIO
snapshot. Stage the full evidence snapshot, including the MinIO IAM metadata,
in the new MinIO directory before starting MinIO. For the verified dump, use a
private Linux shell with `set -o pipefail` and the operator paths to the
verified recovery point and key. For a fresh standalone database whose
application role is `repocheck_app`, use the same Compose project:

```sh
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass "file:$KEY_FILE" \
  -in "$BACKUP_POINT/database.dump.enc" |
  docker compose -f deploy/standalone/compose.yml --env-file /etc/repocheck/stack.env \
    exec -T postgres pg_restore -U postgres --dbname=repocheck \
    --role=repocheck_app --no-owner --no-acl --exit-on-error --single-transaction
```

Use the fresh target's actual application role if it differs. Verify row counts,
Alembic revision and referenced objects before starting the candidate API. Never
attach two running database or MinIO containers to the same data directory.

For an existing managed installation, record the written transfer of release
ownership and the project's release lock before the first production switch.
The outgoing deployment owner fences its writers for this application. The
standalone owner records the previous image identities, ingress target and
verified recovery point under that same transfer.

For final cutover, pause writes at the old installation, capture and verify a
fresh recovery point, apply it on the new installation, and switch the HTTPS
proxy after validation. If the new instance has accepted writes, reconcile or
preserve those writes before routing back. The previous installation and its
original data remain the recovery source until the cutover is accepted.

## Migrate a VulnWeave-named installation to Repocheck names

Installations created before the rename use the Compose project
`vulnweave-standalone`, the state directory `.../vulnweave-standalone`, the
PostgreSQL database and application role `vulnweave`/`vulnweave_app`, the
bucket `vulnweave-evidence`, the cookies `__Host-vulnweave_*` and
`VULNWEAVE_*` keys in the environment file. Releases from the rename onwards
only accept the Repocheck names. Migrate in one maintenance window. The
migration keeps every database row, evidence object and scan ID. It signs
everyone out once, because the session cookie name changes. The image
labels `dev.vulnweave.*`, Git ref namespaces, schema identifiers and token
prefixes are contract identifiers and keep their names.

The example uses the Tower paths. `OLD` is the existing state directory and
`NEW` its sibling on the same file system, so the move is a rename and not a
copy.

| Item | Before | After |
|---|---|---|
| State directory | `OLD=/mnt/itworx-managed-appdata/vulnweave-standalone` | `NEW=/mnt/itworx-managed-appdata/repocheck-standalone` |
| Compose project and containers | `vulnweave-standalone`, `vulnweave-standalone-<service>-1` | `repocheck-standalone`, `repocheck-standalone-<service>-1` |
| Database and application role | `vulnweave`, existing role | `repocheck`, `repocheck_app` |
| Evidence bucket and policy | `vulnweave-evidence` | `repocheck-evidence` with [evidence-policy.json](evidence-policy.json) |
| Environment keys | `VULNWEAVE_*` | `REPOCHECK_*`, with the new state path and database URL |
| Proxy alias in the edge override | `vulnweave-standalone-edge` | add `repocheck-standalone-edge`, keep the old alias until the proxy host points to the new one |
| Backup and health jobs | `vulnweave-backup.sh`, `vulnweave_api` modules | `repocheck-backup.sh`, `repocheck_api` modules |
| Source poller | `OLD/source-poller`, old Gitea remote | `NEW/source-poller`, re-enrolled on the renamed repository |

### Prepare (no downtime)

1. Stage the release in `OLD/releases/<commit>/`: a Git bundle and checkout of
   the reviewed commit, `scripts/standalone_build.sh <commit>`, an offline Trivy
   image scan with SBOMs, and `docker image save` of the six images with their
   checksum. Verify `scripts/check_upgrade_path.py <live-commit> <commit>`.
   Use a live commit from the same history: after a history rewrite, use
   the rewritten commit with the identical tree.
2. Run the existing backup job and the restore test on its snapshot. Record the
   snapshot as the release's `recovery-point` and keep the passing receipt.
3. Write `candidate.env` with mode `0600`: rename every `VULNWEAVE_` key to
   `REPOCHECK_`, set `REPOCHECK_STACK_DIR=NEW`, change the database URL to
   user `repocheck_app` and path `/repocheck` (same password), and set the six
   new image IDs, release commit and tree. Keep the live `stack.env`
   unchanged as `previous.env`. Copy the edge and memory overrides to the
   release directory, adding the new alias to the edge override.
4. Run `standalone_deploy.py --project repocheck-standalone --override ...
   --env-file candidate.env check` from the release checkout.
5. Prepare the new backup, health and restore jobs, the new poller files and
   the scheduler entry. Keep them disabled.

### Cut over (maintenance window)

1. Pause the source poller (create `PAUSED`), wait for its lock, and disable the
   backup, health and restore jobs. Hold `OLD/.release.lock` for the whole
   window.
2. Take a fresh backup and restore test. Stop if either fails.
3. Stop `web`, `worker` and `api` of the old project. In the old PostgreSQL
   container, as `postgres` on database `postgres`, run
   `ALTER DATABASE vulnweave RENAME TO repocheck;` and
   `ALTER ROLE <old-role> RENAME TO repocheck_app;`. SCRAM passwords survive a
   role rename. Verify the owner of the tables and the role's password hash type.
4. `docker compose -p vulnweave-standalone ... down` (bind data stays), then
   `mv OLD NEW` and install `candidate.env` as `NEW/stack.env`.
5. Start only the data services: `standalone_deploy.py --project
   repocheck-standalone --override ... --env-file NEW/stack.env data-up`.
6. Copy the evidence bucket with a verified MinIO client on the project's
   `data_private` network: `mc mb` `repocheck-evidence`, apply the same
   versioning and lock settings as the old bucket, `mc mirror --preserve`, and
   compare the object count, sizes and ETags. Create the policy from
   [evidence-policy.json](evidence-policy.json), attach it to the application
   user and detach the old bucket policy. Keep `vulnweave-evidence` read-only
   until the migration is accepted.
7. `standalone_deploy.py ... up` and `status`. The API applies the pending
   migrations at startup. Check HTTPS, sign-in (everyone signs in again),
   an existing finding with evidence, the worker and the queue.
8. Run the new backup job and the restore test against the new bucket. Record
   the receipt. Enable the new backup, health and restore jobs.
9. Install the new poller in `NEW/source-poller` and check that it compiles
   with the host's Python. Re-enroll it on the renamed Gitea remote while
   `PAUSED` is present, the poll lock is free and no scan is pending. Keep the
   branch record: a repository allows one record per ref, so a new record for
   the same branch is refused. Archive `config.json`, `journal.json`,
   `enrollment.jsonl` and `status.json`, change only `remote` in `config.json`,
   and write `journal.json` with the same cursor, last scan, evidence and head
   and the binding recomputed from the new configuration. Append the change to
   `enrollment.jsonl`. Update the scheduler line to the new path, remove
   `PAUSED` and check that the next push is scanned.

### Roll back

Before accepting the new installation, return to the old one with the old
release checkout and its saved files.

1. Pause the poller and stop `web`, `worker` and `api` of
   `repocheck-standalone`.
2. If the schema advanced, run the candidate API image with `alembic downgrade
   <previous-revision>` on the same database. If the downgrade is refused,
   restore the recovery point to clean storage as described above.
3. Rename the database and role back, `down` the new project, `mv NEW OLD`,
   and restore `previous.env` as `OLD/stack.env`.
4. Start the old project from the old release checkout with the old overrides
   and verify all six health checks and the proxy route. The application
   user keeps access to `vulnweave-evidence`: re-attach the old policy if it
   was detached.
5. Re-enable the old jobs and the old poller configuration. Evidence written
   to `repocheck-evidence` after the cutover must be copied back first.

After acceptance, remove the old bucket, policy and jobs, and point the proxy
host to `repocheck-standalone-edge` before removing the old alias.
