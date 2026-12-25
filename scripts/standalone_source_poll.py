#!/usr/bin/env python3
"""Poll one configured Gitea branch and submit verified offline Trivy evidence.

Optionally, once the branch backlog is drained, scan the head and merge base of
waiting Gitea pull request checks of the same repository, one commit per tick.

An unchanged branch head is scanned again every day, because new advisories
apply to old code. ``--health`` reports whether the operator must act.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

UTC = UTC
SCANNER_VERSION = "0.75.0"
SOURCE = "standalone-source-poll-v1"
MAX_COMMITS = 100
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_OBJECT_BYTES = 1024 * 1024 * 1024
SCOPES = {"inventory:write", "scan-runs:write", "scan-receipts:write", "scans:ingest"}
ANALYZERS = ("vulnerability_library", "vulnerability_os")
GIT_DEST = "refs/vulnweave/observed"
PULL_DEST = "refs/vulnweave/pull"
MAX_PULL_FETCHES = 3
MAX_SCAN_TARGETS = 20
MAX_FAILED_PULL_COMMITS = 50
MAX_FAILED_COMMITS = 50
PROOF_TIME = 930
RESCAN_AFTER = timedelta(hours=24)
RETRY_FAILED_AFTER = timedelta(hours=6)
# Health limits: a silent poller, continuous errors, and a missed daily rescan.
MAX_POLL_AGE = timedelta(hours=2)
MAX_FAILING_TIME = timedelta(minutes=30)
MAX_SCAN_AGE = timedelta(hours=36)

# No API listener is added to the host. A fixed process in the API container
# speaks loopback HTTP. Requests, credentials and report bytes travel via stdin.
BRIDGE = """
import base64
import json
import sys
import httpx

try:
    data = json.load(sys.stdin)
    headers = {"Authorization": "Bearer " + data["token"]}
    with httpx.Client(base_url="http://127.0.0.1:8000", timeout=40,
                      trust_env=False, follow_redirects=False) as client:
        if data.get("report") is not None:
            headers["Idempotency-Key"] = data["key"]
            parts = {
                "metadata": (None, json.dumps(data["body"]).encode(), "application/json"),
                "report": ("report.json", base64.b64decode(data["report"], validate=True),
                           "application/octet-stream"),
            }
            response = client.post(data["path"], files=parts, headers=headers)
        elif data["body"] is None:
            response = client.get(data["path"], headers=headers)
        else:
            response = client.post(data["path"], json=data["body"], headers=headers)
        payload = {"status": response.status_code}
        if response.status_code in {200, 201}:
            payload["data"] = response.json()
        print(json.dumps(payload))
except Exception:
    sys.exit(1)
"""


class PollError(RuntimeError):
    """A fixed diagnostic code safe to put in the operational status."""


def require(condition, code):
    if not condition:
        raise PollError(code)


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git_sha(value):
    require(
        isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}", value),
        "invalid_git_commit",
    )
    return value


def identifier(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", value),
        "invalid_resource_id",
    )
    return value


def timestamp(value):
    result = datetime.fromisoformat(value)
    require(result.utcoffset() == timedelta(0), "invalid_timestamp")
    return result


def expect(row, **expected):
    require(
        all(row.get(key) == value for key, value in expected.items()),
        "api_binding_mismatch",
    )
    return row


def protected(path, *, secret=False):
    st = path.lstat()
    require(
        path.is_absolute()
        and path.resolve() == path
        and stat.S_ISREG(st.st_mode)
        and st.st_uid == os.geteuid()
        and st.st_mode & (0o077 if secret else 0o022) == 0,
        "unprotected_file",
    )
    return path


def require_fresh_database(root):
    try:
        db = root / "db"
        metadata_path = protected(db / "metadata.json")
        require(
            0 < metadata_path.stat().st_size <= 16384, "scanner_database_unavailable"
        )
        current = json.loads(metadata_path.read_bytes())
        now = datetime.now(UTC)
        require(
            current["Version"] == 2
            and now - timedelta(hours=24)
            <= timestamp(current["UpdatedAt"])
            <= timestamp(current["DownloadedAt"])
            <= now
            and now + timedelta(minutes=6) < timestamp(current["NextUpdate"]),
            "scanner_database_stale",
        )
        require(
            0 < protected(db / "trivy.db").stat().st_size <= 2**31,
            "scanner_database_unavailable",
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise PollError("scanner_database_unavailable") from exc


def write_atomic(path, data):
    temporary = path.with_suffix(path.suffix + ".next")
    with temporary.open("wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def health(root):
    """Name the first problem the operator must look at, or return None.

    This reads only the last written status. It takes no lock, so it also works
    while a scan runs, polling is paused or the scheduler skips its ticks.
    """
    now = datetime.now(UTC)
    paused = " (PAUSED is present)" if (root / "PAUSED").exists() else ""
    try:
        status = json.loads(protected(root / "status.json").read_bytes())
        polled = timestamp(status["at"])
        failure = status.get("failure")
        failing = status.get("failingSince")
        scanned = status.get("lastScanAt")
        if now - polled > MAX_POLL_AGE:
            return f"no poll finished since {polled:%Y-%m-%d %H:%M} UTC{paused}"
        if failure is not None:
            return f"scan of commit {failure['commit'][:12]} failed: {failure['code']}"
        if failing is not None and now - timestamp(failing) > MAX_FAILING_TIME:
            return (
                f"polling fails since {timestamp(failing):%Y-%m-%d %H:%M} UTC: "
                f"{status['state']}"
            )
        if scanned is not None and now - timestamp(scanned) > MAX_SCAN_AGE:
            return (
                "last completed scan was at "
                f"{timestamp(scanned):%Y-%m-%d %H:%M} UTC{paused}"
            )
    except (OSError, ValueError, KeyError, TypeError, PollError):
        return f"no readable poll status{paused}"
    return None


class Api:
    def __init__(self, token, root):
        self.token = token
        self.docker = [
            "/usr/bin/docker",
            "--host=unix:///var/run/docker.sock",
            "--config",
            str(root / "docker-client"),
        ]
        self.env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(root)}

    def __call__(self, path, body=None, *, report=None, key=None):
        require(
            path.startswith(("/api/v1/", "/api/v2/")) and "?" not in path,
            "invalid_api_path",
        )
        payload = {"path": path, "body": body, "token": self.token}
        if report is not None:
            payload.update(report=base64.b64encode(report).decode(), key=key)
        try:
            identity = (
                subprocess.check_output(  # noqa: S603 — pinned local socket and Compose service
                    [
                        *self.docker,
                        "inspect",
                        "--type=container",
                        "--format",
                        '{{.Id}} {{index .Config.Labels "com.docker.compose.project"}} '
                        '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Running}}',
                        "repocheck-standalone-api-1",
                    ],
                    env=self.env,
                    stderr=subprocess.DEVNULL,
                    timeout=8,
                )
                .decode()
                .split()
            )
            require(
                len(identity) == 4
                and re.fullmatch(r"[a-f0-9]{64}", identity[0])
                and identity[1:] == ["repocheck-standalone", "api", "true"],
                "unexpected_api_container",
            )
            proc = subprocess.run(  # noqa: S603 — fixed container and bridge; data on stdin
                [
                    *self.docker,
                    "exec",
                    "-i",
                    identity[0],
                    "python",
                    "-I",
                    "-B",
                    "-c",
                    BRIDGE,
                ],
                input=canonical(payload),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=self.env,
                check=True,
                timeout=65,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PollError("api_transport_unavailable") from exc
        response = json.loads(proc.stdout)
        status = response["status"]
        require(status in (200, 201), f"api_http_{int(status)}")
        return response["data"]


class Source:
    def __init__(self, root, config):
        self.git_dir = root / "objects.git"
        remote = urlsplit(config["remote"])
        require(
            remote.scheme in ("https", "ssh")
            and remote.hostname
            and re.fullmatch(r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git", remote.path)
            and not (remote.query or remote.fragment or remote.password)
            and remote.username == ("git" if remote.scheme == "ssh" else None),
            "invalid_git_remote",
        )
        self.remote = config["remote"]
        self.ref = config["ref"]
        require(
            re.fullmatch(r"refs/heads/[A-Za-z0-9][A-Za-z0-9_./-]{0,150}", self.ref),
            "invalid_git_branch",
        )
        self.env = {
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": str(root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_ALLOW_PROTOCOL": remote.scheme,
        }
        if remote.scheme == "ssh":
            key = protected(root / "source-key", secret=True)
            known = protected(root / "known-hosts")
            self.env["GIT_SSH_COMMAND"] = shlex.join(
                [
                    "/usr/bin/ssh",
                    "-F",
                    "/dev/null",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "GlobalKnownHostsFile=/dev/null",
                    "-o",
                    f"UserKnownHostsFile={known}",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "ForwardAgent=no",
                    "-o",
                    "ClearAllForwardings=yes",
                    "-o",
                    "ConnectTimeout=10",
                    "-i",
                    str(key),
                ]
            )
        if not self.git_dir.exists():
            self.command("init", "--bare", str(self.git_dir), init=True)
        self.command("check-ref-format", self.ref)

    def argv(self, args, init=False):
        location = [] if init else [f"--git-dir={self.git_dir}"]
        return [
            "/usr/bin/prlimit",
            "--as=1073741824",
            "--fsize=134217728",
            "--cpu=45",
            "/usr/bin/git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "http.followRedirects=false",
            "-c",
            "fetch.unpackLimit=1",
            "-c",
            "gc.auto=0",
            *location,
            *args,
        ]

    def command(self, *args, init=False):
        try:
            return subprocess.check_output(  # noqa: S603 — fixed Git commands, fenced remote/ref
                self.argv(args, init),
                env=self.env,
                cwd=self.git_dir.parent,
                stderr=subprocess.DEVNULL,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PollError("git_operation_failed") from exc

    def contains(self, ancestor, descendant):
        """Whether both commits are present and ``ancestor`` precedes ``descendant``."""
        try:
            result = subprocess.run(  # noqa: S603 — fixed Git command, validated SHAs
                self.argv(
                    ("merge-base", "--is-ancestor", git_sha(ancestor), descendant)
                ),
                env=self.env,
                cwd=self.git_dir.parent,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PollError("git_operation_failed") from exc
        return result.returncode == 0

    def fetch_pull(self, number):
        """Fetch Gitea's read-only ``refs/pull/<n>/head``; return the ref and commit."""
        require(type(number) is int and 0 < number < 10**10, "invalid_scan_targets")
        ref = f"refs/pull/{number}/head"
        self.command("check-ref-format", ref)
        self.command(
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            self.remote,
            f"+{ref}:{PULL_DEST}",
        )
        return ref, git_sha(self.command("rev-parse", PULL_DEST).decode().strip())

    def backlog(self, cursor):
        space = os.statvfs(self.git_dir)
        require(
            space.f_bavail * space.f_frsize >= 5368709120, "source_storage_headroom_low"
        )
        object_bytes = 0
        for directory, _, filenames in os.walk(self.git_dir / "objects"):
            for name in filenames:
                row = (Path(directory) / name).lstat()
                require(stat.S_ISREG(row.st_mode), "unexpected_git_object_file")
                object_bytes += row.st_size
                require(object_bytes < MAX_OBJECT_BYTES, "source_object_store_full")
        self.command(
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            self.remote,
            f"+{self.ref}:{GIT_DEST}",
        )
        head = git_sha(self.command("rev-parse", GIT_DEST).decode().strip())
        if cursor == head:
            return []
        require(
            self.command("merge-base", cursor, head).decode().strip() == cursor,
            "branch_rewound_or_cursor_unreachable",
        )
        commits = (
            self.command(
                "rev-list",
                "--first-parent",
                "--reverse",
                f"--max-count={MAX_COMMITS + 1}",
                f"{cursor}..{head}",
            )
            .decode()
            .splitlines()
        )
        require(0 < len(commits) <= MAX_COMMITS, "branch_backlog_exceeds_limit")
        for commit in commits:
            git_sha(commit)
        require(
            self.command("rev-parse", commits[0] + "^1").decode().strip() == cursor,
            "cursor_not_on_first_parent_history",
        )
        return commits

    def proof(self, commit, ref=None):
        tree = git_sha(self.command("rev-parse", commit + "^{tree}").decode().strip())
        return digest(
            canonical({"ref": ref or self.ref, "commit": commit, "tree": tree})
        )


class Lane:
    """One verified branch record whose head the producer moves to scanned commits."""

    def __init__(self, branch, report, select, check, complete, fail, labels):
        self.branch, self.report = branch, report
        self.select, self.check, self.complete = select, check, complete
        self.fail, self.labels = fail, labels


class Poller:
    def __init__(self, root, config, api, source):
        self.root, self.config, self.api, self.source = root, config, api, source
        self.anchor = git_sha(config["anchor"])
        self.repository = identifier(config["repository"])
        self.project = identifier(config["project"])
        self.branch = identifier(config["branch"])
        self.actor = identifier(config["actor"])
        self.organisation = identifier(config["organisation"])
        self.trust = identifier(config["trust"])
        self.profile = config["profileDigest"]
        require(re.fullmatch(r"[a-f0-9]{64}", self.profile), "invalid_profile_digest")
        self.journal = root / "journal.json"
        self.report_path = root / "pending-report.json"
        reviews = config.get("pullRequests")
        self.reviews = None
        if reviews is not None:
            require(
                isinstance(reviews, dict)
                and set(reviews) == {"enabled", "branch"}
                and type(reviews["enabled"]) is bool,
                "invalid_pull_request_config",
            )
            if reviews["enabled"]:
                self.reviews = identifier(reviews["branch"])
                require(self.reviews != self.branch, "invalid_pull_request_config")
        # The optional pull request settings do not bind the branch journal, so
        # an existing journal keeps its binding when the producer is enabled.
        binding = digest(
            canonical({k: v for k, v in config.items() if k != "pullRequests"})
        )
        if self.journal.exists():
            self.state = json.loads(protected(self.journal).read_bytes())
            expect(self.state, binding=binding)
            git_sha(self.state["cursor"])
        else:
            self.state = dict(
                binding=binding,
                cursor=self.anchor,
                pending=None,
                lastScan=None,
                lastEvidence=None,
            )
        if self.reviews is not None:
            review_binding = digest(canonical(config))
            lane = self.state.get("pullRequests")
            if lane is None or (
                lane["binding"] != review_binding and lane["pending"] is None
            ):
                self.state["pullRequests"] = dict(
                    binding=review_binding,
                    pending=None,
                    lastHead=None,
                    lastScan=None,
                    lastEvidence=None,
                    failed=[] if lane is None else lane["failed"],
                )
            else:
                require(
                    lane["binding"] == review_binding, "pull_request_binding_mismatch"
                )
        self.base = f"/api/v2/repositories/{self.repository}"
        self.main_lane = Lane(
            self.branch,
            self.report_path,
            lambda pending: self.select_head(pending["commit"]),
            lambda pending: self.assert_head(pending["head"], pending["commit"]),
            self.complete_branch,
            self.fail_branch,
            lambda pending: {},
        )
        self.review_lane = Lane(
            self.reviews,
            root / "pending-pull-report.json",
            self.select_review_head,
            self.assert_review_head,
            self.complete_review,
            self.fail_review,
            lambda pending: dict(
                pullRequest=pending["pull"],
                role=pending["role"],
                commit=pending["commit"],
            ),
        )

    def save(self):
        write_atomic(self.journal, canonical(self.state) + b"\n")

    def status(self, code, **values):
        write_atomic(
            self.root / "status.json",
            canonical(
                dict(
                    state=code,
                    at=datetime.now(UTC).isoformat(),
                    cursor=self.state["cursor"],
                    lastScan=self.state["lastScan"],
                    lastScanAt=self.state.get("lastScanAt"),
                    lastEvidence=self.state.get("lastEvidence"),
                    failure=self.state.get("failure"),
                    **values,
                )
            )
            + b"\n",
        )

    def trouble(self, code):
        """Record a failed tick and since when consecutive ticks have failed."""
        try:
            previous = json.loads((self.root / "status.json").read_bytes())
            since = previous.get("failingSince")
        except (OSError, ValueError, AttributeError):
            since = None
        self.status(code, failingSince=since or datetime.now(UTC).isoformat())

    def register(self, commit, ref):
        """Register the commit with the provenance under which it was observed."""
        evidence = dict(
            verificationSource=SOURCE,
            verificationRef=ref,
            verificationDigest=self.source.proof(commit, ref),
            revision=commit,
            objectFormat="sha1",
        )
        return identifier(
            expect(
                self.api(self.base + "/revisions", evidence),
                repositoryId=self.repository,
                **evidence,
            )["revisionId"]
        )

    def revision_ref(self, commit):
        # A revision keeps its first provenance. A commit this producer first
        # saw on a pull request keeps that ref when the branch reaches it.
        return self.state.get("revisions", {}).get(commit, self.config["ref"])

    def assert_head(self, event, commit):
        current = self.api(f"{self.base}/branches/{self.branch}/head")["head"]
        if event is None:
            require(current is None and commit == self.anchor, "server_branch_drift")
            return
        require(current is not None, "server_head_disappeared")
        expect(
            current,
            branchHeadEventId=event,
            repositoryId=self.repository,
            branchId=self.branch,
            sourceEventRef=commit,
            verificationSource=SOURCE,
            verifierServiceIdentityId=self.actor,
            proofDigest=self.source.proof(commit),
        )

    def select_head(self, commit):
        proof = self.source.proof(commit)
        revision = self.register(commit, self.revision_ref(commit))
        head_path = f"{self.base}/branches/{self.branch}/head"
        current = self.api(head_path)["head"]
        if current is None:
            require(self.state["cursor"] == self.anchor, "server_head_disappeared")
            generation = 0
        else:
            expect(
                current,
                repositoryId=self.repository,
                branchId=self.branch,
                verifierServiceIdentityId=self.actor,
                verificationSource=SOURCE,
            )
            if current["sourceEventRef"] == commit:
                expect(current, revisionId=revision, proofDigest=proof)
                return current
            require(
                current["sourceEventRef"] == self.state["cursor"], "server_branch_drift"
            )
            generation = current["generation"]
        return self.advance(self.branch, generation, revision, commit, proof)

    def advance(self, branch, generation, revision, commit, proof):
        return expect(
            self.api(
                f"{self.base}/branches/{branch}/head",
                dict(
                    expectedGeneration=generation,
                    revisionId=revision,
                    verificationSource=SOURCE,
                    sourceEventRef=commit,
                    proofDigest=proof,
                ),
            ),
            branchId=branch,
            repositoryId=self.repository,
            generation=generation + 1,
            revisionId=revision,
            sourceEventRef=commit,
            proofDigest=proof,
            verifierServiceIdentityId=self.actor,
            verificationSource=SOURCE,
        )

    def complete_branch(self, pending, scan, evidence):
        self.state.update(
            cursor=pending["commit"],
            pending=None,
            lastScan=scan,
            lastHead=pending["head"],
            lastScanAt=datetime.now(UTC).isoformat(),
            lastEvidence=evidence,
            failure=None,
            failed=self.other_failures(pending["commit"]),
        )

    def other_failures(self, commit):
        return [row for row in self.state.get("failed", []) if row["commit"] != commit]

    def fail_branch(self, pending, code):
        # The server head already points at this commit, so the next commit can
        # follow it. Record that its evidence is missing: health() reports it
        # until a later commit or the retry of this head completes.
        cause = pending.get("error", code) if code == "retry_limit" else code
        failure = dict(
            commit=pending["commit"], code=cause, at=datetime.now(UTC).isoformat()
        )
        self.state.update(
            cursor=pending["commit"],
            pending=None,
            lastHead=pending["head"],
            failure=failure,
            failed=(self.other_failures(pending["commit"]) + [failure])[
                -MAX_FAILED_COMMITS:
            ],
        )
        self.save()
        self.report_path.unlink(missing_ok=True)
        raise PollError(code)

    def rescan_due(self):
        """Whether the unchanged head needs a scan against newer advisories."""
        if self.state.get("lastHead") is None:
            return False
        failure = self.state.get("failure")
        if failure is not None:
            last, wait = failure["at"], RETRY_FAILED_AFTER
        else:
            last, wait = self.state.get("lastScanAt"), RESCAN_AFTER
        if last is None:
            return True
        # A time in the future (a corrected clock) must not postpone the scan.
        return not timedelta(0) <= datetime.now(UTC) - timestamp(last) < wait

    # Pull request lane: a dedicated, untracked branch record of the same
    # repository. Its head records each pull request commit or merge base that
    # was observed through Gitea's read-only pull refs and scanned here.

    def select_review_head(self, pending):
        commit, ref = pending["commit"], pending["ref"]
        proof = self.source.proof(commit, ref)
        revision = self.register(commit, ref)
        current = self.api(f"{self.base}/branches/{self.reviews}/head")["head"]
        last = self.state["pullRequests"]["lastHead"]
        if current is None:
            require(last is None, "server_head_disappeared")
            generation = 0
        else:
            expect(
                current,
                repositoryId=self.repository,
                branchId=self.reviews,
                verifierServiceIdentityId=self.actor,
                verificationSource=SOURCE,
            )
            if (
                current["revisionId"] == revision
                and current["sourceEventRef"] == commit
            ):
                expect(current, proofDigest=proof)
                return current
            require(current["branchHeadEventId"] == last, "pull_request_branch_drift")
            generation = current["generation"]
        return self.advance(self.reviews, generation, revision, commit, proof)

    def assert_review_head(self, pending):
        current = self.api(f"{self.base}/branches/{self.reviews}/head")["head"]
        require(current is not None, "server_head_disappeared")
        expect(
            current,
            branchHeadEventId=pending["head"],
            repositoryId=self.repository,
            branchId=self.reviews,
            sourceEventRef=pending["commit"],
            verificationSource=SOURCE,
            verifierServiceIdentityId=self.actor,
            proofDigest=self.source.proof(pending["commit"], pending["ref"]),
        )

    def complete_review(self, pending, scan, evidence):
        self.state["pullRequests"].update(
            pending=None, lastHead=pending["head"], lastScan=scan, lastEvidence=evidence
        )

    def fail_review(self, pending, code):
        # A pull request commit has no successor in this lane. Record it, leave
        # its check to the missing-evidence decision and continue with others.
        lane = self.state["pullRequests"]
        lane["failed"] = (lane["failed"] + [pending["commit"]])[
            -MAX_FAILED_PULL_COMMITS:
        ]
        if "head" in pending:
            lane["lastHead"] = pending["head"]
        lane["pending"] = None
        self.save()
        self.review_lane.report.unlink(missing_ok=True)
        raise PollError("pull_request_" + code)

    def next_review(self):
        """Choose one commit that a waiting check needs, verified through Git."""
        items = self.api(f"{self.base}/pull-request-scan-targets")["items"]
        require(
            isinstance(items, list) and len(items) <= MAX_SCAN_TARGETS,
            "invalid_scan_targets",
        )
        failed = set(self.state["pullRequests"]["failed"])
        fetches = 0
        for item in items:
            head, base = git_sha(item["headSha"]), git_sha(item["baselineSha"])
            scanned = item["headScanProfiles"], item["baselineScanProfiles"]
            require(
                all(isinstance(rows, list) for rows in scanned)
                and type(item["fromFork"]) is bool,
                "invalid_scan_targets",
            )
            # Fork heads stay outside the repository boundary (target missing).
            if item["fromFork"] or head == base:
                continue
            if self.profile not in scanned[0]:
                commit, role = head, "head"
            elif self.profile not in scanned[1]:
                commit, role = base, "baseline"
            else:
                continue
            if commit in failed:
                continue
            if fetches == MAX_PULL_FETCHES:
                break
            fetches += 1
            ref, observed = self.source.fetch_pull(item["number"])
            # The webhook claim must match Gitea's pull ref; a moved head waits
            # for the newer check, and the merge base must precede the head.
            if observed != head or not self.source.contains(base, head):
                continue
            known = self.state.get("revisions", {}).get(commit)
            if known is None and self.source.contains(commit, GIT_DEST):
                known = self.config["ref"]
            return dict(
                commit=commit,
                ref=known or ref,
                pull=item["number"],
                role=role,
                attempts=0,
            )
        return None

    def review(self):
        lane = self.state["pullRequests"]
        pending = lane["pending"]
        if pending is None:
            pending = self.next_review()
            if pending is None:
                self.status("idle")
                return
            lane["pending"] = pending
            if pending["ref"] != self.config["ref"]:
                self.state.setdefault("revisions", {})[pending["commit"]] = pending[
                    "ref"
                ]
            self.save()
        self.drive(pending, self.review_lane)

    def issue(self, pending, branch):
        uncertain = pending.get("issueStarted")
        if uncertain:
            require(
                time.time() - uncertain >= PROOF_TIME,
                "awaiting_possible_issuance_expiry",
            )
        require(pending.get("attempts", 0) < 3, "retry_limit")
        head = pending["head"]
        pending.update(
            issueStarted=time.time(), attempts=pending.get("attempts", 0) + 1
        )
        self.save()
        run = self.api(
            "/api/v2/scan-runs",
            dict(
                trustId=self.trust,
                branchHeadEventId=head,
                expiresInSeconds=900,
            ),
        )
        expect(
            run,
            repositoryId=self.repository,
            branchId=branch,
            branchHeadEventId=head,
            subjectIdentity="git:sha1:" + pending["commit"],
            organisationId=self.organisation,
            profileDigest=self.profile,
            trustId=self.trust,
            issuerServiceIdentityId=self.actor,
            receiptProducerServiceIdentityId=self.actor,
            reportUploaderServiceIdentityId=self.actor,
        )
        pending.update(
            run=identifier(run["scanRunId"]),
            expires=run["expiresAt"],
            issued=run["run"]["issuedAt"],
            issueStarted=None,
        )
        self.save()

    def build_report(self, pending, report_path):
        start = datetime.now(UTC)
        require(start >= timestamp(pending["issued"]), "local_clock_precedes_issuance")
        try:
            report = subprocess.check_output(  # noqa: S603 — protected offline helper, exact Git SHA
                [
                    "/bin/bash",
                    "-p",
                    str(protected(self.root / "source-scan.sh")),
                    str(self.source.git_dir),
                    pending["commit"],
                    str(self.root / "trivy"),
                    str(self.root / "db"),
                ],
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.root)},
                stderr=subprocess.DEVNULL,
                timeout=340,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PollError("offline_scan_failed") from exc
        end = datetime.now(UTC)
        require(
            start <= end < timestamp(pending["expires"]), "scan_outside_issued_window"
        )
        require(0 < len(report) <= MAX_REPORT_BYTES, "invalid_report_size")
        document = json.loads(report)
        detected = document.get("Results")
        require(
            document.get("SchemaVersion") == 2
            and document.get("Trivy", {}).get("Version") == SCANNER_VERSION
            and isinstance(detected, list)
            and any(row.get("Class") == "lang-pkgs" for row in detected),
            "scanner_coverage_unproven",
        )
        write_atomic(report_path, report)
        pending.update(
            receipt=str(uuid.uuid4()),
            sha256=digest(report),
            size=len(report),
            startedAt=start.isoformat(),
            completedAt=end.isoformat(),
        )
        self.save()

    def publish(self, pending, report_path):
        report = protected(report_path).read_bytes()
        require(
            digest(report) == pending["sha256"] and len(report) == pending["size"],
            "pending_report_drift",
        )
        run, receipt = pending["run"], pending["receipt"]
        times = {key: pending[key] for key in ("startedAt", "completedAt")}
        expect(
            self.api(
                f"/api/v2/scan-runs/{run}/receipt",
                dict(
                    schemaVersion="trusted-run-receipt-v1",
                    receiptId=receipt,
                    organizationId=self.organisation,
                    runId=run,
                    producerId=self.actor,
                    profileDigest=self.profile,
                    subjectType="repository",
                    subjectIdentity="git:sha1:" + pending["commit"],
                    reportSha256=pending["sha256"],
                    reportSizeBytes=len(report),
                    outcome="succeeded",
                    analyzerOutcomes=[
                        dict(analyzer=a, outcome="complete") for a in ANALYZERS
                    ],
                    **times,
                ),
            ),
            receiptId=receipt,
            scanRunId=run,
            reportDigest="sha256:" + pending["sha256"],
        )
        accepted = self.api(
            "/api/v2/scans/ingest",
            dict(
                schemaVersion="2",
                scanRunId=run,
                receiptId=receipt,
                source=dict(
                    kind="trivy", version=SCANNER_VERSION, adapterHint="trivy-json"
                ),
                subject=dict(
                    type="repository",
                    projectId=self.project,
                    repositoryId=self.repository,
                    revision=pending["commit"],
                ),
                execution=dict(
                    runId=None, pipeline=SOURCE, environment="external", **times
                ),
                report=dict(
                    format="trivy-json", sha256=pending["sha256"], size=len(report)
                ),
            ),
            report=report,
            key=f"{SOURCE}:{run}",
        )
        expect(accepted, reportDigest="sha256:" + pending["sha256"])
        pending["scan"] = identifier(accepted["scanId"])
        self.save()

    def tick(self):
        actor = expect(
            self.api("/api/v1/me"),
            actor_type="service",
            organisation_id=self.organisation,
            actor_id=self.actor,
        )
        require(set(actor["scopes"]) == SCOPES, "unexpected_producer_scopes")
        pending = self.state["pending"]
        commits = self.source.backlog(self.state["cursor"])
        if pending is None:
            if commits:
                pending = dict(commit=commits[0], attempts=0)
            else:
                head, cursor = self.state.get("lastHead"), self.state["cursor"]
                self.assert_head(head, cursor)
                if not self.rescan_due():
                    # The branch always goes first; pull requests only use
                    # otherwise idle ticks.
                    if self.reviews is not None:
                        self.review()
                        return
                    self.status("idle")
                    return
                pending = dict(commit=cursor, head=head, attempts=0)
            self.state["pending"] = pending
            self.save()
        elif pending["commit"] != self.state["cursor"]:
            # A pending rescan stays on the cursor; new commits wait behind it.
            require(
                bool(commits) and commits[0] == pending["commit"],
                "pending_branch_drift",
            )
        self.drive(pending, self.main_lane)

    def drive(self, pending, lane):
        """Advance one pending scan by at most one issued run and one upload."""
        labels = lane.labels(pending)
        if "head" not in pending:
            pending["head"] = identifier(lane.select(pending)["branchHeadEventId"])
            self.save()
        else:
            lane.check(pending)
        if "run" in pending:
            run = pending["run"]
            observed = expect(
                self.api(f"/api/v2/scan-runs/{run}/status"),
                scanRunId=run,
                repositoryId=self.repository,
                branchHeadEventId=pending["head"],
            )
            scan = observed["scanId"]
            if scan is not None:
                require(
                    identifier(scan) == pending.get("scan", scan), "worker_scan_drift"
                )
                require(
                    identifier(observed["receiptId"]) == pending.get("receipt"),
                    "worker_receipt_drift",
                )
                stage = observed["scanStatus"]
                if stage == "completed":
                    lane.complete(pending, scan, identifier(observed["evidenceId"]))
                    self.save()
                    lane.report.unlink(missing_ok=True)
                    self.status(
                        "completed",
                        scan=scan,
                        receipt=pending.get("receipt"),
                        **labels,
                    )
                    return
                if stage not in {"accepted", "processing"}:
                    lane.fail(pending, "worker_scan_failed")
                self.status("awaiting_worker", scan=scan, **labels)
                return
            require("scan" not in pending, "accepted_scan_missing")
            if observed["cancelledAt"] or observed["serverExpired"]:
                attempts = pending["attempts"]
                kept = {
                    key: pending[key]
                    for key in ("head", "commit", "ref", "pull", "role", "error")
                    if key in pending
                }
                pending.clear()
                pending.update(kept, attempts=attempts)
                self.save()
        if "run" not in pending:
            require_fresh_database(self.root)
            try:
                self.issue(pending, lane.branch)
            except PollError as error:
                if str(error) == "retry_limit":
                    lane.fail(pending, "retry_limit")
                raise
        if "receipt" not in pending:
            if timestamp(pending["expires"]) - datetime.now(UTC) < timedelta(
                seconds=350
            ):
                self.api(f"/api/v2/scan-runs/{pending['run']}/cancel", {})
                raise PollError("rescheduled_short_lease")
            try:
                self.build_report(pending, lane.report)
            except PollError as error:
                pending["error"] = str(error)
                self.save()
                self.api(f"/api/v2/scan-runs/{pending['run']}/cancel", {})
                raise
        self.publish(pending, lane.report)
        self.status("awaiting_worker", scan=pending["scan"], **labels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state_dir", type=Path)
    parser.add_argument(
        "--health",
        action="store_true",
        help="print a problem and exit 1 instead of polling; exit 0 when healthy",
    )
    args = parser.parse_args()
    root = args.state_dir
    os.umask(0o077)
    st = root.lstat()
    require(
        root.is_absolute()
        and root.resolve() == root
        and stat.S_ISDIR(st.st_mode)
        and st.st_uid == os.geteuid()
        and st.st_mode & 0o077 == 0,
        "unprotected_state_dir",
    )
    if args.health:
        problem = health(root)
        if problem is not None:
            print(problem)
            return 1
        return 0
    with (root / "lock").open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        if (root / "PAUSED").exists():
            return 0
        config = json.loads(protected(root / "config.json").read_bytes())
        require(config["schemaVersion"] == SOURCE, "invalid_config_schema")
        token = protected(root / "producer-token", secret=True).read_text().strip()
        require(
            re.fullmatch(r"vw_[A-Za-z0-9_-]{20,256}", token), "invalid_producer_token"
        )
        poller = Poller(root, config, Api(token, root), Source(root, config))
        try:
            poller.tick()
        except PollError as error:
            poller.trouble(str(error))
            print(str(error))
            return 1
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, PollError):
        raise SystemExit("source_poll_configuration_or_storage_unavailable") from None
