from __future__ import annotations

import importlib.util
import json
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

# The poller is a Linux host script that locks its state file with fcntl.
pytest.importorskip("fcntl", reason="standalone source poller requires a POSIX host")

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    "standalone_source_poll", ROOT / "scripts/standalone_source_poll.py"
)
assert spec is not None and spec.loader is not None
poll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(poll)

ANCHOR, FIRST, SECOND = "a" * 40, "b" * 40, "c" * 40
PULL_HEAD, MERGE_BASE, FORK_HEAD = "d" * 40, "e" * 40, "9" * 40
MAIN_REF = "refs/heads/validation/pilot"
RESOURCE = "01900000-0000-7000-8000-000000000001"
SID = "01900000-0000-7000-8000-000000000002"
REVIEW = "01900000-0000-7000-8000-000000000003"
PROFILE = "0" * 64


def _config(**extra):
    return {
        "anchor": ANCHOR,
        "schemaVersion": poll.SOURCE,
        "ref": MAIN_REF,
        "repository": RESOURCE,
        "project": RESOURCE,
        "branch": RESOURCE,
        "organisation": RESOURCE,
        "actor": RESOURCE,
        "trust": RESOURCE,
        "profileDigest": PROFILE,
        **extra,
    }


def _reviews():
    return {"pullRequests": {"enabled": True, "branch": REVIEW}}


def _uuid(index):
    return f"01900000-0000-7000-8000-{index:012d}"


class FixtureApi:
    """The producer-facing API: exact revisions, branch heads and issued runs."""

    def __init__(self):
        self.heads = {}
        self.revisions = {}
        self.issued = 0
        self.issued_on = []
        self.run_head = None
        self.status = None
        self.ack_lost = False
        self.published = 0
        self.receipt = None
        self.targets = []

    def target(self, number=7, head=PULL_HEAD, base=MERGE_BASE, fork=False):
        self.targets.append(
            dict(
                checkId=_uuid(900 + number),
                number=number,
                fromFork=fork,
                headSha=head,
                baselineSha=base,
                waitUntil="2026-12-09T12:00:00Z",
                headScanProfiles=[],
                baselineScanProfiles=[],
            )
        )

    def completed(self, commit):
        # The worker completed the scan: the server lookup now finds it.
        self.status = "completed"
        for item in self.targets:
            for sha, field in (
                (item["headSha"], "headScanProfiles"),
                (item["baselineSha"], "baselineScanProfiles"),
            ):
                if sha == commit and PROFILE not in item[field]:
                    item[field].append(PROFILE)

    def __call__(self, path, body=None, *, report=None, key=None):
        if path == "/api/v1/me":
            return dict(
                actor_type="service",
                organisation_id=RESOURCE,
                actor_id=RESOURCE,
                scopes=sorted(poll.SCOPES),
            )
        if path.endswith("/pull-request-scan-targets"):
            assert body is None
            return {"items": json.loads(json.dumps(self.targets))}
        if path.endswith("/revisions"):
            existing = self.revisions.get(body["revision"])
            if existing is None:
                existing = dict(
                    repositoryId=RESOURCE,
                    revisionId=_uuid(100 + len(self.revisions)),
                    **body,
                )
                self.revisions[body["revision"]] = existing
            elif any(existing[k] != v for k, v in body.items()):
                # A revision keeps its first verification provenance.
                raise poll.PollError("api_http_409")
            return existing
        if path.endswith("/head"):
            branch = path.split("/")[-2]
            if body is None:
                return {"head": self.heads.get(branch)}
            current = self.heads.get(branch)
            assert body["expectedGeneration"] == (
                0 if current is None else current["generation"]
            )
            self.heads[branch] = dict(
                branchHeadEventId=RESOURCE
                if branch == RESOURCE
                else _uuid(500 + body["expectedGeneration"]),
                branchId=branch,
                repositoryId=RESOURCE,
                verifierServiceIdentityId=RESOURCE,
                generation=body["expectedGeneration"] + 1,
                **body,
            )
            return self.heads[branch]
        if path == "/api/v2/scan-runs":
            head = next(
                row
                for row in self.heads.values()
                if row["branchHeadEventId"] == body["branchHeadEventId"]
            )
            self.issued += 1
            self.issued_on.append((head["branchId"], head["sourceEventRef"]))
            self.run_head = head["branchHeadEventId"]
            now = datetime.now(UTC)
            return dict(
                repositoryId=RESOURCE,
                branchId=head["branchId"],
                branchHeadEventId=head["branchHeadEventId"],
                subjectIdentity="git:sha1:" + head["sourceEventRef"],
                organisationId=RESOURCE,
                profileDigest=PROFILE,
                trustId=RESOURCE,
                issuerServiceIdentityId=RESOURCE,
                receiptProducerServiceIdentityId=RESOURCE,
                reportUploaderServiceIdentityId=RESOURCE,
                scanRunId=RESOURCE,
                expiresAt=(now + timedelta(minutes=15)).isoformat(),
                run={"issuedAt": now.isoformat()},
            )
        if path.endswith("/status"):
            return dict(
                scanRunId=RESOURCE,
                scanId=SID if self.status else None,
                scanStatus=self.status,
                cancelledAt=None,
                serverExpired=False,
                repositoryId=RESOURCE,
                branchHeadEventId=self.run_head,
                receiptId=self.receipt,
                evidenceId=SID,
            )
        if path.endswith("/receipt"):
            self.receipt = body["receiptId"]
            return dict(
                receiptId=body["receiptId"],
                scanRunId=RESOURCE,
                reportDigest="sha256:" + body["reportSha256"],
            )
        if path == "/api/v2/scans/ingest":
            assert key == f"{poll.SOURCE}:{RESOURCE}"
            assert poll.digest(report) == body["report"]["sha256"]
            self.published += 1
            self.status = "processing"
            if self.ack_lost:
                raise poll.PollError("api_transport_unavailable")
            return {"scanId": SID, "reportDigest": "sha256:" + body["report"]["sha256"]}
        pytest.fail(f"Unexpected operation {path}")


class FixtureSource:
    """Git as observed through the read-only deploy key."""

    ref = MAIN_REF

    def __init__(self, root, branch=None, pulls=None, ancestry=()):
        self.git_dir = root / "objects.git"
        self.branch = branch or {ANCHOR: [FIRST, SECOND], FIRST: [SECOND], SECOND: []}
        self.pulls = pulls or {}
        self.ancestry = set(ancestry)
        self.fetched = []

    def backlog(self, cursor):
        return self.branch[cursor]

    def proof(self, commit, ref=None):
        return poll.digest(f"{ref or self.ref}:{commit}".encode())

    def fetch_pull(self, number):
        self.fetched.append(number)
        return f"refs/pull/{number}/head", self.pulls[number]

    def contains(self, ancestor, descendant):
        return (ancestor, descendant) in self.ancestry


def _producer(root, api, config=None, source=None):
    return poll.Poller(root, config or _config(), api, source or FixtureSource(root))


def _scanner_stub(root):
    db = root / "db"
    db.mkdir()
    now = datetime.now(UTC)
    (db / "metadata.json").write_text(
        json.dumps(
            {
                "Version": 2,
                "UpdatedAt": now.isoformat(),
                "DownloadedAt": now.isoformat(),
                "NextUpdate": (now + timedelta(hours=8)).isoformat(),
            }
        )
    )
    (db / "trivy.db").write_bytes(b"fixture")
    scanner = root / "source-scan.sh"
    scanner.write_text(
        'printf \'%s\' \'{"SchemaVersion":2,"Trivy":{"Version":"0.75.0"},'
        '"Results":[{"Class":"lang-pkgs"}]}\''
    )


def _drain(root, api, config, source, commit):
    """Issue, upload and complete exactly one scan of ``commit``."""
    api.status = None
    _producer(root, api, config, source).tick()
    assert api.issued_on[-1][1] == commit
    api.completed(commit)
    _producer(root, api, config, source).tick()


def test_restart_reuses_exact_accepted_scan_and_drains_next_commit(tmp_path):
    api = FixtureApi()
    _scanner_stub(tmp_path)
    api.ack_lost = True
    with pytest.raises(poll.PollError, match="api_transport_unavailable"):
        _producer(tmp_path, api).tick()

    assert api.issued == 1 and api.published == 1
    _producer(tmp_path, api).tick()
    assert api.issued == 1 and api.published == 1
    api.status = "completed"
    resumed = _producer(tmp_path, api)
    resumed.tick()
    assert resumed.state["cursor"] == FIRST
    assert resumed.state["pending"] is None

    api.status = None
    api.ack_lost = False
    _producer(tmp_path, api).tick()
    assert api.issued == 2 and api.published == 2
    api.status = "completed"
    _producer(tmp_path, api).tick()
    _producer(tmp_path, api).tick()
    assert api.issued == 2 and api.published == 2
    status = json.loads((tmp_path / "status.json").read_bytes())
    assert status["cursor"] == SECOND and status["state"] == "idle"


def test_lost_issuance_ack_waits_and_does_not_create_new_run_early(tmp_path):
    api = FixtureApi()
    _scanner_stub(tmp_path)
    producer = _producer(tmp_path, api)
    producer.select_head(FIRST)
    producer.state["pending"] = dict(
        commit=FIRST,
        head=RESOURCE,
        issueStarted=time.time(),
        attempts=1,
    )
    producer.save()
    with pytest.raises(poll.PollError, match="awaiting_possible_issuance_expiry"):
        _producer(tmp_path, api).tick()
    assert api.issued == 0


def test_missing_database_does_not_consume_a_run_and_resumes_after_refresh(tmp_path):
    api = FixtureApi()
    for _ in range(4):
        with pytest.raises(poll.PollError, match="scanner_database_unavailable"):
            _producer(tmp_path, api).tick()
    assert api.issued == 0
    _scanner_stub(tmp_path)
    _producer(tmp_path, api).tick()
    assert api.issued == 1


def test_host_refuses_changed_branch_binding(tmp_path):
    api = FixtureApi()
    _producer(tmp_path, api).save()
    changed = {**_config(), "ref": "refs/heads/another"}
    with pytest.raises(poll.PollError, match="api_binding_mismatch"):
        poll.Poller(tmp_path, changed, api, None)


def test_enabling_pull_requests_keeps_the_existing_branch_journal(tmp_path):
    api = FixtureApi()
    producer = _producer(tmp_path, api)
    producer.save()
    journal = json.loads((tmp_path / "journal.json").read_bytes())
    # The binding of a configuration without the optional field is unchanged.
    assert journal["binding"] == poll.digest(poll.canonical(_config()))
    assert "pullRequests" not in journal and "revisions" not in journal

    enabled = _producer(tmp_path, api, _config(**_reviews()))
    assert enabled.state["binding"] == journal["binding"]
    assert enabled.state["pullRequests"]["pending"] is None
    for invalid in (
        {"enabled": True},
        {"enabled": "yes", "branch": REVIEW},
        {"enabled": True, "branch": RESOURCE},
        {"enabled": True, "branch": REVIEW, "maxPerTick": 5},
    ):
        with pytest.raises(poll.PollError, match="invalid_pull_request_config"):
            _producer(tmp_path, api, _config(pullRequests=invalid))
    # Disabled is the same as absent for the branch journal.
    disabled = _config(pullRequests={"enabled": False, "branch": REVIEW})
    assert _producer(tmp_path, api, disabled).reviews is None


def test_pull_request_head_and_merge_base_follow_the_branch_backlog(tmp_path):
    api = FixtureApi()
    _scanner_stub(tmp_path)
    config = _config(**_reviews())
    source = FixtureSource(
        tmp_path,
        branch={ANCHOR: [FIRST], FIRST: []},
        pulls={7: PULL_HEAD},
        ancestry={(MERGE_BASE, PULL_HEAD), (MERGE_BASE, poll.GIT_DEST)},
    )
    api.target()

    # The branch backlog goes first; the pull request waits.
    _drain(tmp_path, api, config, source, FIRST)
    assert source.fetched == []
    assert api.issued_on == [(RESOURCE, FIRST)]

    # One commit per tick: the pull request head first, then its merge base.
    _drain(tmp_path, api, config, source, PULL_HEAD)
    status = json.loads((tmp_path / "status.json").read_bytes())
    assert status["state"] == "completed" and status["pullRequest"] == 7
    assert status["role"] == "head" and status["cursor"] == FIRST
    _drain(tmp_path, api, config, source, MERGE_BASE)
    assert api.issued_on == [
        (RESOURCE, FIRST),
        (REVIEW, PULL_HEAD),
        (REVIEW, MERGE_BASE),
    ]
    # The head carries the pull ref; the merge base was observed on the branch.
    assert api.revisions[PULL_HEAD]["verificationRef"] == "refs/pull/7/head"
    assert api.revisions[MERGE_BASE]["verificationRef"] == MAIN_REF
    # The configured branch head never moved to a pull request commit.
    assert api.heads[RESOURCE]["sourceEventRef"] == FIRST
    assert api.heads[REVIEW]["sourceEventRef"] == MERGE_BASE

    api.status = None
    _producer(tmp_path, api, config, source).tick()
    assert api.issued == 3
    assert json.loads((tmp_path / "status.json").read_bytes())["state"] == "idle"
    journal = json.loads((tmp_path / "journal.json").read_bytes())
    assert journal["revisions"] == {PULL_HEAD: "refs/pull/7/head"}


def test_unverified_pull_request_claims_are_not_scanned(tmp_path):
    api = FixtureApi()
    _scanner_stub(tmp_path)
    config = _config(**_reviews())
    source = FixtureSource(
        tmp_path,
        branch={ANCHOR: []},
        pulls={7: SECOND, 8: PULL_HEAD, 9: SECOND, 10: SECOND},
        ancestry={(ANCHOR, SECOND)},
    )
    api.target(number=6, head=FORK_HEAD, fork=True)  # outside the boundary
    api.target(number=7)  # Gitea's pull ref moved on: wait for the new check
    api.target(number=8)  # the claimed merge base does not precede the head
    api.target(number=9, head=FIRST, base=ANCHOR)
    api.target(number=10, head=SECOND, base=ANCHOR)

    _producer(tmp_path, api, config, source).tick()
    # Bounded Git work: at most three pull refs per tick, forks never fetched.
    assert source.fetched == [7, 8, 9]
    assert api.issued == 0 and api.revisions == {}
    assert json.loads((tmp_path / "status.json").read_bytes())["state"] == "idle"

    # The next tick starts again from the oldest waiting check.
    api.targets = api.targets[3:]
    _producer(tmp_path, api, config, source).tick()
    assert source.fetched == [7, 8, 9, 9, 10]
    assert api.issued_on == [(REVIEW, SECOND)]


def test_fast_forwarded_pull_head_keeps_its_first_provenance(tmp_path):
    api = FixtureApi()
    _scanner_stub(tmp_path)
    config = _config(**_reviews())
    api.target(base=ANCHOR)
    source = FixtureSource(
        tmp_path,
        branch={ANCHOR: []},
        pulls={7: PULL_HEAD},
        ancestry={(ANCHOR, PULL_HEAD)},
    )
    _drain(tmp_path, api, config, source, PULL_HEAD)

    # The pull request is fast-forwarded: the branch reaches the same commit.
    source.branch = {ANCHOR: [PULL_HEAD], PULL_HEAD: []}
    _drain(tmp_path, api, config, source, PULL_HEAD)
    producer = _producer(tmp_path, api, config, source)
    assert producer.state["cursor"] == PULL_HEAD
    assert api.revisions[PULL_HEAD]["verificationRef"] == "refs/pull/7/head"
    assert api.heads[RESOURCE]["proofDigest"] == source.proof(PULL_HEAD)


def test_failed_pull_request_scan_is_dropped_without_blocking(tmp_path):
    api = FixtureApi()
    _scanner_stub(tmp_path)
    config = _config(**_reviews())
    api.target()
    api.target(number=8, head=SECOND, base=ANCHOR)
    source = FixtureSource(
        tmp_path,
        branch={ANCHOR: []},
        pulls={7: PULL_HEAD, 8: SECOND},
        ancestry={(MERGE_BASE, PULL_HEAD), (ANCHOR, SECOND)},
    )
    api.ack_lost = True
    with pytest.raises(poll.PollError, match="api_transport_unavailable"):
        _producer(tmp_path, api, config, source).tick()
    # A restart replays the same run instead of issuing another.
    api.ack_lost = False
    _producer(tmp_path, api, config, source).tick()
    assert api.issued == 1 and api.published == 1

    api.status = "failed"
    with pytest.raises(poll.PollError, match="pull_request_worker_scan_failed"):
        _producer(tmp_path, api, config, source).tick()
    _drain(tmp_path, api, config, source, SECOND)
    assert api.issued_on == [(REVIEW, PULL_HEAD), (REVIEW, SECOND)]
    journal = json.loads((tmp_path / "journal.json").read_bytes())
    assert journal["pullRequests"]["failed"] == [PULL_HEAD]


def test_pull_request_lane_refuses_a_head_moved_by_another_verifier(tmp_path):
    api = FixtureApi()
    _scanner_stub(tmp_path)
    config = _config(**_reviews())
    api.target(base=ANCHOR)
    source = FixtureSource(
        tmp_path,
        branch={ANCHOR: []},
        pulls={7: PULL_HEAD},
        ancestry={(ANCHOR, PULL_HEAD)},
    )
    api.heads[REVIEW] = dict(
        branchHeadEventId=_uuid(777),
        branchId=REVIEW,
        repositoryId=RESOURCE,
        verifierServiceIdentityId=RESOURCE,
        verificationSource=poll.SOURCE,
        generation=1,
        revisionId=_uuid(778),
        sourceEventRef=FIRST,
        proofDigest="1" * 64,
    )
    with pytest.raises(poll.PollError, match="pull_request_branch_drift"):
        _producer(tmp_path, api, config, source).tick()
    assert api.issued == 0


@pytest.mark.skipif(
    not (Path("/usr/bin/git").exists() and Path("/usr/bin/prlimit").exists()),
    reason="needs the host Git and prlimit used by the poller",
)
def test_source_fetches_gitea_pull_ref_and_checks_ancestry(tmp_path):
    origin = tmp_path / "origin"
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    }

    def run(*args):
        return subprocess.check_output(  # noqa: S603 — fixed test Git commands
            ["/usr/bin/git", *args], cwd=origin, env=env
        ).decode()

    origin.mkdir()
    run("init", "--quiet", "--initial-branch=main")
    run("commit", "--quiet", "--allow-empty", "-m", "base")
    base = run("rev-parse", "HEAD").strip()
    run("commit", "--quiet", "--allow-empty", "-m", "change")
    head = run("rev-parse", "HEAD").strip()
    run("reset", "--quiet", "--hard", base)
    # Gitea keeps the head of pull request 7 under refs/pull/7/head.
    run("update-ref", "refs/pull/7/head", head)

    state = tmp_path / "state"
    state.mkdir()
    source = object.__new__(poll.Source)
    source.git_dir = state / "objects.git"
    source.remote = str(origin)
    source.ref = "refs/heads/main"
    source.env = {**env, "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "file"}
    source.command("init", "--bare", str(source.git_dir), init=True)

    assert source.fetch_pull(7) == ("refs/pull/7/head", head)
    assert source.contains(base, head) and not source.contains(head, base)
    assert not source.contains("0" * 40, head)
    assert source.proof(head, "refs/pull/7/head") != source.proof(head)
    for invalid in (0, True, "7"):
        with pytest.raises(poll.PollError, match="invalid_scan_targets"):
            source.fetch_pull(invalid)
    with pytest.raises(poll.PollError, match="git_operation_failed"):
        source.fetch_pull(8)


def test_source_poller_parses_with_the_host_python_grammar():
    # The poller runs under the Docker host's Python (Unraid ships 3.11), not
    # the application image's interpreter.
    import ast

    source = (
        Path(__file__).resolve().parents[3] / "scripts/standalone_source_poll.py"
    ).read_text()
    ast.parse(source, feature_version=(3, 11))
