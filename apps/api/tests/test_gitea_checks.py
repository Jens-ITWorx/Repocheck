from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast
from uuid import uuid4

import httpx
import pytest
import test_findings_processing as acceptance
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from repocheck_api.db import Base, build_engine
from repocheck_api.governance.policy import activate_policy_version
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.integrations import gitea as gitea_service
from repocheck_api.integrations import gitea_router
from repocheck_api.integrations.gitea import (
    GiteaError,
    create_binding,
    deliver_statuses,
    get_check,
    resolve_checks,
)
from repocheck_api.integrations.gitea_router import gitea_actor
from repocheck_api.models import (
    AuditEvent,
    CommitStatusDelivery,
    GiteaPullRequest,
    GiteaWebhookDelivery,
    PolicyCheck,
    PolicyEvaluation,
    ServiceIdentity,
)
from repocheck_api.scan_provenance.service import (
    ProvenanceError,
    list_pull_request_scan_targets,
)
from sqlalchemy import CheckConstraint, func, inspect, select
from test_finding_remediations import Subject
from test_finding_work import _member
from test_policy_evaluation import OBSERVE, History

SECRET = "webhook-secret-for-tests-only"
TOKEN = "gitea-status-token-for-tests"
GITEA_REPO = 4242
HEAD_A = "a" * 40
HEAD_B = "b" * 40
T0 = datetime(2026, 10, 24, 10, 0, tzinfo=UTC)


class Repo(History):
    """A bound repository whose scans are tied to exact registered commits."""

    head = Subject.head

    def __init__(self, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(client, monkeypatch)
        assert isinstance(client.app, FastAPI)
        # Webhooks are stamped by an injectable clock so tests control waits.
        monkeypatch.setattr(gitea_router, "_clock", lambda: T0)
        self.client = client
        self.settings = replace(
            client.app.state.settings,
            gitea_integration_enabled=True,
            gitea_webhook_secret=SecretStr(SECRET),
            gitea_status_token=SecretStr(TOKEN),
            gitea_base_url="https://gitea.example",
            public_origin="https://vulnweave.example",
            gitea_evidence_wait_minutes=60,
        )
        client.app.state.settings = self.settings
        with self.sessions() as session, session.begin():
            self.binding = cast(
                str,
                create_binding(
                    session,
                    organisation_id=self.org,
                    actor_type="user",
                    actor_id=self.admin,
                    actor_role="administrator",
                    repository_id=self.fixture.repository_id,
                    gitea_repository_id=GITEA_REPO,
                    full_name="team/service",
                    request_id="req-bind",
                    now=T0,
                )["bindingId"],
            )

    def scan_at(self, revision: str, report: bytes | None = None) -> str:
        head = self.head(revision)
        run = acceptance._repeat_run(
            self.sessions,
            self.fixture,
            report if report is not None else self.fixture.report,
            branch_head_event_id=head,
        )
        return cast(
            str,
            acceptance._process_fixture(
                self.sessions, run, self.store, self.monkeypatch
            ),
        )

    def hook(
        self,
        head: str,
        *,
        updated: datetime = T0,
        number: int = 7,
        state: str = "open",
        fork: bool = False,
        delivery: str | None = None,
        event: str = "pull_request",
        repository: int = GITEA_REPO,
        signature: str | None = None,
        baseline: str | None = None,
    ) -> httpx.Response:
        payload = {
            "action": "synchronized",
            "repository": {"id": repository, "full_name": "team/service"},
            "pull_request": {
                "number": number,
                "state": state,
                "updated_at": updated.isoformat().replace("+00:00", "Z"),
                "merge_base": baseline or self.fixture.revision,
                "head": {"sha": head, "repo": {"id": 9999 if fork else repository}},
                "base": {"ref": "main", "sha": "c" * 40, "repo": {"id": repository}},
            },
        }
        body = json.dumps(payload).encode()
        digest = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        return self.client.post(
            "/api/v1/integrations/gitea/webhook",
            content=body,
            headers={
                "content-type": "application/json",
                "x-gitea-event": event,
                "x-gitea-delivery": delivery or str(uuid4()),
                "x-gitea-signature": signature if signature is not None else digest,
            },
        )

    def resolve(self, now: datetime) -> None:
        with self.sessions() as session, session.begin():
            resolve_checks(session, settings=self.settings, now=now)

    def checks(self) -> dict[str, PolicyCheck]:
        with self.sessions() as session:
            return {
                row.head_sha: row for row in session.scalars(select(PolicyCheck)).all()
            }

    def statuses(self) -> list[CommitStatusDelivery]:
        with self.sessions() as session:
            return list(
                session.scalars(
                    select(CommitStatusDelivery).order_by(CommitStatusDelivery.id)
                ).all()
            )

    def deliver(self, now: datetime, handler, settings=None) -> int:
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            return deliver_statuses(
                self.sessions,
                settings=settings or self.settings,
                now=now,
                client=client,
            )


@pytest.fixture
def repo(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert isinstance(client.app, FastAPI)
    original = client.app.state.settings
    yield Repo(client, monkeypatch)
    client.app.state.settings = original


def test_webhook_requires_signature_and_is_idempotent(repo: Repo) -> None:
    assert repo.hook(HEAD_A, signature="0" * 64).status_code == 401
    assert repo.hook(HEAD_A, signature="").status_code == 401
    first = repo.hook(HEAD_A, delivery="d-1")
    assert first.status_code == 202 and first.json() == {"outcome": "accepted"}
    # Gitea redelivers with the same id: nothing happens twice.
    assert repo.hook(HEAD_B, delivery="d-1").json() == {"outcome": "replayed"}
    assert set(repo.checks()) == {HEAD_A}
    assert repo.hook(HEAD_A).json() == {"outcome": "duplicate_head"}
    assert repo.hook(HEAD_A, event="push").json() == {"outcome": "ignored_event"}
    assert repo.hook(HEAD_A, repository=1).json() == {"outcome": "ignored_unbound"}
    with repo.sessions() as session:
        assert (
            session.scalar(select(func.count()).select_from(GiteaWebhookDelivery)) == 4
        )
    assert isinstance(repo.client.app, FastAPI)
    repo.client.app.state.settings = replace(
        repo.settings, gitea_integration_enabled=False
    )
    disabled = repo.hook(HEAD_A)
    assert disabled.status_code == 503
    assert disabled.json()["error"]["code"] == "GITEA_INTEGRATION_DISABLED"


def test_check_is_decided_on_exact_head_and_delivered(repo: Repo) -> None:
    repo.clean()  # baseline: the merge base, scanned clean
    repo.hook(HEAD_A)
    [pending] = repo.statuses()
    assert (pending.state, pending.commit_sha, pending.status) == (
        "pending",
        HEAD_A,
        "queued",
    )
    repo.resolve(T0 + timedelta(minutes=1))
    assert repo.checks()[HEAD_A].status == "waiting"  # no scan of the head yet

    repo.scan_at(HEAD_A)
    repo.resolve(T0 + timedelta(minutes=2))
    check = repo.checks()[HEAD_A]
    assert (check.status, check.decision) == ("evaluated", "block")
    first, final = repo.statuses()
    assert first.status == "superseded"  # never delivered: a newer status exists
    assert (final.state, final.commit_sha) == ("failure", HEAD_A)
    assert "blocks under pull-request-v1" in final.description

    seen: list[httpx.Request] = []

    def accept(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json={})

    assert repo.deliver(T0 + timedelta(minutes=3), accept) == 1
    [request] = seen
    assert (
        str(request.url)
        == f"https://gitea.example/api/v1/repos/team/service/statuses/{HEAD_A}"
    )
    assert request.headers["authorization"] == f"token {TOKEN}"
    body = json.loads(request.content)
    assert body == {
        "state": "failure",
        "context": "vulnweave/policy",
        "description": final.description,
        "target_url": f"https://vulnweave.example/checks/{check.id}",
    }
    assert repo.statuses()[-1].status == "delivered"
    with repo.sessions() as session:
        detail = get_check(session, organisation_id=repo.org, check_id=check.id)
        assert detail["current"] is True and detail["policyEvaluationId"]
        evaluation = session.get(PolicyEvaluation, detail["policyEvaluationId"])
        assert evaluation is not None and evaluation.actor_type == "service"
        assert detail["scanEvidence"] == {
            "policyEvaluationId": evaluation.id,
            "evaluationDigest": f"sha256:{evaluation.evaluation_digest}",
            "baselineSha": check.baseline_sha,
            "headSha": check.head_sha,
            "baselineScanId": evaluation.baseline_scan_id,
            "targetScanId": evaluation.target_scan_id,
        }


def test_old_head_never_greens_new_head_and_stale_events_are_ignored(
    repo: Repo,
) -> None:
    repo.clean()
    repo.hook(HEAD_A, updated=T0)
    repo.hook(HEAD_B, updated=T0 + timedelta(minutes=5))
    # A late, older delivery for head A must not move the pull request back.
    assert repo.hook(HEAD_A, updated=T0 + timedelta(minutes=1)).json() == {
        "outcome": "ignored_stale"
    }
    with repo.sessions() as session:
        assert session.scalar(select(GiteaPullRequest.head_sha)) == HEAD_B
    repo.scan_at(HEAD_A, acceptance._clean_report(repo.fixture.report))
    repo.resolve(T0 + timedelta(minutes=6))
    checks = repo.checks()
    assert checks[HEAD_A].status == "superseded" and checks[HEAD_A].decision is None
    assert checks[HEAD_B].status == "waiting"
    live = [item for item in repo.statuses() if item.status == "queued"]
    assert [(item.commit_sha, item.state) for item in live] == [(HEAD_B, "pending")]
    assert all(item.state != "success" for item in repo.statuses())


def test_changed_merge_base_creates_a_new_check_for_the_same_head(repo: Repo) -> None:
    repo.clean()
    repo.hook(HEAD_A)
    repo.scan_at(HEAD_A, acceptance._clean_report(repo.fixture.report))
    repo.resolve(T0 + timedelta(minutes=2))
    old = repo.checks()[HEAD_A]
    assert old.decision == "pass"
    changed = repo.hook(HEAD_A, baseline=HEAD_B, updated=T0 + timedelta(minutes=3))
    assert changed.json() == {"outcome": "accepted"}
    with repo.sessions() as session:
        checks = list(
            session.scalars(
                select(PolicyCheck).where(
                    PolicyCheck.pull_request_id == old.pull_request_id
                )
            )
        )
        assert len(checks) == 2
        current = next(check for check in checks if check.baseline_sha == HEAD_B)
        assert current.status == "waiting" and current.decision is None
        retired = get_check(session, organisation_id=repo.org, check_id=old.id)
        assert retired["current"] is False and retired["decision"] == "pass"
        assert (
            get_check(session, organisation_id=repo.org, check_id=current.id)["current"]
            is True
        )
    seen = []

    def post(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content)["state"])
        return httpx.Response(201)

    repo.deliver(T0 + timedelta(minutes=4), post)
    assert seen == ["pending"]
    assert all(
        item.status == "superseded"
        for item in repo.statuses()
        if item.check_id == old.id
    )
    assert repo.hook(
        HEAD_A, baseline=HEAD_B, updated=T0 + timedelta(minutes=5)
    ).json() == {"outcome": "duplicate_head"}
    assert repo.hook(
        HEAD_A, baseline=old.baseline_sha, updated=T0 + timedelta(minutes=6)
    ).json() == {"outcome": "accepted"}
    repo.deliver(T0 + timedelta(minutes=7), post)
    assert seen == ["pending", "success"]


def test_delivery_history_reaches_past_detail_limit_for_the_exact_pair(
    repo: Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo.hook(HEAD_A)
    old = repo.checks()[HEAD_A]
    original = repo.statuses()[0]
    repo.hook(HEAD_A, baseline=HEAD_B, updated=T0 + timedelta(minutes=3))
    replacement = next(item for item in repo.statuses() if item.check_id != old.id)
    inserted = sorted((str(uuid4()) for _ in range(21)), reverse=True)
    stamp = T0 + timedelta(minutes=1)
    with repo.sessions() as session, session.begin():
        session.add_all(
            CommitStatusDelivery(
                id=identifier,
                organisation_id=repo.org,
                check_id=old.id,
                commit_sha=HEAD_A,
                state="pending",
                description="Retained fixture status",
                status="superseded",
                attempts=0,
                created_at=stamp,
                next_attempt_at=stamp,
            )
            for identifier in inserted
        )
    actor = Actor("user", repo.admin, repo.org, "viewer")
    assert isinstance(repo.client.app, FastAPI)
    monkeypatch.setitem(
        repo.client.app.dependency_overrides, gitea_actor, lambda: actor
    )
    path = f"/api/v1/policy-checks/{old.id}/deliveries"
    first = repo.client.get(path)
    assert first.status_code == 200 and first.headers["cache-control"] == "no-store"
    page = first.json()
    assert page["headSha"] == HEAD_A and page["baselineSha"] == old.baseline_sha
    assert page["organisationId"] == repo.org and page["checkId"] == old.id
    assert [item["deliveryId"] for item in page["items"]] == inserted[:20]
    second = repo.client.get(path, params={"before": page["nextBefore"]}).json()
    assert [item["deliveryId"] for item in second["items"]] == [
        inserted[-1],
        original.id,
    ]
    assert second["nextBefore"] is None
    assert repo.client.get(path, params={"before": replacement.id}).status_code == 404
    assert repo.client.get(path + "?limit=1").status_code == 400
    monkeypatch.setitem(
        repo.client.app.dependency_overrides,
        gitea_actor,
        lambda: replace(actor, organisation_id=str(uuid4())),
    )
    assert repo.client.get(path).status_code == 404


def test_worker_recovers_a_current_pair_recorded_before_upgrade(repo: Repo) -> None:
    repo.hook(HEAD_A)
    old = repo.checks()[HEAD_A]
    with repo.sessions() as session, session.begin():
        pull = session.get(GiteaPullRequest, old.pull_request_id)
        assert pull is not None
        pull.baseline_sha = HEAD_B
    repo.resolve(T0 + timedelta(minutes=3))
    with repo.sessions() as session:
        checks = list(
            session.scalars(
                select(PolicyCheck).where(
                    PolicyCheck.pull_request_id == old.pull_request_id
                )
            )
        )
        assert {check.baseline_sha: check.status for check in checks} == {
            old.baseline_sha: "superseded",
            HEAD_B: "waiting",
        }
    assert [
        (item.commit_sha, item.state)
        for item in repo.statuses()
        if item.status == "queued"
    ] == [(HEAD_A, "pending")]


def test_pull_history_preserves_prior_decisions(
    repo: Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gitea_service, "CHECK_HISTORY_PAGE_SIZE", 1)
    repo.clean()
    repo.hook(HEAD_A)
    repo.scan_at(HEAD_A)
    repo.resolve(T0 + timedelta(minutes=2))
    old = repo.checks()[HEAD_A]
    assert old.decision == "block"
    repo.hook(HEAD_B, updated=T0 + timedelta(minutes=3))
    current = repo.checks()[HEAD_B]
    repo.hook(HEAD_A, number=8, updated=T0 + timedelta(minutes=4))
    with repo.sessions() as session:
        unrelated = session.scalar(
            select(PolicyCheck.id).where(
                PolicyCheck.pull_request_id != current.pull_request_id
            )
        )
    assert unrelated is not None
    client = repo.client
    assert isinstance(client.app, FastAPI)
    actor = Actor("user", repo.admin, repo.org, "viewer")
    monkeypatch.setitem(client.app.dependency_overrides, gitea_actor, lambda: actor)
    path = f"/api/v1/integrations/gitea/pull-requests/{current.pull_request_id}/checks"
    first = client.get(path)
    assert first.status_code == 200, first.text
    assert first.headers["cache-control"] == "no-store"
    page = first.json()
    assert page["schemaVersion"] == "gitea-check-history-v1"
    assert page["pullRequest"]["headSha"] == HEAD_B
    assert page["nextBefore"] == current.id
    assert [(row["headSha"], row["decision"]) for row in page["items"]] == [
        (HEAD_B, None)
    ]
    response = client.get(path, params={"before": current.id})
    assert response.status_code == 200, response.text
    second = response.json()
    assert second["nextBefore"] is None
    (item,) = second["items"]
    assert (item["checkId"], item["headSha"], item["decision"]) == (
        old.id,
        HEAD_A,
        "block",
    )
    assert item["policyEvaluationId"] == old.policy_evaluation_id
    exact_path = f"/api/v1/policy-checks/{old.id}"
    historic = client.get(exact_path)
    assert historic.status_code == 200, historic.text
    assert historic.json()["current"] is False
    retained = historic.json()["scanEvidence"]
    later_scan = repo.scan_at(HEAD_A)
    assert later_scan != retained["targetScanId"]
    assert client.get(exact_path).json()["scanEvidence"] == retained
    assert (
        client.get(f"/api/v1/policy-checks/{current.id}").json()["scanEvidence"] is None
    )
    with repo.sessions() as session, session.begin():
        evaluation = session.get(PolicyEvaluation, old.policy_evaluation_id)
        assert evaluation is not None
        original_digest = evaluation.evaluation_digest
        evaluation.evaluation_digest = "0" * 64
    changed_digest = client.get(exact_path)
    assert changed_digest.status_code == 500
    assert changed_digest.json()["error"]["code"] == "GITEA_INTEGRITY_ERROR"
    with repo.sessions() as session, session.begin():
        evaluation = session.get(PolicyEvaluation, old.policy_evaluation_id)
        assert evaluation is not None
        evaluation.evaluation_digest = original_digest
        evaluation.target_scan_id, evaluation.baseline_scan_id = (
            evaluation.baseline_scan_id,
            evaluation.target_scan_id,
        )
    invalid = client.get(exact_path)
    assert invalid.status_code == 500
    assert invalid.json()["error"]["code"] == "GITEA_INTEGRITY_ERROR"
    assert client.get(path, params={"before": unrelated}).status_code == 404
    assert (
        client.get(
            path, params=[("before", current.id), ("before", old.id)]
        ).status_code
        == 400
    )
    actor = Actor("user", repo.admin, str(uuid4()), "viewer")
    assert client.get(path).status_code == 404


def test_scan_producer_reads_only_waiting_pairs_of_its_repository(
    repo: Repo,
) -> None:
    repo.hook(HEAD_A)
    repo.hook(HEAD_B, number=8, fork=True)
    with repo.sessions() as session:
        verifier = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == repo.org,
                ServiceIdentity.name == "inventory-verifier",
            )
        )
        assert verifier is not None
        producer = Actor(
            "service",
            verifier.id,
            repo.org,
            scopes=("inventory:write", "scan-runs:write"),
        )

    def targets(actor: Actor) -> list[dict[str, object]]:
        with repo.sessions() as session:
            listing = list_pull_request_scan_targets(
                session, actor, repository_id=repo.fixture.repository_id
            )
            return cast(list[dict[str, object]], listing["items"])

    items = {item["number"]: item for item in targets(producer)}
    assert set(items) == {7, 8}
    assert items[8]["fromFork"] is True and items[7]["fromFork"] is False
    assert items[7]["headSha"] == HEAD_A
    assert items[7]["baselineSha"] == repo.fixture.revision
    assert items[7]["headScanProfiles"] == []

    # The same completed-scan lookup that resolves checks fills the profiles.
    repo.clean()
    repo.scan_at(HEAD_A)
    item = {row["number"]: row for row in targets(producer)}[7]
    profiles = cast(list[str], item["headScanProfiles"])
    assert len(profiles) == 1 and len(profiles[0]) == 64
    assert item["baselineScanProfiles"] == profiles

    # Decided checks need no more evidence and leave the list.
    repo.resolve(T0 + timedelta(minutes=1))
    assert [row["number"] for row in targets(producer)] == [8]

    # Only the repository's verified producer may read it.
    denied = (
        replace(producer, scopes=("inventory:write",)),
        replace(producer, scopes=("scan-runs:write",)),
        Actor("service", str(uuid4()), repo.org, scopes=producer.scopes),
        Actor("user", repo.admin, repo.org, "administrator"),
    )
    for actor in denied:
        with pytest.raises(ProvenanceError) as error:
            targets(actor)
        assert error.value.status_code == 403
    with repo.sessions() as session, pytest.raises(ProvenanceError) as error:
        list_pull_request_scan_targets(session, producer, repository_id=str(uuid4()))
    assert error.value.status_code == 403

    client = repo.client
    assert isinstance(client.app, FastAPI)
    path = (
        f"/api/v2/repositories/{repo.fixture.repository_id}/pull-request-scan-targets"
    )
    try:
        client.app.dependency_overrides[current_actor] = lambda: producer
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert [row["number"] for row in response.json()["items"]] == [8]
        client.app.dependency_overrides[current_actor] = lambda: denied[1]
        assert client.get(path).status_code == 403
    finally:
        client.app.dependency_overrides.clear()


def test_missing_evidence_is_an_explicit_decision_after_the_wait(repo: Repo) -> None:
    repo.hook(HEAD_A, fork=True)
    repo.resolve(T0 + timedelta(minutes=59))
    assert repo.checks()[HEAD_A].status == "waiting"
    repo.resolve(T0 + timedelta(minutes=61))
    check = repo.checks()[HEAD_A]
    assert (check.status, check.decision, check.reason) == (
        "evidence_missing",
        "block",
        "target_scan_missing",
    )
    assert repo.statuses()[-1].state == "failure"
    with repo.sessions() as session:
        assert session.scalar(select(GiteaPullRequest.from_fork)) is True

    # Under the observe-only policy, the same gap warns instead.
    with repo.sessions() as session, session.begin():
        activate_policy_version(
            session,
            organisation_id=repo.org,
            actor_type="user",
            actor_id=repo.admin,
            actor_role="administrator",
            policy_version_id=OBSERVE,
            expected_sequence=0,
            request_id="req",
        )
    repo.hook(HEAD_B, updated=T0 + timedelta(minutes=70))
    repo.scan_at(HEAD_B)  # head scanned, merge base never scanned
    repo.resolve(T0 + timedelta(minutes=200))
    check = repo.checks()[HEAD_B]
    assert (check.decision, check.reason) == ("warn", "baseline_scan_missing")
    assert repo.statuses()[-1].state == "warning"


def test_delivery_retries_fails_closed_and_can_be_paused(repo: Repo) -> None:
    repo.hook(HEAD_A)
    calls = 0

    def unavailable(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503)

    paused = replace(repo.settings, gitea_status_publishing_enabled=False)
    assert repo.deliver(T0, unavailable, paused) == 0 and calls == 0
    repo.deliver(T0, unavailable)
    [delivery] = repo.statuses()
    assert (delivery.status, delivery.attempts, delivery.last_error) == (
        "queued",
        1,
        "http_503",
    )
    assert repo.deliver(T0 + timedelta(seconds=10), unavailable) == 0  # backoff
    for minute in range(1, 400, 30):
        repo.deliver(T0 + timedelta(minutes=minute), unavailable)
    [delivery] = repo.statuses()
    assert delivery.status == "failed" and delivery.attempts == 8

    repo.hook(HEAD_B, updated=T0 + timedelta(minutes=1))

    def forbidden(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403)

    repo.deliver(T0 + timedelta(minutes=2), forbidden)
    assert repo.statuses()[-1].status == "failed"
    assert repo.statuses()[-1].last_error == "http_403"


def test_delivery_commits_each_attempt_before_the_next_request(repo: Repo) -> None:
    repo.hook(HEAD_A, number=7)
    repo.hook(HEAD_B, number=8)
    with repo.sessions() as session, session.begin():
        first = session.scalars(
            select(CommitStatusDelivery).where(
                CommitStatusDelivery.commit_sha == HEAD_A
            )
        ).one()
        first.next_attempt_at = T0 - timedelta(seconds=1)

    def post(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(HEAD_A):
            return httpx.Response(201)
        assert request.url.path.endswith(HEAD_B)
        observed = {row.commit_sha: row.status for row in repo.statuses()}
        assert observed == {HEAD_A: "delivered", HEAD_B: "queued"}
        raise RuntimeError("second delivery interrupted")

    with pytest.raises(RuntimeError, match="second delivery interrupted"):
        repo.deliver(T0, post)
    recorded = {row.commit_sha: (row.status, row.attempts) for row in repo.statuses()}
    assert recorded == {HEAD_A: ("delivered", 1), HEAD_B: ("queued", 0)}

    def retry(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith(HEAD_B)
        return httpx.Response(201)

    assert repo.deliver(T0, retry) == 1
    assert all(
        row.status == "delivered" and row.attempts == 1 for row in repo.statuses()
    )


def test_bindings_are_admin_only_unique_and_tenant_scoped(repo: Repo) -> None:
    def bind(org: str, actor: str, role: str, repository: str, gitea: int) -> None:
        with repo.sessions() as session, session.begin():
            create_binding(
                session,
                organisation_id=org,
                actor_type="user",
                actor_id=actor,
                actor_role=role,
                repository_id=repository,
                gitea_repository_id=gitea,
                full_name="team/other",
                request_id="req",
                now=T0,
            )

    def code(call) -> str:
        with pytest.raises(GiteaError) as caught:
            call()
        return caught.value.code

    repository = repo.fixture.repository_id
    assert (
        code(lambda: bind(repo.org, repo.analyst, "security_analyst", repository, 1))
        == "GITEA_ACCESS_DENIED"
    )
    assert (
        code(
            lambda: bind(repo.org, repo.admin, "administrator", repository, GITEA_REPO)
        )
        == "GITEA_BINDING_EXISTS"
    )
    other = acceptance.build_v2_ingest_fixture(repo.sessions)
    with repo.sessions() as session, session.begin():
        stranger = _member(session, other.organisation_id, "administrator")
    assert (
        code(
            lambda: bind(
                other.organisation_id, stranger, "administrator", repository, 77
            )
        )
        == "GITEA_NOT_FOUND"
    )

    repo.hook(HEAD_A)
    check = next(iter(repo.checks().values()))
    with repo.sessions() as session:
        assert (
            code(
                lambda: get_check(
                    session, organisation_id=other.organisation_id, check_id=check.id
                )
            )
            == "GITEA_NOT_FOUND"
        )
        actions = session.scalars(
            select(AuditEvent.action).where(AuditEvent.action.like("integration.%"))
        ).all()
        assert actions == ["integration.gitea_bound"]


def test_http_reads_and_admin_routes(repo: Repo) -> None:
    client = repo.client
    assert isinstance(client.app, FastAPI)
    repo.hook(HEAD_A)

    def as_actor(role: str) -> None:
        actor = Actor("user", repo.admin, repo.org, role)
        assert isinstance(client.app, FastAPI)
        client.app.dependency_overrides[gitea_actor] = lambda: actor

    try:
        as_actor("viewer")
        status = client.get("/api/v1/integrations/gitea").json()
        assert status["enabled"] is True and status["queued"] == 1
        assert status["publishingConfigured"] is True
        assert TOKEN not in json.dumps(status) and SECRET not in json.dumps(status)
        pulls = client.get("/api/v1/integrations/gitea/pull-requests").json()
        [pull] = pulls["items"]
        assert pull["number"] == 7 and pull["check"]["status"] == "waiting"
        check = client.get(f"/api/v1/policy-checks/{pull['check']['checkId']}")
        assert (
            check.status_code == 200
            and check.json()["statuses"][0]["state"] == "pending"
        )
        assert (
            client.get("/api/v1/integrations/gitea/bindings").json()["items"][0][
                "fullName"
            ]
            == "team/service"
        )
        body = {"schemaVersion": "gitea-binding-disable-v1"}
        assert (
            client.post(
                f"/api/v1/integrations/gitea/bindings/{repo.binding}/disable", json=body
            ).status_code
            == 403
        )
        assert client.get("/api/v1/policy-checks/not-a-uuid").status_code == 400
        assert client.get(f"/api/v1/policy-checks/{uuid4()}").status_code == 404
        as_actor("administrator")
        disabled = client.post(
            f"/api/v1/integrations/gitea/bindings/{repo.binding}/disable", json=body
        )
        assert disabled.status_code == 200 and disabled.json()["disabledAt"]
        # A disabled binding ignores webhooks and supersedes queued statuses.
        assert repo.hook(HEAD_B, updated=T0 + timedelta(minutes=1)).json() == {
            "outcome": "ignored_unbound"
        }
        repo.deliver(T0 + timedelta(minutes=1), lambda request: httpx.Response(201))
        assert repo.statuses()[-1].status == "superseded"
        bad = client.post(
            "/api/v1/integrations/gitea/bindings",
            json={
                "schemaVersion": "gitea-binding-v1",
                "repositoryId": repo.fixture.repository_id,
                "giteaRepositoryId": "5",
                "fullName": "a/b",
            },
        )
        assert bad.status_code == 400
    finally:
        client.app.dependency_overrides.clear()


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0019_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'gitea.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0019")
    engine = build_engine(url)
    tables = (
        "gitea_repository_bindings",
        "gitea_webhook_deliveries",
        "gitea_pull_requests",
        "policy_checks",
        "commit_status_deliveries",
    )
    try:
        inspector = inspect(engine)
        for name in tables:
            table = Base.metadata.tables[name]
            assert {c["name"] for c in inspector.get_columns(name)} == set(
                table.columns.keys()
            )
            migrated = {
                c["name"]: _normalise(c["sqltext"])
                for c in inspector.get_check_constraints(name)
            }
            modelled = {
                cast(str, c.name): _normalise(str(c.sqltext))
                for c in table.constraints
                if isinstance(c, CheckConstraint)
            }
            assert migrated == modelled, name
        command.downgrade(config, "20261024_0018")
        assert not set(tables) & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def test_worker_pass_resolves_and_survives_failures(repo: Repo, capsys) -> None:
    from repocheck_worker.main import run_integrations

    repo.clean()
    repo.hook(HEAD_A)
    repo.scan_at(HEAD_A)
    paused = replace(repo.settings, gitea_status_publishing_enabled=False)
    run_integrations(paused, repo.sessions)
    assert repo.checks()[HEAD_A].status == "evaluated"
    assert all(item.status != "delivered" for item in repo.statuses())

    def broken():
        raise RuntimeError("postgresql://user:secret@db/vulnweave")

    run_integrations(paused, broken)  # type: ignore[arg-type]
    err = capsys.readouterr().err
    assert "check resolution unavailable" in err and "secret@" not in err
    run_integrations(replace(paused, gitea_integration_enabled=False), broken)  # type: ignore[arg-type]
