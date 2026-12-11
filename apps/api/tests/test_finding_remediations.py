from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, cast
from uuid import uuid4

import pytest
import test_findings_processing as processing
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingEvent,
    FindingObservation,
    FindingRemediationVerification,
    FindingScanAssessment,
    OrganisationMembership,
    RepositoryBranch,
    ServiceIdentity,
)
from repocheck_api.remediation import service as remediation_service
from repocheck_api.remediation.router import remediation_actor
from repocheck_api.remediation.service import (
    RemediationError,
    cancel_remediation,
    create_remediation,
    list_finding_remediations,
    submit_fix,
    verify_remediation,
)
from repocheck_api.scan_provenance.service import (
    advance_repository_branch_head,
    register_repository_revision,
)
from sqlalchemy import CheckConstraint, inspect, select
from sqlalchemy.orm import Session, sessionmaker
from test_evidence_api import ADMIN_HEADERS, create_service
from test_finding_work import _admin_finding, _member
from test_risk_service import _create_finding
from test_scan_v2_ingest import V2IngestFixture, build_v2_ingest_fixture

FIX = "f" * 40


def _error(call) -> RemediationError:
    with pytest.raises(RemediationError) as caught:
        call()
    return caught.value


class RevisionHistory(Protocol):
    sessions: sessionmaker[Session]
    fixture: V2IngestFixture
    org: str


class Subject:
    """A real repository Finding observed by one verified, coverage-complete scan."""

    def __init__(self, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        assert isinstance(client.app, FastAPI)
        self.sessions: sessionmaker[Session] = client.app.state.session_factory
        self.monkeypatch = monkeypatch
        self.store = processing._evidence_store()
        self.fixture = build_v2_ingest_fixture(
            self.sessions, report=processing._all_types_report()
        )
        processing._process_fixture(
            self.sessions, self.fixture, self.store, monkeypatch
        )
        self.org = self.fixture.organisation_id
        with self.sessions() as session, session.begin():
            self.finding = cast(
                str,
                session.scalar(
                    select(Finding.id)
                    .where(
                        Finding.organisation_id == self.org,
                        Finding.finding_type == "vulnerability",
                    )
                    .order_by(Finding.id)
                    .limit(1)
                ),
            )
            self.analyst = _member(session, self.org, "security_analyst")
            self.other = _member(session, self.org, "administrator")

    def head(self: RevisionHistory, revision: str) -> str:
        """Register ``revision`` and move main's head to it."""
        with self.sessions() as session:
            verifier = session.scalar(
                select(ServiceIdentity).where(
                    ServiceIdentity.organisation_id == self.org,
                    ServiceIdentity.name == "inventory-verifier",
                )
            )
            branch = session.get(RepositoryBranch, self.fixture.branch_id)
            assert verifier is not None and branch is not None
            actor = Actor("service", verifier.id, self.org, scopes=("inventory:write",))
            registered = register_repository_revision(
                session,
                actor,
                repository_id=self.fixture.repository_id,
                object_format="sha1",
                revision=revision,
                verification_source="test-verifier",
                verification_ref=f"remediation-{revision[:6]}",
                verification_digest="d" * 64,
            )
            head = advance_repository_branch_head(
                session,
                actor,
                repository_id=self.fixture.repository_id,
                branch_id=branch.id,
                expected_generation=branch.head_generation,
                revision_id=registered.id,
                verification_source="test-verifier",
                source_event_ref=f"remediation-head-{revision[:6]}",
                proof_digest="e" * 64,
            )
            session.commit()
            return head.id

    def scan(self, head_id: str, report: bytes, **kwargs: Any) -> V2IngestFixture:
        run = processing._repeat_run(
            self.sessions, self.fixture, report, branch_head_event_id=head_id, **kwargs
        )
        processing._process_fixture(self.sessions, run, self.store, self.monkeypatch)
        return run

    def clean(self) -> bytes:
        return processing._clean_report(self.fixture.report)

    def create(self, session: Session, **kwargs: Any) -> dict[str, Any]:
        return create_remediation(
            session,
            organisation_id=self.org,
            finding_id=kwargs.pop("finding", self.finding),
            actor_type="user",
            actor_id=kwargs.pop("actor", self.analyst),
            actor_role=kwargs.pop("role", "security_analyst"),
            strategy=kwargs.pop(
                "strategy", "Upgrade the dependency to the fixed release."
            ),
            request_id="req-test",
        )

    def fix(
        self,
        session: Session,
        remediation: str,
        version: int,
        revision: str = FIX,
        pull_request_url: str | None = None,
    ) -> dict[str, Any]:
        return submit_fix(
            session,
            organisation_id=self.org,
            remediation_id=remediation,
            actor_type="user",
            actor_id=self.analyst,
            actor_role="security_analyst",
            expected_version=version,
            revision=revision,
            pull_request_url=pull_request_url,
            request_id="req-test",
        )

    def verify(
        self, session: Session, remediation: str, version: int, actor: str | None = None
    ) -> dict[str, Any]:
        actor_id = actor or self.analyst
        membership = session.get(OrganisationMembership, (self.org, actor_id))
        return verify_remediation(
            session,
            organisation_id=self.org,
            remediation_id=remediation,
            actor_type="user",
            actor_id=actor_id,
            actor_role=None if membership is None else membership.role,
            expected_version=version,
            request_id="req-test",
        )


@pytest.fixture
def subject(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> Subject:
    return Subject(client, monkeypatch)


def test_clean_rescan_at_the_exact_fix_commit_verifies_and_keeps_history(subject):
    head = subject.head(FIX)
    with subject.sessions() as session, session.begin():
        created = subject.create(session)
        remediation = created["remediationId"]
        assert created["status"] == "planned"
        # A pull request link and a commit are context only; nothing is verified.
        pending = subject.fix(
            session,
            remediation,
            1,
            pull_request_url="https://gitea.example/org/repo/pulls/7",
        )
        assert pending["status"] == "verification_pending"
        assert pending["pullRequestUrl"].endswith("/pulls/7")
    with subject.sessions() as session, session.begin():
        # The commit exists but nobody scanned it yet.
        early = subject.verify(session, remediation, 2)
        assert early["status"] == "verification_pending"
        assert early["verifications"][-1]["result"] == "inconclusive"
        assert early["verifications"][-1]["reason"] == "no_attributable_rescan"
    with subject.sessions() as session:
        row = session.get(Finding, subject.finding)
        assert row is not None
        before = (row.state, row.last_event_sequence, row.metadata_digest)
    rescan = subject.scan(head, subject.clean())
    with subject.sessions() as session, session.begin():
        row = session.get(Finding, subject.finding)
        assert row is not None
        lifecycle_after_scan = (row.state, row.last_event_sequence)
        # The author may ask; the server decides from evidence.
        verified = subject.verify(session, remediation, 3)
        assert verified["status"] == "verified" and verified["closedAt"]
        decision = verified["verifications"][-1]
        assert (decision["result"], decision["reason"]) == (
            "verified",
            "finding_absent_at_fix_revision",
        )
        assert decision["evidence"]["fixRevision"] == FIX
        assert decision["evidence"]["coverage"]["authoritative"] is True
        assert decision["scanId"] is not None
        assert [v["result"] for v in verified["verifications"]] == [
            "inconclusive",
            "verified",
        ]
        assert rescan.revision == FIX
    with subject.sessions() as session:
        row = session.get(Finding, subject.finding)
        assert row is not None
        # Verification itself never touches the Finding; only the scan did.
        assert (row.state, row.last_event_sequence) == lifecycle_after_scan
        assert before[0] == "active"
        actions = session.scalars(
            select(AuditEvent.action)
            .where(AuditEvent.target_id == remediation)
            .order_by(AuditEvent.occurred_at)
        ).all()
        assert actions == [
            "remediation.created",
            "remediation.fix_submitted",
            "remediation.verification_inconclusive",
            "remediation.verified",
        ]


def test_rescan_still_showing_the_finding_fails_and_a_new_attempt_is_separate(subject):
    head = subject.head(FIX)
    with subject.sessions() as session, session.begin():
        first = subject.create(session)["remediationId"]
        subject.fix(session, first, 1)
    subject.scan(head, subject.fixture.report)
    with subject.sessions() as session, session.begin():
        failed = subject.verify(session, first, 2)
        assert failed["status"] == "failed"
        assert failed["verifications"][-1]["reason"] == "finding_still_present"
        # Closed attempts cannot be revived or re-verified.
        assert (
            _error(lambda: subject.verify(session, first, 3)).code
            == "REMEDIATION_NOT_PENDING"
        )
        assert (
            _error(lambda: subject.fix(session, first, 3)).code == "REMEDIATION_CLOSED"
        )
        second = subject.create(session)
        assert second["remediationId"] != first
        listed = list_finding_remediations(
            session, organisation_id=subject.org, finding_id=subject.finding
        )
        assert [
            item["status"] for item in cast(list[dict[str, Any]], listed["items"])
        ] == ["planned", "failed"]


def test_older_partial_or_foreign_profile_evidence_is_inconclusive(subject):
    with subject.sessions() as session, session.begin():
        remediation = subject.create(session)["remediationId"]
        # The baseline commit itself: its scan is not newer than the baseline.
        older = subject.fix(session, remediation, 1, revision=subject.fixture.revision)
        decision = subject.verify(session, remediation, older["version"])
        assert decision["verifications"][-1]["reason"] == "evidence_older_than_baseline"
        version = decision["version"]
    head = subject.head(FIX)
    # A different scan profile at the fix commit is another scope: ignored.
    subject.scan(
        head,
        subject.clean(),
        trust_id=processing._filtered_profile_trust(subject.sessions, subject.fixture),
    )
    with subject.sessions() as session, session.begin():
        moved = subject.fix(session, remediation, version)
        foreign = subject.verify(session, remediation, moved["version"])
        assert foreign["verifications"][-1]["reason"] == "no_attributable_rescan"
        version = foreign["version"]
    # Same profile, but the vulnerability analyzer did not complete.
    incomplete = subject.scan(
        head, subject.clean(), partial_analyzer="vulnerability_library"
    )
    with subject.sessions() as session, session.begin():
        reviewed = session.scalars(
            select(FindingScanAssessment).where(
                FindingScanAssessment.organisation_id == subject.org,
                FindingScanAssessment.issued_run_id == incomplete.run_id,
            )
        ).one()
        partial = subject.verify(session, remediation, version)
        assert partial["status"] == "verification_pending"
        decision = partial["verifications"][-1]
        assert decision["reason"] == "coverage_incomplete"
        assert decision["result"] == "inconclusive"
        assert decision["scanId"] is None and decision["assessmentId"] is None
        retained = decision["evidence"]
        assert retained["coverage"]["authoritative"] is False
        assert retained["baselineAssessmentId"] == partial["baselineAssessmentId"]
        assert retained["fixRevision"] == decision["fixRevision"]
        assert (retained["assessmentId"], retained["scanId"]) == (
            reviewed.id,
            reviewed.scan_id,
        )


def test_regression_after_verification_is_visible(subject):
    head = subject.head(FIX)
    with subject.sessions() as session, session.begin():
        remediation = subject.create(session)["remediationId"]
        subject.fix(session, remediation, 1)
    subject.scan(head, subject.clean())
    with subject.sessions() as session, session.begin():
        verified = subject.verify(session, remediation, 2)
        assert verified["regressedSinceVerification"] is False
        assert verified["regressionEvent"] is None
        # A resolved Finding cannot get a new attempt.
        assert _error(lambda: subject.create(session)).code == "REMEDIATION_NOT_ACTIVE"
    first_regression = subject.scan(subject.head("a" * 40), subject.fixture.report)
    subject.scan(subject.head("b" * 40), subject.clean())
    subject.scan(
        subject.head("0123456789abcdef0123456789abcdef01234567"), subject.fixture.report
    )
    with subject.sessions() as session:
        matches = session.execute(
            select(
                FindingEvent.id,
                FindingScanAssessment.scan_id,
                FindingScanAssessment.issued_run_id,
            )
            .join(
                FindingScanAssessment,
                FindingScanAssessment.id == FindingEvent.assessment_id,
            )
            .where(
                FindingEvent.organisation_id == subject.org,
                FindingEvent.finding_id == subject.finding,
                FindingEvent.event_kind == "regressed",
            )
            .order_by(FindingEvent.sequence)
        ).all()
        assert len(matches) == 2
        event_id, scan_id, run_id = matches[0]
        assert run_id == first_regression.run_id
        listed = list_finding_remediations(
            session, organisation_id=subject.org, finding_id=subject.finding
        )
        assert listed["findingState"] == "active"
        item = cast(list[dict[str, Any]], listed["items"])[0]
        assert item["status"] == "verified"  # history is never rewritten
        assert item["regressedSinceVerification"] is True
        assert item["regressionEvent"] == {"eventId": event_id, "scanId": scan_id}
        assert item["verifications"] == verified["verifications"]


def test_targets_roles_lineage_and_cancel(subject, client: TestClient):
    other = build_v2_ingest_fixture(subject.sessions)
    with subject.sessions() as session, session.begin():
        remediation = subject.create(session)["remediationId"]
        assert _error(lambda: subject.create(session)).code == "REMEDIATION_OPEN"
        for revision in ("a" * 40, "C" * 40, "c" * 39, "../../etc"):
            assert (
                _error(
                    lambda revision=revision: subject.fix(
                        session, remediation, 1, revision=revision
                    )
                ).code
                == "REMEDIATION_TARGET_INVALID"
            )
        assert (
            _error(
                lambda: subject.fix(
                    session, remediation, 1, pull_request_url="javascript:alert(1)"
                )
            ).code
            == "REMEDIATION_INVALID_REQUEST"
        )
        for role in ("viewer", "developer", "project_owner", None):
            assert (
                _error(lambda role=role: subject.create(session, role=role)).status_code
                == 403
            )
        assert (
            _error(
                lambda: verify_remediation(
                    session,
                    organisation_id=subject.org,
                    remediation_id=remediation,
                    actor_type="user",
                    actor_id=subject.analyst,
                    actor_role="security_analyst",
                    expected_version=1,
                    request_id="r",
                )
            ).code
            == "REMEDIATION_NOT_PENDING"
        )
        # Another tenant cannot see or touch it.
        assert (
            _error(
                lambda: cancel_remediation(
                    session,
                    organisation_id=other.organisation_id,
                    remediation_id=remediation,
                    actor_type="user",
                    actor_id=subject.analyst,
                    actor_role="administrator",
                    expected_version=1,
                    note=None,
                    request_id="r",
                )
            ).status_code
            == 404
        )
        assert (
            _error(
                lambda: cancel_remediation(
                    session,
                    organisation_id=subject.org,
                    remediation_id=remediation,
                    actor_type="user",
                    actor_id=subject.other,
                    actor_role="administrator",
                    expected_version=2,
                    note=None,
                    request_id="r",
                )
            ).code
            == "REMEDIATION_VERSION_CONFLICT"
        )
        cancelled = cancel_remediation(
            session,
            organisation_id=subject.org,
            remediation_id=remediation,
            actor_type="user",
            actor_id=subject.other,
            actor_role="administrator",
            expected_version=1,
            note="Superseded by upgrade plan",
            request_id="r",
        )
        assert cancelled["status"] == "cancelled"
        # Image/artifact Findings are refused with a reason.
        _, immutable = _create_finding(session, organisation_id=subject.org)
        assert (
            _error(lambda: subject.create(session, finding=immutable)).code
            == "REMEDIATION_UNSUPPORTED_LINEAGE"
        )
        assert (
            list_finding_remediations(
                session, organisation_id=subject.org, finding_id=immutable
            )["supported"]
            is False
        )


# --- HTTP surface -----------------------------------------------------------


def test_http_bodies_cannot_claim_a_result_and_routes_are_guarded(client: TestClient):
    assert isinstance(client.app, FastAPI)
    _, immutable = _admin_finding(client)
    path = f"/api/v1/findings/{immutable}/remediations"
    created = client.post(
        path,
        json={"schemaVersion": "finding-remediation-create-v1", "strategy": "Upgrade"},
        headers=ADMIN_HEADERS,
    )
    assert created.status_code == 409
    assert created.json()["error"]["code"] == "REMEDIATION_UNSUPPORTED_LINEAGE"
    remediation = str(uuid4())
    for suffix, body in (
        (
            "verify",
            {
                "schemaVersion": "finding-remediation-verify-v1",
                "expectedVersion": 1,
                "result": "verified",
            },
        ),
        (
            "verify",
            {"schemaVersion": "finding-remediation-verify-v1", "expectedVersion": "1"},
        ),
        (
            "fix",
            {
                "schemaVersion": "finding-remediation-fix-v1",
                "expectedVersion": 1,
                "revision": "HEAD",
            },
        ),
        (
            "fix",
            {
                "schemaVersion": "finding-remediation-fix-v1",
                "expectedVersion": 1,
                "revision": "f" * 40,
                "status": "verified",
            },
        ),
        (
            "cancel",
            {"schemaVersion": "finding-remediation-cancel-v1", "expectedVersion": 0},
        ),
    ):
        rejected = client.post(
            f"/api/v1/remediations/{remediation}/{suffix}",
            json=body,
            headers=ADMIN_HEADERS,
        )
        assert rejected.status_code == 400, (suffix, body)
        assert rejected.json()["error"]["code"] == "REMEDIATION_INVALID_REQUEST"
    missing = client.post(
        f"/api/v1/remediations/{remediation}/verify",
        json={"schemaVersion": "finding-remediation-verify-v1", "expectedVersion": 1},
        headers=ADMIN_HEADERS,
    )
    assert missing.status_code == 404
    assert client.get(path).status_code == 401
    reader = create_service(client, "remediation-reader", ["findings:read"])
    service = {"Authorization": f"Bearer {reader['token']}"}
    listed = client.get(path, headers=service)
    assert listed.status_code == 200 and listed.json()["supported"] is False
    assert (
        client.post(
            path,
            json={"schemaVersion": "finding-remediation-create-v1", "strategy": "x"},
            headers=service,
        ).status_code
        == 403
    )
    org = cast(
        str, client.get("/api/v1/me", headers=ADMIN_HEADERS).json()["organisation_id"]
    )
    for role in ("viewer", "developer", "project_owner"):
        client.app.dependency_overrides[remediation_actor] = lambda role=role: Actor(
            "user", str(uuid4()), org, role
        )
        try:
            assert client.get(path).status_code == 200
            assert (
                client.post(
                    path,
                    json={
                        "schemaVersion": "finding-remediation-create-v1",
                        "strategy": "x",
                    },
                ).status_code
                == 403
            )
        finally:
            client.app.dependency_overrides.clear()
    settings = client.app.state.settings
    client.app.state.settings = type(settings)(
        **{
            **{f: getattr(settings, f) for f in settings.__slots__},
            "remediation_writes_enabled": False,
        }
    )
    try:
        paused = client.post(
            path,
            json={"schemaVersion": "finding-remediation-create-v1", "strategy": "x"},
            headers=ADMIN_HEADERS,
        )
        assert paused.json()["error"]["code"] == "REMEDIATION_WRITES_PAUSED"
    finally:
        client.app.state.settings = settings
    paths = client.get("/openapi.json").json()["paths"]
    assert set(paths["/api/v1/findings/{finding_id}/remediations"]) == {"get", "post"}
    for action in ("fix", "verify", "cancel"):
        assert set(paths[f"/api/v1/remediations/{{remediation_id}}/{action}"]) == {
            "post"
        }
    verify_schema = paths["/api/v1/remediations/{remediation_id}/verify"]["post"][
        "requestBody"
    ]["content"]["application/json"]["schema"]
    assert set(verify_schema["properties"]) == {"schemaVersion", "expectedVersion"}


def test_http_two_step_flow_with_real_rescan(client, monkeypatch) -> None:
    subject = Subject(client, monkeypatch)
    actor = Actor("user", subject.analyst, subject.org, "security_analyst")
    client.app.dependency_overrides[remediation_actor] = lambda: actor
    try:
        created = client.post(
            f"/api/v1/findings/{subject.finding}/remediations",
            json={"schemaVersion": "finding-remediation-create-v1", "strategy": "Bump"},
        )
        assert created.status_code == 201, created.text
        remediation = created.json()["remediationId"]
        with subject.sessions() as session:
            baseline_scan = session.scalar(
                select(FindingObservation.scan_id)
                .where(FindingObservation.finding_id == subject.finding)
                .limit(1)
            )
        assert baseline_scan and created.json()["baselineScanId"] == baseline_scan
        fixed = client.post(
            f"/api/v1/remediations/{remediation}/fix",
            json={
                "schemaVersion": "finding-remediation-fix-v1",
                "expectedVersion": 1,
                "revision": FIX,
            },
        )
        assert fixed.status_code == 400  # not registered yet
        subject.scan(subject.head(FIX), subject.clean())
        fixed = client.post(
            f"/api/v1/remediations/{remediation}/fix",
            json={
                "schemaVersion": "finding-remediation-fix-v1",
                "expectedVersion": 1,
                "revision": FIX,
            },
        )
        assert fixed.status_code == 200, fixed.text
        verified = client.post(
            f"/api/v1/remediations/{remediation}/verify",
            json={
                "schemaVersion": "finding-remediation-verify-v1",
                "expectedVersion": 2,
            },
        )
        assert verified.status_code == 200, verified.text
        assert verified.json()["status"] == "verified"
        assert verified.json()["baselineScanId"] == baseline_scan
        assert verified.json()["verifications"][-1]["scanId"] != baseline_scan
        listed = client.get(f"/api/v1/findings/{subject.finding}/remediations")
        assert listed.status_code == 200, listed.text
        assert listed.json()["items"][0]["baselineScanId"] == baseline_scan
        assert verified.headers["cache-control"] == "no-store"
    finally:
        client.app.dependency_overrides.clear()
    with subject.sessions() as session:
        assert (
            session.scalar(select(FindingRemediationVerification.result)) == "verified"
        )


def test_read_older_attempts_with_tied_timestamps_and_scoped_anchor(
    subject, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(remediation_service, "LIST_LIMIT", 2)
    monkeypatch.setattr(
        remediation_service, "_now", lambda: datetime(2026, 11, 18, tzinfo=UTC)
    )
    ids = []
    with subject.sessions() as session, session.begin():
        for _ in range(3):
            attempt = subject.create(session)
            identifier = attempt["remediationId"]
            ids.append(identifier)
            cancel_remediation(
                session,
                organisation_id=subject.org,
                remediation_id=identifier,
                actor_type="user",
                actor_id=subject.analyst,
                actor_role="security_analyst",
                expected_version=1,
                note=None,
                request_id="test-page",
            )
        other_finding = session.scalar(
            select(Finding.id)
            .where(
                Finding.organisation_id == subject.org, Finding.id != subject.finding
            )
            .limit(1)
        )
    assert other_finding is not None
    newest, anchor, oldest = sorted(ids, reverse=True)
    assert isinstance(client.app, FastAPI)
    client.app.dependency_overrides[remediation_actor] = lambda: Actor(
        "user", subject.analyst, subject.org, "viewer"
    )
    try:
        route = f"/api/v1/findings/{subject.finding}/remediations"
        latest = client.get(route)
        assert latest.status_code == 200, latest.text
        assert latest.json()["truncated"] is True
        assert [row["remediationId"] for row in latest.json()["items"]] == [
            newest,
            anchor,
        ]
        prior = client.get(route, params={"before": anchor})
        assert prior.status_code == 200, prior.text
        assert prior.headers["cache-control"] == "no-store"
        assert prior.json()["truncated"] is False
        assert [row["remediationId"] for row in prior.json()["items"]] == [oldest]
        assert client.get(route, params={"before": oldest}).json()["items"] == []
        assert (
            client.get(
                f"/api/v1/findings/{other_finding}/remediations",
                params={"before": anchor},
            ).status_code
            == 404
        )
        assert (
            client.get(
                route, params=[("before", anchor), ("before", oldest)]
            ).status_code
            == 400
        )
        assert client.get(route, params={"before": "invalid"}).status_code == 400
        exact = client.get(route, params={"remediationId": oldest})
        assert exact.status_code == 200, exact.text
        assert exact.json() == prior.json()
        reference_path = f"/api/v1/remediations/{oldest}/reference"
        reference = client.get(reference_path)
        assert reference.status_code == 200, reference.text
        assert reference.headers["cache-control"] == "no-store"
        assert reference.json() == {
            "findingId": subject.finding,
            "remediationId": oldest,
        }
        assert (
            client.get(f"{reference_path}?findingId={other_finding}").status_code == 400
        )
        assert client.post(reference_path).status_code == 405
        assert client.get(route, params={"remediationId": uuid4()}).status_code == 404
        assert client.get(route, params={"remediationId": "invalid"}).status_code == 400
        assert (
            client.get(
                route, params={"before": anchor, "remediationId": oldest}
            ).status_code
            == 400
        )
        assert (
            client.get(
                f"/api/v1/findings/{other_finding}/remediations",
                params={"remediationId": oldest},
            ).status_code
            == 404
        )
        client.app.dependency_overrides[remediation_actor] = lambda: Actor(
            "user", subject.analyst, str(uuid4()), "viewer"
        )
        foreign_reference = client.get(reference_path)
        missing_reference = client.get(f"/api/v1/remediations/{uuid4()}/reference")
        assert foreign_reference.status_code == missing_reference.status_code == 404
        assert foreign_reference.json()["error"]["code"] == "REMEDIATION_NOT_FOUND"
    finally:
        client.app.dependency_overrides.pop(remediation_actor, None)


# --- Migration --------------------------------------------------------------


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0015_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'remediation.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0015")
    engine = build_engine(url)
    tables = (
        "finding_remediations",
        "finding_remediation_events",
        "finding_remediation_verifications",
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
        command.downgrade(config, "20261024_0014")
        assert not set(tables) & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
