"""Project grants through real human workflow services and retained scan fixtures."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from repocheck_api.findings import work
from repocheck_api.findings.work_router import work_actor
from repocheck_api.governance import exceptions
from repocheck_api.governance.router import exception_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingException,
    FindingWorkItem,
    OrganisationMembership,
    Project,
    ProjectMembership,
    Repository,
    User,
)
from repocheck_api.remediation import service as remediation
from repocheck_api.remediation.router import remediation_actor
from sqlalchemy import func, select
from test_finding_remediations import FIX, Subject
from test_finding_work import _member
from test_risk_service import _create_finding


def args(actor):
    return {
        "organisation_id": actor.organisation_id,
        "actor_type": actor.actor_type,
        "actor_id": actor.actor_id,
        "actor_role": actor.role,
    }


@pytest.fixture
def scoped(client, monkeypatch):
    subject = Subject(client, monkeypatch)
    with subject.sessions() as session, session.begin():
        developer = Actor(
            "user", _member(session, subject.org, "developer"), subject.org, "developer"
        )
        owner = Actor(
            "user",
            _member(session, subject.org, "project_owner"),
            subject.org,
            "project_owner",
        )
        other = Actor(
            "user", _member(session, subject.org, "developer"), subject.org, "developer"
        )
        unassigned = Actor(
            "user", _member(session, subject.org, "developer"), subject.org, "developer"
        )
        for actor in (developer, owner, other):
            session.add(
                ProjectMembership(
                    organisation_id=subject.org,
                    user_id=actor.actor_id,
                    project_id=subject.fixture.project_id,
                )
            )
        project = Project(
            id=str(uuid4()),
            organisation_id=subject.org,
            slug="unassigned-" + uuid4().hex,
            name="Unassigned project",
            created_by_actor_type="user",
            created_by_actor_id=subject.other,
        )
        session.add(project)
        session.flush()
        repo = Repository(
            id=str(uuid4()),
            organisation_id=subject.org,
            project_id=project.id,
            canonical_key="unassigned/repository",
            created_by_actor_type="user",
            created_by_actor_id=subject.other,
        )
        session.add(repo)
        session.flush()
        _, outside = _create_finding(session, organisation_id=subject.org)
        row = session.get(Finding, outside)
        row.lineage_kind = "repository"  # type: ignore[union-attr]
        row.repository_id = repo.id  # type: ignore[union-attr]
        row.subject_type = None  # type: ignore[union-attr]
        row.subject_identity = None  # type: ignore[union-attr]
        _, runtime = _create_finding(session, organisation_id=subject.org)
        session.get(Finding, runtime).subject_type = "runtime_image"  # type: ignore[union-attr]
    return SimpleNamespace(
        client=client,
        subject=subject,
        sessions=subject.sessions,
        developer=developer,
        owner=owner,
        other=other,
        unassigned=unassigned,
        outside=outside,
        runtime=runtime,
        analyst=Actor("user", subject.analyst, subject.org, "security_analyst"),
        admin=Actor("user", subject.other, subject.org, "administrator"),
    )


def triage(scoped, actor, *, finding=None):
    with scoped.sessions() as session, session.begin():
        return work.apply_finding_work_change(
            session,
            **args(actor),
            finding_id=finding or scoped.subject.finding,
            change=work.WorkChange(
                action="set_status", expected_version=0, status="triaged"
            ),
            request_id="scoped-triage",
        )


def create_remediation(scoped, actor):
    with scoped.sessions() as session, session.begin():
        return remediation.create_remediation(
            session,
            **args(actor),
            finding_id=scoped.subject.finding,
            strategy="Upgrade the dependency using the retained baseline.",
            request_id="scoped-create",
        )


def request_exception(scoped, actor):
    with scoped.sessions() as session, session.begin():
        return exceptions.request_finding_exception(
            session,
            **args(actor),
            finding_id=scoped.subject.finding,
            request=exceptions.ExceptionRequest(
                kind="false_positive",
                justification="Requires independent review.",
                expires_at=datetime.now(UTC) + timedelta(days=1),
            ),
            request_id="scoped-request",
        )


@pytest.mark.parametrize("role", ["developer", "owner"])
def test_assigned_project_can_triage_and_assign_with_canonical_work_state(scoped, role):
    actor = getattr(scoped, role)
    with scoped.sessions() as session:
        lifecycle = session.get(Finding, scoped.subject.finding).operational_state
    value = triage(scoped, actor)
    assert value["status"] == "triaged"
    with scoped.sessions() as session, session.begin():
        assigned = work.apply_finding_work_change(
            session,
            **args(actor),
            finding_id=scoped.subject.finding,
            change=work.WorkChange(
                action="assign", expected_version=1, assignee_user_id=actor.actor_id
            ),
            request_id="scoped-assign",
        )
        assert assigned["assignee"]["userId"] == actor.actor_id  # type: ignore[index]
        # Human work never rewrites the scan-derived lifecycle state.
        assert (
            session.get(Finding, scoped.subject.finding).operational_state == lifecycle
        )


@pytest.mark.parametrize(
    "target",
    [
        "unassigned_user",
        "other_project",
        "runtime",
        "foreign_tenant",
        "stale_role",
        "disabled",
    ],
)
def test_no_implicit_grants_from_role_label_or_runtime_link(scoped, target):
    actor = scoped.developer
    finding = scoped.subject.finding
    if target == "unassigned_user":
        actor = scoped.unassigned
    elif target == "other_project":
        finding = scoped.outside
    elif target == "runtime":
        finding = scoped.runtime
    elif target == "foreign_tenant":
        actor = replace(actor, organisation_id=str(uuid4()))
    elif target == "stale_role":
        actor = replace(actor, role="project_owner")
    else:
        with scoped.sessions() as session, session.begin():
            session.get(User, actor.actor_id).disabled_at = datetime.now(UTC)
    with pytest.raises(work.FindingWorkError) as error:
        triage(scoped, actor, finding=finding)
    assert error.value.code == (
        "WORK_NOT_FOUND" if target == "foreign_tenant" else "WORK_ACCESS_DENIED"
    )
    with scoped.sessions() as session:
        assert session.scalar(select(func.count()).select_from(FindingWorkItem)) == 0


def test_real_bulk_partial_results_check_each_project_and_tenant(scoped):
    with scoped.sessions() as session, session.begin():
        result = work.apply_bulk_work_change(
            session,
            **args(scoped.developer),
            action="assign",
            items=[
                (scoped.subject.finding, 0),
                (scoped.outside, 0),
                (scoped.runtime, 0),
                (str(uuid4()), 0),
            ],
            assignee_user_id=scoped.developer.actor_id,
            request_id="scoped-bulk",
        )
    assert result["applied"] == 1 and result["refused"] == 3
    assert [row["code"] for row in result["results"]] == [  # type: ignore[attr-defined]
        None,
        "WORK_ACCESS_DENIED",
        "WORK_ACCESS_DENIED",
        "WORK_NOT_FOUND",
    ]
    with scoped.sessions() as session:
        assert session.scalar(select(func.count()).select_from(FindingWorkItem)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "finding.assignment_changed")
            )
            == 1
        )


def test_developer_fix_and_independent_project_owner_verification_use_real_scan_evidence(
    scoped,
):
    created = create_remediation(scoped, scoped.developer)
    head = scoped.subject.head(FIX)
    with scoped.sessions() as session, session.begin():
        fixed = remediation.submit_fix(
            session,
            **args(scoped.developer),
            remediation_id=created["remediationId"],
            expected_version=1,
            revision=FIX,
            pull_request_url=None,
            request_id="scoped-fix",
        )
    assert fixed["status"] == "verification_pending"
    with pytest.raises(remediation.RemediationError, match="REMEDIATION_ACCESS_DENIED"):
        with scoped.sessions() as session, session.begin():
            remediation.verify_remediation(
                session,
                **args(scoped.developer),
                remediation_id=created["remediationId"],
                expected_version=2,
                request_id="dev-cannot-verify",
            )
    scoped.subject.scan(head, scoped.subject.clean())
    with scoped.sessions() as session, session.begin():
        lifecycle = session.get(Finding, scoped.subject.finding).state
        verified = remediation.verify_remediation(
            session,
            **args(scoped.owner),
            remediation_id=created["remediationId"],
            expected_version=2,
            request_id="owner-independent-evidence",
        )
        assert verified["status"] == "verified"
        assert session.get(Finding, scoped.subject.finding).state == lifecycle


def test_developer_can_cancel_only_own_open_attempt_owner_can_cancel_assigned_project(
    scoped,
):
    created = create_remediation(scoped, scoped.developer)
    with pytest.raises(remediation.RemediationError, match="REMEDIATION_ACCESS_DENIED"):
        with scoped.sessions() as session, session.begin():
            remediation.cancel_remediation(
                session,
                **args(scoped.other),
                remediation_id=created["remediationId"],
                expected_version=1,
                note=None,
                request_id="not-author",
            )
    with scoped.sessions() as session, session.begin():
        cancelled = remediation.cancel_remediation(
            session,
            **args(scoped.developer),
            remediation_id=created["remediationId"],
            expected_version=1,
            note=None,
            request_id="own-cancel",
        )
        assert cancelled["status"] == "cancelled"
    with pytest.raises(remediation.RemediationError, match="REMEDIATION_CLOSED"):
        with scoped.sessions() as session, session.begin():
            remediation.cancel_remediation(
                session,
                **args(scoped.developer),
                remediation_id=created["remediationId"],
                expected_version=2,
                note=None,
                request_id="closed-cancel",
            )
    second = create_remediation(scoped, scoped.analyst)
    with scoped.sessions() as session, session.begin():
        assert (
            remediation.cancel_remediation(
                session,
                **args(scoped.owner),
                remediation_id=second["remediationId"],
                expected_version=1,
                note=None,
                request_id="owner-cancel",
            )["status"]
            == "cancelled"
        )


def test_developer_own_pending_withdrawal_and_owner_separation_of_duties(scoped):
    value = request_exception(scoped, scoped.developer)
    for actor in (scoped.developer, scoped.other):
        with pytest.raises(
            exceptions.FindingExceptionError, match="EXCEPTION_ACCESS_DENIED"
        ):
            with scoped.sessions() as session, session.begin():
                exceptions.decide_finding_exception(
                    session,
                    **args(actor),
                    exception_id=value["exceptionId"],
                    expected_version=1,
                    approve=True,
                    note=None,
                    request_id="no-dev-decision",
                )
    with pytest.raises(
        exceptions.FindingExceptionError, match="EXCEPTION_ACCESS_DENIED"
    ):
        with scoped.sessions() as session, session.begin():
            exceptions.revoke_finding_exception(
                session,
                **args(scoped.other),
                exception_id=value["exceptionId"],
                expected_version=1,
                note=None,
                request_id="other-dev-withdraw",
            )
    with scoped.sessions() as session, session.begin():
        assert (
            exceptions.revoke_finding_exception(
                session,
                **args(scoped.developer),
                exception_id=value["exceptionId"],
                expected_version=1,
                note=None,
                request_id="own-withdraw",
            )["status"]
            == "revoked"
        )
    own = request_exception(scoped, scoped.owner)
    with pytest.raises(
        exceptions.FindingExceptionError, match="EXCEPTION_SELF_APPROVAL"
    ):
        with scoped.sessions() as session, session.begin():
            exceptions.decide_finding_exception(
                session,
                **args(scoped.owner),
                exception_id=own["exceptionId"],
                expected_version=1,
                approve=True,
                note=None,
                request_id="owner-cannot-self-approve",
            )
    with scoped.sessions() as session, session.begin():
        approved = exceptions.decide_finding_exception(
            session,
            **args(scoped.admin),
            exception_id=own["exceptionId"],
            expected_version=1,
            approve=True,
            note=None,
            request_id="admin-independent",
        )
        assert approved["status"] == "active"
        assert session.get(Finding, scoped.subject.finding).state == "active"


def test_assigned_owner_can_independently_decide_developer_request(scoped):
    requested = request_exception(scoped, scoped.developer)
    with scoped.sessions() as session, session.begin():
        approved = exceptions.decide_finding_exception(
            session,
            **args(scoped.owner),
            exception_id=requested["exceptionId"],
            expected_version=1,
            approve=True,
            note=None,
            request_id="owner-decision",
        )
    assert approved["status"] == "active"
    with pytest.raises(
        exceptions.FindingExceptionError, match="EXCEPTION_ACCESS_DENIED"
    ):
        with scoped.sessions() as session, session.begin():
            exceptions.revoke_finding_exception(
                session,
                **args(scoped.developer),
                exception_id=requested["exceptionId"],
                expected_version=2,
                note="Cannot end an active decision as developer.",
                request_id="no-active-withdraw",
            )


def test_actual_http_prechecks_admit_assigned_developer_but_domain_guards_review(
    scoped,
):
    client = scoped.client
    for dependency in (work_actor, remediation_actor, exception_actor):
        client.app.dependency_overrides[dependency] = lambda: scoped.developer
    response = client.post(
        "/api/v1/findings/" + scoped.subject.finding + "/work",
        json={
            "schemaVersion": "finding-work-change-v1",
            "action": "set_status",
            "expectedVersion": 0,
            "status": "triaged",
        },
    )
    assert response.status_code == 200, response.text
    response = client.post(
        "/api/v1/findings/" + scoped.subject.finding + "/remediations",
        json={
            "schemaVersion": "finding-remediation-create-v1",
            "strategy": "Use the approved repository fix.",
        },
    )
    assert response.status_code == 201, response.text
    identifier = response.json()["remediationId"]
    response = client.post(
        "/api/v1/remediations/" + identifier + "/verify",
        json={"schemaVersion": "finding-remediation-verify-v1", "expectedVersion": 1},
    )
    assert response.status_code == 403, response.text
    response = client.post(
        "/api/v1/findings/" + scoped.subject.finding + "/exceptions",
        json={
            "schemaVersion": "finding-exception-request-v1",
            "kind": "false_positive",
            "justification": "Request independent review.",
            "expiresAt": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        },
    )
    assert response.status_code == 201, response.text


@pytest.mark.parametrize(
    "operation",
    [
        "triage",
        "bulk",
        "create",
        "fix",
        "verify",
        "cancel",
        "request",
        "withdraw",
        "decide",
    ],
)
def test_committed_revoke_before_write_lock_is_authoritative_for_every_consumer(
    scoped, monkeypatch, operation
):
    actor = scoped.owner if operation in {"verify", "decide"} else scoped.developer
    created: dict[str, Any] = {}
    requested: dict[str, Any] = {}
    if operation in {"fix", "verify", "cancel"}:
        created = create_remediation(scoped, scoped.developer)
        if operation in {"fix", "verify"}:
            scoped.subject.head(FIX)
        if operation == "verify":
            with scoped.sessions() as session, session.begin():
                remediation.submit_fix(
                    session,
                    **args(scoped.developer),
                    remediation_id=created["remediationId"],
                    expected_version=1,
                    revision=FIX,
                    pull_request_url=None,
                    request_id="prepare-pending",
                )
    if operation in {"withdraw", "decide"}:
        requested = request_exception(scoped, scoped.developer)
    module = (
        work
        if operation in {"triage", "bulk"}
        else remediation
        if operation in {"create", "fix", "verify", "cancel"}
        else exceptions
    )
    original = module.lock_organisation
    changed = {"value": False}

    def revoked_before_wait(session, org):
        if not changed["value"]:
            # Authentication already produced Actor; an independent committed
            # admin transaction removes its grant before the write mutex.
            with scoped.sessions() as admin_session, admin_session.begin():
                grant = admin_session.get(
                    ProjectMembership,
                    (
                        actor.organisation_id,
                        actor.actor_id,
                        scoped.subject.fixture.project_id,
                    ),
                )
                assert grant is not None
                admin_session.delete(grant)
            changed["value"] = True
        return original(session, org)

    monkeypatch.setattr(module, "lock_organisation", revoked_before_wait)
    if operation == "bulk":
        with scoped.sessions() as session, session.begin():
            value = work.apply_bulk_work_change(
                session,
                **args(actor),
                action="assign",
                items=[(scoped.subject.finding, 0)],
                assignee_user_id=actor.actor_id,
                request_id="after-revoke",
            )
        assert (
            value["applied"] == 0
            and value["results"][0]["code"] == "WORK_ACCESS_DENIED"  # type: ignore[index]
        )
    else:
        error = (
            work.FindingWorkError
            if module is work
            else remediation.RemediationError
            if module is remediation
            else exceptions.FindingExceptionError
        )
        with pytest.raises(error) as caught:
            if operation == "triage":
                triage(scoped, actor)
            elif operation == "create":
                create_remediation(scoped, actor)
            elif operation == "request":
                request_exception(scoped, actor)
            else:
                with scoped.sessions() as session, session.begin():
                    if operation == "fix":
                        remediation.submit_fix(
                            session,
                            **args(actor),
                            remediation_id=created["remediationId"],
                            expected_version=1,
                            revision=FIX,
                            pull_request_url=None,
                            request_id="after-revoke",
                        )
                    elif operation == "verify":
                        remediation.verify_remediation(
                            session,
                            **args(actor),
                            remediation_id=created["remediationId"],
                            expected_version=2,
                            request_id="after-revoke",
                        )
                    elif operation == "cancel":
                        remediation.cancel_remediation(
                            session,
                            **args(actor),
                            remediation_id=created["remediationId"],
                            expected_version=1,
                            note=None,
                            request_id="after-revoke",
                        )
                    elif operation == "withdraw":
                        exceptions.revoke_finding_exception(
                            session,
                            **args(actor),
                            exception_id=requested["exceptionId"],
                            expected_version=1,
                            note=None,
                            request_id="after-revoke",
                        )
                    else:
                        exceptions.decide_finding_exception(
                            session,
                            **args(actor),
                            exception_id=requested["exceptionId"],
                            expected_version=1,
                            approve=True,
                            note=None,
                            request_id="after-revoke",
                        )
        assert caught.value.code.endswith("ACCESS_DENIED")  # type: ignore[attr-defined]
    assert changed["value"]
    with scoped.sessions() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.request_id == "after-revoke")
            )
            == 0
        )


def test_changed_membership_role_after_actor_resolution_is_not_old_authority(
    scoped, monkeypatch
):
    original = work.lock_organisation

    def demote(session, org):
        with scoped.sessions() as admin_session, admin_session.begin():
            membership = admin_session.get(
                OrganisationMembership, (org, scoped.developer.actor_id)
            )
            membership.role = "viewer"
        return original(session, org)

    monkeypatch.setattr(work, "lock_organisation", demote)
    with pytest.raises(work.FindingWorkError, match="WORK_ACCESS_DENIED"):
        triage(scoped, scoped.developer)


def test_exception_expiry_clock_is_sampled_after_organisation_wait(scoped, monkeypatch):
    before = datetime.now(UTC)
    with scoped.sessions() as session, session.begin():
        requested = exceptions.request_finding_exception(
            session,
            **args(scoped.developer),
            finding_id=scoped.subject.finding,
            request=exceptions.ExceptionRequest(
                kind="false_positive",
                justification="Short-lived independent test.",
                expires_at=before + timedelta(seconds=1),
            ),
            request_id="expiring-request",
            now=before,
        )
    at = {"value": before}
    original = exceptions.lock_organisation

    def wait(session, org):
        result = original(session, org)
        at["value"] = before + timedelta(seconds=2)
        return result

    monkeypatch.setattr(exceptions, "lock_organisation", wait)
    monkeypatch.setattr(exceptions, "_now", lambda: at["value"])
    with pytest.raises(exceptions.FindingExceptionError, match="EXCEPTION_EXPIRED"):
        with scoped.sessions() as session, session.begin():
            exceptions.decide_finding_exception(
                session,
                **args(scoped.owner),
                exception_id=requested["exceptionId"],  # type: ignore[arg-type]
                expected_version=1,
                approve=True,
                note=None,
                request_id="after-expiry",
            )
    with scoped.sessions() as session:
        assert (
            session.get(FindingException, requested["exceptionId"]).status
            == "requested"
        )
