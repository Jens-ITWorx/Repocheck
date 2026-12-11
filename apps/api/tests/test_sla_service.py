from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from datetime import timedelta
from threading import Event
from typing import Any, cast
from uuid import uuid4

import pytest
from repocheck_api.browse.common import PageRequest
from repocheck_api.db import Base, build_engine
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingEvent,
    FindingRiskContext,
    Project,
    ProjectSlaPolicyActivation,
    ProjectSlaPolicySelection,
    ProjectSlaPolicyVersion,
    Repository,
    RiskEvaluation,
)
from repocheck_api.risk.core import RiskContextV1
from repocheck_api.risk.service import (
    evaluate_findings,
    get_finding_risk,
    set_finding_risk_context,
)
from repocheck_api.sla.core import SlaError
from repocheck_api.sla.service import (
    configure_project_sla,
    deactivate_project_sla,
    get_finding_sla,
    get_project_sla,
    list_action_queue,
)
from sqlalchemy import event, func, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session
from test_risk_intelligence_context import subject
from test_sla_core import NOW, policy

ACTOR = str(uuid4())


@pytest.fixture
def session():
    engine = build_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _record):
        previous = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = previous

    Base.metadata.create_all(engine)
    with Session(engine) as db_session:
        yield db_session
    engine.dispose()


def project_subject(session, *, organisation_id=None, evaluated=True, first_seen=None):
    org, finding_id = subject(session, organisation_id=organisation_id)
    project_id, repo_id = str(uuid4()), str(uuid4())
    session.add(
        Project(
            id=project_id,
            organisation_id=org,
            slug=uuid4().hex,
            name="SLA test",
            created_by_actor_type="user",
            created_by_actor_id=ACTOR,
        )
    )
    session.flush()
    session.add(
        Repository(
            id=repo_id,
            organisation_id=org,
            project_id=project_id,
            canonical_key=uuid4().hex,
            created_by_actor_type="user",
            created_by_actor_id=ACTOR,
        )
    )
    session.flush()
    finding = session.get(Finding, finding_id)
    finding.lineage_kind = "repository"
    finding.repository_id = repo_id
    finding.subject_type = None
    finding.subject_identity = None
    finding.first_seen_at = first_seen or NOW - timedelta(days=1)
    finding.last_seen_at = max(NOW, finding.first_seen_at)
    session.flush()
    if evaluated:
        evaluate_findings(session, organisation_id=org, finding_ids=[finding_id])
    return org, project_id, repo_id, finding_id


def configure(session, org, project_id, *, definition=None, now=NOW):
    return configure_project_sla(
        session,
        organisation_id=org,
        project_id=project_id,
        definition=definition or policy(),
        actor_type="user",
        actor_id=ACTOR,
        request_id="sla-test",
        now=now,
    )


def deactivate(session, org, project_id, now=NOW):
    return deactivate_project_sla(
        session,
        organisation_id=org,
        project_id=project_id,
        actor_type="user",
        actor_id=ACTOR,
        now=now,
    )


def finding_sla(session, org, finding_id, now=NOW):
    return get_finding_sla(session, organisation_id=org, finding_id=finding_id, now=now)


def count(session, model):
    return session.scalar(select(func.count()).select_from(model))


def test_reads_create_no_implicit_defaults_and_config_never_mutates_risk_lifecycle(
    session,
):
    org, project_id, _, finding = project_subject(session)
    risk_before = copy.deepcopy(
        get_finding_risk(session, organisation_id=org, finding_id=finding)
    )
    assert risk_before is not None
    assert (
        get_project_sla(session, organisation_id=org, project_id=project_id)["status"]
        == "not_configured"
    )
    assert finding_sla(session, org, finding)["status"] == "not_configured"
    assert count(session, ProjectSlaPolicyVersion) == 0
    result = configure(session, org, project_id)
    assert result["status"] == "active"
    assert result["policy"]["criticality"] == "high"
    dto = finding_sla(session, org, finding)
    assert dto["status"] == "on_track" and dto["ageSeconds"] == 86400
    assert dto["risk"]["score"] == risk_before["score"]
    assert dto["deadlineAt"] == "2026-10-16T12:00:00.000000Z"
    assert (
        get_finding_risk(session, organisation_id=org, finding_id=finding)
        == risk_before
    )
    assert count(session, FindingEvent) == 0 and count(session, FindingRiskContext) == 0
    assert count(session, RiskEvaluation) == 1
    assert set(dto) == {
        "schemaVersion",
        "findingId",
        "projectId",
        "assessedAt",
        "firstSeenAt",
        "ageSeconds",
        "operationalState",
        "risk",
        "policy",
        "deadlineAt",
        "status",
    }


def test_immutable_versions_idempotence_deactivation_reactivation_and_audit(session):
    org, project_id, _, _ = project_subject(session)
    first = configure(session, org, project_id)
    assert configure(session, org, project_id, now=NOW + timedelta(hours=1)) == first
    assert (
        count(session, AuditEvent) == 1
        and count(session, ProjectSlaPolicyActivation) == 1
    )
    with pytest.raises(SlaError) as error:
        configure(session, org, project_id, definition=policy(days=2))
    assert error.value.code == "SLA_CONFLICT"
    second = configure(
        session, org, project_id, definition=policy(version="operator-v2", days=2)
    )
    assert second["policy"]["versionId"] != first["policy"]["versionId"]
    assert count(session, ProjectSlaPolicyVersion) == 2
    assert deactivate(session, org, project_id)["policy"] is None
    assert deactivate(session, org, project_id)["activatedAt"] is None
    assert (
        count(session, ProjectSlaPolicyActivation) == 3
        and count(session, AuditEvent) == 3
    )
    assert configure(session, org, project_id)["policy"] == first["policy"]
    assert (
        count(session, ProjectSlaPolicyVersion) == 2
        and count(session, ProjectSlaPolicyActivation) == 4
    )
    audits = session.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()
    assert all(
        row.organisation_id == org
        and row.actor_type == "user"
        and row.actor_id == ACTOR
        and row.target_id == project_id
        and row.target_type == "project"
        for row in audits
    )
    assert {row.action for row in audits} == {
        "project.sla_policy.activate",
        "project.sla_policy.deactivate",
    }


def test_deactivation_without_configuration_is_idempotent_without_fabricated_history(
    session,
):
    org, project_id, _, _ = project_subject(session)
    assert deactivate(session, org, project_id)["status"] == "not_configured"
    assert count(session, AuditEvent) == count(session, ProjectSlaPolicyActivation) == 0


@pytest.mark.parametrize("operation", ["get", "configure", "deactivate"])
def test_foreign_project_and_missing_ids_are_tenant_scoped(session, operation):
    org, project_id, _, _ = project_subject(session)
    other_org, _, _, other_finding = project_subject(session)
    functions = {
        "get": lambda: get_project_sla(
            session, organisation_id=other_org, project_id=project_id
        ),
        "configure": lambda: configure(session, other_org, project_id),
        "deactivate": lambda: deactivate(session, other_org, project_id),
    }
    with pytest.raises(SlaError) as error:
        functions[operation]()
    assert error.value.code == "SLA_NOT_FOUND"
    with pytest.raises(SlaError) as error:
        finding_sla(session, org, other_finding)
    assert error.value.code == "SLA_NOT_FOUND"


@pytest.mark.parametrize(
    "damage",
    [
        "definition",
        "version_digest",
        "audit",
        "activation_ref",
        "selection_deleted",
        "rollback_selection",
    ],
)
def test_corruption_fails_closed_before_read_or_reconfiguration(session, damage):
    org, project_id, _, finding = project_subject(session)
    configure(session, org, project_id)
    first = session.scalar(select(ProjectSlaPolicyActivation))
    configure(session, org, project_id, definition=policy(version="operator-v2"))
    selection = session.get(ProjectSlaPolicySelection, (org, project_id))
    if damage == "definition":
        session.get(ProjectSlaPolicyVersion, first.policy_version_id).definition = {
            "malicious": "prose"
        }
        # Select the damaged current definition instead of accepting a historic cursor.
        current = session.scalar(
            select(ProjectSlaPolicyVersion).where(
                ProjectSlaPolicyVersion.version == "operator-v2"
            )
        )
        current.definition = {"malicious": "prose"}
    elif damage == "version_digest":
        current = session.scalar(
            select(ProjectSlaPolicyVersion).where(
                ProjectSlaPolicyVersion.version == "operator-v2"
            )
        )
        current.definition = {**current.definition, "criticality": "critical"}
    elif damage == "audit":
        activation = session.get(ProjectSlaPolicyActivation, selection.activation_id)
        session.get(AuditEvent, activation.audit_event_id).payload = {
            "extra": "untrusted"
        }
    elif damage == "activation_ref":
        activation = session.get(ProjectSlaPolicyActivation, selection.activation_id)
        activation.actor_id = str(uuid4())
    elif damage == "selection_deleted":
        session.delete(selection)
    else:
        selection.activation_id, selection.sequence = first.id, first.sequence
    session.flush()
    for operation in (
        lambda: get_project_sla(session, organisation_id=org, project_id=project_id),
        lambda: finding_sla(session, org, finding),
        lambda: configure(session, org, project_id),
    ):
        with pytest.raises(SlaError) as error:
            operation()
        assert error.value.code == "SLA_INTEGRITY_ERROR"


def test_unknown_unscoped_inactive_and_risk_corruption_never_become_low_risk(session):
    org, project_id, _, finding = project_subject(session, evaluated=False)
    assert finding_sla(session, org, finding)["status"] == "not_configured"
    configure(session, org, project_id)
    unknown = finding_sla(session, org, finding)
    assert unknown["status"] == "not_evaluated" and unknown["policy"] is not None
    assert unknown["risk"] == {
        "status": "not_evaluated",
        "evaluationId": None,
        "band": None,
        "score": None,
    }
    _, unscoped = subject(session, organisation_id=org)
    assert finding_sla(session, org, unscoped)["status"] == "unscoped"
    session.get(Finding, finding).operational_state = "historical"
    session.flush()
    assert finding_sla(session, org, finding)["status"] == "inactive"
    assert (
        _queue(session, organisation_id=org, page=PageRequest(), now=NOW)["items"][0][
            "findingId"
        ]
        == unscoped
    )
    session.get(Finding, finding).operational_state = "active"
    session.flush()
    evaluate_findings(session, organisation_id=org, finding_ids=[finding])
    row = session.scalar(
        select(RiskEvaluation).where(RiskEvaluation.finding_id == finding)
    )
    row.score = 0
    row.band = "low"
    session.flush()
    with pytest.raises(SlaError) as error:
        finding_sla(session, org, finding)
    assert error.value.code == "SLA_INTEGRITY_ERROR"


def test_original_age_survives_reopen_rescan_config_and_risk_changes(session):
    org, project_id, _, finding = project_subject(
        session, first_seen=NOW - timedelta(days=10)
    )
    configure(session, org, project_id)
    original = finding_sla(session, org, finding)
    assert original["status"] == "overdue"
    row = session.get(Finding, finding)
    row.last_event_sequence += 1
    row.last_seen_at = NOW + timedelta(days=1)
    row.operational_state = "historical"
    session.flush()
    evaluate_findings(session, organisation_id=org, finding_ids=[finding])
    assert finding_sla(session, org, finding)["status"] == "inactive"
    row.operational_state = "active"
    row.last_event_sequence += 1
    session.flush()
    set_finding_risk_context(
        session,
        organisation_id=org,
        finding_id=finding,
        context=RiskContextV1(
            known_exploited=True, data_mode="verified", source_digest="a" * 64
        ),
    )
    configure(
        session,
        org,
        project_id,
        definition=policy(version="operator-v2"),
        now=NOW + timedelta(days=1),
    )
    current = finding_sla(session, org, finding, now=NOW + timedelta(days=1))
    assert (
        current["ageSeconds"] == 11 * 86400
        and current["firstSeenAt"] == original["firstSeenAt"]
    )
    assert (
        current["deadlineAt"] == original["deadlineAt"]
        and count(session, RiskEvaluation) == 3
    )


def test_queue_keyset_ties_fixed_clock_filter_binding_and_no_duplicate_joins(session):
    org, project_id, repo, finding = project_subject(session)
    configure(session, org, project_id, definition=policy(days=2))
    ids = [finding]
    for _ in range(4):
        _, identifier = subject(session, organisation_id=org)
        row = session.get(Finding, identifier)
        row.repository_id, row.lineage_kind, row.subject_type, row.subject_identity = (
            repo,
            "repository",
            None,
            None,
        )
        row.first_seen_at, row.last_seen_at = NOW - timedelta(days=1), NOW
        ids.append(identifier)
    session.flush()
    evaluate_findings(session, organisation_id=org, finding_ids=ids)
    first = _queue(
        session,
        organisation_id=org,
        page=PageRequest(limit=2),
        project_id=project_id,
        status="due",
        now=NOW,
    )
    second = _queue(
        session,
        organisation_id=org,
        page=PageRequest(limit=2, cursor=first["nextCursor"]),
        project_id=project_id,
        status="due",
        now=NOW + timedelta(hours=1),
    )
    third = _queue(
        session,
        organisation_id=org,
        page=PageRequest(limit=2, cursor=second["nextCursor"]),
        project_id=project_id,
        status="due",
        now=NOW + timedelta(hours=2),
    )
    assert [
        item["findingId"]
        for result in (first, second, third)
        for item in result["items"]
    ] == sorted(ids)
    assert second["assessedAt"] == third["assessedAt"] == first["assessedAt"]
    assert all(
        item["status"] == "due"
        for result in (first, second, third)
        for item in result["items"]
    )
    assert third["nextCursor"] is None
    band = first["items"][0]["risk"]["band"]
    filtered = _queue(
        session,
        organisation_id=org,
        page=PageRequest(limit=2),
        project_id=project_id,
        status="due",
        risk_band=band,
        now=NOW,
    )
    assert filtered["items"] == first["items"]
    assert filtered["nextCursor"] != first["nextCursor"]
    assert (
        _queue(
            session,
            organisation_id=org,
            page=PageRequest(limit=2, cursor=filtered["nextCursor"]),
            project_id=project_id,
            status="due",
            risk_band=band,
            now=NOW + timedelta(hours=1),
        )["items"]
        == second["items"]
    )
    with pytest.raises(SlaError) as error:
        _queue(
            session,
            organisation_id=org,
            page=PageRequest(limit=2, cursor=filtered["nextCursor"]),
            project_id=project_id,
            status="due",
            now=NOW,
        )
    assert error.value.code == "SLA_INVALID_QUERY"
    for changed in (
        {"status": "overdue"},
        {"project_id": None},
        {"page": PageRequest(limit=3, cursor=first["nextCursor"])},
    ):
        args = dict(
            organisation_id=org,
            page=PageRequest(limit=2, cursor=first["nextCursor"]),
            project_id=project_id,
            status="due",
            now=NOW,
        )
        args.update(changed)
        with pytest.raises(SlaError) as error:
            _queue(session, **args)
        assert error.value.code == "SLA_INVALID_QUERY"


def recode(cursor, transform):
    encoded = cursor.split(".")[0]
    data = json.loads(
        base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
    )
    transform(data)
    raw = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    return (
        base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        + "."
        + hashlib.sha256(raw).hexdigest()
    )


def test_cursor_foreign_future_stale_malformed_or_tampered_rejected(session):
    org, project_id, _, finding = project_subject(session)
    _, unscoped = subject(session, organisation_id=org)
    session.get(Finding, unscoped).first_seen_at = session.get(
        Finding, finding
    ).first_seen_at
    session.flush()
    initial = _queue(session, organisation_id=org, page=PageRequest(limit=1), now=NOW)
    cursor = initial["nextCursor"]
    other_org, _, _, _ = project_subject(session)
    for tenant, token, clock in (
        (other_org, cursor, NOW),
        (org, cursor, NOW + timedelta(hours=24, microseconds=1)),
        (org, cursor, NOW - timedelta(microseconds=1)),
        (org, "invalid", NOW),
        (org, cursor[:-1] + ("0" if cursor[-1] != "0" else "1"), NOW),
        (
            org,
            recode(
                cursor,
                lambda data: data["filters"].update(
                    assessedAt="9999-12-31T23:59:59.999999Z"
                ),
            ),
            NOW,
        ),
    ):
        with pytest.raises(SlaError) as error:
            _queue(
                session,
                organisation_id=tenant,
                page=PageRequest(limit=1, cursor=token),
                now=clock,
            )
        assert error.value.code == "SLA_INVALID_QUERY"


def test_filter_candidate_work_is_bounded_and_progress_cursor_survives_empty_matches(
    session, monkeypatch
):
    import repocheck_api.sla.service as service

    org, _, _, _ = project_subject(session, evaluated=False)
    for _ in range(1001):
        subject(session, organisation_id=org)
    session.flush()
    calls = []
    original = service._finding_dto

    def observed(*args, **kwargs):
        calls.append(kwargs["finding"].id)
        return original(*args, **kwargs)

    monkeypatch.setattr(service, "_finding_dto", observed)
    first = _queue(
        session,
        organisation_id=org,
        page=PageRequest(limit=5),
        status="on_track",
        now=NOW,
    )
    assert (
        first["items"] == [] and first["nextCursor"] is not None and len(calls) == 1000
    )
    second = _queue(
        session,
        organisation_id=org,
        page=PageRequest(limit=5, cursor=first["nextCursor"]),
        status="on_track",
        now=NOW,
    )
    assert second["items"] == [] and second["nextCursor"] is None and len(calls) == 1002
    assert len(set(calls)) == len(calls)


def test_config_rollback_is_atomic_and_clock_sampled_after_locks(session, monkeypatch):
    import repocheck_api.sla.service as service

    org, project_id, _, _ = project_subject(session)
    session.commit()
    statements = []

    def observe(execution):
        statements.append(
            str(execution.statement.compile(dialect=postgresql.dialect()))
        )

    event.listen(session, "do_orm_execute", observe)
    original = service._now

    def now(value):
        assert any(
            "organisations" in query and "FOR NO KEY UPDATE" in query
            for query in statements
        )
        assert any(
            "projects" in query and "FOR UPDATE" in query for query in statements
        )
        return original(value)

    monkeypatch.setattr(service, "_now", now)
    try:
        configure(session, org, project_id)
    finally:
        event.remove(session, "do_orm_execute", observe)
    session.rollback()
    assert (
        count(session, ProjectSlaPolicyVersion)
        == count(session, ProjectSlaPolicyActivation)
        == count(session, AuditEvent)
        == 0
    )


def test_unknown_risk_still_rejects_corrupt_metadata_or_retained_context(session):
    org, project_id, _, finding = project_subject(session, evaluated=False)
    row = session.get(Finding, finding)
    row.metadata_snapshot = {**row.metadata_snapshot, "scannerSeverity": "LOW"}
    session.flush()
    with pytest.raises(SlaError) as error:
        finding_sla(session, org, finding)
    assert error.value.code == "SLA_INTEGRITY_ERROR"
    # Restore canonical Finding metadata, then introduce a broken context digest.
    row.metadata_snapshot = {**row.metadata_snapshot, "scannerSeverity": "CRITICAL"}
    session.add(
        FindingRiskContext(
            id=str(uuid4()),
            organisation_id=org,
            finding_id=finding,
            snapshot=RiskContextV1().as_dict(),
            context_digest="a" * 64,
        )
    )
    session.flush()
    with pytest.raises(SlaError) as error:
        finding_sla(session, org, finding)
    assert error.value.code == "SLA_INTEGRITY_ERROR"
    assert count(session, RiskEvaluation) == 0


@pytest.mark.parametrize("actor_type", ["service", "agent", "scanner"])
def test_non_user_actor_cannot_configure_or_deactivate(session, actor_type):
    org, project_id, _, _ = project_subject(session)
    for operation in (
        lambda: configure_project_sla(
            session,
            organisation_id=org,
            project_id=project_id,
            definition=policy(),
            actor_type=actor_type,
            actor_id=ACTOR,
        ),
        lambda: deactivate_project_sla(
            session,
            organisation_id=org,
            project_id=project_id,
            actor_type=actor_type,
            actor_id=ACTOR,
        ),
    ):
        with pytest.raises(SlaError) as error:
            operation()
        assert error.value.code == "SLA_INVALID_QUERY"
    assert count(session, ProjectSlaPolicyVersion) == count(session, AuditEvent) == 0


def test_failure_after_audit_and_selection_rolls_back_all_sla_changes(
    session, monkeypatch
):
    import repocheck_api.sla.service as service

    org, project_id, _, _ = project_subject(session)
    original = service._change

    def failed(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("untrusted-detail-must-not-reflect")

    monkeypatch.setattr(service, "_change", failed)
    with pytest.raises(SlaError) as error:
        configure(session, org, project_id)
    assert error.value.code == "SLA_INTEGRITY_ERROR"
    assert "untrusted" not in str(error.value)
    for model in (
        ProjectSlaPolicyVersion,
        ProjectSlaPolicySelection,
        ProjectSlaPolicyActivation,
        AuditEvent,
    ):
        assert count(session, model) == 0


def test_demo_policy_and_synthetic_risk_are_isolated_from_real_project(session):
    real_org, real_project, _, real_finding = project_subject(session)
    demo_org, _ = subject(session, mode="demo")
    _, demo_project, _, demo_finding = project_subject(
        session, organisation_id=demo_org
    )
    set_finding_risk_context(
        session,
        organisation_id=demo_org,
        finding_id=demo_finding,
        context=RiskContextV1(
            known_exploited=True, data_mode="synthetic", source_digest="b" * 64
        ),
    )
    configure(session, demo_org, demo_project)
    assert finding_sla(session, demo_org, demo_finding)["policy"] is not None
    assert finding_sla(session, real_org, real_finding)["policy"] is None
    assert (
        get_project_sla(session, organisation_id=real_org, project_id=real_project)[
            "status"
        ]
        == "not_configured"
    )
    with pytest.raises(SlaError) as error:
        configure(session, real_org, demo_project)
    assert error.value.code == "SLA_NOT_FOUND"


@pytest.mark.parametrize("resource", ["project", "finding", "queue"])
def test_reads_take_shared_tenant_mutex_before_clock_or_provenance(
    session, monkeypatch, resource
):
    import repocheck_api.sla.service as service

    org, project_id, _, finding = project_subject(session)
    configure(session, org, project_id)
    statements = []

    def observe(execution):
        statements.append(
            str(execution.statement.compile(dialect=postgresql.dialect()))
        )

    event.listen(session, "do_orm_execute", observe)
    original = service._now

    def clock(value):
        assert (
            statements
            and "organisations" in statements[0]
            and "FOR SHARE" in statements[0]
        )
        return original(value)

    monkeypatch.setattr(service, "_now", clock)
    try:
        if resource == "project":
            get_project_sla(
                session, organisation_id=org, project_id=project_id, now=NOW
            )
        elif resource == "finding":
            finding_sla(session, org, finding)
        else:
            _queue(session, organisation_id=org, page=PageRequest(), now=NOW)
    finally:
        event.remove(session, "do_orm_execute", observe)
    assert not any(
        "FOR UPDATE" in statement or "FOR NO KEY UPDATE" in statement
        for statement in statements
    )


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="managed PostgreSQL concurrency gate",
)
def test_actual_services_configure_during_selection_verification_waits_for_shared_read():
    """Managed-only: pause between selection and max-history verification."""
    from scan_test_support import isolated_scan_services

    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        with services.sessions() as session, session.begin():
            org, project_id, _, _ = project_subject(session)
            initial = configure(session, org, project_id)
        selection_read = Event()
        resume_reader = Event()
        writer_attempted = Event()

        def reader():
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))
                paused = False

                def pause(execution):
                    nonlocal paused
                    query = str(
                        execution.statement.compile(dialect=postgresql.dialect())
                    )
                    if (
                        not paused
                        and "max(project_sla_policy_activations.sequence)" in query
                    ):
                        paused = True
                        selection_read.set()
                        assert resume_reader.wait(timeout=10)

                event.listen(session, "do_orm_execute", pause)
                try:
                    return get_project_sla(
                        session, organisation_id=org, project_id=project_id, now=NOW
                    )
                finally:
                    event.remove(session, "do_orm_execute", pause)

        def writer():
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))

                def attempted(execution):
                    query = str(
                        execution.statement.compile(dialect=postgresql.dialect())
                    )
                    if "organisations" in query and "FOR NO KEY UPDATE" in query:
                        writer_attempted.set()

                event.listen(session, "do_orm_execute", attempted)
                try:
                    return configure(
                        session,
                        org,
                        project_id,
                        definition=policy(version="operator-v2"),
                    )
                finally:
                    event.remove(session, "do_orm_execute", attempted)

        with ThreadPoolExecutor(max_workers=2) as pool:
            read_future = pool.submit(reader)
            try:
                assert selection_read.wait(timeout=10)
                write_future = pool.submit(writer)
                assert writer_attempted.wait(timeout=10)
                with pytest.raises(TimeoutError):
                    write_future.result(timeout=0.2)
            finally:
                resume_reader.set()
            assert read_future.result(timeout=20) == initial
            assert write_future.result(timeout=20)["policy"]["version"] == "operator-v2"
        with services.sessions() as session:
            selected = get_project_sla(
                session, organisation_id=org, project_id=project_id
            )["policy"]
            assert isinstance(selected, dict) and selected["version"] == "operator-v2"


def _queue(session, **kwargs) -> dict[str, Any]:
    return cast(dict[str, Any], list_action_queue(session, **kwargs))
