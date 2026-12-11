from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.models import (
    Finding,
    FindingRiskContext,
    FindingRiskCursor,
    Organisation,
    RiskEvaluation,
    RiskModelActivation,
    RiskModelVersion,
    new_id,
)
from repocheck_api.risk.core import (
    RiskContextV1,
    RiskIntegrityError,
)
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session
from sqlalchemy.orm import Session as SqlAlchemySession
from sqlalchemy.orm.attributes import flag_modified


def _canonical_digest(payload: dict[str, object]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _create_finding(
    session: Session,
    *,
    mode: str = "real",
    severity: str = "CRITICAL",
    organisation_id: str | None = None,
) -> tuple[str, str]:
    if organisation_id is None:
        organisation_id = new_id()
        session.add(
            Organisation(
                id=organisation_id,
                slug=f"risk-{uuid4().hex[:20]}",
                name="Risk test organisation",
                mode=mode,
            )
        )
        # No ORM relationship orders this insert before the finding's foreign key.
        session.flush()
    finding_id = new_id()
    metadata: dict[str, object] = {
        "schemaVersion": "finding-metadata-v1",
        "scannerSeverity": severity,
        "title": "Test finding title",
        "description": "Safe synthetic test metadata",
        "fixedVersions": ["2.0.0"],
        "references": [],
        "location": {
            "path": "package.json",
            "resource": "pkg:npm/example",
            "startLine": None,
            "endLine": None,
        },
    }
    now = datetime.now(UTC)
    session.add(
        Finding(
            id=finding_id,
            organisation_id=organisation_id,
            finding_type="vulnerability",
            fingerprint_version="finding-v1",
            fingerprint=hashlib.sha256(finding_id.encode()).hexdigest(),
            identity_snapshot={"schemaVersion": "finding-identity-v1"},
            lineage_kind="immutable",
            repository_id=None,
            subject_type="image",
            subject_identity="sha256:" + "a" * 64,
            state="active",
            operational_state="active",
            metadata_snapshot=metadata,
            metadata_digest=_canonical_digest(metadata),
            first_seen_at=now,
            last_seen_at=now,
            resolved_at=None,
            last_event_sequence=1,
        )
    )
    session.flush()
    return organisation_id, finding_id


@pytest.fixture
def risk_subject(client: TestClient) -> tuple[str, str]:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        return _create_finding(session)


def test_default_model_is_seeded_exactly_and_global_registration_is_immutable(
    client: TestClient,
) -> None:
    from repocheck_api.risk.core import risk_v1_definition
    from repocheck_api.risk.service import (
        RiskIntegrityError as ServiceRiskIntegrityError,
    )
    from repocheck_api.risk.service import (
        ensure_default_risk_model,
        register_risk_model_version,
    )

    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        default = ensure_default_risk_model(session)
        assert default.id == "da10cfa1-7178-5291-a14f-bc4dca9ba4af"
        assert default.version == "risk-v1"
        assert default.definition_digest == (
            "cb5aaa0dfc864a064de932efb861ee81525b405184e651f14727e3366e992dd5"
        )
        assert ensure_default_risk_model(session).id == default.id

        custom = replace(risk_v1_definition(), version="risk-v1-custom")
        registered = register_risk_model_version(session, model=custom)
        assert registered.definition_digest == custom.definition_digest
        assert register_risk_model_version(session, model=custom).id == registered.id

    with sessions() as session, session.begin():
        changed = replace(custom, known_exploited_weight=24)
        with pytest.raises(ServiceRiskIntegrityError):
            register_risk_model_version(session, model=changed)


def test_evaluation_is_replayable_and_get_returns_exact_current_or_history(
    client: TestClient, risk_subject: tuple[str, str]
) -> None:
    from repocheck_api.risk.service import evaluate_findings, get_finding_risk

    organisation_id, finding_id = risk_subject
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        first = evaluate_findings(
            session, organisation_id=organisation_id, finding_ids=[finding_id]
        )
        assert len(first) == 1
    with sessions() as session, session.begin():
        replay = evaluate_findings(
            session,
            organisation_id=organisation_id,
            finding_ids=[finding_id, finding_id],
        )
        assert replay == first

    with sessions() as session:
        current = get_finding_risk(
            session, organisation_id=organisation_id, finding_id=finding_id
        )
        assert current is not None
        assert current["evaluationId"] == first[0]
        assert current["isCurrent"] is True
        assert current["score"] == 35
        assert str(current["inputDigest"]).startswith("sha256:")
        input_snapshot = current["inputSnapshot"]
        assert isinstance(input_snapshot, dict)
        assert input_snapshot["metadataDigest"] == _finding_metadata_digest(
            session, finding_id
        )
        assert not str(input_snapshot["metadataDigest"]).startswith("sha256:")

    with sessions() as session, session.begin():
        context = RiskContextV1(
            known_exploited=True,
            data_mode="verified",
            source_digest="b" * 64,
        )
        from repocheck_api.risk.service import set_finding_risk_context

        updated = set_finding_risk_context(
            session,
            organisation_id=organisation_id,
            finding_id=finding_id,
            context=context,
        )
        changed_evaluation_id = updated.id
        assert changed_evaluation_id != first[0]

    with sessions() as session:
        old = get_finding_risk(
            session,
            organisation_id=organisation_id,
            finding_id=finding_id,
            evaluation_id=first[0],
        )
        live = get_finding_risk(
            session, organisation_id=organisation_id, finding_id=finding_id
        )
        assert old is not None and old["isCurrent"] is False
        assert live is not None and live["evaluationId"] == changed_evaluation_id
        assert live["score"] == 60
        assert old["inputSnapshot"] != live["inputSnapshot"]
        assert (
            session.scalar(
                select(func.count())
                .select_from(RiskEvaluation)
                .where(RiskEvaluation.finding_id == finding_id)
            )
            == 2
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FindingRiskContext)
                .where(FindingRiskContext.finding_id == finding_id)
            )
            == 1
        )
        assert (
            session.scalar(
                select(FindingRiskCursor.evaluation_id).where(
                    FindingRiskCursor.finding_id == finding_id
                )
            )
            == changed_evaluation_id
        )


def _finding_metadata_digest(session: Session, finding_id: str) -> str:
    finding = session.get(Finding, finding_id)
    assert finding is not None
    return finding.metadata_digest


def test_synthetic_context_is_limited_to_demo_and_context_replay_is_idempotent(
    client: TestClient,
) -> None:
    from repocheck_api.risk.service import (
        RiskIntegrityError as ServiceRiskIntegrityError,
    )
    from repocheck_api.risk.service import (
        set_finding_risk_context,
    )

    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        real_org, real_finding = _create_finding(session, mode="real")
        demo_org, demo_finding = _create_finding(session, mode="demo")

    synthetic = RiskContextV1(
        known_exploited=False,
        runtime_contexts=(),
        data_mode="synthetic",
        source_digest="c" * 64,
    )
    with sessions() as session, session.begin():
        with pytest.raises(ServiceRiskIntegrityError):
            set_finding_risk_context(
                session,
                organisation_id=real_org,
                finding_id=real_finding,
                context=synthetic,
            )

    with sessions() as session, session.begin():
        first = set_finding_risk_context(
            session,
            organisation_id=demo_org,
            finding_id=demo_finding,
            context=synthetic,
        )
        second = set_finding_risk_context(
            session,
            organisation_id=demo_org,
            finding_id=demo_finding,
            context=synthetic,
        )
        assert second.id == first.id

    with sessions() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(RiskEvaluation)
                .where(RiskEvaluation.finding_id == demo_finding)
            )
            == 1
        )


def test_activation_recalculates_all_findings_once_and_retains_prior_evaluations(
    client: TestClient,
) -> None:
    from repocheck_api.risk.core import risk_v1_definition
    from repocheck_api.risk.service import (
        activate_risk_model_version,
        evaluate_findings,
        register_risk_model_version,
    )

    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        organisation_id, first_finding = _create_finding(session)
        _, second_finding = _create_finding(session, organisation_id=organisation_id)
        prior = evaluate_findings(
            session,
            organisation_id=organisation_id,
            finding_ids=[first_finding, second_finding],
        )
        custom = replace(
            risk_v1_definition(),
            version="risk-v1-weights-2",
            known_exploited_weight=26,
        )
        model = register_risk_model_version(session, model=custom)
        activation = activate_risk_model_version(
            session, organisation_id=organisation_id, model_version_id=model.id
        )
        assert activation is not None and activation.sequence == 1
        same_activation = activate_risk_model_version(
            session, organisation_id=organisation_id, model_version_id=model.id
        )
        assert same_activation is not None and same_activation.id == activation.id

    with sessions() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(RiskModelActivation)
                .where(RiskModelActivation.organisation_id == organisation_id)
            )
            == 1
        )
        current = [
            session.scalar(
                select(RiskEvaluation)
                .join(
                    FindingRiskCursor,
                    FindingRiskCursor.evaluation_id == RiskEvaluation.id,
                )
                .where(
                    FindingRiskCursor.finding_id == finding_id,
                    FindingRiskCursor.organisation_id == organisation_id,
                )
            )
            for finding_id in (first_finding, second_finding)
        ]
        assert all(item is not None for item in current)
        assert all(item.model_version_id == model.id for item in current if item)
        assert all(item.id not in prior for item in current if item)
        assert (
            session.scalar(
                select(func.count())
                .select_from(RiskEvaluation)
                .where(RiskEvaluation.organisation_id == organisation_id)
            )
            == 4
        )


def test_tampered_metadata_digest_fails_without_persisting_risk_rows(
    client: TestClient,
) -> None:
    from repocheck_api.risk.service import evaluate_findings

    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        organisation_id, finding_id = _create_finding(session)
        finding = session.get(Finding, finding_id)
        assert finding is not None
        finding.metadata_snapshot = {
            **finding.metadata_snapshot,
            "scannerSeverity": "LOW",
        }
        # Keep the persisted digest stale to model database corruption.

    with sessions() as session:
        with pytest.raises(RiskIntegrityError):
            with session.begin():
                evaluate_findings(
                    session,
                    organisation_id=organisation_id,
                    finding_ids=[finding_id],
                )

    with sessions() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(RiskEvaluation)
                .where(RiskEvaluation.organisation_id == organisation_id)
            )
            == 0
        )


@pytest.mark.parametrize(
    "corruption",
    [
        "definition",
        "input",
        "contributions",
        "cursor",
        "zero-value-bool",
        "bool-input-int",
    ],
)
def test_current_lookup_rejects_tampered_immutable_rows(
    client: TestClient,
    risk_subject: tuple[str, str],
    corruption: str,
) -> None:
    from repocheck_api.risk.service import (
        evaluate_findings,
        get_finding_risk,
        set_finding_risk_context,
    )

    assert isinstance(client.app, FastAPI)
    organisation_id, finding_id = risk_subject
    sessions = client.app.state.session_factory
    with sessions() as session, session.begin():
        evaluation_id = evaluate_findings(
            session, organisation_id=organisation_id, finding_ids=[finding_id]
        )[0]
    if corruption == "cursor":
        with sessions() as session, session.begin():
            set_finding_risk_context(
                session,
                organisation_id=organisation_id,
                finding_id=finding_id,
                context=RiskContextV1(
                    known_exploited=True,
                    data_mode="verified",
                    source_digest="e" * 64,
                ),
            )

    with sessions() as session, session.begin():
        evaluation = session.get(RiskEvaluation, evaluation_id)
        assert evaluation is not None
        if corruption == "definition":
            model = session.get(RiskModelVersion, evaluation.model_version_id)
            assert model is not None
            model.definition = {
                **model.definition,
                "knownExploitedWeight": 99,
            }
        elif corruption == "input":
            evaluation.input_snapshot = {
                **evaluation.input_snapshot,
                "scannerSeverity": "LOW",
            }
        elif corruption == "contributions":
            altered = [dict(item) for item in evaluation.contributions]
            altered[0]["value"] = int(altered[0]["value"]) + 1
            evaluation.contributions = altered
        elif corruption == "zero-value-bool":
            altered = [dict(item) for item in evaluation.contributions]
            assert altered[1]["value"] == 0
            altered[1]["value"] = False
            evaluation.contributions = altered
            flag_modified(evaluation, "contributions")
        elif corruption == "bool-input-int":
            altered = [dict(item) for item in evaluation.contributions]
            assert altered[5]["input"] is True
            altered[5]["input"] = 1
            evaluation.contributions = altered
            flag_modified(evaluation, "contributions")
        elif corruption == "cursor":
            cursor = session.scalar(
                select(FindingRiskCursor).where(
                    FindingRiskCursor.organisation_id == organisation_id,
                    FindingRiskCursor.finding_id == finding_id,
                )
            )
            assert cursor is not None
            cursor.evaluation_id = evaluation_id

    if corruption in {"zero-value-bool", "bool-input-int"}:
        with sessions() as session:
            stored = session.get(RiskEvaluation, evaluation_id)
            assert stored is not None
            if corruption == "zero-value-bool":
                assert stored.contributions[1]["value"] is False
            else:
                assert stored.contributions[5]["input"] == 1
                assert type(stored.contributions[5]["input"]) is int

    with sessions() as session:
        with pytest.raises(RiskIntegrityError):
            get_finding_risk(
                session, organisation_id=organisation_id, finding_id=finding_id
            )


def test_get_is_read_only_and_never_repairs_a_missing_seed(
    client: TestClient,
    risk_subject: tuple[str, str],
) -> None:
    from repocheck_api.risk.service import (
        RiskNotEvaluatedError,
        evaluate_findings,
        get_finding_risk,
    )

    assert isinstance(client.app, FastAPI)
    organisation_id, finding_id = risk_subject
    sessions = client.app.state.session_factory
    engine = client.app.state.engine
    statements: list[str] = []
    lock_statements: list[str] = []
    active_session: Session | None = None

    def track_orm_query(state: object) -> None:
        if (
            active_session is None
            or getattr(state, "session", None) is not active_session
        ):
            return
        statement = getattr(state, "statement", None)
        if getattr(statement, "_for_update_arg", None) is not None:
            lock_statements.append(str(statement))

    def track_sql(
        connection: object,
        cursor: object,
        statement: str,
        parameters: object,
        context: object,
        executemany: bool,
    ) -> None:
        del connection, cursor, parameters, context, executemany
        statements.append(statement.upper())

    event.listen(SqlAlchemySession, "do_orm_execute", track_orm_query)
    event.listen(engine, "before_cursor_execute", track_sql)
    try:
        with sessions() as session:
            active_session = session
            with pytest.raises(RiskNotEvaluatedError):
                get_finding_risk(
                    session,
                    organisation_id=organisation_id,
                    finding_id=finding_id,
                )
            active_session = None
        assert not any(
            statement.lstrip().startswith(("INSERT", "UPDATE", "DELETE"))
            for statement in statements
        )
        assert not lock_statements
        with sessions() as session:
            assert (
                session.scalar(select(func.count()).select_from(RiskModelVersion)) == 0
            )

        statements.clear()
        lock_statements.clear()
        with sessions() as session, session.begin():
            evaluate_findings(
                session, organisation_id=organisation_id, finding_ids=[finding_id]
            )

        statements.clear()
        lock_statements.clear()
        with sessions() as session:
            active_session = session
            result = get_finding_risk(
                session,
                organisation_id=organisation_id,
                finding_id=finding_id,
            )
            active_session = None
            assert result is not None
    finally:
        active_session = None
        event.remove(SqlAlchemySession, "do_orm_execute", track_orm_query)
        event.remove(engine, "before_cursor_execute", track_sql)
    assert not any(
        statement.lstrip().startswith(("INSERT", "UPDATE", "DELETE"))
        for statement in statements
    )
    assert not lock_statements
