"""Bounded worker application of real retained feeds through the canonical risk service."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.identity.auth import Actor
from repocheck_api.intelligence import management, refresh
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.management import update_configuration
from repocheck_api.intelligence.management_schemas import ConfigurationRequest
from repocheck_api.models import (
    AuditEvent,
    FindingRiskContext,
    IntelligenceRiskCursor,
    Organisation,
    OrganisationMembership,
    RiskEvaluation,
    User,
)
from repocheck_api.risk import intelligence_refresh
from repocheck_api.risk.core import RiskContextV1
from repocheck_api.risk.service import evaluate_findings, set_finding_risk_context
from repocheck_api.settings import Settings
from sqlalchemy import func, select
from test_risk_intelligence_context import CVE, NOW, feed, risk, subject


@pytest.fixture
def database(tmp_path, monkeypatch):
    engine = build_engine(f"sqlite+pysqlite:///{tmp_path / 'risk-refresh.db'}")
    Base.metadata.create_all(engine)
    sessions = build_session_factory(engine)
    monkeypatch.setattr(intelligence_refresh, "_now", lambda: NOW)
    try:
        yield sessions
    finally:
        engine.dispose()


def enable(session, org, *, provider="first-epss", enabled=True, cves=(CVE,)):
    user = User(
        id=str(uuid4()),
        external_subject="risk-refresh-test:" + uuid4().hex,
        display_name="Risk refresh test administrator",
    )
    session.add(user)
    session.flush()
    session.add(
        OrganisationMembership(
            organisation_id=org, user_id=user.id, role="administrator"
        )
    )
    session.flush()
    update_configuration(
        session,
        Actor("user", user.id, org, "administrator"),
        Settings(intelligence_refresh_enabled=True),
        provider,
        ConfigurationRequest(
            schemaVersion="intelligence-configuration-request-v1",
            expectedRevision=0,
            enabled=enabled,
            requestedCves=list(cves) if provider == "first-epss" else [],
        ),
        "risk-refresh-test-config",
    )


def run(sessions, **kwargs):
    return intelligence_refresh.refresh_intelligence_risk(
        sessions, Settings(intelligence_refresh_enabled=True), **kwargs
    )


def test_refresh_uses_canonical_feed_context_preserves_other_factors_and_exact_history(
    database,
):
    with database() as session, session.begin():
        org, finding = subject(session)
        base_context = RiskContextV1(
            runtime_contexts=("production_internal",),
            asset_criticality="high",
            data_mode="verified",
            source_digest="a" * 64,
        )
        baseline = set_finding_risk_context(
            session, organisation_id=org, finding_id=finding, context=base_context
        )
        baseline_id = baseline.id
        old = copy.deepcopy(risk(session, org, finding))
        feed(session, org)
        enable(session, org)
    result = run(database)
    assert (
        result.status,
        result.considered,
        result.updated,
        result.unchanged,
        result.failed,
        result.wrapped,
    ) == ("completed", 1, 1, 0, 0, True)
    with database() as session:
        current = risk(session, org, finding)
        context = current["inputSnapshot"]["context"]
        assert context["runtimeContexts"] == ["production_internal"]
        assert context["assetCriticality"] == "high"
        assert context["schemaVersion"] == "risk-context-v2"
        assert current["contextSources"]["providers"][0]["epss"] == "0.2"
        assert risk(session, org, finding, baseline_id) == {**old, "isCurrent": False}
        total = session.scalar(select(func.count()).select_from(RiskEvaluation))
        audit = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "risk.intelligence_refreshed")
        )
        assert audit.actor_type == "system" and audit.actor_id is None
        assert audit.payload == {
            "schemaVersion": "intelligence-risk-refresh-v1",
            "considered": 1,
            "updated": 1,
            "unchanged": 0,
            "failed": 0,
            "wrapped": True,
        }
    repeat = run(database)
    assert repeat.updated == 0 and repeat.unchanged == 1
    with database() as session:
        assert session.scalar(select(func.count()).select_from(RiskEvaluation)) == total
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "risk.intelligence_refreshed")
            )
            == 1
        )


def test_cursor_pages_beyond_twenty_five_and_restarts_without_starving_later_findings(
    database,
):
    with database() as session, session.begin():
        org, first = subject(session)
        identifiers = [first] + [
            subject(session, organisation_id=org)[1] for _ in range(29)
        ]
        evaluate_findings(session, organisation_id=org, finding_ids=identifiers)
        feed(session, org)
        enable(session, org)
    first_pass = run(database)
    assert (first_pass.considered, first_pass.updated, first_pass.wrapped) == (
        25,
        25,
        False,
    )
    with database() as session:
        assert (
            session.get(IntelligenceRiskCursor, org).after_finding_id
            == sorted(identifiers)[24]
        )
    second_pass = run(database)
    assert (second_pass.considered, second_pass.updated, second_pass.wrapped) == (
        5,
        5,
        True,
    )
    with database() as session:
        assert session.get(IntelligenceRiskCursor, org).after_finding_id is None
        assert all(
            risk(session, org, finding)["contextSources"] is not None
            for finding in identifiers
        )
    repeat = run(database)
    assert repeat.updated == 0 and repeat.unchanged == 25


def test_real_enabled_matching_provider_snapshot_is_required_and_tenant_passes_are_fair(
    database, monkeypatch
):
    with database() as session, session.begin():
        eligible = []
        for _ in range(2):
            org, finding = subject(session)
            evaluate_findings(session, organisation_id=org, finding_ids=[finding])
            feed(session, org)
            enable(session, org)
            eligible.append((org, finding))
        disabled, disabled_finding = subject(session)
        feed(session, disabled)
        enable(session, disabled, enabled=False)
        demo, demo_finding = subject(session)
        feed(session, demo)
        enable(session, demo)
        session.get(Organisation, demo).mode = "demo"
        mismatch, mismatch_finding = subject(session)
        feed(session, mismatch)
        enable(session, mismatch, provider="cisa-kev")
        missing, missing_finding = subject(session)
        enable(session, missing)
    assert run(database).updated == 1
    monkeypatch.setattr(
        intelligence_refresh, "_now", lambda: NOW + timedelta(seconds=1)
    )
    assert run(database).updated == 1
    with database() as session:
        assert {
            row.organisation_id
            for row in session.scalars(select(IntelligenceRiskCursor))
        } == {org for org, _ in eligible}
        for org, finding in [
            (disabled, disabled_finding),
            (demo, demo_finding),
            (mismatch, mismatch_finding),
            (missing, missing_finding),
        ]:
            assert (
                session.scalar(
                    select(FindingRiskContext).where(
                        FindingRiskContext.organisation_id == org,
                        FindingRiskContext.finding_id == finding,
                    )
                )
                is None
            )
    assert (
        intelligence_refresh.refresh_intelligence_risk(
            database, Settings(intelligence_refresh_enabled=False)
        ).status
        == "disabled"
    )
    for size in [0, 26, True, 1.5]:
        with pytest.raises(ValueError):
            run(database, batch_size=size)


def test_bad_finding_rolls_back_savepoint_advances_cursor_and_retries_next_cycle(
    database,
):
    with database() as session, session.begin():
        org, first = subject(session)
        _, second = subject(session, organisation_id=org)
        bad, good = sorted([first, second])
        evaluate_findings(session, organisation_id=org, finding_ids=[bad, good])
        feed(session, org)
        enable(session, org)
        set_finding_risk_context(
            session,
            organisation_id=org,
            finding_id=bad,
            context=RiskContextV1(data_mode="verified", source_digest="b" * 64),
        )
        row = session.scalar(
            select(FindingRiskContext).where(FindingRiskContext.finding_id == bad)
        )
        row.snapshot = {**row.snapshot, "assetCriticality": "tampered"}
    failed = run(database, batch_size=1)
    assert failed.failed == 1 and failed.updated == 0
    with database() as session:
        assert session.get(IntelligenceRiskCursor, org).after_finding_id == bad
    continued = run(database, batch_size=1)
    assert continued.updated == 1 and continued.failed == 0 and continued.wrapped
    assert run(database, batch_size=1).failed == 1


def test_stale_feed_and_noncanonical_cve_do_not_create_fabricated_risk_context(
    database, monkeypatch
):
    with database() as session, session.begin():
        org, finding = subject(session)
        _, invalid = subject(session, organisation_id=org, cve="CVE-invalid")
        evaluate_findings(session, organisation_id=org, finding_ids=[finding, invalid])
        feed(session, org)
        enable(session, org)
        old_count = session.scalar(select(func.count()).select_from(RiskEvaluation))
    monkeypatch.setattr(intelligence_refresh, "_now", lambda: NOW + timedelta(days=3))
    result = run(database)
    assert result.considered == 2 and result.updated == 0 and result.unchanged == 2
    with database() as session:
        assert (
            session.scalar(select(func.count()).select_from(RiskEvaluation))
            == old_count
        )
        assert session.scalar(select(func.count()).select_from(FindingRiskContext)) == 0


def test_snapshot_tamper_is_counted_safely_without_history_rewrite_or_feed_fetch(
    database,
):
    with database() as session, session.begin():
        org, finding = subject(session)
        evaluate_findings(session, organisation_id=org, finding_ids=[finding])
        snapshot = feed(session, org)
        enable(session, org)
        snapshot.payload = {**snapshot.payload, "PRIVATE_PROVIDER_DIAGNOSTIC": True}
        old_count = session.scalar(select(func.count()).select_from(RiskEvaluation))
    result = run(database)
    assert result.failed == 1 and result.updated == 0
    assert "PRIVATE_PROVIDER_DIAGNOSTIC" not in repr(result)
    with database() as session:
        assert (
            session.scalar(select(func.count()).select_from(RiskEvaluation))
            == old_count
        )
        assert session.scalar(select(func.count()).select_from(FindingRiskContext)) == 0


def test_database_failure_returns_fixed_metadata_without_diagnostics():
    def broken():
        raise RuntimeError("PRIVATE_DATABASE_URL_AND_CREDENTIALS")

    result = intelligence_refresh.refresh_intelligence_risk(
        broken,  # type: ignore[arg-type]
        SimpleNamespace(intelligence_refresh_enabled=True),  # type: ignore[arg-type]
    )
    assert (
        result.status == "failed"
        and result.considered == result.updated == result.failed == 0
    )
    assert "PRIVATE" not in repr(result)


def test_enabled_feeds_lift_a_critical_finding_from_moderate_to_severe(
    database, monkeypatch
):
    with database() as session, session.begin():
        org, finding = subject(session)
        evaluate_findings(session, organisation_id=org, finding_ids=[finding])
        before = risk(session, org, finding)
        enable(session, org, provider="cisa-kev")
        enable(session, org, cves=[])

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(management, "datetime", Clock)
    monkeypatch.setattr(refresh, "datetime", Clock)

    def provider_feed(provider, *, requested_cves, fetched_at):
        kev = provider == "cisa-kev"
        assert requested_cves == (() if kev else (CVE,))
        record = IntelRecord(CVE, True) if kev else IntelRecord(CVE, None, "0.9", "1")
        return IntelFeed(
            provider, fetched_at, "v1", "a" * 64, (record,), requested_cves
        )

    for _ in range(2):
        assert (
            management.refresh_due(
                database,
                Settings(intelligence_refresh_enabled=True),
                fetcher=provider_feed,
            ).status
            == "updated"
        )
    assert run(database).updated == 1
    with database() as session:
        after = risk(session, org, finding)
    assert (before["score"], before["band"]) == (35, "moderate")
    assert (after["score"], after["band"]) == (75, "severe")
