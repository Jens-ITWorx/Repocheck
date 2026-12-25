from __future__ import annotations

import copy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import uuid4

import pytest
from repocheck_api.db import Base, build_engine
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import record_failure, store_feed
from repocheck_api.models import (
    Finding,
    FindingRiskContext,
    Organisation,
    RiskContextIntelSource,
    RiskContextVersion,
    RiskEvaluation,
    ThreatIntelRecord,
    ThreatIntelSnapshot,
)
from repocheck_api.risk.core import (
    RiskContextV1,
    RiskContextV2,
    RiskInputV1,
    RiskIntegrityError,
    _digest,
)
from repocheck_api.risk.intelligence_context import apply_finding_intelligence_context
from repocheck_api.risk.service import (
    evaluate_findings,
    get_finding_risk,
    set_finding_risk_context,
)
from sqlalchemy import event, func, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified
from test_risk_service import _create_finding

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CVE = "CVE-2026-1234"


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


def subject(session, *, mode="real", cve=CVE, organisation_id=None):
    if organisation_id is None:
        organisation_id = str(uuid4())
        session.add(
            Organisation(
                id=organisation_id,
                mode=mode,
                slug=uuid4().hex,
                name="Risk context test",
            )
        )
        session.flush()
    org, finding = _create_finding(session, mode=mode, organisation_id=organisation_id)
    row = session.get(Finding, finding)
    row.identity_snapshot = {"schemaVersion": "finding-identity-v1", "ruleId": cve}
    session.flush()
    return org, finding


def feed(
    session, org, *, provider="first-epss", source=NOW, epss="0.2", cve=CVE, raw="a"
):
    fact = (
        IntelRecord(cve, True)
        if provider == "cisa-kev"
        else IntelRecord(cve, None, epss, "0.8")
    )
    value = IntelFeed(
        provider,
        source,
        "v1",
        raw * 64,
        (fact,),
        (cve,) if provider == "first-epss" else (),
    )
    return store_feed(session, organisation_id=org, feed=value, fetched_at=source)


def apply(session, org, finding, now=NOW):
    return apply_finding_intelligence_context(
        session, organisation_id=org, finding_id=finding, clock=lambda: now
    )


def risk(session, org, finding, evaluation_id=None):
    return get_finding_risk(
        session, organisation_id=org, finding_id=finding, evaluation_id=evaluation_id
    )


def count(session, model):
    return session.scalar(select(func.count()).select_from(model))


def test_explicit_apply_scores_and_repeat_deduplicates_exact_context(session):
    org, finding = subject(session)
    baseline = evaluate_findings(session, organisation_id=org, finding_ids=[finding])[0]
    kev = feed(session, org, provider="cisa-kev")
    epss = feed(session, org)
    # Retention and reads alone do not recalculate risk.
    assert risk(session, org, finding)["score"] == 35
    assert risk(session, org, finding)["contextSources"] is None
    row = apply(session, org, finding)
    assert row.score == 66  # 30 severity + 25 KEV + 6 EPSS + 5 fix.
    result = risk(session, org, finding)
    assert result["inputSnapshot"]["context"]["schemaVersion"] == "risk-context-v2"
    sources = result["contextSources"]
    assert sources["schemaVersion"] == "risk-context-sources-v1"
    assert sources["baseSourceDigest"] is None
    assert [entry["snapshotId"] for entry in sources["providers"]] == [kev.id, epss.id]
    assert all(entry["statusAtSelection"] == "fresh" for entry in sources["providers"])
    assert apply(session, org, finding, NOW + timedelta(hours=1)).id == row.id
    assert count(session, RiskContextVersion) == 1
    assert count(session, RiskContextIntelSource) == 2
    assert count(session, RiskEvaluation) == 2
    assert risk(session, org, finding, baseline)["score"] == 35


def test_feed_update_creates_new_version_without_rewriting_exact_history(session):
    org, finding = subject(session)
    feed(session, org)
    first = apply(session, org, finding)
    old = copy.deepcopy(risk(session, org, finding))
    updated = feed(session, org, source=NOW + timedelta(days=1), epss="0.8", raw="b")
    assert risk(session, org, finding)["contextSources"] == old["contextSources"]
    second = apply(session, org, finding, NOW + timedelta(days=1))
    assert second.id != first.id and second.score == 50
    historic = risk(session, org, finding, first.id)
    assert historic == {**old, "isCurrent": False}
    assert (
        risk(session, org, finding)["contextSources"]["providers"][0]["snapshotId"]
        == updated.id
    )
    assert count(session, RiskContextVersion) == 2


def test_preserves_runtime_asset_and_original_base_digest_across_versions(session):
    org, finding = subject(session)
    original = RiskContextV1(
        runtime_contexts=("production_internal",),
        asset_criticality="high",
        data_mode="verified",
        source_digest="c" * 64,
    )
    set_finding_risk_context(
        session, organisation_id=org, finding_id=finding, context=original
    )
    feed(session, org)
    apply(session, org, finding)
    feed(session, org, source=NOW + timedelta(days=1), epss="0.8", raw="b")
    apply(session, org, finding, NOW + timedelta(days=1))
    result = risk(session, org, finding)
    assert result["score"] == 64
    assert result["contextSources"]["baseSourceDigest"] == "sha256:" + "c" * 64
    context = result["inputSnapshot"]["context"]
    assert context["runtimeContexts"] == ["production_internal"]
    assert context["assetCriticality"] == "high"


def test_stale_provider_carries_bound_fact_when_other_provider_is_fresh(session):
    org, finding = subject(session)
    original_kev = feed(session, org, provider="cisa-kev")
    feed(session, org)
    first = apply(session, org, finding)
    now = NOW + timedelta(days=3)
    record_failure(session, organisation_id=org, provider="cisa-kev", attempted_at=now)
    feed(session, org, source=now, epss="0.8", raw="b")
    second = apply(session, org, finding, now)
    assert second.score == 75
    kev = risk(session, org, finding)["contextSources"]["providers"][0]
    assert kev["snapshotId"] == original_kev.id
    assert kev["knownExploited"] is True
    assert kev["statusAtSelection"] == "stale_retained"
    assert (
        risk(session, org, finding, first.id)["contextSources"]["providers"][0][
            "statusAtSelection"
        ]
        == "fresh"
    )


def test_all_stale_missing_failed_or_omitted_leave_context_and_evaluation_untouched(
    session,
):
    org, finding = subject(session)
    feed(session, org)
    row = apply(session, org, finding)
    before = copy.deepcopy(risk(session, org, finding))
    now = NOW + timedelta(days=3)
    record_failure(
        session, organisation_id=org, provider="first-epss", attempted_at=now
    )
    assert apply(session, org, finding, now) is None
    assert risk(session, org, finding) == before
    feed(session, org, source=now, cve="CVE-2026-5678", raw="b")
    assert apply(session, org, finding, now) is None
    assert risk(session, org, finding)["evaluationId"] == row.id
    assert count(session, RiskContextVersion) == 1


def test_initial_stale_fact_stays_unknown_even_with_another_fresh_provider(session):
    org, finding = subject(session)
    feed(session, org, provider="cisa-kev", source=NOW - timedelta(days=15))
    feed(session, org)
    apply(session, org, finding)
    result = risk(session, org, finding)
    assert result["score"] == 41
    assert result["inputSnapshot"]["context"]["knownExploited"] is None
    assert [item["provider"] for item in result["contextSources"]["providers"]] == [
        "first-epss"
    ]


def test_a_later_check_with_the_same_facts_is_not_a_new_risk_version(session):
    org, finding = subject(session)
    kev = IntelFeed("cisa-kev", NOW, "v1", "a" * 64, (IntelRecord(CVE, True),), ())
    store_feed(session, organisation_id=org, feed=kev, fetched_at=NOW)
    feed(session, org)
    first = apply(session, org, finding)
    # The hourly and daily checks find the same catalogue again.
    for hours in (1, 24, 47):
        later = NOW + timedelta(hours=hours)
        store_feed(session, organisation_id=org, feed=kev, fetched_at=later)
        assert apply(session, org, finding, later).id == first.id
    assert count(session, RiskContextVersion) == 1
    # A new fact from the other feed records the current check, not the first one.
    later = NOW + timedelta(hours=72)
    store_feed(session, organisation_id=org, feed=kev, fetched_at=later)
    feed(session, org, source=later, epss="0.8", raw="b")
    second = apply(session, org, finding, later)
    assert second.id != first.id and second.score == 75
    kev_source = risk(session, org, finding)["contextSources"]["providers"][0]
    assert kev_source["statusAtSelection"] == "fresh"
    assert kev_source["lastSuccessfulRefreshAt"] == "2026-10-17T12:00:00Z"


def test_kev_catalogue_from_before_the_holidays_counts_and_stays_verifiable(session):
    org, finding = subject(session)
    source = NOW - timedelta(days=9)
    value = IntelFeed("cisa-kev", source, "v1", "a" * 64, (IntelRecord(CVE, True),), ())
    store_feed(session, organisation_id=org, feed=value, fetched_at=NOW)
    assert apply(session, org, finding).score == 60  # 30 severity + 25 KEV + 5 fix.
    sources = risk(session, org, finding)["contextSources"]
    assert sources["providers"][0]["statusAtSelection"] == "fresh"


def test_non_cve_and_missing_facts_are_noops_and_demo_is_rejected(session):
    org, finding = subject(session)
    assert apply(session, org, finding) is None
    assert count(session, RiskEvaluation) == 0
    _, non_cve = subject(session, cve="SCANNER-RULE", organisation_id=org)
    feed(session, org)
    assert apply(session, org, non_cve) is None
    demo, demo_finding = subject(session, mode="demo")
    feed(session, demo)
    with pytest.raises(RiskIntegrityError):
        apply(session, demo, demo_finding)
    synthetic = RiskContextV1(data_mode="synthetic", source_digest="b" * 64)
    set_finding_risk_context(
        session, organisation_id=demo, finding_id=demo_finding, context=synthetic
    )
    with pytest.raises(RiskIntegrityError):
        apply(session, demo, demo_finding)


@pytest.mark.parametrize(
    "damage",
    [
        "payload",
        "fact",
        "digest",
        "source_deleted",
        "feed_cve",
        "finding_cve",
        "foreign_reference",
        "missing_reference",
    ],
)
def test_current_and_historical_reads_and_new_evaluations_fail_closed(session, damage):
    org, finding = subject(session)
    feed(session, org)
    first = apply(session, org, finding)
    first_id = first.id
    old_context = RiskContextV1.from_dict(first.input_snapshot["context"])
    assert isinstance(old_context, RiskContextV2)
    # Move the cursor so the corrupted context is tested as history as well.
    feed(session, org, source=NOW + timedelta(days=1), epss="0.8", raw="b")
    apply(session, org, finding, NOW + timedelta(days=1))
    version = session.get(RiskContextVersion, old_context.intelligence_context_id)
    if damage == "payload":
        version.payload = {**version.payload, "extra": "untrusted"}
    elif damage == "fact":
        version.payload = copy.deepcopy(version.payload)
        version.payload["riskFactors"]["epss"] = "0.8"
        flag_modified(version, "payload")
    elif damage == "digest":
        version.content_digest = "c" * 64
    elif damage == "source_deleted":
        session.delete(
            session.scalar(
                select(RiskContextIntelSource).where(
                    RiskContextIntelSource.context_id == version.id
                )
            )
        )
    elif damage == "feed_cve":
        source = session.scalar(
            select(RiskContextIntelSource).where(
                RiskContextIntelSource.context_id == version.id
            )
        )
        snapshot = session.get(ThreatIntelSnapshot, source.snapshot_id)
        snapshot.payload = copy.deepcopy(snapshot.payload)
        snapshot.payload["records"][0]["cveId"] = "CVE-2026-5678"
        flag_modified(snapshot, "payload")
    elif damage == "finding_cve":
        session.get(Finding, finding).identity_snapshot = {"ruleId": "CVE-2026-5678"}
    else:
        forged = replace(old_context, intelligence_context_id=str(uuid4()))
        if damage == "foreign_reference":
            other_org, other_finding = subject(session)
            feed(session, other_org)
            other = apply(session, other_org, other_finding)
            forged = replace(
                old_context,
                intelligence_context_id=other.input_snapshot["context"][
                    "intelligenceContextId"
                ],
            )
        first.input_snapshot = {**first.input_snapshot, "context": forged.as_dict()}
    session.flush()
    with session.no_autoflush:
        with pytest.raises(RiskIntegrityError):
            risk(session, org, finding, first_id)
        projection = session.scalar(
            select(FindingRiskContext).where(FindingRiskContext.finding_id == finding)
        )
        selected = (
            old_context
            if damage not in ("foreign_reference", "missing_reference")
            else forged
        )
        projection.snapshot = selected.as_dict()
        projection.context_digest = selected.context_digest
        session.flush()
        with pytest.raises(RiskIntegrityError):
            risk(session, org, finding)
        with pytest.raises(RiskIntegrityError):
            evaluate_findings(session, organisation_id=org, finding_ids=[finding])


def test_wrong_tenant_finding_reference_and_factor_mismatch_are_rejected_before_writes(
    session,
):
    org, finding = subject(session)
    feed(session, org)
    row = apply(session, org, finding)
    context = RiskContextV1.from_dict(row.input_snapshot["context"])
    other_org, other_finding = subject(session)
    _, same_org_other = subject(session, organisation_id=org)
    for target_org, target_finding, selected in (
        (other_org, other_finding, context),
        (org, same_org_other, context),
        (org, finding, replace(context, epss=Decimal("0.8"))),
    ):
        with pytest.raises(RiskIntegrityError):
            set_finding_risk_context(
                session,
                organisation_id=target_org,
                finding_id=target_finding,
                context=selected,
            )
    assert count(session, RiskEvaluation) == 1


def test_explicit_trusted_v1_replacement_preserves_prior_provenance_and_refuses_corrupt_v2(
    session,
):
    org, finding = subject(session)
    feed(session, org)
    original = apply(session, org, finding)
    historic_sources = copy.deepcopy(risk(session, org, finding)["contextSources"])
    replacement = set_finding_risk_context(
        session,
        organisation_id=org,
        finding_id=finding,
        context=RiskContextV1(),
    )
    assert replacement.id != original.id
    assert risk(session, org, finding)["contextSources"] is None
    assert (
        risk(session, org, finding, original.id)["contextSources"] == historic_sources
    )
    apply(session, org, finding)
    source = session.scalar(select(RiskContextIntelSource))
    session.delete(source)
    session.flush()
    with pytest.raises(RiskIntegrityError):
        set_finding_risk_context(
            session, organisation_id=org, finding_id=finding, context=RiskContextV1()
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("knownExploited", True),
        ("epss", "0.8"),
        ("percentile", "0.9"),
        ("snapshotId", str(uuid4())),
    ],
)
def test_provider_projection_tamper_fails_even_when_context_digest_is_recomputed(
    session, field, value
):
    org, finding = subject(session)
    feed(session, org)
    original = apply(session, org, finding)
    context = RiskContextV1.from_dict(original.input_snapshot["context"])
    assert isinstance(context, RiskContextV2)
    version = session.get(RiskContextVersion, context.intelligence_context_id)
    version.payload = copy.deepcopy(version.payload)
    version.payload["providers"][0][field] = value
    version.content_digest = _digest(version.payload)
    flag_modified(version, "payload")
    session.flush()
    forged = replace(context, source_digest=version.content_digest)
    with pytest.raises(RiskIntegrityError):
        set_finding_risk_context(
            session, organisation_id=org, finding_id=finding, context=forged
        )


def test_referenced_feed_and_cve_rows_cannot_be_deleted(session):
    org, finding = subject(session)
    snapshot = feed(session, org)
    apply(session, org, finding)
    session.commit()
    for model, selected_id in (
        (ThreatIntelSnapshot, snapshot.id),
        (ThreatIntelRecord, session.scalar(select(ThreatIntelRecord.id))),
    ):
        with pytest.raises(IntegrityError), session.begin_nested():
            session.delete(session.get(model, selected_id))
            session.flush()
    assert risk(session, org, finding)["score"] == 41


def test_apply_failure_and_outer_rollback_preserve_cursor_and_all_history(
    session, monkeypatch
):
    import repocheck_api.risk.service as risk_service

    org, finding = subject(session)
    baseline = evaluate_findings(session, organisation_id=org, finding_ids=[finding])[0]
    feed(session, org)
    session.commit()
    original = risk_service.set_finding_risk_context

    def failure(*args, **kwargs):
        original(*args, **kwargs)
        raise RiskIntegrityError()

    monkeypatch.setattr(risk_service, "set_finding_risk_context", failure)
    with pytest.raises(RiskIntegrityError):
        apply(session, org, finding)
    assert count(session, RiskContextVersion) == 0
    assert count(session, RiskContextIntelSource) == 0
    assert count(session, RiskEvaluation) == 1
    assert risk(session, org, finding)["evaluationId"] == baseline
    monkeypatch.setattr(risk_service, "set_finding_risk_context", original)
    apply(session, org, finding)
    session.rollback()
    assert count(session, RiskContextVersion) == 0
    assert risk(session, org, finding)["evaluationId"] == baseline


def test_v1_hash_compatibility_and_v2_strict_dispatch():
    original = RiskContextV1()
    assert original.context_digest == _digest(
        {
            "schemaVersion": "risk-context-v1",
            "knownExploited": None,
            "epss": None,
            "runtimeContexts": None,
            "assetCriticality": None,
            "dataMode": "unknown",
            "sourceDigest": None,
        }
    )
    context = RiskContextV2(
        known_exploited=True,
        epss=Decimal("0.2"),
        data_mode="verified",
        source_digest="a" * 64,
        intelligence_context_id=str(uuid4()),
    )
    assert RiskContextV1.from_dict(context.as_dict()) == context
    inputs = RiskInputV1(
        organisation_id=str(uuid4()),
        finding_id=str(uuid4()),
        finding_type="vulnerability",
        state="active",
        operational_state="active",
        finding_event_sequence=1,
        metadata_digest="b" * 64,
        scanner_severity="HIGH",
        reported_fix_available=True,
        context=context,
    )
    assert RiskInputV1.from_dict(inputs.as_dict()) == inputs
    for damaged in (
        {**context.as_dict(), "extra": True},
        {**context.as_dict(), "intelligenceContextId": None},
        {**context.as_dict(), "knownExploited": 1},
        {**context.as_dict(), "epss": "0.20"},
        {**context.as_dict(), "dataMode": "synthetic"},
    ):
        with pytest.raises(RiskIntegrityError):
            RiskContextV1.from_dict(damaged)


def test_mutex_order_and_clock_sampling_happen_after_locks(session):
    org, finding = subject(session)
    feed(session, org)
    statements = []

    def observed(execution):
        statement = str(execution.statement.compile(dialect=postgresql.dialect()))
        statements.append(statement)

    event.listen(session, "do_orm_execute", observed)

    def clock():
        assert any(
            "FOR NO KEY UPDATE" in query and "organisations" in query
            for query in statements
        )
        assert any(
            "FOR UPDATE" in query and "findings" in query for query in statements
        )
        return NOW

    try:
        apply_finding_intelligence_context(
            session, organisation_id=org, finding_id=finding, clock=clock
        )
    finally:
        event.remove(session, "do_orm_execute", observed)
