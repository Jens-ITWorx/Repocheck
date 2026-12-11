from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
import test_findings_processing as acceptance
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.governance.exceptions import (
    ExceptionRequest,
    decide_finding_exception,
    request_finding_exception,
)
from repocheck_api.governance.policy import (
    PolicyError,
    activate_policy_version,
    evaluate_policy,
    get_policy_evaluation,
    list_activations,
    list_policies,
    list_policy_evaluations,
    register_policy_version,
    replay_policy_evaluation,
)
from repocheck_api.governance.policy_core import BUILTIN_DEFINITIONS, builtin_id
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Finding,
    PolicyActivation,
    PolicyEvaluation,
    Scan,
)
from repocheck_api.risk.core import RiskContextV1
from repocheck_api.risk.service import set_finding_risk_context
from sqlalchemy import CheckConstraint, func, inspect, select
from sqlalchemy.orm import Session, sessionmaker
from test_finding_work import _member

STRICT, OBSERVE = (builtin_id(item.version) for item in BUILTIN_DEFINITIONS)


class History:
    """Real retained scans of one repository with all four Finding types."""

    def __init__(self, client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        assert isinstance(client.app, FastAPI)
        self.sessions: sessionmaker[Session] = client.app.state.session_factory
        self.monkeypatch = monkeypatch
        self.store = acceptance._evidence_store()
        self.fixture = acceptance.build_v2_ingest_fixture(
            self.sessions, report=acceptance._all_types_report()
        )
        self.org = self.fixture.organisation_id
        with self.sessions() as session, session.begin():
            self.analyst = _member(session, self.org, "security_analyst")
            self.admin = _member(session, self.org, "administrator")

    def scan(self, report: bytes | None = None) -> str:
        run = acceptance._repeat_run(
            self.sessions,
            self.fixture,
            report if report is not None else self.fixture.report,
        )
        return cast(
            str,
            acceptance._process_fixture(
                self.sessions, run, self.store, self.monkeypatch
            ),
        )

    def clean(self) -> str:
        return self.scan(acceptance._clean_report(self.fixture.report))

    def evaluate(self, target: str, baseline: str, **kwargs: Any) -> dict[str, Any]:
        with self.sessions() as session, session.begin():
            return cast(
                dict[str, Any],
                evaluate_policy(
                    session,
                    organisation_id=kwargs.pop("org", self.org),
                    actor_type="user",
                    actor_id=self.analyst,
                    target_scan_id=target,
                    baseline_scan_id=baseline,
                    request_id="req-policy",
                    **kwargs,
                ),
            )

    def activate(self, version: str, expected: int) -> dict[str, Any]:
        with self.sessions() as session, session.begin():
            return cast(
                dict[str, Any],
                activate_policy_version(
                    session,
                    organisation_id=self.org,
                    actor_type="user",
                    actor_id=self.admin,
                    actor_role="administrator",
                    policy_version_id=version,
                    expected_sequence=expected,
                    request_id="req-policy",
                ),
            )

    def finding(self, kind: str) -> str:
        with self.sessions() as session:
            return cast(
                str,
                session.scalar(
                    select(Finding.id)
                    .where(
                        Finding.organisation_id == self.org,
                        Finding.finding_type == kind,
                    )
                    .order_by(Finding.id)
                    .limit(1)
                ),
            )

    def completed_at(self, scan_id: str) -> datetime:
        with self.sessions() as session:
            value = session.scalar(select(Scan.completed_at).where(Scan.id == scan_id))
            assert value is not None
            return value.replace(tzinfo=UTC) if value.tzinfo is None else value


@pytest.fixture
def history(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> History:
    return History(client, monkeypatch)


def _rule(result: dict[str, Any], key: str) -> dict[str, Any]:
    return next(rule for rule in result["result"]["rules"] if rule["rule"] == key)


def _reasons(result: dict[str, Any], key: str) -> list[str]:
    return [item["reason"] for item in _rule(result, key)["violations"]]


def _error(call) -> PolicyError:
    with pytest.raises(PolicyError) as caught:
        call()
    return caught.value


def test_new_findings_block_and_baseline_debt_passes(history: History) -> None:
    baseline = history.clean()
    target = history.scan()
    blocked = history.evaluate(target, baseline)
    assert blocked["decision"] == blocked["preExceptionDecision"] == "block"
    assert blocked["policy"]["version"] == "pull-request-v1"
    assert blocked["activationSequence"] == 0
    assert blocked["input"]["comparison"] == {"status": "authoritative", "reasons": []}
    introduced = blocked["input"]["introduced"]
    assert {item["type"] for item in introduced} == {
        "vulnerability",
        "misconfiguration",
        "secret",
        "license",
    }
    assert {item["classification"] for item in introduced} == {"new"}
    assert _reasons(blocked, "newSecrets") == ["new_secret"]
    assert _reasons(blocked, "evidence") == []
    # The secret value and its fingerprints never enter policy input or result.
    dump = str(blocked)
    for forbidden in (acceptance._CANARY, "secretValueHmacSha256", "fingerprint"):
        assert forbidden not in dump

    # The same Findings again are pre-existing debt: nothing is introduced.
    repeat = history.scan()
    debt = history.evaluate(repeat, target)
    assert debt["input"]["introduced"] == []
    assert debt["decision"] == "pass"


def test_known_exploited_from_verified_context_blocks(history: History) -> None:
    baseline, target = history.clean(), history.scan()
    vulnerability = history.finding("vulnerability")
    with history.sessions() as session, session.begin():
        set_finding_risk_context(
            session,
            organisation_id=history.org,
            finding_id=vulnerability,
            context=RiskContextV1(
                known_exploited=True, data_mode="verified", source_digest="b" * 64
            ),
        )
    result = history.evaluate(target, baseline)
    entry = next(
        i for i in result["input"]["introduced"] if i["findingId"] == vulnerability
    )
    assert entry["knownExploited"] is True and entry["riskEvaluationId"]
    kev = _rule(result, "newKnownExploited")
    assert kev["outcome"] == "block"
    assert [item["findingId"] for item in kev["violations"]] == [vulnerability]


def test_exception_waives_until_expiry_and_expired_exception_blocks(
    history: History,
) -> None:
    baseline, target = history.clean(), history.scan()
    introduced = history.evaluate(target, baseline)["input"]["introduced"]
    findings = [item["findingId"] for item in introduced]
    expires = datetime.now(UTC) + timedelta(days=2)
    with history.sessions() as session, session.begin():
        for finding in findings:
            requested = request_finding_exception(
                session,
                organisation_id=history.org,
                finding_id=finding,
                actor_type="user",
                actor_id=history.analyst,
                actor_role="security_analyst",
                request=ExceptionRequest(
                    kind="false_positive",
                    justification="Test fixture only.",
                    expires_at=expires,
                ),
                request_id="req-exc",
            )
            decide_finding_exception(
                session,
                organisation_id=history.org,
                exception_id=cast(str, requested["exceptionId"]),
                actor_type="user",
                actor_id=history.admin,
                actor_role="administrator",
                expected_version=1,
                approve=True,
                note=None,
                request_id="req-exc",
            )
    valid = history.evaluate(target, baseline)
    # Secrets are not waivable in pull-request-v1; everything else is waived.
    assert valid["preExceptionDecision"] == "block"
    assert valid["decision"] == "block"
    assert _rule(valid, "newSecrets")["outcome"] == "block"
    waived = [
        item
        for rule in valid["result"]["rules"]
        if rule["rule"] != "newSecrets"
        for item in rule["violations"]
    ]
    assert waived and all(item["waivedByExceptionId"] for item in waived)
    assert _rule(valid, "expiredException")["violations"] == []

    later = history.evaluate(target, baseline, now=expires + timedelta(seconds=1))
    expired = _rule(later, "expiredException")
    assert expired["outcome"] == "block"
    assert {item["findingId"] for item in expired["violations"]} == set(findings)
    assert all(
        item["waivedByExceptionId"] is None
        for rule in later["result"]["rules"]
        for item in rule["violations"]
    )


def test_missing_and_stale_evidence_are_explicit_blocks(history: History) -> None:
    baseline, target = history.clean(), history.scan()
    reversed_pair = history.evaluate(baseline, target)
    assert reversed_pair["input"]["comparison"]["status"] == "observed_only"
    assert reversed_pair["input"]["introduced"] == []
    assert _reasons(reversed_pair, "evidence") == ["comparison_not_authoritative"]
    assert reversed_pair["decision"] == "block"

    stale = history.evaluate(
        target, baseline, now=history.completed_at(target) + timedelta(hours=169)
    )
    assert "target_evidence_stale" in _reasons(stale, "evidence")

    with history.sessions() as session, session.begin():
        row = session.get(Scan, baseline)
        assert row is not None
        row.status = "failed"
    failed = history.evaluate(target, baseline)
    assert failed["input"]["comparison"] is None
    assert _reasons(failed, "evidence") == ["baseline_scan_not_completed"]
    assert failed["decision"] == "block"


def test_activation_is_audited_rollback_is_new_and_history_replays(
    history: History,
) -> None:
    baseline, target = history.clean(), history.scan()
    first = history.evaluate(target, baseline)
    assert first["decision"] == "block"

    observe = history.activate(OBSERVE, 0)
    assert observe["sequence"] == 1 and observe["previousVersion"] == "pull-request-v1"
    second = history.evaluate(target, baseline)
    assert second["policy"]["version"] == "pull-request-observe-v1"
    assert second["decision"] == "warn" and second["activationSequence"] == 1

    # Rolling back is a new audited activation; old decisions do not change.
    rollback = history.activate(STRICT, 1)
    assert (
        rollback["sequence"] == 2
        and rollback["previousVersion"] == "pull-request-observe-v1"
    )
    assert _error(lambda: history.activate(STRICT, 2)).code == "POLICY_ALREADY_ACTIVE"
    assert (
        _error(lambda: history.activate(OBSERVE, 1)).code
        == "POLICY_ACTIVATION_CONFLICT"
    )

    with history.sessions() as session, session.begin():
        for earlier, expected in ((first, "block"), (second, "warn")):
            stored = get_policy_evaluation(
                session,
                organisation_id=history.org,
                evaluation_id=earlier["evaluationId"],
            )
            assert stored == earlier
            replay = replay_policy_evaluation(
                session,
                organisation_id=history.org,
                evaluation_id=earlier["evaluationId"],
            )
            assert replay["reproducible"] is True
            assert replay["replayedDecision"] == replay["decision"] == expected
            assert replay["replayedEvaluationDigest"] == earlier["evaluationDigest"]
        activations = list_activations(session, organisation_id=history.org)
        assert [
            item["sequence"]
            for item in cast(list[dict[str, Any]], activations["items"])
        ] == [2, 1]
        assert (
            cast(
                dict[str, Any],
                list_policies(session, organisation_id=history.org)["active"],
            )["activationSequence"]
            == 2
        )
        listed = list_policy_evaluations(
            session,
            organisation_id=history.org,
            target_scan_id=target,
            offset=0,
            limit=1,
        )
        assert (
            listed["nextOffset"] == 1
            and "result" not in cast(list[dict[str, Any]], listed["items"])[0]
        )
        actions = session.scalars(
            select(AuditEvent.action).where(
                AuditEvent.organisation_id == history.org,
                AuditEvent.action.like("policy.%"),
            )
        ).all()
        assert sorted(actions) == [
            "policy.activated",
            "policy.activated",
            "policy.evaluated",
            "policy.evaluated",
        ]


def test_http_policy_history_filters_scan_pair_before_pagination(
    history: History, client: TestClient
) -> None:
    baseline, other_baseline, target = history.clean(), history.clean(), history.scan()
    older = history.evaluate(target, baseline)["evaluationId"]
    newer = history.evaluate(target, baseline)["evaluationId"]
    unrelated = history.evaluate(target, other_baseline)["evaluationId"]
    endpoint = "/api/v1/policy-evaluations"
    query = {"targetScanId": target, "limit": 1}
    assert isinstance(client.app, FastAPI)
    actor = Actor("user", history.analyst, history.org, "security_analyst")
    client.app.dependency_overrides[policy_actor] = lambda: actor
    try:
        target_page = client.get(endpoint, params=query).json()
        assert target_page["items"][0]["evaluationId"] == unrelated

        pair_query = {**query, "baselineScanId": baseline}
        first = client.get(endpoint, params=pair_query)
        assert first.status_code == 200
        first_page = first.json()
        assert first_page["items"][0]["evaluationId"] == newer
        assert first_page["nextOffset"] == 1
        second = client.get(endpoint, params={**pair_query, "offset": 1}).json()
        assert second["items"][0]["evaluationId"] == older
        assert second["nextOffset"] is None
        assert (
            client.get(endpoint, params={"baselineScanId": baseline}).status_code == 400
        )
    finally:
        client.app.dependency_overrides.pop(policy_actor, None)


def test_tampered_records_fail_closed(history: History) -> None:
    baseline, target = history.clean(), history.scan()
    evaluation = history.evaluate(target, baseline)["evaluationId"]
    with history.sessions() as session, session.begin():
        row = session.get(PolicyEvaluation, evaluation)
        assert row is not None
        result = dict(row.result)
        result["decision"] = "pass"
        row.result = result
        row.decision = "pass"
    with history.sessions() as session:
        for call in (get_policy_evaluation, replay_policy_evaluation):
            failure = _error(
                lambda call=call: call(
                    session, organisation_id=history.org, evaluation_id=evaluation
                )
            )
            assert failure.code == "POLICY_INTEGRITY_ERROR"


def test_registered_versions_are_typed_tenant_scoped_and_admin_only(
    history: History, client: TestClient
) -> None:
    definition = BUILTIN_DEFINITIONS[0].as_dict()
    definition["version"] = "team-strict-v2"
    cast(dict[str, Any], definition["rules"])["newHigh"] = {
        "effect": "block",
        "waivable": True,
    }

    def register(raw: object, role: str = "administrator") -> dict[str, object]:
        with history.sessions() as session, session.begin():
            return register_policy_version(
                session,
                organisation_id=history.org,
                actor_type="user",
                actor_id=history.admin,
                actor_role=role,
                definition=raw,
                request_id="req-policy",
            )

    assert (
        _error(lambda: register(definition, "security_analyst")).code
        == "POLICY_ACCESS_DENIED"
    )
    assert (
        _error(lambda: register({**definition, "rules": {}})).code
        == "POLICY_DEFINITION_INVALID"
    )
    created = register(definition)
    assert created["origin"] == "registered"
    assert _error(lambda: register(definition)).code == "POLICY_VERSION_EXISTS"
    builtin = {**definition, "version": "pull-request-v1"}
    assert _error(lambda: register(builtin)).code == "POLICY_VERSION_EXISTS"

    # Another tenant can neither see nor activate it, nor evaluate our scans.
    other = acceptance.build_v2_ingest_fixture(history.sessions)
    with history.sessions() as session, session.begin():
        stranger = _member(session, other.organisation_id, "administrator")
        visible = list_policies(session, organisation_id=other.organisation_id)
        assert "team-strict-v2" not in {
            item["version"] for item in cast(list[dict[str, Any]], visible["versions"])
        }
        failure = _error(
            lambda: activate_policy_version(
                session,
                organisation_id=other.organisation_id,
                actor_type="user",
                actor_id=stranger,
                actor_role="administrator",
                policy_version_id=cast(str, created["policyVersionId"]),
                expected_sequence=0,
                request_id="req-policy",
            )
        )
        assert failure.code == "POLICY_NOT_FOUND"
    baseline, target = history.clean(), history.scan()
    foreign = _error(
        lambda: history.evaluate(target, baseline, org=other.organisation_id)
    )
    assert foreign.code == "POLICY_SCAN_NOT_FOUND"

    history.activate(cast(str, created["policyVersionId"]), 0)
    custom = history.evaluate(target, baseline)
    assert custom["policy"] == {
        "policyVersionId": created["policyVersionId"],
        "version": "team-strict-v2",
        "title": BUILTIN_DEFINITIONS[0].title,
        "origin": "registered",
        "definitionDigest": created["definitionDigest"],
    }


def test_http_routes_guard_roles_bodies_and_kill_switch(
    history: History, client: TestClient
) -> None:
    assert isinstance(client.app, FastAPI)
    settings = client.app.state.settings
    baseline, target = history.clean(), history.scan()
    body = {
        "schemaVersion": "policy-evaluation-request-v1",
        "targetScanId": target,
        "baselineScanId": baseline,
    }

    def as_actor(role: str | None, kind: str = "user", scopes: tuple[str, ...] = ()):
        actor = Actor(kind, history.analyst, history.org, role, scopes=scopes)
        assert isinstance(client.app, FastAPI)
        client.app.dependency_overrides[policy_actor] = lambda: actor

    try:
        as_actor("viewer")
        assert client.post("/api/v1/policy-evaluations", json=body).status_code == 403
        assert client.get("/api/v1/policies").status_code == 200
        as_actor("security_analyst")
        for bad in (
            {**body, "decision": "pass"},
            {**body, "targetScanId": target.upper()},
            {**body, "schemaVersion": "policy-evaluation-request-v2"},
            {**body, "baselineScanId": target},
        ):
            response = client.post("/api/v1/policy-evaluations", json=bad)
            assert response.status_code == 400, bad
            assert response.json()["error"]["code"] == "POLICY_INVALID_REQUEST"
        duplicate = client.post(
            "/api/v1/policy-evaluations",
            content=b'{"schemaVersion":"policy-evaluation-request-v1","targetScanId":"'
            + target.encode()
            + b'","targetScanId":"'
            + target.encode()
            + b'","baselineScanId":"'
            + baseline.encode()
            + b'"}',
            headers={"content-type": "application/json"},
        )
        assert duplicate.status_code == 400
        created = client.post("/api/v1/policy-evaluations", json=body)
        assert created.status_code == 201, created.text
        assert created.headers["cache-control"] == "no-store"
        evaluation = created.json()["evaluationId"]
        assert (
            client.get(f"/api/v1/policy-evaluations/{evaluation}").json()
            == created.json()
        )
        replay = client.get(f"/api/v1/policy-evaluations/{evaluation}/replay")
        assert replay.json()["reproducible"] is True
        listed = client.get(f"/api/v1/policy-evaluations?targetScanId={target}&limit=5")
        assert [item["evaluationId"] for item in listed.json()["items"]] == [evaluation]
        assert client.get("/api/v1/policy-evaluations?limit=0").status_code == 400
        assert client.get("/api/v1/policy-evaluations?bogus=1").status_code == 400
        missing = client.get(f"/api/v1/policy-evaluations/{uuid4()}")
        assert missing.json()["error"]["code"] == "POLICY_NOT_FOUND"
        assert (
            client.delete(f"/api/v1/policy-evaluations/{evaluation}").status_code == 405
        )
        # Only administrators register or activate versions.
        activation = {
            "schemaVersion": "policy-activation-v1",
            "policyVersionId": OBSERVE,
            "expectedSequence": 0,
        }
        assert (
            client.post("/api/v1/policies/activations", json=activation).status_code
            == 403
        )
        as_actor("administrator")
        response = client.post("/api/v1/policies/activations", json=activation)
        assert response.status_code == 201, response.text
        stale = client.post("/api/v1/policies/activations", json=activation)
        assert stale.json()["error"]["code"] == "POLICY_ACTIVATION_CONFLICT"
        history_page = client.get("/api/v1/policies/activations").json()
        assert [item["version"] for item in history_page["items"]] == [
            "pull-request-observe-v1"
        ]
        # Services evaluate only with the explicit scope.
        as_actor(None, "service", ("findings:read",))
        assert client.post("/api/v1/policy-evaluations", json=body).status_code == 403
        as_actor(None, "service", ("policy:evaluate",))
        assert client.post("/api/v1/policy-evaluations", json=body).status_code == 201
        assert client.get("/api/v1/policies").status_code == 403
        settings = client.app.state.settings
        client.app.state.settings = replace(settings, policy_evaluation_enabled=False)
        paused = client.post("/api/v1/policy-evaluations", json=body)
        assert paused.status_code == 503
        assert paused.json()["error"]["code"] == "POLICY_EVALUATION_PAUSED"
    finally:
        client.app.dependency_overrides.clear()
        client.app.state.settings = settings
    with history.sessions() as session:
        assert session.scalar(select(func.count()).select_from(PolicyEvaluation)) == 2
        assert session.scalar(select(func.count()).select_from(PolicyActivation)) == 1


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0018_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'policy.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0018")
    engine = build_engine(url)
    tables = ("policy_versions", "policy_activations", "policy_evaluations")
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
            # 0020 widens the kind checks to add the release kind.
            for widened in ("ck_policy_versions_kind", "ck_policy_activations_kind"):
                if widened in modelled:
                    assert migrated.pop(widened) == "kind IN ('pull_request')"
                    modelled.pop(widened)
            assert migrated == modelled, name
        command.downgrade(config, "20261024_0017")
        assert not set(tables) & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
