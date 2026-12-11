from __future__ import annotations

import copy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from uuid import uuid4

import pytest
import test_findings_immutable_processing as immutable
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
from repocheck_api.governance.policy import PolicyError, activate_policy_version
from repocheck_api.governance.policy_core import (
    PolicyDefinitionError,
    builtin_id,
    instant_text,
)
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.governance.release import (
    evaluate_release_readiness,
    record_exception_expiries,
    release_readiness,
    replay_release_evaluation,
)
from repocheck_api.governance.release_core import (
    RELEASE_BUILTINS,
    ReleaseDefinitionV1,
    ReleaseInputV1,
    evaluate_release,
)
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    ExceptionExpiryNotice,
    Finding,
    OrganisationMembership,
    ReleaseEvaluation,
    User,
)
from repocheck_api.risk.core import RiskContextV1
from repocheck_api.risk.service import set_finding_risk_context
from sqlalchemy import CheckConstraint, func, inspect, select
from test_evidence_api import ADMIN_HEADERS
from test_finding_work import _member
from test_sbom_components import fixture as cyclonedx
from test_sbom_components import upload
from test_scan_v2_ingest import MemoryEvidenceStore, build_v2_ingest_fixture

STRICT, OBSERVE = RELEASE_BUILTINS
NOW = datetime(2026, 10, 24, 12, 0, tzinfo=UTC)
DIGEST = "sha256:" + "7" * 64
EXCEPTION = "0199e5a0-0000-7000-8000-0000000000ee"
SCAN = "0199e5a0-0000-7000-8000-0000000000aa"
SBOM = "0199e5a0-0000-7000-8000-0000000000bb"


# --- Pure evaluator ---------------------------------------------------------


def _finding(number: int, **changes: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "findingId": f"0199e5a0-0000-7000-8000-{number:012d}",
        "type": "vulnerability",
        "severity": "high",
        "riskBand": "high",
        "riskEvaluationId": SCAN,
        "knownExploited": False,
        "exception": None,
    }
    item.update(changes)
    return item


def _input(*findings: dict[str, Any], **changes: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "schemaVersion": "release-input-v1",
        "asOf": instant_text(NOW),
        "artifactDigest": DIGEST,
        "scanId": SCAN,
        "scanCompletedAt": instant_text(NOW - timedelta(hours=2)),
        "coverage": {
            "vulnerability": "complete",
            "misconfiguration": "unsupported",
            "secret": "complete",
            "license": "complete",
        },
        "sbomId": SBOM,
        "findings": sorted(findings, key=lambda item: item["findingId"]),
        "findingsTruncated": False,
    }
    raw.update(changes)
    return raw


def _run(
    raw: dict[str, Any], definition: ReleaseDefinitionV1 = STRICT
) -> dict[str, Any]:
    return evaluate_release(definition, ReleaseInputV1.from_dict(raw))


def _rule(result: dict[str, Any], key: str) -> dict[str, Any]:
    return next(rule for rule in result["rules"] if rule["rule"] == key)


def _reasons(result: dict[str, Any], key: str) -> list[str]:
    return [item["reason"] for item in _rule(result, key)["violations"]]


def test_clean_artifact_with_sbom_and_fresh_scan_passes() -> None:
    result = _run(_input(_finding(1)))
    assert result["decision"] == result["preExceptionDecision"] == "pass"
    assert _rule(result, "provenance") == {
        **_rule(result, "provenance"),
        "outcome": "off",
        "assessed": False,
    }
    assert _rule(result, "signature")["assessed"] is False


def test_secrets_kev_and_immediate_risk_block_with_only_valid_waivers() -> None:
    live = {
        "exceptionId": EXCEPTION,
        "expiresAt": instant_text(NOW + timedelta(days=1)),
    }
    result = _run(
        _input(
            _finding(1, type="secret", exception=live),
            _finding(2, knownExploited=True, exception=live),
            _finding(3, riskBand="immediate"),
        )
    )
    assert _rule(result, "secrets")["outcome"] == "block"  # never waivable
    assert _rule(result, "knownExploited")["outcome"] == "pass"
    assert _rule(result, "knownExploited")["preExceptionOutcome"] == "block"
    assert _rule(result, "immediateRisk")["outcome"] == "block"
    expired = copy.deepcopy(_input(_finding(2, knownExploited=True, exception=live)))
    expired["asOf"] = instant_text(NOW + timedelta(days=1))
    later = _run(expired)
    assert _rule(later, "knownExploited")["outcome"] == "block"
    assert _reasons(later, "expiredException") == ["exception_expired"]


@pytest.mark.parametrize(
    ("changes", "rule", "reason"),
    [
        ({"sbomId": None}, "sbom", "sbom_missing"),
        (
            {"scanId": None, "scanCompletedAt": None, "coverage": None},
            "evidence",
            "artifact_scan_missing",
        ),
        (
            {"scanCompletedAt": instant_text(NOW - timedelta(hours=169))},
            "evidence",
            "artifact_scan_stale",
        ),
        (
            {
                "coverage": {
                    "vulnerability": "incomplete",
                    "misconfiguration": "unsupported",
                    "secret": "complete",
                    "license": "incomplete",
                }
            },
            "evidence",
            "vulnerability_coverage_incomplete",
        ),
        ({"findingsTruncated": True}, "evidence", "input_truncated"),
    ],
)
def test_missing_or_stale_evidence_is_explicit(changes, rule, reason) -> None:
    result = _run(_input(**changes))
    assert reason in _reasons(result, rule)
    assert result["decision"] == "block"
    assert _run(_input(**changes), OBSERVE)["decision"] == "warn"


def test_release_definitions_and_inputs_are_exact() -> None:
    for definition in RELEASE_BUILTINS:
        assert ReleaseDefinitionV1.from_dict(definition.as_dict()) == definition
    for mutate in (
        lambda d: d["rules"]["secrets"].update(waivable=True),
        lambda d: d["rules"]["provenance"].update(effect="block"),
        lambda d: d["rules"]["evidence"].update(effect="off"),
        lambda d: d.update(kind="pull_request"),
    ):
        raw = STRICT.as_dict()
        mutate(raw)
        with pytest.raises(PolicyDefinitionError):
            ReleaseDefinitionV1.from_dict(raw)
    for changes in (
        {"artifactDigest": "registry.example/app:latest"},
        {"scanId": None},
        {"coverage": None},
        {
            "scanId": None,
            "scanCompletedAt": None,
            "coverage": None,
            "findings": [_finding(1)],
        },
    ):
        with pytest.raises(PolicyDefinitionError):
            ReleaseInputV1.from_dict(_input(**changes))
    inputs = ReleaseInputV1.from_dict(_input(_finding(1)))
    later = ReleaseInputV1.from_dict(
        {**_input(_finding(1)), "asOf": instant_text(NOW + timedelta(hours=1))}
    )
    assert (
        inputs.evidence_digest() == later.evidence_digest()
        and inputs.digest != later.digest
    )


# --- Service on real immutable artifact scans --------------------------------


class Artifact:
    def __init__(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch, digest: str = DIGEST
    ) -> None:
        assert isinstance(client.app, FastAPI)
        self.client = client
        self.sessions = client.app.state.session_factory
        self.monkeypatch = monkeypatch
        self.digest = digest
        self.base = build_v2_ingest_fixture(self.sessions)
        self.org = self.base.organisation_id
        self.services = SimpleNamespace(store=acceptance._evidence_store(), queue=None)
        self.scope = immutable._immutable_profile_scope(
            self.sessions,
            self.base,
            target_type="image",
            subject_identity=digest,
            enabled_analyzers=(
                "vulnerability_os",
                "vulnerability_library",
                "secret_image_layer",
                "secret_image_config",
                "license_package",
                "license_file",
            ),
            profile_key=f"release-{uuid4().hex[:8]}",
        )
        with self.sessions() as session, session.begin():
            self.analyst = _member(session, self.org, "security_analyst")
            self.admin = _member(session, self.org, "administrator")

    def scan(self, report: bytes | None = None) -> str:
        run = immutable._issue_immutable_run(
            self.sessions,
            self.scope,
            report if report is not None else acceptance._all_types_report(),
        )
        return immutable._process_immutable_run(
            self.sessions, run, self.services, self.monkeypatch
        )

    def readiness(self, now: datetime | None = None) -> dict[str, Any]:
        with self.sessions() as session, session.begin():
            return cast(
                dict[str, Any],
                release_readiness(
                    session, organisation_id=self.org, digest=self.digest, now=now
                ),
            )

    def record(self, now: datetime | None = None) -> dict[str, Any]:
        with self.sessions() as session, session.begin():
            return cast(
                dict[str, Any],
                evaluate_release_readiness(
                    session,
                    organisation_id=self.org,
                    actor_type="user",
                    actor_id=self.analyst,
                    digest=self.digest,
                    request_id="req-release",
                    now=now,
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

    def approve(self, finding: str, expires: datetime) -> str:
        with self.sessions() as session, session.begin():
            requested = request_finding_exception(
                session,
                organisation_id=self.org,
                finding_id=finding,
                actor_type="user",
                actor_id=self.analyst,
                actor_role="security_analyst",
                request=ExceptionRequest(
                    kind="false_positive", justification="Test.", expires_at=expires
                ),
                request_id="req",
            )
            decide_finding_exception(
                session,
                organisation_id=self.org,
                exception_id=cast(str, requested["exceptionId"]),
                actor_type="user",
                actor_id=self.admin,
                actor_role="administrator",
                expected_version=1,
                approve=True,
                note=None,
                request_id="req",
            )
            return cast(str, requested["exceptionId"])

    def register_sbom(self) -> None:
        assert isinstance(self.client.app, FastAPI)
        self.client.app.state.evidence_store = MemoryEvidenceStore()
        with self.sessions() as session, session.begin():
            admin = session.scalars(
                select(User).where(User.external_subject == "local-admin")
            ).first()
            assert admin is not None
            membership = session.scalars(
                select(OrganisationMembership).where(
                    OrganisationMembership.user_id == admin.id
                )
            ).first()
            assert membership is not None
            membership.organisation_id = self.org
        evidence = upload(self.client, cyclonedx())
        response = self.client.post(
            "/api/v1/sboms",
            json={
                "schemaVersion": "sbom-registration-v1",
                "evidenceId": evidence,
                "subject": {"artifactDigest": self.digest},
            },
            headers=ADMIN_HEADERS,
        )
        assert response.status_code == 201, response.text


@pytest.fixture
def artifact(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> Artifact:
    return Artifact(client, monkeypatch)


def test_unscanned_artifact_is_blocked_explicitly_and_records_replay(
    artifact: Artifact,
) -> None:
    preview = artifact.readiness()
    assert preview["recorded"] is None and preview["changedSinceRecorded"] is True
    result = preview["preview"]["result"]
    assert preview["preview"]["decision"] == "block"
    assert _reasons(result, "evidence") == ["artifact_scan_missing"]
    assert _reasons(result, "sbom") == ["sbom_missing"]
    recorded = artifact.record()
    assert recorded["decision"] == "block" and recorded["scanId"] is None
    with artifact.sessions() as session:
        replay = replay_release_evaluation(
            session,
            organisation_id=artifact.org,
            evaluation_id=recorded["evaluationId"],
        )
    assert replay["reproducible"] is True


def test_scanned_artifact_secrets_waivers_and_expiry(artifact: Artifact) -> None:
    scan = artifact.scan()
    artifact.register_sbom()
    vulnerability = artifact.finding("vulnerability")
    with artifact.sessions() as session, session.begin():
        set_finding_risk_context(
            session,
            organisation_id=artifact.org,
            finding_id=vulnerability,
            context=RiskContextV1(
                known_exploited=True, data_mode="verified", source_digest="b" * 64
            ),
        )
    first = artifact.readiness()
    preview = first["preview"]
    assert preview["input"]["scanId"] == scan and preview["input"]["sbomId"]
    assert preview["input"]["coverage"]["vulnerability"] == "complete"
    assert _reasons(preview["result"], "sbom") == []
    assert _reasons(preview["result"], "secrets") == ["secret_present"]
    assert vulnerability in {
        item["findingId"]
        for item in _rule(preview["result"], "knownExploited")["violations"]
    }

    expires = datetime.now(UTC) + timedelta(days=3)
    artifact.approve(vulnerability, expires)
    artifact.approve(artifact.finding("secret"), expires)
    waived = artifact.readiness()["preview"]["result"]
    assert _rule(waived, "knownExploited")["outcome"] == "pass"
    assert _rule(waived, "secrets")["outcome"] == "block"
    assert waived["decision"] == "block"
    recorded = artifact.record()

    # Right after expiry the preview blocks; the recorded decision is untouched.
    after = artifact.readiness(now=expires + timedelta(seconds=1))
    assert _rule(after["preview"]["result"], "knownExploited")["outcome"] == "block"
    assert "exception_expired" in _reasons(
        after["preview"]["result"], "expiredException"
    )
    assert after["recorded"]["evaluationId"] == recorded["evaluationId"]
    assert (
        after["changedSinceRecorded"] is False
    )  # same evidence, same decision (both block)
    soon = artifact.readiness(now=expires - timedelta(days=1))
    assert {item["findingId"] for item in soon["exceptionsExpiringSoon"]} >= {
        vulnerability
    }

    # New evidence (a clean rescan) is visible as a change until recorded again.
    artifact.scan(acceptance._clean_report(acceptance._all_types_report()))
    changed = artifact.readiness()
    assert changed["changedSinceRecorded"] is True
    assert changed["preview"]["input"]["findings"] == []
    again = artifact.record()
    assert artifact.readiness()["changedSinceRecorded"] is False
    with artifact.sessions() as session:
        assert session.scalar(select(func.count()).select_from(ReleaseEvaluation)) == 2
        first_row = session.get(ReleaseEvaluation, recorded["evaluationId"])
        assert first_row is not None and first_row.decision == "block"
        assert again["decision"] == "pass"


def test_exception_expiry_notices_are_recorded_once(artifact: Artifact) -> None:
    artifact.scan()
    expires = datetime.now(UTC) + timedelta(days=2)
    exception = artifact.approve(artifact.finding("vulnerability"), expires)
    with artifact.sessions() as session, session.begin():
        assert record_exception_expiries(session, now=datetime.now(UTC)) == 1
        assert record_exception_expiries(session, now=datetime.now(UTC)) == 0
        assert (
            record_exception_expiries(session, now=expires + timedelta(minutes=1)) == 1
        )
        assert record_exception_expiries(session, now=expires + timedelta(days=1)) == 0
    with artifact.sessions() as session:
        notices = session.scalars(
            select(ExceptionExpiryNotice.kind).where(
                ExceptionExpiryNotice.exception_id == exception
            )
        ).all()
        assert sorted(notices) == ["expired", "expiring"]
        actions = session.scalars(
            select(AuditEvent.action).where(
                AuditEvent.target_id == exception,
                AuditEvent.action.like("exception.exp%"),
            )
        ).all()
        assert sorted(actions) == ["exception.expired", "exception.expiring"]


def test_release_policy_kind_activates_separately(artifact: Artifact) -> None:
    def activate(version: str, expected: int) -> dict[str, object]:
        with artifact.sessions() as session, session.begin():
            return activate_policy_version(
                session,
                organisation_id=artifact.org,
                actor_type="user",
                actor_id=artifact.admin,
                actor_role="administrator",
                policy_version_id=builtin_id(version),
                expected_sequence=expected,
                request_id="req",
            )

    assert activate("release-observe-v1", 0)["sequence"] == 1
    # The pull request kind still starts at sequence 0.
    assert activate("pull-request-observe-v1", 0)["sequence"] == 1
    with pytest.raises(PolicyError) as caught:
        activate("release-v1", 0)
    assert caught.value.code == "POLICY_ACTIVATION_CONFLICT"
    preview = artifact.readiness()["preview"]
    assert (
        preview["policy"]["version"] == "release-observe-v1"
        and preview["decision"] == "warn"
    )


def test_http_contract(artifact: Artifact) -> None:
    client = artifact.client
    assert isinstance(client.app, FastAPI)

    def as_actor(
        role: str | None, kind: str = "user", scopes: tuple[str, ...] = ()
    ) -> None:
        actor = Actor(kind, artifact.analyst, artifact.org, role, scopes=scopes)
        assert isinstance(client.app, FastAPI)
        client.app.dependency_overrides[policy_actor] = lambda: actor

    body = {"schemaVersion": "release-evaluation-request-v1", "artifactDigest": DIGEST}
    original = client.app.state.settings
    try:
        as_actor("viewer")
        ready = client.get(f"/api/v1/releases/readiness?artifactDigest={DIGEST}")
        assert (
            ready.status_code == 200 and ready.json()["preview"]["decision"] == "block"
        )
        for bad in ("registry.example/app:latest", "sha256:" + "A" * 64, ""):
            assert (
                client.get(
                    "/api/v1/releases/readiness", params={"artifactDigest": bad}
                ).status_code
                == 400
            )
        assert client.post("/api/v1/releases/evaluations", json=body).status_code == 403
        assert (
            client.get("/api/v1/policies?kind=release").json()["active"]["version"]
            == "release-v1"
        )
        assert client.get("/api/v1/policies?kind=unsupported").status_code == 400
        as_actor(None, "service", ("policy:evaluate",))
        created = client.post("/api/v1/releases/evaluations", json=body)
        assert created.status_code == 201, created.text
        evaluation = created.json()["evaluationId"]
        as_actor("security_analyst")
        assert (
            client.get(f"/api/v1/releases/evaluations/{evaluation}").json()["decision"]
            == "block"
        )
        assert (
            client.get(f"/api/v1/releases/evaluations/{evaluation}/replay").json()[
                "reproducible"
            ]
            is True
        )
        listed = client.get(
            f"/api/v1/releases/evaluations?artifactDigest={DIGEST}"
        ).json()
        assert [item["evaluationId"] for item in listed["items"]] == [evaluation]
        assert client.get("/api/v1/releases/exception-expiry").json()["items"] == []
        assert (
            client.post(
                "/api/v1/releases/evaluations", json={**body, "decision": "pass"}
            ).status_code
            == 400
        )
        client.app.state.settings = replace(original, policy_evaluation_enabled=False)
        assert client.post("/api/v1/releases/evaluations", json=body).status_code == 503
    finally:
        client.app.state.settings = original
        client.app.dependency_overrides.clear()


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0020_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'release.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    engine = build_engine(url)
    tables = (
        "release_evaluations",
        "exception_expiry_notices",
        "policy_versions",
        "policy_activations",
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
        command.downgrade(config, "20261024_0019")
        names = set(inspect(engine).get_table_names())
        assert not {"release_evaluations", "exception_expiry_notices"} & names
        checks = {
            c["name"]: c["sqltext"]
            for c in inspect(engine).get_check_constraints("policy_versions")
        }
        assert "release" not in checks["ck_policy_versions_kind"]
    finally:
        engine.dispose()
