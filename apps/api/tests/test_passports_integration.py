"""Actual migrated PostgreSQL, MinIO and Redis Passport workflow."""

from __future__ import annotations

import os

import pytest
import test_findings_processing as acceptance
from fastapi.testclient import TestClient
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.main import create_app
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    ReleaseEvaluation,
    SecurityPassportEvidencePin,
)
from repocheck_api.settings import Settings
from scan_test_support import isolated_scan_services
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from test_release_readiness import Artifact


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_passport_retained_scan_issue_export_and_retention_with_real_services(
    monkeypatch,
):
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        app = create_app(
            Settings.from_env(),
            engine=services.engine,
            session_factory=services.sessions,
            evidence_store=services.store,
        )
        monkeypatch.setattr(acceptance, "_evidence_store", lambda: services.store)
        with TestClient(app) as client:
            artifact = Artifact(client, monkeypatch)
            artifact.services.queue = services.queue
            scan_id = artifact.scan()
            evaluation = artifact.record()
            app.dependency_overrides[policy_actor] = lambda: Actor(
                actor_type="user",
                actor_id=artifact.analyst,
                organisation_id=artifact.org,
                role="security_analyst",
            )
            body = {
                "schemaVersion": "security-passport-request-v1",
                "evaluationId": evaluation["evaluationId"],
            }
            created = client.post("/api/v1/passports", json=body)
            assert created.status_code == 201, created.text
            passport = created.json()
            assert passport["manifest"]["sections"]["scans"]["scanId"] == scan_id
            assert passport["manifest"]["evaluation"] == evaluation
            assert client.post("/api/v1/passports", json=body).json() == passport
            url = "/api/v1/passports/" + passport["passportId"]
            assert client.get(url).json() == passport
            exported = client.get(url + "/export")
            assert exported.status_code == 200
            assert exported.content == canonical_json(passport).encode("utf-8")
            assert exported.headers["cache-control"] == "no-store"
            assert (
                exported.headers["content-disposition"]
                == f'attachment; filename="security-passport-{passport["passportId"]}.json"'
            )
            evidence_id = passport["manifest"]["evidenceReferences"][0]["evidenceId"]
            with services.sessions() as session:
                assert (
                    session.scalar(
                        select(func.count())
                        .select_from(SecurityPassportEvidencePin)
                        .where(
                            SecurityPassportEvidencePin.passport_id
                            == passport["passportId"]
                        )
                    )
                    == 1
                )
                assert (
                    session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(AuditEvent.action == "passport.created")
                    )
                    == 1
                )
            for model, identifier in (
                (EvidenceObject, evidence_id),
                (ReleaseEvaluation, evaluation["evaluationId"]),
            ):
                with services.sessions() as session, pytest.raises(IntegrityError):
                    with session.begin():
                        session.execute(delete(model).where(model.id == identifier))
