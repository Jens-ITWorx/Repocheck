"""Actual PostgreSQL gates for risk context retention and concurrent writers."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.intelligence.core import IntelFeed, IntelRecord
from repocheck_api.intelligence.service import store_feed
from repocheck_api.models import (
    AuditEvent,
    Finding,
    RiskContextVersion,
    RiskEvaluation,
    new_id,
)
from repocheck_api.risk.intelligence_context import apply_finding_intelligence_context
from repocheck_api.risk.service import evaluate_findings, get_finding_risk
from scan_test_support import isolated_scan_services
from sqlalchemy import func, select, text
from test_risk_context_api import CVE, NOW, _epss
from test_risk_service import _create_finding

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for actual PostgreSQL/MinIO/Redis tests",
)


def _seed(sessions):
    with sessions() as session, session.begin():
        org, finding_id = _create_finding(session)
        finding = session.get(Finding, finding_id)
        assert finding is not None
        finding.identity_snapshot = {**finding.identity_snapshot, "ruleId": CVE}
        session.flush()
        evaluate_findings(session, organisation_id=org, finding_ids=[finding_id])
        store_feed(session, organisation_id=org, feed=_epss(), fetched_at=NOW)
    return org, finding_id


def test_actual_services_concurrent_context_apply_has_one_version_and_evaluation():
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        org, finding_id = _seed(services.sessions)
        barrier = Barrier(2)

        def apply(index):
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))
                session.add(
                    AuditEvent(
                        id=new_id(),
                        organisation_id=org,
                        actor_type="service",
                        actor_id=None,
                        action="risk.context.test",
                        target_type="finding",
                        target_id=finding_id,
                        payload={"test": index},
                    )
                )
                session.flush()
                barrier.wait(timeout=10)
                result = apply_finding_intelligence_context(
                    session,
                    organisation_id=org,
                    finding_id=finding_id,
                    clock=lambda: NOW,
                )
                assert result is not None
                return result.id

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(apply, index) for index in range(2)]
            ids = [future.result(timeout=20) for future in futures]
        assert ids[0] == ids[1]
        with services.sessions() as session:
            assert (
                session.scalar(select(func.count()).select_from(RiskContextVersion))
                == 1
            )
            assert session.scalar(select(func.count()).select_from(RiskEvaluation)) == 2


def test_actual_services_new_context_keeps_old_evaluation_and_bound_sources():
    with isolated_scan_services() as services:
        org, finding_id = _seed(services.sessions)
        with services.sessions() as session, session.begin():
            first = apply_finding_intelligence_context(
                session, organisation_id=org, finding_id=finding_id, clock=lambda: NOW
            )
            assert first is not None
            first_id = first.id
        with services.sessions() as session:
            original = get_finding_risk(
                session,
                organisation_id=org,
                finding_id=finding_id,
                evaluation_id=first_id,
            )
            assert original is not None
        newer = NOW + timedelta(days=1)
        with services.sessions() as session, session.begin():
            store_feed(
                session,
                organisation_id=org,
                fetched_at=newer,
                feed=IntelFeed(
                    provider="cisa-kev",
                    source_time=newer.replace(hour=0),
                    source_version="2026.10.15",
                    raw_digest="b" * 64,
                    records=(IntelRecord(cve_id=CVE, known_exploited=True),),
                ),
            )
            second = apply_finding_intelligence_context(
                session, organisation_id=org, finding_id=finding_id, clock=lambda: newer
            )
            assert second is not None and second.id != first_id
        with services.sessions() as session:
            historic = get_finding_risk(
                session,
                organisation_id=org,
                finding_id=finding_id,
                evaluation_id=first_id,
            )
            current = get_finding_risk(
                session, organisation_id=org, finding_id=finding_id
            )
            assert historic is not None and current is not None
            assert historic["inputSnapshot"] == original["inputSnapshot"]
            assert historic["contextSources"] == original["contextSources"]
            assert historic["score"] == 50 and current["score"] == 75


def test_actual_services_populated_prior_schema_upgrade_preserves_v1_risk(
    monkeypatch: pytest.MonkeyPatch,
):
    with isolated_scan_services() as services:
        api_root = Path(__file__).resolve().parents[1]
        config = Config(str(api_root / "alembic.ini"))
        config.set_main_option("script_location", str(api_root / "migrations"))
        # Alembic env.py otherwise gives this environment value precedence
        # over our explicitly isolated URL. Never migrate an ambient database.
        monkeypatch.delenv("REPOCHECK_DATABASE_URL", raising=False)
        # Reuse only this helper's UUID-scoped disposable database connection.
        config.set_main_option(
            "sqlalchemy.url",
            services.engine.url.render_as_string(hide_password=False).replace(
                "%", "%%"
            ),
        )
        command.downgrade(config, "20261014_0010")
        org, finding_id = _seed(services.sessions)
        with services.sessions() as session:
            original = get_finding_risk(
                session, organisation_id=org, finding_id=finding_id
            )
            assert original is not None and original["contextSources"] is None
        command.upgrade(config, "head")
        with services.sessions() as session:
            upgraded = get_finding_risk(
                session, organisation_id=org, finding_id=finding_id
            )
            assert upgraded == original
        with services.sessions() as session, session.begin():
            bound = apply_finding_intelligence_context(
                session, organisation_id=org, finding_id=finding_id, clock=lambda: NOW
            )
            assert bound is not None
