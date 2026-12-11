from __future__ import annotations

import os

import pytest
import test_audit_log as acceptance
from fastapi.testclient import TestClient
from repocheck_api.main import create_app
from repocheck_api.settings import Settings
from scan_test_support import isolated_scan_services
from sqlalchemy import event
from sqlalchemy.engine import Connection


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for actual PostgreSQL/MinIO/Redis tests",
)
def test_actual_postgresql_audit_ordering_and_scope() -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"

        def non_utc(connection: Connection) -> None:
            connection.exec_driver_sql("SET LOCAL TIME ZONE 'Europe/Brussels'")

        event.listen(services.engine, "begin", non_utc)
        app = create_app(
            Settings.from_env(),
            engine=services.engine,
            session_factory=services.sessions,
            evidence_store=services.store,
        )
        try:
            with TestClient(app) as client:
                acceptance.test_cursor_orders_ties_and_binds_tenant_filters_limit_and_assessment(
                    client
                )
                acceptance.test_microsecond_cursor_positions_do_not_skip_or_repeat_rows(
                    client
                )
        finally:
            event.remove(services.engine, "begin", non_utc)
