from __future__ import annotations

import os
from functools import partial

import pytest
import test_browse_processing as acceptance
import test_findings_processing as processing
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
@pytest.mark.parametrize("mode", ["real", "demo"])
def test_actual_services_worker_to_browse_lifecycle(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"

        def use_non_utc_session(connection: Connection) -> None:
            # A cursor denotes an instant, regardless of the database session zone.
            connection.exec_driver_sql("SET LOCAL TIME ZONE 'Europe/Brussels'")

        event.listen(services.engine, "begin", use_non_utc_session)
        app = create_app(
            Settings.from_env(),
            engine=services.engine,
            session_factory=services.sessions,
            evidence_store=services.store,
        )
        monkeypatch.setattr(processing, "_evidence_store", lambda: services.store)
        process = processing._process_fixture
        monkeypatch.setattr(
            processing, "_process_fixture", partial(process, queue=services.queue)
        )
        try:
            with TestClient(app) as client:
                acceptance._worker_to_browse(client, monkeypatch, mode)
        finally:
            event.remove(services.engine, "begin", use_non_utc_session)
