from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from repocheck_api.findings.service import (
    _lock_organisation,
    _organisation_lock_statement,
)
from repocheck_api.models import AuditEvent, Organisation, new_id
from scan_test_support import isolated_scan_services
from sqlalchemy import func, select, text
from sqlalchemy.dialects import postgresql


def test_tenant_canonical_writer_lock_compiles_to_no_key_update() -> None:
    sql = str(
        _organisation_lock_statement("00000000-0000-7000-8000-000000000001").compile(
            dialect=postgresql.dialect()
        )
    )
    assert sql.endswith("FOR NO KEY UPDATE")


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_concurrent_audit_key_share_holders_can_take_canonical_tenant_lock() -> None:
    with isolated_scan_services() as services:
        organisation_id = new_id()
        with services.sessions() as session, session.begin():
            session.add(
                Organisation(
                    id=organisation_id,
                    slug=f"findings-lock-{organisation_id[-8:]}",
                    name="Findings lock test",
                    mode="test",
                )
            )

        barrier = Barrier(2)

        def complete_worker(index: int) -> None:
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))
                # The audit FK creates the same KEY SHARE lock held by the
                # real scan.completed audit before canonical correlation.
                session.add(
                    AuditEvent(
                        id=new_id(),
                        organisation_id=organisation_id,
                        actor_type="service",
                        actor_id=None,
                        action="scan.completed",
                        target_type="scan",
                        target_id=new_id(),
                        request_id=None,
                        payload={"worker": index},
                    )
                )
                session.flush()
                barrier.wait(timeout=15)
                _lock_organisation(session, organisation_id)
                session.add(
                    AuditEvent(
                        id=new_id(),
                        organisation_id=organisation_id,
                        actor_type="service",
                        actor_id=None,
                        action="finding.lock_test",
                        target_type="organisation",
                        target_id=organisation_id,
                        request_id=None,
                        payload={"worker": index},
                    )
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(complete_worker, index) for index in (1, 2)]
            for future in futures:
                future.result(timeout=30)

        with services.sessions() as session:
            count = session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(
                    AuditEvent.organisation_id == organisation_id,
                    AuditEvent.action == "finding.lock_test",
                )
            )
            assert count == 2
