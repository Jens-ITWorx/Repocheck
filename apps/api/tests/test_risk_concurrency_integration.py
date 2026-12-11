from __future__ import annotations

import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from repocheck_api.models import (
    AuditEvent,
    Finding,
    FindingRiskCursor,
    Organisation,
    RiskEvaluation,
    new_id,
)
from repocheck_api.risk.service import evaluate_findings
from scan_test_support import isolated_scan_services
from sqlalchemy import func, select, text
from sqlalchemy.dialects import postgresql


def test_tenant_risk_lock_compiles_to_no_key_update() -> None:
    statement = (
        select(Organisation)
        .where(Organisation.id == new_id())
        .with_for_update(key_share=True)
    )
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert sql.endswith("FOR NO KEY UPDATE")


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_concurrent_risk_evaluators_coexist_with_completion_audit_key_share_locks() -> (
    None
):
    with isolated_scan_services() as services:
        organisation_id = new_id()
        finding_id = new_id()
        metadata: dict[str, object] = {
            "schemaVersion": "finding-metadata-v1",
            "scannerSeverity": "HIGH",
            "title": "Concurrency fixture",
            "description": None,
            "fixedVersions": [],
            "references": [],
            "location": {
                "path": "services/api/package.json",
                "resource": "pkg:npm/example",
                "startLine": None,
                "endLine": None,
            },
        }
        metadata_json = json.dumps(
            metadata,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        metadata_digest = hashlib.sha256(metadata_json.encode("utf-8")).hexdigest()
        with services.sessions() as session, session.begin():
            session.add(
                Organisation(
                    id=organisation_id,
                    slug=f"risk-lock-{organisation_id[-12:]}",
                    name="Risk writer lock test",
                    mode="real",
                )
            )
            session.flush()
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
                    subject_identity="sha256:" + "d" * 64,
                    state="active",
                    operational_state="active",
                    metadata_snapshot=metadata,
                    metadata_digest=metadata_digest,
                    first_seen_at=func.now(),
                    last_seen_at=func.now(),
                    resolved_at=None,
                    last_event_sequence=1,
                )
            )

        barrier = Barrier(2)

        def evaluate(index: int) -> tuple[str, ...]:
            with services.sessions() as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '10s'"))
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
                return evaluate_findings(
                    session,
                    organisation_id=organisation_id,
                    finding_ids=[finding_id],
                )

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(evaluate, index) for index in (1, 2)]
            results = [future.result(timeout=30) for future in futures]

        assert results[0] == results[1]
        with services.sessions() as session:
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(RiskEvaluation)
                    .where(RiskEvaluation.organisation_id == organisation_id)
                )
                == 1
            )
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(FindingRiskCursor)
                    .where(FindingRiskCursor.organisation_id == organisation_id)
                )
                == 1
            )
