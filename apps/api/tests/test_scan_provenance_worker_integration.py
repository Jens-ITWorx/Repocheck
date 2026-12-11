from __future__ import annotations

import json
import os
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from pydantic import SecretStr
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Observation,
    Scan,
    ScanProcessingJob,
)
from repocheck_api.scan_provenance.core import (
    IssuedScanRunV1,
    ScanProfileV1,
    TrivyReportShapeV1,
    TrustedRunReceiptV1,
    classify_scan_coverage,
)
from repocheck_api.scan_provenance.verification import verify_scan_provenance
from repocheck_api.scans import processing
from repocheck_api.scans.jobs import claim_job
from repocheck_api.scans.report import canonical_json_bytes
from repocheck_api.scans.service_v2 import ingest_scan_v2
from sqlalchemy import select
from test_scan_v2_ingest import build_v2_ingest_fixture

if TYPE_CHECKING:
    from scan_test_support import ScanServiceContext

pytest_plugins = ["scan_test_support"]
pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for PostgreSQL/MinIO/Redis tests",
)
FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
CANARY = "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"


def _all_types_report() -> bytes:
    results = []
    for name in (
        "repository-vulnerabilities.json",
        "mixed-findings.json",
        "positive-secret-canary.json",
    ):
        results.extend(json.loads((FIXTURES / name).read_bytes())["Results"])
    return json.dumps(
        {"SchemaVersion": 2, "Trivy": {"Version": "0.57.1"}, "Results": results}
    ).encode()


@pytest.mark.parametrize("stale_proof_context", [False, True, "changed-valid-proof"])
def test_real_v2_worker_verifies_provenance_and_fences_completion(
    scan_services: ScanServiceContext,
    monkeypatch: pytest.MonkeyPatch,
    stale_proof_context: bool | str,
) -> None:
    fixture = build_v2_ingest_fixture(
        scan_services.sessions, report=_all_types_report()
    )
    with scan_services.sessions() as session:
        result = ingest_scan_v2(
            session,
            fixture.uploader_actor,
            fixture.envelope,
            BytesIO(fixture.report),
            idempotency_key="real-v2-worker",
            store_factory=lambda: scan_services.store,
            secret_hmac_key_hex=SecretStr("ab" * 32),
            secret_hmac_key_id="integration-key",
        )
        scan_id = result.scan.id
    with scan_services.sessions() as session, session.begin():
        scan = session.get(Scan, scan_id)
        assert scan is not None
        verify_scan_provenance(session, scan)
        assert CANARY not in json.dumps(scan.provenance_snapshot)
        evidence = session.get(EvidenceObject, scan.evidence_id)
        assert evidence is not None
        assert scan.report_digest != scan.retained_report_digest
        with scan_services.store.get_verified(
            evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
        ) as retained:
            assert CANARY.encode() not in retained.read()
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        lease = claim_job(session, job_id=job.id)
        assert lease is not None

    if stale_proof_context:
        original_complete = processing.complete_scan_result

        def stale_complete(*args, **kwargs):
            if stale_proof_context == "changed-valid-proof":
                with scan_services.sessions() as session, session.begin():
                    changed = session.get(Scan, scan_id)
                    assert changed is not None
                    snapshot = deepcopy(changed.provenance_snapshot)
                    assert snapshot is not None
                    report_shape = snapshot["reportShape"]
                    assert isinstance(report_shape, dict)
                    report_shape["resultsCount"] += 1
                    report_shape["classCounts"][0]["count"] += 1
                    profile = ScanProfileV1.model_validate_json(
                        canonical_json_bytes(snapshot["profile"])
                    )
                    run = IssuedScanRunV1.model_validate_json(
                        canonical_json_bytes(snapshot["run"])
                    )
                    receipt = TrustedRunReceiptV1.model_validate_json(
                        canonical_json_bytes(snapshot["receipt"])
                    )
                    shape = TrivyReportShapeV1.model_validate_json(
                        canonical_json_bytes(report_shape)
                    )
                    snapshot["coverageProof"] = classify_scan_coverage(
                        profile, run, receipt, shape
                    ).model_dump(mode="json", by_alias=True)
                    changed.provenance_snapshot = snapshot
                    changed.provenance_digest = sha256(
                        canonical_json_bytes(snapshot)
                    ).hexdigest()
                    assert (
                        changed.provenance_digest
                        != kwargs["expected_provenance_digest"]
                    )
                    session.flush()
                    verify_scan_provenance(session, changed)
            else:
                kwargs["expected_provenance_digest"] = "0" * 64
            return original_complete(*args, **kwargs)

        monkeypatch.setattr(processing, "complete_scan_result", stale_complete)

    processing.process_job(scan_services.sessions, scan_services.store, lease)
    with scan_services.sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        observations = session.scalars(
            select(Observation).where(Observation.scan_id == scan_id)
        ).all()
        completed = session.scalars(
            select(AuditEvent).where(
                AuditEvent.target_id == scan_id, AuditEvent.action == "scan.completed"
            )
        ).all()
        audit = session.scalars(
            select(AuditEvent).where(
                AuditEvent.organisation_id == fixture.organisation_id
            )
        ).all()
        assert CANARY not in json.dumps([row.payload for row in audit])
        if stale_proof_context:
            assert scan.status == "failed"
            assert observations == []
            assert completed == []
            job = session.scalar(
                select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
            )
            assert job is not None
            assert job.status == "failed"
            assert job.error_code == "SCAN_EVIDENCE_INTEGRITY"
            assert scan.error_code == "SCAN_EVIDENCE_INTEGRITY"
            assert scan.adapter_id is None
            assert scan.normalization_metadata is None
        else:
            assert scan.status == "completed"
            assert len(completed) == 1
            assert {row.finding_type for row in observations} == {
                "vulnerability",
                "misconfiguration",
                "secret",
                "license",
            }
            assert CANARY not in json.dumps(
                [row.normalized_payload for row in observations]
            )
