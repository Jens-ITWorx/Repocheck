from __future__ import annotations

import json
import os
from pathlib import Path
from uuid import uuid4

import pytest
from repocheck_api.models import AuditEvent, Observation, Scan, ScanProcessingJob
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.processing import process_job
from scan_test_support import (
    ScanServiceContext,
    create_actor,
    ingest_test_scan,
    make_envelope,
)
from sqlalchemy import select

pytest_plugins = ["scan_test_support"]

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 for PostgreSQL/MinIO/Redis tests",
)

FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
GOLDEN_REPOSITORY_REVISION = "0123456789abcdef0123456789abcdef01234567"
EMPTY_RESULTS_REPORT = b'{"SchemaVersion":2,"Trivy":{"Version":"0.57.1"},"Results":[]}'
MISSING_RESULTS_REPORT = b'{"SchemaVersion":2,"Trivy":{"Version":"0.57.1"}}'


def _claim(context: ScanServiceContext, scan_id: str) -> JobLease:
    with context.sessions() as session, session.begin():
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        lease = claim_job(session, job_id=job.id)
        assert lease is not None
        return lease


def _metadata_from_golden(expected: dict[str, object]) -> dict[str, object]:
    return {
        "schemaVersion": "scan-normalization-v1",
        "adapterId": expected["adapterId"],
        "adapterVersion": expected["adapterVersion"],
        "scannerKind": expected["scannerKind"],
        "scannerVersion": expected["scannerVersion"],
        "capabilities": expected["capabilities"],
        "diagnostics": expected["diagnostics"],
    }


def _ingest_repository_report(
    context: ScanServiceContext,
    *,
    report: bytes,
    key: str,
    revision: str = GOLDEN_REPOSITORY_REVISION,
) -> Scan:
    actor = create_actor(context)
    envelope = make_envelope(
        report,
        revision=revision,
        run_id=f"integration-{uuid4().hex}",
    )
    return ingest_test_scan(
        context,
        actor,
        report=report,
        key=key,
        envelope=envelope,
    )


def test_real_ingest_minio_adapter_and_observation_persistence(
    scan_services: ScanServiceContext,
) -> None:
    report = (FIXTURES / "repository-vulnerabilities.json").read_bytes()
    scan = _ingest_repository_report(
        scan_services,
        report=report,
        key="observation-real-trivy-e2e",
    )

    process_job(
        scan_services.sessions,
        scan_services.store,
        _claim(scan_services, scan.id),
    )

    expected = json.loads(
        (FIXTURES / "expected" / "repository-vulnerabilities.expected.json").read_text(
            encoding="utf-8"
        )
    )
    expected_observations = expected["observations"]
    for item in expected_observations:
        item["evidenceId"] = scan.evidence_id

    with scan_services.sessions() as session:
        persisted_scan = session.get(Scan, scan.id)
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
        observations = session.scalars(
            select(Observation)
            .where(
                Observation.organisation_id == scan.organisation_id,
                Observation.scan_id == scan.id,
            )
            .order_by(Observation.fingerprint)
        ).all()
        events = session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organisation_id == scan.organisation_id,
                AuditEvent.target_type == "scan",
                AuditEvent.target_id == scan.id,
            )
            .order_by(AuditEvent.occurred_at, AuditEvent.id)
        ).all()

    assert persisted_scan is not None
    assert job is not None
    assert persisted_scan.status == "completed"
    assert persisted_scan.completed_at is not None
    assert persisted_scan.adapter_id == expected["adapterId"]
    assert persisted_scan.adapter_version == expected["adapterVersion"]
    assert persisted_scan.normalization_metadata == _metadata_from_golden(expected)
    assert "observations" not in persisted_scan.normalization_metadata
    assert job.status == "completed"
    assert job.error_code is None
    assert job.lease_token is None
    assert len(observations) == len(expected_observations) == 2
    assert [item.normalized_payload for item in observations] == expected_observations
    assert all(item.organisation_id == scan.organisation_id for item in observations)
    assert all(item.scan_id == scan.id for item in observations)
    assert all(item.evidence_id == scan.evidence_id for item in observations)
    assert all(item.adapter_id == "trivy-json" for item in observations)
    assert all(item.adapter_version == "1" for item in observations)
    assert [event.action for event in events].count("scan.completed") == 1


def test_real_mixed_findings_persist_without_scanner_source_canaries(
    scan_services: ScanServiceContext,
) -> None:
    report = (FIXTURES / "mixed-findings.json").read_bytes()
    scan = _ingest_repository_report(
        scan_services,
        report=report,
        key="observation-real-mixed-trivy",
        revision="89abcdef0123456789abcdef0123456789abcdef",
    )

    process_job(
        scan_services.sessions,
        scan_services.store,
        _claim(scan_services, scan.id),
    )

    expected = json.loads(
        (FIXTURES / "expected" / "mixed-findings.expected.json").read_text(
            encoding="utf-8"
        )
    )
    expected_observations = expected["observations"]
    for item in expected_observations:
        item["evidenceId"] = scan.evidence_id

    with scan_services.sessions() as session:
        persisted_scan = session.get(Scan, scan.id)
        observations = session.scalars(
            select(Observation)
            .where(
                Observation.organisation_id == scan.organisation_id,
                Observation.scan_id == scan.id,
            )
            .order_by(Observation.fingerprint)
        ).all()

    assert persisted_scan is not None
    assert persisted_scan.status == "completed"
    assert [item.normalized_payload for item in observations] == sorted(
        expected_observations, key=lambda item: item["fingerprint"]
    )
    assert {item.finding_type for item in observations} == {
        "misconfiguration",
        "license",
    }
    persisted_text = json.dumps(
        {
            "metadata": persisted_scan.normalization_metadata,
            "observations": [
                {
                    "location": item.location,
                    "evidenceLocator": item.evidence_locator,
                    "normalizedPayload": item.normalized_payload,
                }
                for item in observations
            ],
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    for canary in (
        "VW_MISCONFIG_MESSAGE_CANARY",
        "VW_MISCONFIG_CODE_CANARY",
        "VW_MISCONFIG_TRACE_CANARY",
        "VW_LICENSE_TEXT_CANARY",
        "VW_LICENSE_FILE_TEXT_CANARY",
    ):
        assert canary not in persisted_text


@pytest.mark.parametrize(
    ("report", "expected_diagnostics"),
    [
        (EMPTY_RESULTS_REPORT, ["coverage_unproven"]),
        (MISSING_RESULTS_REPORT, ["coverage_unproven", "results_missing"]),
    ],
    ids=["empty-results", "missing-results"],
)
def test_real_empty_or_missing_results_complete_without_claiming_coverage(
    scan_services: ScanServiceContext,
    report: bytes,
    expected_diagnostics: list[str],
) -> None:
    scan = _ingest_repository_report(
        scan_services,
        report=report,
        key=f"observation-empty-{uuid4().hex}",
    )

    process_job(
        scan_services.sessions,
        scan_services.store,
        _claim(scan_services, scan.id),
    )

    with scan_services.sessions() as session:
        persisted_scan = session.get(Scan, scan.id)
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan.id)
        )
        observation_id = session.scalar(
            select(Observation.id).where(Observation.scan_id == scan.id).limit(1)
        )
        completed_events = session.scalar(
            select(AuditEvent.id).where(
                AuditEvent.organisation_id == scan.organisation_id,
                AuditEvent.target_id == scan.id,
                AuditEvent.action == "scan.completed",
            )
        )

    assert persisted_scan is not None
    assert job is not None
    assert persisted_scan.status == "completed"
    metadata = persisted_scan.normalization_metadata
    assert isinstance(metadata, dict)
    assert metadata["adapterId"] == "trivy-json"
    assert metadata["adapterVersion"] == "1"
    capabilities = metadata["capabilities"]
    assert isinstance(capabilities, dict)
    assert capabilities["observedTypes"] == []
    assert capabilities["authoritativeTypes"] == []
    assert metadata["diagnostics"] == expected_diagnostics
    assert job.status == "completed"
    assert observation_id is None
    assert completed_events is not None
