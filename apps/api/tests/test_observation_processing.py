from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import IO
from uuid import uuid4

import pytest
from repocheck_api.adapters.sdk import AdapterContext, AdapterError, AdapterResult
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.db import Base
from repocheck_api.evidence.storage import EvidenceReader
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    Observation,
    Organisation,
    Scan,
    ScanProcessingJob,
)
from repocheck_api.scans import observations, processing
from repocheck_api.scans.jobs import JobLease
from repocheck_api.scans.observations import (
    ObservationCompletionError,
    complete_scan_result,
)
from sqlalchemy import Engine, event, select
from sqlalchemy.orm import Session, sessionmaker

_REPORT = (
    Path(__file__).parent / "fixtures" / "trivy" / "repository-vulnerabilities.json"
).read_bytes()
_DIGEST = sha256(_REPORT).hexdigest()
_LEASE_TOKEN = str(uuid4())


@pytest.fixture
def scan_context(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[sessionmaker[Session], Engine, JobLease, AdapterContext]]:
    from sqlalchemy import create_engine

    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'observations.db'}")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(
        bind=engine,
        class_=Session,
        expire_on_commit=False,
        autoflush=False,
    )
    organisation_id = str(uuid4())
    scan_id = str(uuid4())
    evidence_id = str(uuid4())
    job_id = str(uuid4())
    target_identity = f"git:sha1:{'a' * 40}"
    with sessions() as session:
        session.add(
            Organisation(
                id=organisation_id,
                slug=f"observation-processing-{uuid4().hex}",
                name="Observation processing test",
                mode="real",
            )
        )
        session.add(
            EvidenceObject(
                id=evidence_id,
                organisation_id=organisation_id,
                sha256=_DIGEST,
                object_key=f"{organisation_id}/{_DIGEST[:2]}/{_DIGEST}",
                content_type="application/json",
                size_bytes=len(_REPORT),
                evidence_class="raw_scan_report",
                source_identity="service:test",
                immutable=True,
            )
        )
        session.add(
            Scan(
                id=scan_id,
                organisation_id=organisation_id,
                evidence_id=evidence_id,
                source_identity="service:test",
                source_kind="trivy",
                scanner_version="0.57.1",
                adapter_hint="trivy-json",
                report_format="trivy-json",
                report_digest=f"sha256:{_DIGEST}",
                report_size_bytes=len(_REPORT),
                retained_report_digest=f"sha256:{_DIGEST}",
                retained_report_size_bytes=len(_REPORT),
                evidence_transform_version=None,
                secret_manifest=None,
                target_type="repository",
                target_identity=target_identity,
                scope_fingerprint="b" * 64,
                scope_fingerprint_version="scan-scope-v1",
                request_digest="c" * 64,
                request_digest_version="scan-request-v1",
                status="processing",
            )
        )
        session.add(
            ScanProcessingJob(
                id=job_id,
                organisation_id=organisation_id,
                scan_id=scan_id,
                status="processing",
                attempts=1,
                lease_token=_LEASE_TOKEN,
                lease_expires_at=datetime.now(UTC) + timedelta(minutes=5),
            )
        )
        session.commit()

    lease = JobLease(
        job_id=job_id,
        scan_id=scan_id,
        organisation_id=organisation_id,
        lease_token=_LEASE_TOKEN,
        attempt=1,
    )
    context = AdapterContext(
        organisation_id=organisation_id,
        scan_id=scan_id,
        evidence_id=evidence_id,
        scanner_version="0.57.1",
        subject_type="repository",
        subject_identity=target_identity,
        report_digest=f"sha256:{_DIGEST}",
        original_report_digest=f"sha256:{_DIGEST}",
        original_report_size_bytes=len(_REPORT),
    )
    monkeypatch.setattr(observations, "finish_job", _complete_fence)
    yield sessions, engine, lease, context
    engine.dispose()


def _complete_fence(session: Session, lease: JobLease) -> bool:
    job = session.get(ScanProcessingJob, lease.job_id)
    scan = session.get(Scan, lease.scan_id)
    if (
        job is None
        or scan is None
        or job.organisation_id != lease.organisation_id
        or job.lease_token != lease.lease_token
        or job.attempts != lease.attempt
        or job.status != "processing"
        or scan.status != "processing"
    ):
        return False
    job.status = "completed"
    job.lease_token = None
    job.lease_expires_at = None
    scan.status = "completed"
    session.add(
        AuditEvent(
            organisation_id=scan.organisation_id,
            actor_type="system",
            actor_id=None,
            action="scan.completed",
            target_type="scan",
            target_id=scan.id,
            request_id=None,
            payload={},
        )
    )
    return True


def _adapter_result(context: AdapterContext) -> AdapterResult:
    return TrivyJsonAdapter().parse(BytesIO(_REPORT), context)


def _counts(sessions: sessionmaker[Session], scan_id: str) -> tuple[int, int, int]:
    with sessions() as session:
        return (
            len(
                session.scalars(
                    select(Observation).where(Observation.scan_id == scan_id)
                ).all()
            ),
            len(
                session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.target_id == scan_id,
                        AuditEvent.action == "scan.completed",
                    )
                ).all()
            ),
            len(
                session.scalars(
                    select(ScanProcessingJob).where(
                        ScanProcessingJob.scan_id == scan_id,
                        ScanProcessingJob.status == "completed",
                    )
                ).all()
            ),
        )


def test_complete_scan_result_commits_observations_and_adapter_snapshot(
    scan_context,
) -> None:
    sessions, _engine, lease, context = scan_context
    result = _adapter_result(context)

    assert complete_scan_result(sessions, lease, context, result) is True

    with sessions() as session:
        scan = session.get(Scan, lease.scan_id)
        rows = session.scalars(
            select(Observation)
            .where(Observation.scan_id == lease.scan_id)
            .order_by(Observation.fingerprint)
        ).all()
        assert scan is not None
        assert scan.status == "completed"
        assert scan.adapter_id == "trivy-json"
        assert scan.adapter_version == "1"
        assert scan.normalization_metadata == {
            "schemaVersion": "scan-normalization-v1",
            "adapterId": "trivy-json",
            "adapterVersion": "1",
            "scannerKind": "trivy",
            "scannerVersion": "0.57.1",
            "capabilities": {
                "supportedTypes": [
                    "license",
                    "misconfiguration",
                    "secret",
                    "vulnerability",
                ],
                "observedTypes": ["vulnerability"],
                "authoritativeTypes": [],
            },
            "diagnostics": ["coverage_unproven"],
        }
        assert len(rows) == 2
        assert all(row.evidence_id == context.evidence_id for row in rows)
        assert all(row.adapter_id == "trivy-json" for row in rows)
        assert all(
            row.normalized_payload["schemaVersion"] == "normalized-observation-v1"
            for row in rows
        )
    assert _counts(sessions, lease.scan_id) == (2, 1, 1)


def test_empty_real_result_persists_capabilities_before_completion(
    scan_context,
) -> None:
    sessions, _engine, lease, context = scan_context
    empty_report = b'{"SchemaVersion":2,"Trivy":{"Version":"0.57.1"},"Results":[]}'
    digest = sha256(empty_report).hexdigest()
    context = AdapterContext(
        organisation_id=context.organisation_id,
        scan_id=context.scan_id,
        evidence_id=context.evidence_id,
        scanner_version=context.scanner_version,
        subject_type=context.subject_type,
        subject_identity=context.subject_identity,
        report_digest=f"sha256:{digest}",
        original_report_digest=f"sha256:{digest}",
        original_report_size_bytes=len(empty_report),
    )
    with sessions() as session:
        evidence = session.get(EvidenceObject, context.evidence_id)
        scan = session.get(Scan, context.scan_id)
        assert evidence is not None and scan is not None
        evidence.sha256 = digest
        evidence.object_key = f"{context.organisation_id}/{digest[:2]}/{digest}"
        evidence.size_bytes = len(empty_report)
        scan.report_digest = context.report_digest
        scan.report_size_bytes = len(empty_report)
        scan.retained_report_digest = context.report_digest
        scan.retained_report_size_bytes = len(empty_report)
        session.commit()
    result = TrivyJsonAdapter().parse(BytesIO(empty_report), context)

    assert complete_scan_result(sessions, lease, context, result) is True
    with sessions() as session:
        scan = session.get(Scan, lease.scan_id)
        assert scan is not None
        assert scan.status == "completed"
        assert scan.normalization_metadata is not None
        assert scan.normalization_metadata["adapterId"] == "trivy-json"
        assert scan.normalization_metadata["capabilities"]["observedTypes"] == []
        assert (
            session.scalar(
                select(Observation.id).where(Observation.scan_id == lease.scan_id)
            )
            is None
        )


def test_stale_lease_writes_no_result_rows(scan_context, monkeypatch) -> None:
    sessions, _engine, lease, context = scan_context
    result = _adapter_result(context)
    called = False

    def stale_fence(_session: Session, _lease: JobLease) -> bool:
        nonlocal called
        called = True
        return False

    monkeypatch.setattr(observations, "finish_job", stale_fence)
    assert complete_scan_result(sessions, lease, context, result) is False
    assert called
    assert _counts(sessions, lease.scan_id) == (0, 0, 0)
    with sessions() as session:
        scan = session.get(Scan, lease.scan_id)
        assert scan is not None
        assert scan.status == "processing"
        assert scan.adapter_id is None
        assert scan.normalization_metadata is None


def test_invalid_evidence_context_rolls_back_fence_and_audit(scan_context) -> None:
    sessions, _engine, lease, context = scan_context
    result = _adapter_result(context)
    wrong_evidence_context = AdapterContext(
        organisation_id=context.organisation_id,
        scan_id=context.scan_id,
        evidence_id=str(uuid4()),
        scanner_version=context.scanner_version,
        subject_type=context.subject_type,
        subject_identity=context.subject_identity,
        report_digest=context.report_digest,
        original_report_digest=context.original_report_digest,
        original_report_size_bytes=context.original_report_size_bytes,
    )

    with pytest.raises(ObservationCompletionError) as error:
        complete_scan_result(sessions, lease, wrong_evidence_context, result)

    assert error.value.error_code == "SCAN_EVIDENCE_INTEGRITY"
    assert _counts(sessions, lease.scan_id) == (0, 0, 0)
    with sessions() as session:
        job = session.get(ScanProcessingJob, lease.job_id)
        scan = session.get(Scan, lease.scan_id)
        assert job is not None and scan is not None
        assert job.status == "processing"
        assert job.lease_token == lease.lease_token
        assert scan.status == "processing"
        assert scan.adapter_id is None


def test_flush_failure_rolls_back_observations_scan_job_and_audit(scan_context) -> None:
    sessions, engine, lease, context = scan_context
    result = _adapter_result(context)

    def fail_observation_flush(session, _flush_context, _instances) -> None:
        if any(isinstance(item, Observation) for item in session.new):
            raise RuntimeError("simulated persistence failure")

    event.listen(Session, "before_flush", fail_observation_flush)
    try:
        with pytest.raises(RuntimeError, match="simulated persistence failure"):
            complete_scan_result(sessions, lease, context, result)
    finally:
        event.remove(Session, "before_flush", fail_observation_flush)

    assert _counts(sessions, lease.scan_id) == (0, 0, 0)
    with sessions() as session:
        job = session.get(ScanProcessingJob, lease.job_id)
        scan = session.get(Scan, lease.scan_id)
        assert job is not None and scan is not None
        assert job.status == "processing"
        assert job.lease_token == lease.lease_token
        assert scan.status == "processing"
        assert scan.adapter_id is None
        assert scan.normalization_metadata is None


class _MemoryReader(EvidenceReader):
    def __init__(self, report: bytes, object_key: str) -> None:
        self.report = report
        self.object_key = object_key
        self.returned: BytesIO | None = None

    def get_verified(
        self,
        key: str,
        *,
        sha256: str,
        size_bytes: int,
        max_bytes: int = 100 * 1024 * 1024,
    ) -> IO[bytes]:
        assert key == self.object_key
        assert sha256 == _DIGEST
        assert size_bytes == len(self.report)
        assert max_bytes >= size_bytes
        self.returned = BytesIO(self.report)
        return self.returned


def test_process_job_uses_default_typed_adapter_and_closes_verified_stream(
    scan_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions, _engine, lease, context = scan_context
    reference = processing._VerifiedReference(
        scan_id=context.scan_id,
        organisation_id=context.organisation_id,
        evidence_id=context.evidence_id,
        object_key=f"{context.organisation_id}/{_DIGEST[:2]}/{_DIGEST}",
        sha256=_DIGEST,
        size_bytes=len(_REPORT),
        adapter_hint="trivy-json",
        source_kind="trivy",
        scanner_version="0.57.1",
        report_format="trivy-json",
        expected_digest=context.report_digest,
        original_digest=context.original_report_digest or context.report_digest,
        original_size_bytes=context.original_report_size_bytes or len(_REPORT),
        retained_size_bytes=len(_REPORT),
        transform_version=None,
        secret_manifest=None,
        target_type=context.subject_type,
        target_identity=context.subject_identity,
        evidence_class="raw_scan_report",
        content_type="application/json",
        immutable=True,
    )
    reader = _MemoryReader(_REPORT, reference.object_key)
    monkeypatch.setattr(
        processing, "_load_verified_reference", lambda *_args: reference
    )
    monkeypatch.setattr(processing, "complete_scan_result", lambda *_args: True)
    failures: list[str] = []

    def record_failure(_factory, _lease, **kwargs) -> bool:
        failures.append(kwargs["error_code"])
        return True

    monkeypatch.setattr(
        processing,
        "_finish_safely",
        record_failure,
    )

    processing.process_job(sessions, reader, lease)

    assert failures == []
    assert reader.returned is not None and reader.returned.closed


def test_explicit_empty_processor_registry_remains_unavailable(
    scan_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions, _engine, lease, context = scan_context
    reference = processing._VerifiedReference(
        scan_id=context.scan_id,
        organisation_id=context.organisation_id,
        evidence_id=context.evidence_id,
        object_key=f"{context.organisation_id}/{_DIGEST[:2]}/{_DIGEST}",
        sha256=_DIGEST,
        size_bytes=len(_REPORT),
        adapter_hint="trivy-json",
        source_kind="trivy",
        scanner_version="0.57.1",
        report_format="trivy-json",
        expected_digest=context.report_digest,
        original_digest=context.original_report_digest or context.report_digest,
        original_size_bytes=context.original_report_size_bytes or len(_REPORT),
        retained_size_bytes=len(_REPORT),
        transform_version=None,
        secret_manifest=None,
        target_type=context.subject_type,
        target_identity=context.subject_identity,
        evidence_class="raw_scan_report",
        content_type="application/json",
        immutable=True,
    )
    monkeypatch.setattr(
        processing, "_load_verified_reference", lambda *_args: reference
    )
    failures: list[dict[str, object]] = []

    def record_failure(_factory, _lease, **kwargs) -> bool:
        failures.append(kwargs)
        return True

    monkeypatch.setattr(
        processing,
        "_finish_safely",
        record_failure,
    )

    processing.process_job(
        sessions,
        _MemoryReader(_REPORT, reference.object_key),
        lease,
        processors={},
    )

    assert failures == [
        {
            "error_code": "SCAN_ADAPTER_UNAVAILABLE",
            "error_stage": "adapter",
            "retryable": False,
            "max_attempts": 3,
            "retry_delay_seconds": 2,
        }
    ]


@pytest.mark.parametrize(
    ("adapter_code", "scan_code", "retryable"),
    [
        ("unsupported_version", "SCAN_ADAPTER_UNSUPPORTED_VERSION", False),
        ("internal_adapter_error", "SCAN_ADAPTER_INTERNAL_ERROR", True),
    ],
)
def test_adapter_error_maps_to_fixed_safe_scan_code_and_retry_policy(
    scan_context,
    monkeypatch: pytest.MonkeyPatch,
    adapter_code: str,
    scan_code: str,
    retryable: bool,
) -> None:
    sessions, _engine, lease, context = scan_context
    reference = processing._VerifiedReference(
        scan_id=context.scan_id,
        organisation_id=context.organisation_id,
        evidence_id=context.evidence_id,
        object_key=f"{context.organisation_id}/{_DIGEST[:2]}/{_DIGEST}",
        sha256=_DIGEST,
        size_bytes=len(_REPORT),
        adapter_hint="trivy-json",
        source_kind="trivy",
        scanner_version="0.57.1",
        report_format="trivy-json",
        expected_digest=context.report_digest,
        original_digest=context.original_report_digest or context.report_digest,
        original_size_bytes=context.original_report_size_bytes or len(_REPORT),
        retained_size_bytes=len(_REPORT),
        transform_version=None,
        secret_manifest=None,
        target_type=context.subject_type,
        target_identity=context.subject_identity,
        evidence_class="raw_scan_report",
        content_type="application/json",
        immutable=True,
    )

    class InvalidVersionAdapter:
        adapter_id = "trivy-json"
        adapter_version = "1"

        def parse(self, _report: IO[bytes], _context: AdapterContext) -> AdapterResult:
            raise AdapterError(adapter_code)

    monkeypatch.setattr(
        processing, "_load_verified_reference", lambda *_args: reference
    )
    failures: list[dict[str, object]] = []

    def record_failure(_factory, _lease, **kwargs) -> bool:
        failures.append(kwargs)
        return True

    monkeypatch.setattr(
        processing,
        "_finish_safely",
        record_failure,
    )

    processing.process_job(
        sessions,
        _MemoryReader(_REPORT, reference.object_key),
        lease,
        processors={"trivy-json": InvalidVersionAdapter()},
    )

    assert failures[0]["error_code"] == scan_code
    assert failures[0]["error_stage"] == "adapter"
    assert failures[0]["retryable"] is retryable
