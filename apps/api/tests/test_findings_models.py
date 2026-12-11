from __future__ import annotations

from datetime import UTC, datetime
from typing import cast
from uuid import uuid4

import pytest
from repocheck_api import models
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.scan_provenance.core import ScanProfileV1, TrustedRunReceiptV1
from repocheck_api.scan_provenance.service import (
    accept_scan_run_receipt,
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
)
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Table, UniqueConstraint
from sqlalchemy.exc import IntegrityError


def _table(model: type[Base]) -> Table:
    return cast(Table, model.__table__)


def _unique_columns(model: type[Base]) -> set[tuple[str, ...]]:
    return {
        tuple(constraint.columns.keys())
        for constraint in _table(model).constraints
        if isinstance(constraint, UniqueConstraint)
    }


def _foreign_keys(model: type[Base]) -> dict[tuple[str, ...], tuple[str, ...]]:
    return {
        tuple(element.parent.name for element in constraint.elements): tuple(
            element.target_fullname.split(".")[-1] for element in constraint.elements
        )
        for constraint in _table(model).constraints
        if isinstance(constraint, ForeignKeyConstraint)
    }


def test_findings_schema_is_tenant_bound_and_keeps_exact_scan_links() -> None:
    finding_models = (
        models.Finding,
        models.FindingScope,
        models.FindingScanAssessment,
        models.FindingScopeTypeCursor,
        models.FindingPresence,
        models.FindingObservation,
        models.FindingEvent,
    )

    for model in finding_models:
        assert ("organisation_id", "id") in _unique_columns(model)

    assert {
        "finding_type",
        "fingerprint_version",
        "fingerprint",
        "identity_snapshot",
        "lineage_kind",
        "repository_id",
        "subject_type",
        "subject_identity",
        "state",
        "operational_state",
        "metadata_snapshot",
        "metadata_digest",
        "first_seen_at",
        "last_seen_at",
        "resolved_at",
        "last_event_sequence",
    } <= set(_table(models.Finding).columns.keys())
    assert (
        "organisation_id",
        "finding_type",
        "fingerprint_version",
        "fingerprint",
    ) in _unique_columns(models.Finding)

    assert _foreign_keys(models.Finding).get(("organisation_id", "repository_id")) == (
        "organisation_id",
        "id",
    )
    assert _foreign_keys(models.FindingScope).get(
        ("organisation_id", "repository_id", "branch_id")
    ) == ("organisation_id", "repository_id", "id")
    assert _foreign_keys(models.FindingScope).get(
        ("organisation_id", "scan_profile_id", "profile_digest")
    ) == ("organisation_id", "id", "profile_digest")

    assert _unique_columns(models.Scan) >= {
        ("organisation_id", "id"),
        ("organisation_id", "id", "issued_run_id"),
    }
    assert _unique_columns(models.Observation) >= {
        ("organisation_id", "id"),
        ("organisation_id", "scan_id", "id"),
    }
    assert _foreign_keys(models.FindingObservation).get(
        ("organisation_id", "scan_id", "observation_id")
    ) == ("organisation_id", "scan_id", "id")
    assert _foreign_keys(models.FindingObservation).get(
        ("organisation_id", "scan_id", "assessment_id")
    ) == ("organisation_id", "scan_id", "id")
    assert _foreign_keys(models.FindingEvent).get(
        ("organisation_id", "finding_id", "presence_id")
    ) == ("organisation_id", "finding_id", "id")

    assert any(
        isinstance(constraint, CheckConstraint)
        for constraint in _table(models.FindingScope).constraints
    )
    assert "is_tracked" in _table(models.RepositoryBranch).columns


def test_bound_v2_assessment_rejects_null_sequence() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    try:
        from sqlalchemy.orm import Session

        with Session(engine) as session:
            now = datetime.now(UTC)
            organisation = models.Organisation(
                id=str(uuid4()),
                slug=f"null-sequence-{uuid4().hex}",
                name="null-sequence",
                mode="real",
            )
            identity = models.ServiceIdentity(
                id=str(uuid4()),
                organisation_id=organisation.id,
                name="assessment-runner",
                kind="integration",
            )
            session.add_all((organisation, identity))
            session.flush()
            actor = Actor(
                actor_type="service",
                actor_id=identity.id,
                organisation_id=organisation.id,
                scopes=(
                    "scan-profiles:write",
                    "scan-runs:write",
                    "scan-receipts:write",
                ),
            )
            profile = ScanProfileV1.model_validate(
                {
                    "schemaVersion": "trivy-scan-profile-v1",
                    "scannerKind": "trivy",
                    "scannerVersion": "0.57.1",
                    "scannerArtifactDigest": f"sha256:{'a' * 64}",
                    "adapterId": "trivy-json",
                    "adapterVersion": "1",
                    "normalizerVersion": "scan-normalization-v1",
                    "reportFormat": "trivy-json",
                    "reportSchema": 2,
                    "subjectType": "image",
                    "scopeMode": "whole_subject",
                    "enabledAnalyzers": ["vulnerability_os"],
                    "filters": {},
                    "externalConfigDigest": None,
                    "externalConfigMode": "default_full",
                }
            )
            profile_row = create_scan_profile(
                session,
                actor,
                profile_key="null-sequence-profile",
                profile_version=1,
                profile=profile,
            )
            target = f"sha256:{'f' * 64}"
            trust = create_scan_profile_trust(
                session,
                # A runner cannot trust itself; an administrator grants the binding.
                Actor(
                    actor_type="user",
                    actor_id=str(uuid4()),
                    organisation_id=actor.organisation_id,
                    role="administrator",
                ),
                scan_profile_id=profile_row.id,
                repository_id=None,
                scope_subject_type="image",
                scope_subject_identity=target,
                issuer_service_identity_id=identity.id,
                report_uploader_service_identity_id=identity.id,
                receipt_producer_service_identity_id=identity.id,
            )
            scope = models.FindingScope(
                id=str(uuid4()),
                organisation_id=organisation.id,
                fingerprint_version="finding-scope-v1",
                fingerprint="c" * 64,
                lineage_kind="immutable",
                repository_id=None,
                branch_id=None,
                subject_type="image",
                subject_identity=target,
                scan_profile_id=profile_row.id,
                profile_digest=profile_row.profile_digest,
                provenance_kind="v2",
            )
            session.add(scope)
            session.flush()

            def create_bound_scan(
                index: int,
            ) -> tuple[models.IssuedScanRun, models.Scan]:
                run = issue_scan_run(
                    session,
                    actor,
                    trust_id=trust.id,
                    subject_type="image",
                    subject_identity=target,
                )
                report_sha = f"{index:x}" * 64
                receipt_time = datetime.now(UTC)
                receipt = TrustedRunReceiptV1.model_validate(
                    {
                        "schemaVersion": "trusted-run-receipt-v1",
                        "receiptId": str(uuid4()),
                        "organizationId": organisation.id,
                        "runId": run.id,
                        "producerId": identity.id,
                        "profileDigest": run.profile_digest,
                        "subjectType": run.subject_type,
                        "subjectIdentity": run.subject_identity,
                        "reportSha256": report_sha,
                        "reportSizeBytes": 1,
                        "startedAt": receipt_time,
                        "completedAt": receipt_time,
                        "outcome": "succeeded",
                        "analyzerOutcomes": [
                            {"analyzer": "vulnerability_os", "outcome": "complete"}
                        ],
                    }
                )
                receipt_row = accept_scan_run_receipt(
                    session, actor, run_id=run.id, receipt=receipt
                )
                evidence = models.EvidenceObject(
                    id=str(uuid4()),
                    organisation_id=organisation.id,
                    sha256=report_sha,
                    object_key=f"{organisation.id}/{report_sha}",
                    content_type="application/json",
                    size_bytes=1,
                    evidence_class="raw_scan_report",
                    source_identity=f"service:{identity.id}",
                )
                session.add(evidence)
                session.flush()
                digest = f"sha256:{report_sha}"
                scan = models.Scan(
                    id=str(uuid4()),
                    organisation_id=organisation.id,
                    evidence_id=evidence.id,
                    source_identity=f"service:{identity.id}",
                    source_kind="trivy",
                    scanner_version="0.57.1",
                    adapter_hint="trivy-json",
                    report_format="trivy-json",
                    report_digest=digest,
                    report_size_bytes=1,
                    retained_report_digest=digest,
                    retained_report_size_bytes=1,
                    evidence_transform_version=None,
                    secret_manifest=None,
                    target_type="image",
                    target_identity=target,
                    scope_fingerprint=f"{index + 3:x}" * 64,
                    scope_fingerprint_version="scan-scope-v1",
                    request_digest=f"{index + 6:x}" * 64,
                    request_digest_version="scan-request-v1",
                    execution_fingerprint=None,
                    execution_fingerprint_version=None,
                    source_started_at=now,
                    source_completed_at=now,
                    started_at=None,
                    completed_at=None,
                    status="accepted",
                    error_stage=None,
                    error_code=None,
                    safe_error_summary=None,
                    adapter_version="1",
                    adapter_id="trivy-json",
                    normalization_metadata={},
                    issued_run_id=run.id,
                    receipt_id=receipt_row.id,
                    provenance_snapshot={
                        "schemaVersion": "scan-provenance-snapshot-v1"
                    },
                    provenance_digest=f"{index + 9:x}" * 64,
                    coverage_equivalence_fingerprint=None,
                    coverage_equivalence_version=None,
                )
                session.add(scan)
                session.flush()
                return run, scan

            valid_run, valid_scan = create_bound_scan(1)
            valid_assessment = models.FindingScanAssessment(
                id=str(uuid4()),
                organisation_id=organisation.id,
                scope_id=scope.id,
                scan_id=valid_scan.id,
                issued_run_id=valid_run.id,
                branch_generation=None,
                assessment_sequence=valid_run.assessment_sequence,
                provenance_digest="a" * 64,
                proof_digest="b" * 64,
                coverage_snapshot={},
                current_head_matched=False,
                observed_at=now,
            )
            session.add(valid_assessment)
            session.flush()

            invalid_run, invalid_scan = create_bound_scan(2)
            session.add(
                models.FindingScanAssessment(
                    id=str(uuid4()),
                    organisation_id=organisation.id,
                    scope_id=scope.id,
                    scan_id=invalid_scan.id,
                    issued_run_id=invalid_run.id,
                    branch_generation=None,
                    assessment_sequence=None,
                    provenance_digest="d" * 64,
                    proof_digest="e" * 64,
                    coverage_snapshot={},
                    current_head_matched=False,
                    observed_at=now,
                )
            )
            with pytest.raises(
                IntegrityError,
                match="ck_finding_scan_assessments_run_proof_pair",
            ):
                session.flush()
    finally:
        engine.dispose()
