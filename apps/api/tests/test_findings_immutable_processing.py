from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Literal, Protocol

import pytest
import test_findings_processing as acceptance
from pydantic import SecretStr
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    ImmutableTargetRunCounter,
    IssuedScanRun,
    Scan,
    ScanProfile,
    ScanProfileTrust,
    ServiceIdentity,
)
from repocheck_api.scan_provenance.core import (
    CoverageProofV1,
    IssuedScanRunV1,
    ScanProfileV1,
    TrustedRunReceiptV1,
)
from repocheck_api.scan_provenance.service import (
    _audit,
    _next_counter,
    accept_scan_run_receipt,
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
)
from repocheck_api.scans.queue import RedisScanQueue
from repocheck_api.scans.schemas_v2 import IngestEnvelopeV2, parse_envelope_v2
from repocheck_api.scans.service_v2 import ingest_scan_v2
from scan_test_support import isolated_scan_services
from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker
from test_scan_v2_ingest import V2IngestFixture, build_v2_ingest_fixture


class ImmutableScanServices(Protocol):
    @property
    def store(self) -> acceptance._EvidenceBackend: ...

    @property
    def queue(self) -> RedisScanQueue | None: ...


TargetType = Literal["image", "artifact", "sbom"]
_FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "trivy")
_SECRET_HMAC_KEY = SecretStr("ab" * 32)
_SECRET_HMAC_KEY_ID = "immutable-processing-test-key-v1"


@dataclass(frozen=True, slots=True)
class ImmutableTargetScope:
    base: V2IngestFixture
    target_type: TargetType
    subject_identity: str
    profile_id: str
    profile_digest: str
    trust_id: str
    enabled_analyzers: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ImmutableRunFixture:
    scope: ImmutableTargetScope
    run_id: str
    receipt_id: str
    assessment_sequence: int
    envelope: IngestEnvelopeV2
    report: bytes


def _read_fixture(name: str) -> dict[str, object]:
    with open(os.path.join(_FIXTURE_DIR, name), "rb") as fixture_file:
        return json.loads(fixture_file.read())


def _first_vulnerability_report() -> bytes:
    payload = _read_fixture("repository-vulnerabilities.json")
    results = payload["Results"]
    assert type(results) is list and results
    result = results[0]
    assert type(result) is dict
    vulnerabilities = result["Vulnerabilities"]
    assert type(vulnerabilities) is list and vulnerabilities
    result["Vulnerabilities"] = [vulnerabilities[0]]
    return json.dumps(payload).encode("utf-8")


def _vulnerability_metadata_report(
    report: bytes, *, severity: str, title: str
) -> bytes:
    payload = json.loads(report)
    results = payload["Results"]
    assert type(results) is list
    changed = 0
    for result in results:
        if type(result) is not dict:
            continue
        vulnerabilities = result.get("Vulnerabilities", [])
        if type(vulnerabilities) is not list:
            continue
        for vulnerability in vulnerabilities:
            if type(vulnerability) is dict:
                vulnerability["Severity"] = severity
                vulnerability["Title"] = title
                changed += 1
    assert changed > 0
    return json.dumps(payload).encode("utf-8")


def _single_misconfiguration_report() -> bytes:
    payload = _read_fixture("mixed-findings.json")
    results = payload["Results"]
    assert type(results) is list
    matching = [
        result
        for result in results
        if type(result) is dict and "Misconfigurations" in result
    ]
    assert matching
    return json.dumps({**payload, "Results": [matching[0]]}).encode("utf-8")


def _secret_report() -> bytes:
    payload = _read_fixture("positive-secret-canary.json")
    return json.dumps(
        {
            "SchemaVersion": payload["SchemaVersion"],
            "Trivy": {"Version": "0.57.1"},
            "Results": payload["Results"],
        }
    ).encode("utf-8")


def _immutable_profile_scope(
    sessions: sessionmaker[Session],
    base: V2IngestFixture,
    *,
    target_type: TargetType,
    subject_identity: str,
    enabled_analyzers: tuple[str, ...],
    profile_key: str,
) -> ImmutableTargetScope:
    with sessions() as session:
        prior = session.get(IssuedScanRun, base.run_id)
        provisioner = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == base.organisation_id,
                ServiceIdentity.name == "provisioner",
            )
        )
        assert prior is not None and provisioner is not None
        actor = Actor(
            actor_type="service",
            actor_id=provisioner.id,
            organisation_id=base.organisation_id,
            scopes=("inventory:write", "scan-profiles:write"),
        )
        profile_payload = dict(prior.profile_snapshot)
        profile_payload["subjectType"] = target_type
        profile_payload["enabledAnalyzers"] = list(enabled_analyzers)
        profile = ScanProfileV1.model_validate(profile_payload)
        profile_row = create_scan_profile(
            session,
            actor,
            profile_key=profile_key,
            profile_version=1,
            profile=profile,
        )
        trust = create_scan_profile_trust(
            session,
            actor,
            scan_profile_id=profile_row.id,
            repository_id=None,
            scope_subject_type=target_type,
            scope_subject_identity=subject_identity,
            issuer_service_identity_id=base.issuer_id,
            report_uploader_service_identity_id=base.uploader_id,
            receipt_producer_service_identity_id=base.producer_id,
        )
        session.commit()
        return ImmutableTargetScope(
            base=base,
            target_type=target_type,
            subject_identity=subject_identity,
            profile_id=profile_row.id,
            profile_digest=profile_row.profile_digest,
            trust_id=trust.id,
            enabled_analyzers=enabled_analyzers,
        )


def _additional_immutable_trust(
    sessions: sessionmaker[Session],
    scope: ImmutableTargetScope,
    *,
    subject_identity: str,
) -> ImmutableTargetScope:
    with sessions() as session:
        profile = session.get(ScanProfile, scope.profile_id)
        provisioner = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == scope.base.organisation_id,
                ServiceIdentity.name == "provisioner",
            )
        )
        assert profile is not None and provisioner is not None
        actor = Actor(
            actor_type="service",
            actor_id=provisioner.id,
            organisation_id=scope.base.organisation_id,
            scopes=("inventory:write", "scan-profiles:write"),
        )
        trust = create_scan_profile_trust(
            session,
            actor,
            scan_profile_id=profile.id,
            repository_id=None,
            scope_subject_type=scope.target_type,
            scope_subject_identity=subject_identity,
            issuer_service_identity_id=scope.base.issuer_id,
            report_uploader_service_identity_id=scope.base.uploader_id,
            receipt_producer_service_identity_id=scope.base.producer_id,
        )
        session.commit()
        return ImmutableTargetScope(
            base=scope.base,
            target_type=scope.target_type,
            subject_identity=subject_identity,
            profile_id=scope.profile_id,
            profile_digest=scope.profile_digest,
            trust_id=trust.id,
            enabled_analyzers=scope.enabled_analyzers,
        )


def _iso_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _issue_immutable_run(
    sessions: sessionmaker[Session],
    scope: ImmutableTargetScope,
    report: bytes,
) -> ImmutableRunFixture:
    with sessions() as session:
        issuer = Actor(
            actor_type="service",
            actor_id=scope.base.issuer_id,
            organisation_id=scope.base.organisation_id,
            scopes=("scan-runs:write",),
        )
        producer = Actor(
            actor_type="service",
            actor_id=scope.base.producer_id,
            organisation_id=scope.base.organisation_id,
            scopes=("scan-receipts:write",),
        )
        run = issue_scan_run(
            session,
            issuer,
            trust_id=scope.trust_id,
            subject_type=scope.target_type,
            subject_identity=scope.subject_identity,
        )
        profile = ScanProfileV1.model_validate(run.profile_snapshot)
        started_at = run.issued_at.replace(tzinfo=UTC) + timedelta(seconds=1)
        completed_at = started_at + timedelta(seconds=1)
        report_sha256 = hashlib.sha256(report).hexdigest()
        receipt = TrustedRunReceiptV1.model_validate(
            {
                "schemaVersion": "trusted-run-receipt-v1",
                "receiptId": acceptance.new_id(),
                "organizationId": scope.base.organisation_id,
                "runId": run.id,
                "producerId": scope.base.producer_id,
                "profileDigest": run.profile_digest,
                "subjectType": run.subject_type,
                "subjectIdentity": run.subject_identity,
                "reportSha256": report_sha256,
                "reportSizeBytes": len(report),
                "startedAt": started_at,
                "completedAt": completed_at,
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": analyzer, "outcome": "complete"}
                    for analyzer in profile.enabled_analyzers
                ],
            }
        )
        accepted_receipt = accept_scan_run_receipt(
            session,
            producer,
            run_id=run.id,
            receipt=receipt,
        )
        envelope = parse_envelope_v2(
            json.dumps(
                {
                    "schemaVersion": "2",
                    "scanRunId": run.id,
                    "receiptId": accepted_receipt.id,
                    "source": scope.base.envelope.source.model_dump(
                        mode="json", by_alias=True, exclude_none=False
                    ),
                    "subject": {
                        "type": scope.target_type,
                        "projectId": None,
                        "repositoryId": None,
                        "revision": None,
                        "artifactDigest": scope.subject_identity,
                        "imageReference": (
                            "registry.example.invalid/app:test"
                            if scope.target_type == "image"
                            else None
                        ),
                        "externalAssessmentId": None,
                        "runtimeHostId": None,
                    },
                    "execution": {
                        "runId": f"immutable-test-{run.id}",
                        "pipeline": "immutable-target-test",
                        "environment": "test",
                        "startedAt": _iso_timestamp(started_at),
                        "completedAt": _iso_timestamp(completed_at),
                    },
                    "report": {
                        "format": "trivy-json",
                        "sha256": report_sha256,
                        "size": len(report),
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        session.commit()
        return ImmutableRunFixture(
            scope=scope,
            run_id=run.id,
            receipt_id=accepted_receipt.id,
            assessment_sequence=run.assessment_sequence,
            envelope=envelope,
            report=report,
        )


def _issue_pre_cutover_immutable_runs_0006(
    sessions: sessionmaker[Session],
    scope: ImmutableTargetScope,
    *,
    receipts_by_sequence: dict[int, bytes],
    last_sequence: int,
) -> dict[int, ImmutableRunFixture]:
    """Build preserved rows using protected-main 0006 issuance semantics.

    This test-only fixture follows `issue_scan_run` at protected main
    68d7898e5366e7b8dc1e3c9aeb96ed566bb2b795: the immutable counter is keyed by
    profile row ID, the entire issued-run snapshot is hashed, and no digest
    counter pointer is populated. The selected rows also pass through the real
    trusted receipt acceptance path before any report is ingested.
    """
    assert last_sequence >= 1
    assert receipts_by_sequence
    assert all(1 <= sequence <= last_sequence for sequence in receipts_by_sequence)
    issued: dict[int, ImmutableRunFixture] = {}
    with sessions() as session:
        trust = session.get(ScanProfileTrust, scope.trust_id)
        profile_row = session.get(ScanProfile, scope.profile_id)
        assert trust is not None and profile_row is not None
        profile = ScanProfileV1.model_validate(profile_row.profile_snapshot)
        issuer = Actor(
            actor_type="service",
            actor_id=scope.base.issuer_id,
            organisation_id=scope.base.organisation_id,
            scopes=("scan-runs:write",),
        )
        producer = Actor(
            actor_type="service",
            actor_id=scope.base.producer_id,
            organisation_id=scope.base.organisation_id,
            scopes=("scan-receipts:write",),
        )
        where: dict[str, object] = {
            "organisation_id": scope.base.organisation_id,
            "scan_profile_id": profile_row.id,
            "subject_type": scope.target_type,
            "subject_identity": scope.subject_identity,
        }

        for expected_sequence in range(1, last_sequence + 1):
            old_counter, sequence = _next_counter(
                session, ImmutableTargetRunCounter, where
            )
            assert sequence == expected_sequence
            issued_at = datetime.now(UTC)
            expires_at = issued_at + timedelta(seconds=900)
            run_id = acceptance.new_id()
            run_value = IssuedScanRunV1.model_validate(
                {
                    "schemaVersion": "issued-scan-run-v1",
                    "organizationId": scope.base.organisation_id,
                    "runId": run_id,
                    "profile": profile.model_dump(
                        mode="json", by_alias=True, exclude_none=False
                    ),
                    "profileDigest": profile_row.profile_digest,
                    "receiptProducerId": trust.receipt_producer_service_identity_id,
                    "repositoryId": None,
                    "revisionId": None,
                    "branchId": None,
                    "branchGeneration": None,
                    "assessmentSequence": sequence,
                    "subjectType": scope.target_type,
                    "subjectIdentity": scope.subject_identity,
                    "issuedAt": issued_at,
                    "expiresAt": expires_at,
                }
            )
            run_snapshot = run_value.model_dump(
                mode="json", by_alias=True, exclude_none=False
            )
            run_digest = hashlib.sha256(
                json.dumps(
                    run_snapshot,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode()
            ).hexdigest()
            run_row = IssuedScanRun(
                id=run_id,
                organisation_id=scope.base.organisation_id,
                scan_profile_id=profile_row.id,
                profile_digest=profile_row.profile_digest,
                profile_snapshot=profile_row.profile_snapshot,
                trust_id=trust.id,
                trust_subject_type=trust.scope_subject_type,
                trust_subject_identity=trust.scope_subject_identity,
                immutable_target_counter_id=old_counter.id,
                immutable_target_digest_counter_id=None,
                issuer_service_identity_id=scope.base.issuer_id,
                report_uploader_service_identity_id=trust.report_uploader_service_identity_id,
                receipt_producer_service_identity_id=trust.receipt_producer_service_identity_id,
                subject_type=scope.target_type,
                subject_identity=scope.subject_identity,
                repository_id=None,
                repository_revision_id=None,
                branch_id=None,
                branch_head_event_id=None,
                branch_generation=None,
                assessment_sequence=sequence,
                run_digest=run_digest,
                run_snapshot=run_snapshot,
                issued_at=issued_at,
                expires_at=expires_at,
            )
            session.add(run_row)
            session.flush()
            _audit(
                session,
                issuer,
                action="provenance.scan_run.issued",
                target_type="issued_scan_run",
                target_id=run_row.id,
                payload={
                    "trust_id": trust.id,
                    "profile_digest": profile_row.profile_digest,
                    "subject_type": scope.target_type,
                    "subject_identity": scope.subject_identity,
                    "repository_id": None,
                    "branch_id": None,
                    "branch_generation": None,
                    "assessment_sequence": sequence,
                },
            )

            report = receipts_by_sequence.get(sequence)
            if report is None:
                continue
            started_at = issued_at + timedelta(seconds=1)
            completed_at = started_at + timedelta(seconds=1)
            report_sha256 = hashlib.sha256(report).hexdigest()
            receipt = TrustedRunReceiptV1.model_validate(
                {
                    "schemaVersion": "trusted-run-receipt-v1",
                    "receiptId": acceptance.new_id(),
                    "organizationId": scope.base.organisation_id,
                    "runId": run_id,
                    "producerId": scope.base.producer_id,
                    "profileDigest": profile_row.profile_digest,
                    "subjectType": scope.target_type,
                    "subjectIdentity": scope.subject_identity,
                    "reportSha256": report_sha256,
                    "reportSizeBytes": len(report),
                    "startedAt": started_at,
                    "completedAt": completed_at,
                    "outcome": "succeeded",
                    "analyzerOutcomes": [
                        {"analyzer": analyzer, "outcome": "complete"}
                        for analyzer in profile.enabled_analyzers
                    ],
                }
            )
            accepted_receipt = accept_scan_run_receipt(
                session,
                producer,
                run_id=run_id,
                receipt=receipt,
            )
            envelope = parse_envelope_v2(
                json.dumps(
                    {
                        "schemaVersion": "2",
                        "scanRunId": run_id,
                        "receiptId": accepted_receipt.id,
                        "source": scope.base.envelope.source.model_dump(
                            mode="json", by_alias=True, exclude_none=False
                        ),
                        "subject": {
                            "type": scope.target_type,
                            "projectId": None,
                            "repositoryId": None,
                            "revision": None,
                            "artifactDigest": scope.subject_identity,
                            "imageReference": (
                                "registry.example.invalid/app:test"
                                if scope.target_type == "image"
                                else None
                            ),
                            "externalAssessmentId": None,
                            "runtimeHostId": None,
                        },
                        "execution": {
                            "runId": f"legacy-0006-{run_id}",
                            "pipeline": "immutable-legacy-0006-test",
                            "environment": "test",
                            "startedAt": _iso_timestamp(started_at),
                            "completedAt": _iso_timestamp(completed_at),
                        },
                        "report": {
                            "format": "trivy-json",
                            "sha256": report_sha256,
                            "size": len(report),
                        },
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
            )
            issued[sequence] = ImmutableRunFixture(
                scope=scope,
                run_id=run_id,
                receipt_id=accepted_receipt.id,
                assessment_sequence=sequence,
                envelope=envelope,
                report=report,
            )

        session.commit()
    return issued


def _process_immutable_run(
    sessions: sessionmaker[Session],
    run: ImmutableRunFixture,
    services: ImmutableScanServices,
    monkeypatch: pytest.MonkeyPatch,
) -> str:
    with sessions() as session:
        accepted = ingest_scan_v2(
            session,
            run.scope.base.uploader_actor,
            run.envelope,
            BytesIO(run.report),
            idempotency_key=f"immutable-findings-{run.run_id}",
            store_factory=lambda: services.store,
            secret_hmac_key_hex=_SECRET_HMAC_KEY,
            secret_hmac_key_id=_SECRET_HMAC_KEY_ID,
        )
        scan_id = accepted.scan.id
    return acceptance._complete_accepted_scan(
        sessions,
        scan_id,
        services.store,
        monkeypatch,
        queue=services.queue,
    )


def _stored_coverage(
    session: Session,
    *,
    scan_id: str,
    finding_type: str,
) -> str:
    scan = session.get(Scan, scan_id)
    assert scan is not None and scan.provenance_snapshot is not None
    proof = CoverageProofV1.model_validate(scan.provenance_snapshot["coverageProof"])
    item = next(item for item in proof.coverage if item.finding_type == finding_type)
    return item.status


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_immutable_image_artifact_and_sbom_use_exact_profile_scope_and_sequence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        sessions = services.sessions
        base = build_v2_ingest_fixture(sessions)
        report = _first_vulnerability_report()
        clean_report = acceptance._clean_report(report)
        targets: tuple[tuple[TargetType, tuple[str, ...]], ...] = (
            ("image", ("vulnerability_os", "vulnerability_library")),
            ("artifact", ("vulnerability_library",)),
            ("sbom", ("vulnerability_os", "vulnerability_library")),
        )
        processed: list[tuple[ImmutableRunFixture, str]] = []
        for index, (target_type, analyzers) in enumerate(targets, start=1):
            digest = "sha256:" + str(index) * 64
            scope = _immutable_profile_scope(
                sessions,
                base,
                target_type=target_type,
                subject_identity=digest,
                enabled_analyzers=analyzers,
                profile_key=f"immutable-{target_type}",
            )
            positive = _issue_immutable_run(sessions, scope, report)
            clean = _issue_immutable_run(sessions, scope, clean_report)
            assert positive.assessment_sequence == 1
            assert clean.assessment_sequence == 2
            positive_scan = _process_immutable_run(
                sessions, positive, services, monkeypatch
            )
            clean_scan = _process_immutable_run(sessions, clean, services, monkeypatch)
            processed.extend(((positive, positive_scan), (clean, clean_scan)))

        with sessions() as session:
            issued_runs = session.scalars(
                select(IssuedScanRun).where(
                    IssuedScanRun.id.in_([run.run_id for run, _ in processed])
                )
            ).all()
            assert len(issued_runs) == 6
            for issued_run in issued_runs:
                assert issued_run.repository_id is None
                assert issued_run.repository_revision_id is None
                assert issued_run.branch_id is None
                assert issued_run.branch_head_event_id is None
                assert issued_run.branch_generation is None

            assessments = session.execute(
                text(
                    "SELECT a.scan_id, a.scope_id, a.branch_generation, "
                    "a.assessment_sequence, a.current_head_matched, "
                    "s.subject_type, s.subject_identity, s.profile_digest "
                    "FROM finding_scan_assessments a "
                    "JOIN finding_scopes s ON s.id = a.scope_id "
                    "ORDER BY a.scan_id"
                )
            ).all()
            assert len(assessments) == 6
            assert all(row.branch_generation is None for row in assessments)
            assert all(row.current_head_matched is False for row in assessments)
            scope_by_scan = {row.scan_id: row for row in assessments}
            by_target: dict[str, list[tuple[str, int | None]]] = {}
            for processed_run, scan_id in processed:
                scope_row = scope_by_scan[scan_id]
                assert scope_row.subject_type == processed_run.scope.target_type
                assert (
                    scope_row.subject_identity == processed_run.scope.subject_identity
                )
                assert scope_row.profile_digest == processed_run.scope.profile_digest
                by_target.setdefault(processed_run.scope.target_type, []).append(
                    (scope_row.scope_id, scope_row.assessment_sequence)
                )
                assert (
                    _stored_coverage(
                        session, scan_id=scan_id, finding_type="vulnerability"
                    )
                    == "complete_candidate"
                )
            for rows in by_target.values():
                assert len(rows) == 2
                assert rows[0][0] == rows[1][0]
                assert {rows[0][1], rows[1][1]} == {1, 2}

            findings = session.execute(
                text(
                    "SELECT finding_type, state, operational_state "
                    "FROM findings ORDER BY finding_type, fingerprint"
                )
            ).all()
            assert len(findings) == 3
            assert all(row.finding_type == "vulnerability" for row in findings)
            assert all(row.state == "resolved" for row in findings)

            presences = session.execute(
                text("SELECT state, scope_id FROM finding_presences ORDER BY scope_id")
            ).all()
            assert len(presences) == 3
            assert all(row.state == "resolved" for row in presences)

            event_rows = session.execute(
                text("SELECT event_kind FROM finding_events ORDER BY sequence")
            ).all()
            assert len(event_rows) == 6
            assert [row.event_kind for row in event_rows].count("new") == 3
            assert [row.event_kind for row in event_rows].count("resolved") == 3


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_distinct_immutable_digests_never_correlate_or_resolve_each_other(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        sessions = services.sessions
        base = build_v2_ingest_fixture(sessions)
        digest_a = "sha256:" + "1" * 64
        digest_b = "sha256:" + "2" * 64
        scope_a = _immutable_profile_scope(
            sessions,
            base,
            target_type="image",
            subject_identity=digest_a,
            enabled_analyzers=("vulnerability_os", "vulnerability_library"),
            profile_key="immutable-two-digest-images",
        )
        scope_b = _additional_immutable_trust(
            sessions, scope_a, subject_identity=digest_b
        )
        positive_a = _issue_immutable_run(
            sessions, scope_a, _first_vulnerability_report()
        )
        clean_b = _issue_immutable_run(
            sessions, scope_b, acceptance._clean_report(_first_vulnerability_report())
        )
        positive_a_scan = _process_immutable_run(
            sessions, positive_a, services, monkeypatch
        )
        clean_b_scan = _process_immutable_run(sessions, clean_b, services, monkeypatch)

        positive_b = _issue_immutable_run(
            sessions, scope_b, _first_vulnerability_report()
        )
        clean_b_again = _issue_immutable_run(
            sessions, scope_b, acceptance._clean_report(_first_vulnerability_report())
        )
        positive_b_scan = _process_immutable_run(
            sessions, positive_b, services, monkeypatch
        )
        clean_b_scan_again = _process_immutable_run(
            sessions, clean_b_again, services, monkeypatch
        )
        assert positive_a.assessment_sequence == 1
        assert clean_b.assessment_sequence == 1
        assert positive_b.assessment_sequence == 2
        assert clean_b_again.assessment_sequence == 3

        with sessions() as session:
            assert (
                _stored_coverage(
                    session, scan_id=clean_b_scan, finding_type="vulnerability"
                )
                == "complete_candidate"
            )
            assert (
                _stored_coverage(
                    session, scan_id=clean_b_scan_again, finding_type="vulnerability"
                )
                == "complete_candidate"
            )
            finding_rows = session.execute(
                text(
                    "SELECT id, fingerprint, state FROM findings "
                    "WHERE finding_type = 'vulnerability' ORDER BY fingerprint"
                )
            ).all()
            assert len(finding_rows) == 2
            assert len({row.fingerprint for row in finding_rows}) == 2
            assert {row.state for row in finding_rows} == {"active", "resolved"}

            presence_rows = session.execute(
                text(
                    "SELECT s.subject_identity, p.state FROM finding_presences p "
                    "JOIN finding_scopes s ON s.id = p.scope_id "
                    "ORDER BY s.subject_identity"
                )
            ).all()
            assert [(row.subject_identity, row.state) for row in presence_rows] == [
                (digest_a, "active"),
                (digest_b, "resolved"),
            ]
            scope_rows = session.execute(
                text(
                    "SELECT DISTINCT subject_type, subject_identity, profile_digest "
                    "FROM finding_scopes"
                )
            ).all()
            assert len(scope_rows) == 2
            assert {(row.subject_type, row.subject_identity) for row in scope_rows} == {
                ("image", digest_a),
                ("image", digest_b),
            }
            assert {row.profile_digest for row in scope_rows} == {
                scope_a.profile_digest
            }
            linked_scan_ids = set(
                session.scalars(
                    text(
                        "SELECT scan_id FROM finding_observations "
                        "WHERE scan_id IN (:a, :b, :c, :d)"
                    ),
                    {
                        "a": positive_a_scan,
                        "b": clean_b_scan,
                        "c": positive_b_scan,
                        "d": clean_b_scan_again,
                    },
                ).all()
            )
            assert linked_scan_ids == {positive_a_scan, positive_b_scan}


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_equivalent_profile_rows_share_digest_order_and_late_run_cannot_rewind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        sessions = services.sessions
        base = build_v2_ingest_fixture(sessions)
        digest = "sha256:" + "7" * 64
        analyzers = ("vulnerability_os", "vulnerability_library")
        first_profile = _immutable_profile_scope(
            sessions,
            base,
            target_type="image",
            subject_identity=digest,
            enabled_analyzers=analyzers,
            profile_key="equivalent-image-profile-a",
        )
        second_profile = _immutable_profile_scope(
            sessions,
            base,
            target_type="image",
            subject_identity=digest,
            enabled_analyzers=analyzers,
            profile_key="equivalent-image-profile-b",
        )
        assert first_profile.profile_id != second_profile.profile_id
        assert first_profile.profile_digest == second_profile.profile_digest

        original = _first_vulnerability_report()
        stale_metadata = _vulnerability_metadata_report(
            original, severity="LOW", title="Older delayed image metadata"
        )
        current_metadata = _vulnerability_metadata_report(
            original, severity="CRITICAL", title="Current regressed image metadata"
        )
        positive = _issue_immutable_run(sessions, first_profile, original)
        older_positive = _issue_immutable_run(sessions, first_profile, stale_metadata)
        clean = _issue_immutable_run(
            sessions, second_profile, acceptance._clean_report(original)
        )
        regressed = _issue_immutable_run(sessions, first_profile, current_metadata)
        assert [
            positive.assessment_sequence,
            older_positive.assessment_sequence,
            clean.assessment_sequence,
            regressed.assessment_sequence,
        ] == [1, 2, 3, 4]

        positive_scan = _process_immutable_run(
            sessions, positive, services, monkeypatch
        )
        clean_scan = _process_immutable_run(sessions, clean, services, monkeypatch)
        regressed_scan = _process_immutable_run(
            sessions, regressed, services, monkeypatch
        )
        late_scan = _process_immutable_run(
            sessions, older_positive, services, monkeypatch
        )

        with sessions() as session:
            issued_runs = session.scalars(
                select(IssuedScanRun).where(
                    IssuedScanRun.id.in_(
                        [
                            positive.run_id,
                            older_positive.run_id,
                            clean.run_id,
                            regressed.run_id,
                        ]
                    )
                )
            ).all()
            assert {run.scan_profile_id for run in issued_runs} == {
                first_profile.profile_id,
                second_profile.profile_id,
            }
            assert {run.profile_digest for run in issued_runs} == {
                first_profile.profile_digest
            }
            assert all(
                run.immutable_target_digest_counter_id is not None
                for run in issued_runs
            )

            scope_rows = session.execute(
                text("SELECT id, profile_digest FROM finding_scopes")
            ).all()
            assert len(scope_rows) == 1
            assert scope_rows[0].profile_digest == first_profile.profile_digest

            finding_rows = session.execute(
                text(
                    "SELECT id, state, metadata_snapshot FROM findings "
                    "WHERE finding_type = 'vulnerability'"
                )
            ).all()
            assert finding_rows
            assert all(row.state == "active" for row in finding_rows)
            assert all(
                row.metadata_snapshot["title"] == "Current regressed image metadata"
                for row in finding_rows
            )

            presence_rows = session.execute(
                text(
                    "SELECT p.state, p.metadata_snapshot, p.last_positive_assessment_id, "
                    "p.last_applied_assessment_id FROM finding_presences p"
                )
            ).all()
            assert presence_rows
            assert all(row.state == "active" for row in presence_rows)
            assert all(
                row.metadata_snapshot["title"] == "Current regressed image metadata"
                for row in presence_rows
            )
            assert all(
                row.last_positive_assessment_id == row.last_applied_assessment_id
                for row in presence_rows
            )

            scan_sequences: dict[str, int] = dict(
                session.execute(
                    text(
                        "SELECT scan_id, assessment_sequence "
                        "FROM finding_scan_assessments"
                    )
                ).all()
            )
            assert scan_sequences == {
                positive_scan: 1,
                late_scan: 2,
                clean_scan: 3,
                regressed_scan: 4,
            }

            cursor_scan_ids = set(
                session.scalars(
                    text(
                        "SELECT a.scan_id FROM finding_scope_type_cursors c "
                        "JOIN finding_scan_assessments a ON a.id = c.assessment_id "
                        "WHERE c.finding_type = 'vulnerability'"
                    )
                ).all()
            )
            assert cursor_scan_ids == {regressed_scan}

            event_kinds_by_scan: dict[str, set[str]] = {}
            for row in session.execute(
                text(
                    "SELECT a.scan_id, e.event_kind FROM finding_events e "
                    "JOIN finding_scan_assessments a ON a.id = e.assessment_id"
                )
            ).all():
                event_kinds_by_scan.setdefault(row.scan_id, set()).add(row.event_kind)
            assert event_kinds_by_scan[positive_scan] == {"new"}
            assert event_kinds_by_scan[clean_scan] == {"resolved"}
            assert event_kinds_by_scan[regressed_scan] == {"regressed"}
            assert event_kinds_by_scan[late_scan] == {"historical"}

            linked_late_observations = session.scalar(
                text(
                    "SELECT count(*) FROM finding_observations WHERE scan_id = :scan_id"
                ),
                {"scan_id": late_scan},
            )
            assert linked_late_observations == session.scalar(
                text("SELECT count(*) FROM observations WHERE scan_id = :scan_id"),
                {"scan_id": late_scan},
            )


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_0006_immutable_runs_remain_history_only_on_both_sides_of_cutover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        sessions = services.sessions
        base = build_v2_ingest_fixture(sessions)
        digest = "sha256:" + "8" * 64
        analyzers = ("vulnerability_os", "vulnerability_library")
        first_profile = _immutable_profile_scope(
            sessions,
            base,
            target_type="image",
            subject_identity=digest,
            enabled_analyzers=analyzers,
            profile_key="pre-cutover-image-profile-a",
        )
        second_profile = _immutable_profile_scope(
            sessions,
            base,
            target_type="image",
            subject_identity=digest,
            enabled_analyzers=analyzers,
            profile_key="pre-cutover-image-profile-b",
        )
        assert first_profile.profile_id != second_profile.profile_id
        assert first_profile.profile_digest == second_profile.profile_digest

        original = _first_vulnerability_report()
        before_cutover_report = _vulnerability_metadata_report(
            original, severity="LOW", title="Pre-cutover historical metadata"
        )
        late_pre_cutover_report = _vulnerability_metadata_report(
            original, severity="MEDIUM", title="Late pre-cutover metadata"
        )
        legacy_runs = _issue_pre_cutover_immutable_runs_0006(
            sessions,
            first_profile,
            receipts_by_sequence={
                99: before_cutover_report,
                100: late_pre_cutover_report,
            },
            last_sequence=100,
        )
        before_cutover = legacy_runs[99]
        late_pre_cutover = legacy_runs[100]
        assert before_cutover.assessment_sequence == 99
        assert late_pre_cutover.assessment_sequence == 100

        before_scan = _process_immutable_run(
            sessions, before_cutover, services, monkeypatch
        )
        with sessions() as session:
            assert (
                session.scalar(text("SELECT count(*) FROM finding_scope_type_cursors"))
                == 0
            )
            assert set(
                session.scalars(text("SELECT state FROM finding_presences"))
            ) == {"historical"}
            before_assessment = session.execute(
                text(
                    "SELECT a.assessment_sequence, a.coverage_snapshot "
                    "FROM finding_scan_assessments a WHERE a.scan_id = :scan_id"
                ),
                {"scan_id": before_scan},
            ).one()
            assert before_assessment.assessment_sequence == 99
            assert (
                before_assessment.coverage_snapshot["orderDomain"]
                == "immutable-profile-counter-incomparable-v1"
            )
            old_before_row = session.get(IssuedScanRun, before_cutover.run_id)
            assert old_before_row is not None
            assert old_before_row.immutable_target_counter_id is not None
            assert old_before_row.immutable_target_digest_counter_id is None

        positive = _issue_immutable_run(sessions, first_profile, original)
        clean = _issue_immutable_run(
            sessions, second_profile, acceptance._clean_report(original)
        )
        regressed = _issue_immutable_run(
            sessions,
            first_profile,
            _vulnerability_metadata_report(
                original, severity="CRITICAL", title="Current post-cutover metadata"
            ),
        )
        assert [
            positive.assessment_sequence,
            clean.assessment_sequence,
            regressed.assessment_sequence,
        ] == [101, 102, 103]
        positive_scan = _process_immutable_run(
            sessions, positive, services, monkeypatch
        )
        clean_scan = _process_immutable_run(sessions, clean, services, monkeypatch)
        regressed_scan = _process_immutable_run(
            sessions, regressed, services, monkeypatch
        )

        with sessions() as session:
            assert set(
                session.scalars(text("SELECT state FROM finding_presences"))
            ) == {"active"}
            assert all(
                row.metadata_snapshot["title"] == "Current post-cutover metadata"
                for row in session.execute(
                    text("SELECT metadata_snapshot FROM findings")
                ).all()
            )
            assert set(
                session.scalars(
                    text(
                        "SELECT a.scan_id FROM finding_scope_type_cursors c "
                        "JOIN finding_scan_assessments a ON a.id = c.assessment_id"
                    )
                )
            ) == {regressed_scan}

        late_scan = _process_immutable_run(
            sessions, late_pre_cutover, services, monkeypatch
        )
        with sessions() as session:
            assert set(session.scalars(text("SELECT state FROM findings"))) == {
                "active"
            }
            assert set(
                session.scalars(text("SELECT state FROM finding_presences"))
            ) == {"active"}
            assert all(
                row.metadata_snapshot["title"] == "Current post-cutover metadata"
                for row in session.execute(
                    text("SELECT metadata_snapshot FROM findings")
                ).all()
            )
            assert all(
                row.metadata_snapshot["title"] == "Current post-cutover metadata"
                for row in session.execute(
                    text("SELECT metadata_snapshot FROM finding_presences")
                ).all()
            )
            cursor_scan_ids = set(
                session.scalars(
                    text(
                        "SELECT a.scan_id FROM finding_scope_type_cursors c "
                        "JOIN finding_scan_assessments a ON a.id = c.assessment_id"
                    )
                ).all()
            )
            assert cursor_scan_ids == {regressed_scan}
            events_by_scan: dict[str, set[str]] = {}
            for row in session.execute(
                text(
                    "SELECT a.scan_id, e.event_kind FROM finding_events e "
                    "JOIN finding_scan_assessments a ON a.id = e.assessment_id"
                )
            ).all():
                events_by_scan.setdefault(row.scan_id, set()).add(row.event_kind)
            assert events_by_scan[before_scan] == {"historical"}
            assert events_by_scan[positive_scan] == {"new"}
            assert events_by_scan[clean_scan] == {"resolved"}
            assert events_by_scan[regressed_scan] == {"regressed"}
            assert events_by_scan[late_scan] == {"historical"}
            assert (
                session.scalar(
                    text(
                        "SELECT count(*) FROM finding_observations "
                        "WHERE scan_id = :scan_id"
                    ),
                    {"scan_id": late_scan},
                )
                > 0
            )


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_unsupported_unproven_and_disabled_type_absence_never_resolves_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        sessions = services.sessions
        base = build_v2_ingest_fixture(sessions)
        cases: tuple[
            tuple[
                TargetType,
                tuple[str, ...],
                bytes,
                str,
                str,
                str,
            ],
            ...,
        ] = (
            (
                "image",
                ("vulnerability_os", "vulnerability_library"),
                _single_misconfiguration_report(),
                "misconfiguration",
                "unproven",
                "unsupported_target_type",
            ),
            (
                "sbom",
                ("vulnerability_os", "vulnerability_library"),
                _secret_report(),
                "secret",
                "disabled",
                "target_type_disabled",
            ),
            (
                "artifact",
                ("license_package",),
                _first_vulnerability_report(),
                "vulnerability",
                "disabled",
                "required_analyzer_disabled",
            ),
        )
        scans: list[tuple[str, str, str, str]] = []
        for index, (
            target_type,
            analyzers,
            report,
            finding_type,
            expected_status,
            expected_reason,
        ) in enumerate(cases, start=3):
            digest = "sha256:" + str(index) * 64
            scope = _immutable_profile_scope(
                sessions,
                base,
                target_type=target_type,
                subject_identity=digest,
                enabled_analyzers=analyzers,
                profile_key=f"immutable-incomplete-{target_type}",
            )
            positive = _issue_immutable_run(sessions, scope, report)
            clean = _issue_immutable_run(
                sessions, scope, acceptance._clean_report(report)
            )
            positive_scan = _process_immutable_run(
                sessions, positive, services, monkeypatch
            )
            clean_scan = _process_immutable_run(sessions, clean, services, monkeypatch)
            scans.append((finding_type, positive_scan, clean_scan, expected_status))
            with sessions() as session:
                assert (
                    _stored_coverage(
                        session,
                        scan_id=clean_scan,
                        finding_type=finding_type,
                    )
                    == expected_status
                )
                scan = session.get(Scan, clean_scan)
                assert scan is not None and scan.provenance_snapshot is not None
                proof = CoverageProofV1.model_validate(
                    scan.provenance_snapshot["coverageProof"]
                )
                type_coverage = next(
                    item for item in proof.coverage if item.finding_type == finding_type
                )
                assert expected_reason in type_coverage.reasons
                assert (
                    session.scalar(
                        text(
                            "SELECT count(*) FROM findings "
                            "WHERE finding_type = :finding_type AND state = 'active'"
                        ),
                        {"finding_type": finding_type},
                    )
                    >= 1
                )

        with sessions() as session:
            for finding_type, _positive_scan, clean_scan, _expected_status in scans:
                assert _stored_coverage(
                    session, scan_id=clean_scan, finding_type=finding_type
                ) in {"unproven", "disabled"}
            assert (
                session.scalar(
                    text(
                        "SELECT count(*) FROM finding_events WHERE event_kind = 'resolved'"
                    )
                )
                == 0
            )
            states = session.execute(
                text(
                    "SELECT finding_type, state FROM findings "
                    "ORDER BY finding_type, fingerprint"
                )
            ).all()
            assert len(states) == 3
            assert {row.finding_type for row in states} == {
                "misconfiguration",
                "secret",
                "vulnerability",
            }
            assert all(row.state == "active" for row in states)
