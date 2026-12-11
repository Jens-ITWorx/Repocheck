from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import NoReturn, Protocol

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from repocheck_api.adapters.sdk import (
    AdapterContext,
    AdapterResult,
    NormalizedObservation,
)
from repocheck_api.evidence.storage import EvidenceReader, EvidenceStore
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    EvidenceObject,
    IssuedScanRun,
    Observation,
    RepositoryBranch,
    RepositoryRevision,
    Scan,
    ScanProcessingJob,
    ServiceIdentity,
    new_id,
)
from repocheck_api.scan_provenance.core import ScanProfileV1, TrustedRunReceiptV1
from repocheck_api.scan_provenance.service import (
    accept_scan_run_receipt,
    advance_repository_branch_head,
    create_repository_branch,
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
    register_repository_revision,
)
from repocheck_api.scans import jobs, processing
from repocheck_api.scans.jobs import JobLease, claim_job
from repocheck_api.scans.queue import RedisScanQueue
from repocheck_api.scans.schemas_v2 import parse_envelope_v2
from repocheck_api.scans.service import ingest_scan
from repocheck_api.scans.service_v2 import ingest_scan_v2
from scan_test_support import make_envelope
from sqlalchemy import DateTime, bindparam, literal, select, text
from sqlalchemy.orm import Session, sessionmaker
from test_scan_v2_ingest import (
    MemoryEvidenceStore,
    V2IngestFixture,
    build_v2_ingest_fixture,
)

_FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
_CANARY = "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"
_DOMAIN_COUNT_QUERIES = (
    "SELECT count(*) FROM findings",
    "SELECT count(*) FROM finding_scopes",
    "SELECT count(*) FROM finding_scan_assessments",
    "SELECT count(*) FROM finding_scope_type_cursors",
    "SELECT count(*) FROM finding_presences",
    "SELECT count(*) FROM finding_observations",
    "SELECT count(*) FROM finding_events",
)


class _EvidenceBackend(EvidenceStore, EvidenceReader, Protocol):
    pass


def _evidence_store() -> _EvidenceBackend:
    return MemoryEvidenceStore()


def _all_types_report() -> bytes:
    results = []
    for name in (
        "repository-vulnerabilities.json",
        "mixed-findings.json",
        "positive-secret-canary.json",
    ):
        results.extend(json.loads((_FIXTURES / name).read_bytes())["Results"])
    return json.dumps(
        {"SchemaVersion": 2, "Trivy": {"Version": "0.57.1"}, "Results": results}
    ).encode()


def _domain_counts(session: Session) -> tuple[int, ...]:
    # Constant contract queries keep this acceptance check independent of
    # the correlation service's ORM queries and counters.
    return tuple(
        int(session.scalar(text(query)) or 0) for query in _DOMAIN_COUNT_QUERIES
    )


def _repeat_run(
    sessions: sessionmaker[Session],
    original: V2IngestFixture,
    report: bytes,
    *,
    partial_analyzer: str | None = None,
    branch_head_event_id: str | None = None,
    trust_id: str | None = None,
) -> V2IngestFixture:
    """Issue and attest a new scan through the real provisioning service."""
    with sessions() as session:
        prior = session.get(IssuedScanRun, original.run_id)
        assert prior is not None
        issuer = Actor(
            actor_type="service",
            actor_id=original.issuer_id,
            organisation_id=original.organisation_id,
            scopes=("scan-runs:write",),
        )
        run = issue_scan_run(
            session,
            issuer,
            trust_id=trust_id or prior.trust_id,
            branch_head_event_id=branch_head_event_id or prior.branch_head_event_id,
        )
        profile = ScanProfileV1.model_validate(run.profile_snapshot)
        started = run.issued_at.replace(tzinfo=UTC) + timedelta(seconds=1)
        completed = started + timedelta(seconds=2)
        digest = hashlib.sha256(report).hexdigest()
        receipt = TrustedRunReceiptV1.model_validate(
            {
                "schemaVersion": "trusted-run-receipt-v1",
                "receiptId": new_id(),
                "organizationId": original.organisation_id,
                "runId": run.id,
                "producerId": original.producer_id,
                "profileDigest": run.profile_digest,
                "subjectType": run.subject_type,
                "subjectIdentity": run.subject_identity,
                "reportSha256": digest,
                "reportSizeBytes": len(report),
                "startedAt": started,
                "completedAt": completed,
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {
                        "analyzer": analyzer,
                        "outcome": "partial"
                        if analyzer == partial_analyzer
                        else "complete",
                    }
                    for analyzer in profile.enabled_analyzers
                ],
            }
        )
        stored_receipt = accept_scan_run_receipt(
            session, original.producer_actor, run_id=run.id, receipt=receipt
        )
        payload = original.envelope.model_dump(mode="json", by_alias=True)
        payload["scanRunId"] = run.id
        payload["receiptId"] = stored_receipt.id
        assert run.repository_revision_id is not None
        revision = session.get(RepositoryRevision, run.repository_revision_id)
        assert revision is not None
        assert run.branch_id is not None
        payload["subject"]["revision"] = revision.revision
        payload["report"]["sha256"] = digest
        payload["report"]["size"] = len(report)
        payload["execution"]["startedAt"] = started.isoformat().replace("+00:00", "Z")
        payload["execution"]["completedAt"] = completed.isoformat().replace(
            "+00:00", "Z"
        )
        envelope = parse_envelope_v2(json.dumps(payload).encode())
        session.commit()
        return replace(
            original,
            run_id=run.id,
            receipt_id=stored_receipt.id,
            envelope=envelope,
            report=report,
            revision_id=revision.id,
            revision=revision.revision,
            branch_id=run.branch_id,
            profile_id=run.scan_profile_id,
        )


def _filtered_profile_trust(
    sessions: sessionmaker[Session], fixture: V2IngestFixture
) -> str:
    return _additional_profile_trust(sessions, fixture, filtered=True)


def _additional_profile_trust(
    sessions: sessionmaker[Session], fixture: V2IngestFixture, *, filtered: bool
) -> str:
    with sessions() as session:
        provisioner = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == fixture.organisation_id,
                ServiceIdentity.name == "provisioner",
            )
        )
        prior = session.get(IssuedScanRun, fixture.run_id)
        assert provisioner is not None and prior is not None
        actor = Actor(
            actor_type="service",
            actor_id=provisioner.id,
            organisation_id=fixture.organisation_id,
            scopes=("inventory:write", "scan-profiles:write"),
        )
        payload = dict(prior.profile_snapshot)
        if filtered:
            payload["scopeMode"] = "filtered"
            payload["filters"] = {"excludePaths": ["vendor/**"]}
        profile = create_scan_profile(
            session,
            actor,
            profile_key="findings-filtered" if filtered else "findings-equivalent",
            profile_version=1,
            profile=ScanProfileV1.model_validate(payload),
        )
        trust = create_scan_profile_trust(
            session,
            actor,
            scan_profile_id=profile.id,
            repository_id=fixture.repository_id,
            scope_subject_type="repository",
            scope_subject_identity=None,
            issuer_service_identity_id=fixture.issuer_id,
            report_uploader_service_identity_id=fixture.uploader_id,
            receipt_producer_service_identity_id=fixture.producer_id,
        )
        session.commit()
        return trust.id


def _advance_head(sessions: sessionmaker[Session], fixture: V2IngestFixture) -> str:
    with sessions() as session:
        verifier = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == fixture.organisation_id,
                ServiceIdentity.name == "inventory-verifier",
            )
        )
        branch = session.get(RepositoryBranch, fixture.branch_id)
        assert verifier is not None and branch is not None
        actor = Actor(
            actor_type="service",
            actor_id=verifier.id,
            organisation_id=fixture.organisation_id,
            scopes=("inventory:write",),
        )
        revision = register_repository_revision(
            session,
            actor,
            repository_id=fixture.repository_id,
            object_format="sha1",
            revision="f" * 40,
            verification_source="test-verifier",
            verification_ref="findings-new-revision",
            verification_digest="d" * 64,
        )
        head = advance_repository_branch_head(
            session,
            actor,
            repository_id=fixture.repository_id,
            branch_id=branch.id,
            expected_generation=branch.head_generation,
            revision_id=revision.id,
            verification_source="test-verifier",
            source_event_ref="findings-new-head",
            proof_digest="e" * 64,
        )
        session.commit()
        return head.id


def _set_tracking(
    sessions: sessionmaker[Session], fixture: V2IngestFixture, *, tracked: bool
) -> None:
    from repocheck_api.scan_provenance.service import set_repository_branch_tracking

    with sessions() as session, session.begin():
        provisioner = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == fixture.organisation_id,
                ServiceIdentity.name == "provisioner",
            )
        )
        assert provisioner is not None
        actor = Actor(
            actor_type="service",
            actor_id=provisioner.id,
            organisation_id=fixture.organisation_id,
            scopes=("inventory:write",),
        )
        branch = set_repository_branch_tracking(
            session,
            actor,
            repository_id=fixture.repository_id,
            branch_id=fixture.branch_id,
            is_tracked=tracked,
        )
        assert branch.is_tracked is tracked


def _clean_report(report: bytes) -> bytes:
    payload = json.loads(report)
    # Keep recognized class/type shells so a clean report can prove coverage.
    for result in payload["Results"]:
        for key in ("Vulnerabilities", "Misconfigurations", "Secrets", "Licenses"):
            result.pop(key, None)
    return json.dumps(payload).encode()


def _feature_branch_head(
    sessions: sessionmaker[Session], fixture: V2IngestFixture
) -> str:
    with sessions() as session:
        verifier = session.scalar(
            select(ServiceIdentity).where(
                ServiceIdentity.organisation_id == fixture.organisation_id,
                ServiceIdentity.name == "inventory-verifier",
            )
        )
        assert verifier is not None
        actor = Actor(
            actor_type="service",
            actor_id=verifier.id,
            organisation_id=fixture.organisation_id,
            scopes=("inventory:write",),
        )
        branch = create_repository_branch(
            session,
            actor,
            repository_id=fixture.repository_id,
            canonical_ref="refs/heads/feature-findings",
        )
        head = advance_repository_branch_head(
            session,
            actor,
            repository_id=fixture.repository_id,
            branch_id=branch.id,
            expected_generation=0,
            revision_id=fixture.revision_id,
            verification_source="test-verifier",
            source_event_ref="findings-feature-head",
            proof_digest="e" * 64,
        )
        session.commit()
        return head.id


def _process_fixture(
    sessions: sessionmaker[Session],
    fixture: V2IngestFixture,
    store: _EvidenceBackend,
    monkeypatch: pytest.MonkeyPatch,
    *,
    expected_error: str | None = None,
    expected_status: str = "completed",
    queue: RedisScanQueue | None = None,
    hmac_revision: str = "findings-test-key",
) -> str:
    with sessions() as session:
        accepted = ingest_scan_v2(
            session,
            fixture.uploader_actor,
            fixture.envelope,
            BytesIO(fixture.report),
            idempotency_key=f"findings-{fixture.run_id}",
            store_factory=lambda: store,
            secret_hmac_key_hex=SecretStr("ab" * 32),
            secret_hmac_key_id=hmac_revision,
        )
        scan_id = accepted.scan.id

    return _complete_accepted_scan(
        sessions,
        scan_id,
        store,
        monkeypatch,
        expected_error=expected_error,
        expected_status=expected_status,
        queue=queue,
    )


def _process_legacy_fixture(
    sessions: sessionmaker[Session],
    fixture: V2IngestFixture,
    report: bytes,
    store: _EvidenceBackend,
    monkeypatch: pytest.MonkeyPatch,
    *,
    revision: str | None = None,
    queue: RedisScanQueue | None = None,
) -> str:
    run_id = new_id()
    with sessions() as session:
        accepted = ingest_scan(
            session,
            store,
            fixture.uploader_actor,
            make_envelope(report, revision=revision or fixture.revision, run_id=run_id),
            BytesIO(report),
            idempotency_key=f"legacy-findings-{run_id}",
            secret_hmac_key_hex=SecretStr("ab" * 32),
            secret_hmac_key_id="findings-test-key",
        )
        scan_id = accepted.scan.id
    return _complete_accepted_scan(sessions, scan_id, store, monkeypatch, queue=queue)


def _complete_accepted_scan(
    sessions: sessionmaker[Session],
    scan_id: str,
    store: _EvidenceBackend,
    monkeypatch: pytest.MonkeyPatch,
    *,
    expected_error: str | None = None,
    expected_status: str = "completed",
    queue: RedisScanQueue | None = None,
) -> str:

    with sessions() as session, session.begin():
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        if session.get_bind().dialect.name == "sqlite":
            # This fixture processes an accepted job synchronously. PostgreSQL
            # integration tests exercise eligibility and expiry on its real clock.
            due_at = max(datetime.now(UTC).replace(tzinfo=None), job.available_at)

            def database_clock():
                return literal(due_at, type_=DateTime())

            for module in (jobs, processing):
                monkeypatch.setattr(
                    module, "func", SimpleNamespace(clock_timestamp=database_clock)
                )
        if queue is not None:
            queue.publish(job.id)
            assert queue.consume(timeout_seconds=1) == job.id
        lease = claim_job(session, job_id=job.id)
        assert lease is not None
    processing.process_job(sessions, store, lease)
    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        if expected_error is None:
            assert scan.status == expected_status, (
                scan.error_code,
                scan.safe_error_summary,
            )
        else:
            assert scan.status == "failed"
            assert scan.error_code == expected_error
    return scan_id


def test_duplicate_scanner_rows_keep_canonical_metadata_stable_when_reordered(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    payload = json.loads((_FIXTURES / "mixed-findings.json").read_bytes())
    result = next(item for item in payload["Results"] if "Misconfigurations" in item)
    original = result["Misconfigurations"][0]
    entries = []
    for severity, title, line in (
        ("LOW", "Low priority duplicate", 10),
        ("CRITICAL", "Critical duplicate A", 20),
        ("CRITICAL", "Critical duplicate B", 30),
    ):
        entry = json.loads(json.dumps(original))
        entry["Severity"] = severity
        entry["Title"] = title
        entry["CauseMetadata"]["StartLine"] = line
        entry["CauseMetadata"]["EndLine"] = line + 1
        entries.append(entry)
    result["Misconfigurations"] = entries
    payload["Results"] = [result]
    first = build_v2_ingest_fixture(sessions, report=json.dumps(payload).encode())
    store = _evidence_store()
    _process_fixture(sessions, first, store, monkeypatch)
    with sessions() as session:
        finding = session.execute(
            text(
                "SELECT id, fingerprint, metadata_snapshot, metadata_digest FROM findings"
            )
        ).one()
        metadata = finding.metadata_snapshot
        if isinstance(metadata, str):
            metadata = json.loads(metadata)
        assert metadata["scannerSeverity"] == "CRITICAL"
        assert metadata["title"] in {"Critical duplicate A", "Critical duplicate B"}
        retained = session.execute(
            text("SELECT id, normalized_payload FROM observations ORDER BY id")
        ).all()
        assert len(retained) == 1
        assert metadata["location"]["startLine"] == 10
        assert metadata["location"]["endLine"] == 31
        assert session.scalar(text("SELECT count(*) FROM finding_observations")) == 1
        assert list(session.scalars(text("SELECT event_kind FROM finding_events"))) == [
            "new"
        ]
    result["Misconfigurations"] = list(reversed(entries))
    second = _repeat_run(sessions, first, json.dumps(payload).encode())
    _process_fixture(sessions, second, store, monkeypatch)
    with sessions() as session:
        assert (
            session.execute(
                text(
                    "SELECT id, fingerprint, metadata_snapshot, metadata_digest FROM findings"
                )
            ).one()
            == finding
        )
        assert (
            session.execute(
                text(
                    "SELECT id, normalized_payload FROM observations "
                    "WHERE id IN :ids ORDER BY id"
                ).bindparams(bindparam("ids", expanding=True)),
                {"ids": [row.id for row in retained]},
            ).all()
            == retained
        )
        assert session.scalar(text("SELECT count(*) FROM observations")) == 2
        assert session.scalar(text("SELECT count(*) FROM finding_observations")) == 2
        assert list(
            session.scalars(
                text("SELECT event_kind FROM finding_events ORDER BY sequence")
            )
        ) == ["new", "unchanged"]


def test_repeated_run_helper_preserves_scope_and_issues_new_server_order(
    client: TestClient,
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    original = build_v2_ingest_fixture(sessions)
    repeated = _repeat_run(sessions, original, _clean_report(original.report))
    with sessions() as session:
        first = session.get(IssuedScanRun, original.run_id)
        second = session.get(IssuedScanRun, repeated.run_id)
        assert first is not None and second is not None
        assert first.id != second.id
        assert second.assessment_sequence == first.assessment_sequence + 1
        assert (second.branch_id, second.branch_generation, second.profile_digest) == (
            first.branch_id,
            first.branch_generation,
            first.profile_digest,
        )
        assert repeated.receipt_id != original.receipt_id


def test_worker_preserves_identity_through_repeat_change_clean_and_regression(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    first = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    first_scan = _process_fixture(sessions, first, store, monkeypatch)
    with sessions() as session:
        identities = tuple(
            session.execute(text("SELECT id, fingerprint FROM findings ORDER BY id"))
        )
        assert identities
        observation_payloads = tuple(
            session.execute(
                text("SELECT id, normalized_payload FROM observations ORDER BY id")
            )
        )
    repeated = _repeat_run(sessions, first, first.report)
    repeat_scan = _process_fixture(sessions, repeated, store, monkeypatch)
    changed_payload = json.loads(first.report)
    for result in changed_payload["Results"]:
        for vulnerability in result.get("Vulnerabilities", []):
            vulnerability["Severity"] = "CRITICAL"
            vulnerability["Title"] = "Updated safe vulnerability metadata"
    changed_report = json.dumps(changed_payload).encode()
    changed = _repeat_run(sessions, first, changed_report)
    changed_scan = _process_fixture(sessions, changed, store, monkeypatch)
    clean = _repeat_run(sessions, first, _clean_report(first.report))
    clean_scan = _process_fixture(sessions, clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"resolved"}
        assert set(session.scalars(text("SELECT state FROM finding_presences"))) == {
            "resolved"
        }
    regressed = _repeat_run(sessions, first, changed_report)
    regressed_scan = _process_fixture(sessions, regressed, store, monkeypatch)
    with sessions() as session:
        assert (
            tuple(
                session.execute(
                    text("SELECT id, fingerprint FROM findings ORDER BY id")
                )
            )
            == identities
        )
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        for scan_id, expected in (
            (first_scan, "new"),
            (repeat_scan, "unchanged"),
            (changed_scan, "changed"),
            (clean_scan, "resolved"),
            (regressed_scan, "regressed"),
        ):
            events = session.scalars(
                text(
                    "SELECT e.event_kind FROM finding_events e JOIN finding_scan_assessments a "
                    "ON a.id = e.assessment_id WHERE a.scan_id = :scan_id"
                ),
                {"scan_id": scan_id},
            ).all()
            assert len(events) == len(identities)
            assert set(events) == {expected}
        original_rows = tuple(
            session.execute(
                text(
                    "SELECT id, normalized_payload FROM observations WHERE scan_id = :scan_id ORDER BY id"
                ),
                {"scan_id": first_scan},
            )
        )
        assert original_rows == observation_payloads


def test_newer_clean_worker_completion_prevents_late_positive_resurrection(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    positive = build_v2_ingest_fixture(sessions)
    clean = _repeat_run(sessions, positive, _clean_report(positive.report))
    store = _evidence_store()
    clean_scan = _process_fixture(sessions, clean, store, monkeypatch)
    with sessions() as session:
        assert session.scalar(text("SELECT count(*) FROM findings")) == 0
        assert (
            session.scalar(text("SELECT count(*) FROM finding_scope_type_cursors")) == 4
        )
    late_scan = _process_fixture(sessions, positive, store, monkeypatch)
    with sessions() as session:
        assert session.scalar(text("SELECT count(*) FROM findings")) > 0
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"resolved"}
        assert set(session.scalars(text("SELECT state FROM finding_presences"))) == {
            "resolved"
        }
        assert set(session.scalars(text("SELECT event_kind FROM finding_events"))) == {
            "historical"
        }
        assert session.scalar(
            text("SELECT count(*) FROM finding_observations")
        ) == session.scalar(
            text("SELECT count(*) FROM observations WHERE scan_id = :scan_id"),
            {"scan_id": late_scan},
        )
        applied_scans = session.scalars(
            text(
                "SELECT a.scan_id FROM finding_presences p JOIN finding_scan_assessments a "
                "ON a.id = p.last_applied_assessment_id"
            )
        ).all()
        assert set(applied_scans) == {clean_scan}


def test_partial_positive_blocks_older_clean_and_partial_absence_has_no_authority(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    first = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    _process_fixture(sessions, first, store, monkeypatch)
    older_clean = _repeat_run(sessions, first, _clean_report(first.report))
    newer_partial_positive = _repeat_run(
        sessions, first, first.report, partial_analyzer="vulnerability_library"
    )
    _process_fixture(sessions, newer_partial_positive, store, monkeypatch)
    older_clean_scan = _process_fixture(sessions, older_clean, store, monkeypatch)
    partial_clean = _repeat_run(
        sessions,
        first,
        _clean_report(first.report),
        partial_analyzer="vulnerability_library",
    )
    _process_fixture(sessions, partial_clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert set(session.scalars(text("SELECT state FROM finding_presences"))) == {
            "active"
        }
        cursor_scan = session.scalar(
            text(
                "SELECT a.scan_id FROM finding_scope_type_cursors c JOIN finding_scan_assessments a "
                "ON a.id = c.assessment_id WHERE c.finding_type = 'vulnerability'"
            )
        )
        assert cursor_scan == older_clean_scan
    later_full_clean = _repeat_run(sessions, first, _clean_report(first.report))
    _process_fixture(sessions, later_full_clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"resolved"}


def test_partial_clean_before_old_positive_does_not_create_a_false_clean_watermark(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    positive = build_v2_ingest_fixture(sessions)
    partial_clean = _repeat_run(
        sessions,
        positive,
        _clean_report(positive.report),
        partial_analyzer="vulnerability_library",
    )
    store = _evidence_store()
    _process_fixture(sessions, partial_clean, store, monkeypatch)
    with sessions() as session:
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM finding_scope_type_cursors WHERE finding_type = 'vulnerability'"
                )
            )
            == 0
        )
    _process_fixture(sessions, positive, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert set(session.scalars(text("SELECT event_kind FROM finding_events"))) == {
            "new"
        }


def test_historical_head_worker_links_evidence_without_rewinding_current_metadata(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    historical = build_v2_ingest_fixture(sessions)
    head_id = _advance_head(sessions, historical)
    payload = json.loads(historical.report)
    for result in payload["Results"]:
        for vulnerability in result.get("Vulnerabilities", []):
            vulnerability["Title"] = "Current verified revision metadata"
    current = _repeat_run(
        sessions, historical, json.dumps(payload).encode(), branch_head_event_id=head_id
    )
    assert current.revision != historical.revision
    store = _evidence_store()
    _process_fixture(sessions, current, store, monkeypatch)
    with sessions() as session:
        current_rows = tuple(
            session.execute(
                text(
                    "SELECT id, fingerprint, metadata_digest, metadata_snapshot FROM findings ORDER BY id"
                )
            )
        )
        assert current_rows
    historical_scan = _process_fixture(sessions, historical, store, monkeypatch)
    with sessions() as session:
        assert (
            tuple(
                session.execute(
                    text(
                        "SELECT id, fingerprint, metadata_digest, metadata_snapshot FROM findings ORDER BY id"
                    )
                )
            )
            == current_rows
        )
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert set(
            session.scalars(
                text(
                    "SELECT e.event_kind FROM finding_events e JOIN finding_scan_assessments a "
                    "ON a.id = e.assessment_id WHERE a.scan_id = :scan_id"
                ),
                {"scan_id": historical_scan},
            )
        ) == {"historical"}
        assert session.scalar(
            text("SELECT count(*) FROM finding_observations WHERE scan_id = :scan_id"),
            {"scan_id": historical_scan},
        ) == session.scalar(
            text("SELECT count(*) FROM observations WHERE scan_id = :scan_id"),
            {"scan_id": historical_scan},
        )


def test_first_historical_head_positive_is_history_without_current_presence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    historical = build_v2_ingest_fixture(sessions)
    _advance_head(sessions, historical)
    scan_id = _process_fixture(sessions, historical, _evidence_store(), monkeypatch)
    with sessions() as session:
        assert session.scalar(text("SELECT count(*) FROM findings")) > 0
        assert set(session.scalars(text("SELECT state FROM findings"))) == {
            "historical"
        }
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "untracked"
        }
        assert set(session.scalars(text("SELECT state FROM finding_presences"))) == {
            "historical"
        }
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM finding_presences WHERE last_applied_assessment_id IS NOT NULL"
                )
            )
            == 0
        )
        assert (
            session.scalar(text("SELECT count(*) FROM finding_scope_type_cursors")) == 0
        )
        assert set(session.scalars(text("SELECT event_kind FROM finding_events"))) == {
            "historical"
        }
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM finding_scan_assessments WHERE current_head_matched = true"
                )
            )
            == 0
        )
        assert session.scalar(
            text("SELECT count(*) FROM finding_observations")
        ) == session.scalar(
            text("SELECT count(*) FROM observations WHERE scan_id = :scan_id"),
            {"scan_id": scan_id},
        )


def test_branch_scopes_share_identity_and_keep_independent_presence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    main = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    _process_fixture(sessions, main, store, monkeypatch)
    with sessions() as session:
        identities = tuple(
            session.execute(text("SELECT id, fingerprint FROM findings ORDER BY id"))
        )
        assert identities
    feature_head = _feature_branch_head(sessions, main)
    feature_clean = _repeat_run(
        sessions, main, _clean_report(main.report), branch_head_event_id=feature_head
    )
    assert feature_clean.branch_id != main.branch_id
    _process_fixture(sessions, feature_clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert session.scalar(text("SELECT count(*) FROM finding_scopes")) == 2
    feature_positive = _repeat_run(
        sessions, feature_clean, main.report, branch_head_event_id=feature_head
    )
    feature_scan = _process_fixture(sessions, feature_positive, store, monkeypatch)
    with sessions() as session:
        assert (
            tuple(
                session.execute(
                    text("SELECT id, fingerprint FROM findings ORDER BY id")
                )
            )
            == identities
        )
        assert session.scalar(
            text("SELECT count(*) FROM finding_presences")
        ) == 2 * len(identities)
        assert set(
            session.scalars(
                text(
                    "SELECT e.event_kind FROM finding_events e JOIN finding_scan_assessments a "
                    "ON a.id = e.assessment_id WHERE a.scan_id = :scan_id"
                ),
                {"scan_id": feature_scan},
            )
        ) == {"unchanged"}
    main_clean = _repeat_run(sessions, main, _clean_report(main.report))
    _process_fixture(sessions, main_clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        feature_states = session.scalars(
            text(
                "SELECT p.state FROM finding_presences p JOIN finding_scopes s ON s.id = p.scope_id "
                "WHERE s.branch_id = :branch_id"
            ),
            {"branch_id": feature_clean.branch_id},
        ).all()
        assert set(feature_states) == {"active"}
    feature_clean_again = _repeat_run(
        sessions, feature_clean, _clean_report(main.report)
    )
    _process_fixture(sessions, feature_clean_again, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"resolved"}
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "untracked"
        }


def test_tracking_uses_only_explicit_branches_and_preserves_scan_history(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    main = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    _process_fixture(sessions, main, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "untracked"
        }
        original_events = tuple(
            session.execute(text("SELECT * FROM finding_events ORDER BY id"))
        )
        original_observations = tuple(
            session.execute(text("SELECT * FROM observations ORDER BY id"))
        )
    _set_tracking(sessions, main, tracked=True)
    with sessions() as session:
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "active"
        }
        assert (
            tuple(session.execute(text("SELECT * FROM finding_events ORDER BY id")))
            == original_events
        )
        assert (
            tuple(session.execute(text("SELECT * FROM observations ORDER BY id")))
            == original_observations
        )
        audit_count = session.scalar(text("SELECT count(*) FROM audit_events"))
    _set_tracking(sessions, main, tracked=True)
    with sessions() as session:
        assert session.scalar(text("SELECT count(*) FROM audit_events")) == audit_count
    feature_head = _feature_branch_head(sessions, main)
    feature = _repeat_run(
        sessions, main, main.report, branch_head_event_id=feature_head
    )
    _set_tracking(sessions, feature, tracked=True)
    _process_fixture(sessions, feature, store, monkeypatch)
    main_clean = _repeat_run(sessions, main, _clean_report(main.report))
    _process_fixture(sessions, main_clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "active"
        }
        scan_events = tuple(
            session.execute(text("SELECT * FROM finding_events ORDER BY id"))
        )
        presences = tuple(
            session.execute(text("SELECT * FROM finding_presences ORDER BY id"))
        )
        fingerprints = tuple(
            session.execute(
                text(
                    "SELECT id, fingerprint, metadata_digest FROM findings ORDER BY id"
                )
            )
        )
    _set_tracking(sessions, feature, tracked=False)
    with sessions() as session:
        # The active feature evidence remains real, while the explicitly
        # tracked main scope has resolved. Configuration cannot invent scans.
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "resolved"
        }
        assert (
            tuple(session.execute(text("SELECT * FROM finding_events ORDER BY id")))
            == scan_events
        )
        assert (
            tuple(session.execute(text("SELECT * FROM finding_presences ORDER BY id")))
            == presences
        )
        assert (
            tuple(
                session.execute(
                    text(
                        "SELECT id, fingerprint, metadata_digest FROM findings ORDER BY id"
                    )
                )
            )
            == fingerprints
        )
    _set_tracking(sessions, feature, tracked=True)
    with sessions() as session:
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "active"
        }
        assert (
            tuple(session.execute(text("SELECT * FROM finding_events ORDER BY id")))
            == scan_events
        )
    feature_clean = _repeat_run(sessions, feature, _clean_report(main.report))
    _process_fixture(sessions, feature_clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"resolved"}
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "resolved"
        }


def test_equal_profile_snapshots_under_different_keys_share_authoritative_scope(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    original = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    _process_fixture(sessions, original, store, monkeypatch)
    with sessions() as session:
        identities = tuple(
            session.execute(text("SELECT id, fingerprint FROM findings ORDER BY id"))
        )
        scope_id = session.scalar(text("SELECT id FROM finding_scopes"))
        assert identities and scope_id
    trust = _additional_profile_trust(sessions, original, filtered=False)
    equivalent_clean = _repeat_run(
        sessions, original, _clean_report(original.report), trust_id=trust
    )
    assert equivalent_clean.profile_id != original.profile_id
    with sessions() as session:
        first = session.get(IssuedScanRun, original.run_id)
        second = session.get(IssuedScanRun, equivalent_clean.run_id)
        assert first is not None and second is not None
        assert first.profile_digest == second.profile_digest
    _process_fixture(sessions, equivalent_clean, store, monkeypatch)
    with sessions() as session:
        assert (
            tuple(
                session.execute(
                    text("SELECT id, fingerprint FROM findings ORDER BY id")
                )
            )
            == identities
        )
        assert session.scalar(text("SELECT count(*) FROM finding_scopes")) == 1
        assert session.scalar(text("SELECT id FROM finding_scopes")) == scope_id
        assert (
            session.scalar(text("SELECT scan_profile_id FROM finding_scopes"))
            == original.profile_id
        )
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"resolved"}
        assert set(
            session.scalars(
                text(
                    "SELECT a.issued_run_id FROM finding_scope_type_cursors c JOIN finding_scan_assessments a "
                    "ON a.id = c.assessment_id"
                )
            )
        ) == {equivalent_clean.run_id}


def test_profile_scopes_cannot_resolve_each_others_presence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    full = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    _process_fixture(sessions, full, store, monkeypatch)
    with sessions() as session:
        identities = tuple(
            session.execute(text("SELECT id, fingerprint FROM findings ORDER BY id"))
        )
        assert identities
    trust_id = _filtered_profile_trust(sessions, full)
    filtered_clean = _repeat_run(
        sessions, full, _clean_report(full.report), trust_id=trust_id
    )
    assert filtered_clean.profile_id != full.profile_id
    _process_fixture(sessions, filtered_clean, store, monkeypatch)
    with sessions() as session:
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert session.scalar(text("SELECT count(*) FROM finding_scopes")) == 2
        assert (
            session.scalar(text("SELECT count(*) FROM finding_scope_type_cursors")) == 4
        )
    filtered_positive = _repeat_run(sessions, filtered_clean, full.report)
    _process_fixture(sessions, filtered_positive, store, monkeypatch)
    full_clean = _repeat_run(sessions, full, _clean_report(full.report))
    _process_fixture(sessions, full_clean, store, monkeypatch)
    with sessions() as session:
        assert (
            tuple(
                session.execute(
                    text("SELECT id, fingerprint FROM findings ORDER BY id")
                )
            )
            == identities
        )
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert session.scalar(
            text("SELECT count(*) FROM finding_presences WHERE state = 'active'")
        ) == len(identities)
        assert session.scalar(
            text("SELECT count(*) FROM finding_presences WHERE state = 'resolved'")
        ) == len(identities)
        assert (
            session.scalar(text("SELECT count(*) FROM finding_scope_type_cursors")) == 4
        )


def test_legacy_worker_remains_observational_and_never_guesses_repository_lineage(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    _process_legacy_fixture(sessions, fixture, fixture.report, store, monkeypatch)
    with sessions() as session:
        identities = tuple(
            session.execute(text("SELECT id, fingerprint FROM findings ORDER BY id"))
        )
        assert identities
        assert set(session.scalars(text("SELECT lineage_kind FROM findings"))) == {
            "immutable"
        }
        assert (
            session.scalar(
                text("SELECT count(*) FROM findings WHERE repository_id IS NOT NULL")
            )
            == 0
        )
    _process_legacy_fixture(sessions, fixture, fixture.report, store, monkeypatch)
    _process_legacy_fixture(
        sessions, fixture, _clean_report(fixture.report), store, monkeypatch
    )
    with sessions() as session:
        assert (
            tuple(
                session.execute(
                    text("SELECT id, fingerprint FROM findings ORDER BY id")
                )
            )
            == identities
        )
        assert set(session.scalars(text("SELECT state FROM findings"))) == {"active"}
        assert set(session.scalars(text("SELECT operational_state FROM findings"))) == {
            "active"
        }
        assert (
            session.scalar(text("SELECT count(*) FROM finding_scope_type_cursors")) == 0
        )
        assert set(session.scalars(text("SELECT event_kind FROM finding_events"))) == {
            "new",
            "unchanged",
        }
    _process_legacy_fixture(
        sessions, fixture, fixture.report, store, monkeypatch, revision="f" * 40
    )
    with sessions() as session:
        assert session.scalar(text("SELECT count(*) FROM findings")) == 2 * len(
            identities
        )
        assert session.scalar(text("SELECT count(*) FROM finding_scopes")) == 2
        assert set(
            session.scalars(text("SELECT provenance_kind FROM finding_scopes"))
        ) == {"v1"}
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM finding_scan_assessments WHERE issued_run_id IS NOT NULL "
                    "OR assessment_sequence IS NOT NULL OR proof_digest IS NOT NULL OR current_head_matched = true"
                )
            )
            == 0
        )


def test_missing_empty_or_unrecognized_report_results_never_resolve_existing_presence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    first = build_v2_ingest_fixture(sessions)
    store = _evidence_store()
    _process_fixture(sessions, first, store, monkeypatch)
    reports = (
        {"SchemaVersion": 2, "Trivy": {"Version": "0.57.1"}},
        {"SchemaVersion": 2, "Trivy": {"Version": "0.57.1"}, "Results": []},
        {
            "SchemaVersion": 2,
            "Trivy": {"Version": "0.57.1"},
            "Results": [
                {"Target": "unrecognized", "Class": "unknown", "Type": "unknown"}
            ],
        },
    )
    for payload in reports:
        fixture = _repeat_run(sessions, first, json.dumps(payload).encode())
        unsupported = payload.get("Results") == [
            {"Target": "unrecognized", "Class": "unknown", "Type": "unknown"}
        ]
        scan_id = _process_fixture(
            sessions,
            fixture,
            store,
            monkeypatch,
            expected_error="SCAN_ADAPTER_UNSUPPORTED_FORMAT" if unsupported else None,
        )
        with sessions() as session:
            assert set(session.scalars(text("SELECT state FROM findings"))) == {
                "active"
            }
            assert set(
                session.scalars(text("SELECT state FROM finding_presences"))
            ) == {"active"}
            assert set(
                session.scalars(
                    text(
                        "SELECT a.issued_run_id FROM finding_scope_type_cursors c "
                        "JOIN finding_scan_assessments a ON a.id = c.assessment_id"
                    )
                )
            ) == {first.run_id}
            assert (
                session.scalar(
                    text("SELECT count(*) FROM observations WHERE scan_id = :scan_id"),
                    {"scan_id": scan_id},
                )
                == 0
            )
            assert (
                session.scalar(
                    text(
                        "SELECT count(*) FROM finding_events WHERE event_kind = 'resolved'"
                    )
                )
                == 0
            )
    with sessions() as session:
        assert (
            session.scalar(text("SELECT count(*) FROM finding_scan_assessments")) == 3
        )


def test_secret_key_revision_keeps_distinct_identity_and_retains_only_safe_history(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    report = (_FIXTURES / "positive-secret-canary.json").read_bytes()
    first = build_v2_ingest_fixture(sessions, report=report)
    second = _repeat_run(sessions, first, report)
    store = _evidence_store()
    _process_fixture(
        sessions, first, store, monkeypatch, hmac_revision="findings-key-v1"
    )
    _process_fixture(
        sessions, second, store, monkeypatch, hmac_revision="findings-key-v2"
    )
    with sessions() as session:
        observations = session.scalars(select(Observation)).all()
        assert len(observations) == 2
        assert {row.secret_key_id for row in observations} == {
            "findings-key-v1",
            "findings-key-v2",
        }
        rows = session.execute(
            text("SELECT id, fingerprint, identity_snapshot FROM findings")
        ).all()
        assert len(rows) == 2
        assert len({row.fingerprint for row in rows}) == 2
        assert session.scalar(text("SELECT count(*) FROM finding_observations")) == 2
        for query in (
            "SELECT * FROM findings",
            "SELECT * FROM finding_presences",
            "SELECT * FROM finding_events",
            "SELECT * FROM observations",
            "SELECT * FROM audit_events",
            "SELECT * FROM scans",
        ):
            assert _CANARY not in repr(session.execute(text(query)).all())
        for evidence in session.scalars(select(EvidenceObject)):
            with store.get_verified(
                evidence.object_key,
                sha256=evidence.sha256,
                size_bytes=evidence.size_bytes,
            ) as retained:
                assert _CANARY.encode() not in retained.read()


def test_expired_worker_lease_cannot_persist_canonical_or_observation_effects(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions, report=_all_types_report())
    store = _evidence_store()
    complete = processing.complete_scan_result
    attempted = False

    def expire_before_completion(
        session_factory: sessionmaker[Session],
        lease: JobLease,
        context: AdapterContext,
        result: AdapterResult,
        *,
        expected_provenance_digest: str | None = None,
    ) -> bool:
        nonlocal attempted
        with sessions() as session, session.begin():
            job = session.get(ScanProcessingJob, lease.job_id)
            assert job is not None
            job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        attempted = True
        committed = complete(
            session_factory,
            lease,
            context,
            result,
            expected_provenance_digest=expected_provenance_digest,
        )
        assert committed is False
        return committed

    monkeypatch.setattr(processing, "complete_scan_result", expire_before_completion)
    scan_id = _process_fixture(
        sessions, fixture, store, monkeypatch, expected_status="processing"
    )
    assert attempted
    with sessions() as session:
        assert _domain_counts(session) == (0,) * 7
        assert session.scalar(text("SELECT count(*) FROM observations")) == 0
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM audit_events WHERE action = 'scan.completed'"
                )
            )
            == 0
        )
        scan = session.get(Scan, scan_id)
        assert scan is not None and scan.adapter_id is None
        assert scan.normalization_metadata is None
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None and job.status == "processing"


def test_correlation_failure_rolls_back_worker_observations_findings_and_completion_audit(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repocheck_api.scans import observations as completion

    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions, report=_all_types_report())
    store = _evidence_store()
    correlate = completion.correlate_scan_result
    correlated = False

    def fail_after_correlation(
        session: Session,
        scan: Scan,
        pairs: Sequence[tuple[Observation, NormalizedObservation]],
    ) -> NoReturn:
        nonlocal correlated
        correlate(session, scan, pairs)
        session.flush()
        assert session.scalar(text("SELECT count(*) FROM findings")) > 0
        correlated = True
        raise completion.ObservationCompletionError("SCAN_EVIDENCE_INTEGRITY")

    monkeypatch.setattr(completion, "correlate_scan_result", fail_after_correlation)
    scan_id = _process_fixture(
        sessions, fixture, store, monkeypatch, expected_error="SCAN_EVIDENCE_INTEGRITY"
    )
    assert correlated
    with sessions() as session:
        assert _domain_counts(session) == (0,) * 7
        assert session.scalar(text("SELECT count(*) FROM observations")) == 0
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM audit_events WHERE action = 'scan.completed'"
                )
            )
            == 0
        )
        scan = session.get(Scan, scan_id)
        assert scan is not None
        assert scan.adapter_id is None
        assert scan.normalization_metadata is None
        assert session.scalar(text("SELECT count(*) FROM evidence_objects")) == 1


def test_verified_worker_creates_all_types_and_replay_keeps_canonical_history(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = build_v2_ingest_fixture(sessions, report=_all_types_report())
    store = _evidence_store()
    scan_id = _process_fixture(sessions, fixture, store, monkeypatch)

    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == "completed", (scan.error_code, scan.safe_error_summary)
        observations = session.scalars(
            select(Observation).where(Observation.scan_id == scan_id)
        ).all()
        assert {row.finding_type for row in observations} == {
            "vulnerability",
            "misconfiguration",
            "secret",
            "license",
        }
        finding_rows = session.execute(
            text("SELECT finding_type, state, operational_state FROM findings")
        ).all()
        assert {row.finding_type for row in finding_rows} == {
            "vulnerability",
            "misconfiguration",
            "secret",
            "license",
        }
        assert all(row.state == "active" for row in finding_rows)
        assert all(row.operational_state == "untracked" for row in finding_rows)
        counts = _domain_counts(session)
        assert counts[1:4] == (1, 1, 4)
        assert counts[5] == len(observations)
        assert counts[6] == counts[0]
        assert set(session.scalars(text("SELECT event_kind FROM finding_events"))) == {
            "new"
        }
        for query in (
            "SELECT * FROM findings",
            "SELECT * FROM finding_presences",
            "SELECT * FROM finding_events",
        ):
            rows = session.execute(text(query)).all()
            assert _CANARY not in repr(rows)

    with sessions() as session:
        replay = ingest_scan_v2(
            session,
            fixture.uploader_actor,
            fixture.envelope,
            BytesIO(fixture.report),
            idempotency_key="findings-replay-alias",
            store_factory=lambda: store,
        )
        assert replay.deduplicated is True
        assert replay.scan.id == scan_id
    with sessions() as session, session.begin():
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        assert job is not None
        assert claim_job(session, job_id=job.id) is None
        assert _domain_counts(session) == counts
        assert session.scalars(
            select(Observation).where(Observation.scan_id == scan_id)
        ).all()
