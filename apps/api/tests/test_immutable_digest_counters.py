from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

from repocheck_api import models
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    ImmutableTargetRunCounter,
    Organisation,
    ScanRunReceipt,
    ServiceIdentity,
)
from repocheck_api.scan_provenance.core import ScanProfileV1, TrustedRunReceiptV1
from repocheck_api.scan_provenance.service import (
    accept_scan_run_receipt,
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
)
from sqlalchemy import select


def _profile() -> ScanProfileV1:
    return ScanProfileV1.model_validate(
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


def test_equal_profile_digests_share_one_immutable_assessment_order() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    try:
        with factory() as session:
            organisation = Organisation(
                id=str(uuid4()),
                slug=f"digest-order-{uuid4().hex}",
                name="digest-order",
                mode="real",
            )
            identity = ServiceIdentity(
                id=str(uuid4()),
                organisation_id=organisation.id,
                name="immutable-runner",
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
            profile = _profile()
            profile_a = create_scan_profile(
                session,
                actor,
                profile_key="same-content-a",
                profile_version=1,
                profile=profile,
            )
            profile_b = create_scan_profile(
                session,
                actor,
                profile_key="same-content-b",
                profile_version=1,
                profile=profile,
            )
            assert profile_a.id != profile_b.id
            assert profile_a.profile_digest == profile_b.profile_digest
            target = f"sha256:{'f' * 64}"
            runs = []
            for profile_row in (profile_a, profile_b):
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
                runs.append(
                    issue_scan_run(
                        session,
                        actor,
                        trust_id=trust.id,
                        subject_type="image",
                        subject_identity=target,
                    )
                )

            first, second = runs
            assert first.assessment_sequence == 1
            assert second.assessment_sequence == 2
            assert (
                first.immutable_target_counter_id != second.immutable_target_counter_id
            )
            assert first.immutable_target_digest_counter_id is not None
            assert (
                first.immutable_target_digest_counter_id
                == second.immutable_target_digest_counter_id
            )
            digest_counter = session.get(
                models.ImmutableTargetDigestRunCounter,
                first.immutable_target_digest_counter_id,
            )
            assert digest_counter is not None
            assert digest_counter.profile_digest == profile_a.profile_digest
            assert digest_counter.last_sequence == 2
            local_counters = session.scalars(
                select(ImmutableTargetRunCounter).where(
                    ImmutableTargetRunCounter.organisation_id == organisation.id
                )
            ).all()
            assert len(local_counters) == 2
            assert {row.last_sequence for row in local_counters} == {1}
            session.flush()
            audit_payloads = session.scalars(
                select(models.AuditEvent.payload).where(
                    models.AuditEvent.action == "provenance.scan_run.issued"
                )
            ).all()
            assert [item["assessment_sequence_domain"] for item in audit_payloads] == [
                "immutable-target-profile-digest-v1",
                "immutable-target-profile-digest-v1",
            ]
    finally:
        engine.dispose()


def test_first_digest_counter_seeds_above_preserved_legacy_runs_and_receipts() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    try:
        with factory() as session:
            organisation = Organisation(
                id=str(uuid4()),
                slug=f"legacy-order-{uuid4().hex}",
                name="legacy-order",
                mode="real",
            )
            identity = ServiceIdentity(
                id=str(uuid4()),
                organisation_id=organisation.id,
                name="legacy-runner",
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
            profile_row = create_scan_profile(
                session,
                actor,
                profile_key="pre-counter",
                profile_version=1,
                profile=_profile(),
            )
            target = f"sha256:{'9' * 64}"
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
            historical = issue_scan_run(
                session,
                actor,
                trust_id=trust.id,
                subject_type="image",
                subject_identity=target,
            )
            now = datetime.now(UTC)
            receipt_model = TrustedRunReceiptV1.model_validate(
                {
                    "schemaVersion": "trusted-run-receipt-v1",
                    "receiptId": str(uuid4()),
                    "organizationId": organisation.id,
                    "runId": historical.id,
                    "producerId": identity.id,
                    "profileDigest": historical.profile_digest,
                    "subjectType": historical.subject_type,
                    "subjectIdentity": historical.subject_identity,
                    "reportSha256": "b" * 64,
                    "reportSizeBytes": 1,
                    "startedAt": now,
                    "completedAt": now,
                    "outcome": "succeeded",
                    "analyzerOutcomes": [
                        {"analyzer": "vulnerability_os", "outcome": "complete"}
                    ],
                }
            )
            accepted_receipt = accept_scan_run_receipt(
                session, actor, run_id=historical.id, receipt=receipt_model
            )

            # Model a run and accepted receipt persisted by Slice 5A before the
            # digest-order pointer/counter existed. Preserve the original proof
            # bytes while positioning the historical sequence above 1.
            historical.immutable_target_digest_counter_id = None
            historical.assessment_sequence = 7
            historical.run_snapshot = {
                **historical.run_snapshot,
                "assessmentSequence": 7,
            }
            historical.run_digest = hashlib.sha256(
                json.dumps(
                    historical.run_snapshot,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode()
            ).hexdigest()
            local_counter = session.scalar(
                select(ImmutableTargetRunCounter).where(
                    ImmutableTargetRunCounter.organisation_id == organisation.id
                )
            )
            assert local_counter is not None
            local_counter.last_sequence = 7
            old_digest_counter_id = session.scalar(
                select(models.ImmutableTargetDigestRunCounter.id).where(
                    models.ImmutableTargetDigestRunCounter.organisation_id
                    == organisation.id
                )
            )
            assert old_digest_counter_id is not None
            digest_counter = session.get(
                models.ImmutableTargetDigestRunCounter,
                old_digest_counter_id,
            )
            assert digest_counter is not None
            session.delete(digest_counter)
            session.flush()

            historical_snapshot = dict(historical.run_snapshot)
            historical_run_digest = historical.run_digest
            receipt_snapshot = dict(accepted_receipt.receipt_snapshot)
            receipt_digest = accepted_receipt.receipt_digest
            historical_receipt_id = accepted_receipt.id

            current = issue_scan_run(
                session,
                actor,
                trust_id=trust.id,
                subject_type="image",
                subject_identity=target,
            )

            assert current.assessment_sequence == 8
            assert current.immutable_target_digest_counter_id is not None
            assert historical.assessment_sequence == 7
            assert historical.immutable_target_digest_counter_id is None
            assert historical.run_snapshot == historical_snapshot
            assert historical.run_digest == historical_run_digest
            persisted_receipt = session.get(ScanRunReceipt, historical_receipt_id)
            assert persisted_receipt is not None
            assert persisted_receipt.receipt_snapshot == receipt_snapshot
            assert persisted_receipt.receipt_digest == receipt_digest
            new_counter = session.get(
                models.ImmutableTargetDigestRunCounter,
                current.immutable_target_digest_counter_id,
            )
            assert new_counter is not None
            assert new_counter.last_sequence == 8
    finally:
        engine.dispose()
