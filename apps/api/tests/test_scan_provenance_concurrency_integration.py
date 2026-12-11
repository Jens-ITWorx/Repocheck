from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, timedelta
from threading import Barrier, Event, get_ident
from typing import TYPE_CHECKING
from uuid import uuid4

import pytest
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    IssuedScanRun,
    Organisation,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    ScanProfile,
    ScanProfileTrust,
    ScanRunReceipt,
    ServiceIdentity,
)
from repocheck_api.scan_provenance.core import ScanProfileV1, TrustedRunReceiptV1
from repocheck_api.scan_provenance.service import (
    ProvenanceError,
    accept_scan_run_receipt,
    add_inventory_verifier,
    advance_repository_branch_head,
    create_project,
    create_repository,
    create_repository_branch,
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
    register_repository_revision,
    retire_scan_profile,
    revoke_scan_profile_trust,
)
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

if TYPE_CHECKING:
    from scan_test_support import ScanServiceContext

pytest_plugins = ["scan_test_support"]

pytestmark = pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable isolated PostgreSQL/MinIO/Redis tests",
)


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
            "subjectType": "repository",
            "scopeMode": "whole_subject",
            "enabledAnalyzers": ["vulnerability_os", "vulnerability_library"],
            "filters": {},
            "externalConfigDigest": None,
            "externalConfigMode": "default_full",
        }
    )


def _actor(identity_id: str, organisation_id: str, *scopes: str) -> Actor:
    return Actor(
        actor_type="service",
        actor_id=identity_id,
        organisation_id=organisation_id,
        scopes=tuple(scopes),
    )


@dataclass(frozen=True, slots=True)
class _Lineage:
    organisation_id: str
    provisioner: Actor
    verifier: Actor
    issuer: Actor
    producer: Actor
    repository_id: str
    branch_id: str
    initial_head_id: str
    profile_id: str
    trust_id: str
    revision_ids: tuple[str, ...]


def _create_lineage(context: ScanServiceContext) -> _Lineage:
    organisation_id = str(uuid4())
    identities = {
        name: ServiceIdentity(
            id=str(uuid4()),
            organisation_id=organisation_id,
            name=f"{name}-{uuid4().hex[:10]}",
            kind="scanner-integration",
        )
        for name in ("provisioner", "verifier", "issuer", "producer", "uploader")
    }
    provisioner = _actor(
        identities["provisioner"].id,
        organisation_id,
        "inventory:write",
        "scan-profiles:write",
    )
    verifier = _actor(identities["verifier"].id, organisation_id, "inventory:write")
    issuer = _actor(identities["issuer"].id, organisation_id, "scan-runs:write")
    producer = _actor(identities["producer"].id, organisation_id, "scan-receipts:write")

    with context.sessions() as session:
        session.add(
            Organisation(
                id=organisation_id,
                slug=f"provenance-race-{uuid4().hex}",
                name="Provenance concurrency integration",
                mode="real",
            )
        )
        session.add_all(identities.values())
        session.flush()
        project = create_project(
            session,
            provisioner,
            slug=f"project-{uuid4().hex[:12]}",
            name="Concurrency fixture",
        )
        repository = create_repository(
            session,
            provisioner,
            project_id=project.id,
            canonical_key=f"integration/{uuid4().hex}",
        )
        add_inventory_verifier(
            session,
            provisioner,
            repository_id=repository.id,
            service_identity_id=verifier.actor_id,
        )
        revisions = tuple(
            register_repository_revision(
                session,
                verifier,
                repository_id=repository.id,
                object_format="sha1",
                revision=marker * 40,
                verification_source="integration-git-provider",
                verification_ref=f"push-{index}",
                verification_digest=str(index) * 64,
            )
            for index, marker in enumerate(("1", "2", "3", "4"), start=1)
        )
        branch = create_repository_branch(
            session,
            verifier,
            repository_id=repository.id,
            canonical_ref="refs/heads/main",
        )
        initial_head = advance_repository_branch_head(
            session,
            verifier,
            repository_id=repository.id,
            branch_id=branch.id,
            expected_generation=0,
            revision_id=revisions[0].id,
            verification_source="integration-git-provider",
            source_event_ref="initial-head",
            proof_digest="5" * 64,
        )
        profile = create_scan_profile(
            session,
            provisioner,
            profile_key=f"trivy-{uuid4().hex[:12]}",
            profile_version=1,
            profile=_profile(),
        )
        trust = create_scan_profile_trust(
            session,
            provisioner,
            scan_profile_id=profile.id,
            repository_id=repository.id,
            scope_subject_type="repository",
            scope_subject_identity=None,
            issuer_service_identity_id=issuer.actor_id,
            report_uploader_service_identity_id=identities["uploader"].id,
            receipt_producer_service_identity_id=producer.actor_id,
        )
        session.commit()

    return _Lineage(
        organisation_id=organisation_id,
        provisioner=provisioner,
        verifier=verifier,
        issuer=issuer,
        producer=producer,
        repository_id=repository.id,
        branch_id=branch.id,
        initial_head_id=initial_head.id,
        profile_id=profile.id,
        trust_id=trust.id,
        revision_ids=tuple(item.id for item in revisions),
    )


def _audit_count(
    session: Session,
    *,
    organisation_id: str,
    action: str,
    target_ids: tuple[str, ...] | None = None,
) -> int:
    query = (
        select(func.count())
        .select_from(AuditEvent)
        .where(
            AuditEvent.organisation_id == organisation_id,
            AuditEvent.action == action,
        )
    )
    if target_ids is not None:
        query = query.where(AuditEvent.target_id.in_(target_ids))
    return int(session.scalar(query) or 0)


def _count_action(
    context: ScanServiceContext,
    organisation_id: str,
    action: str,
    target_ids: tuple[str, ...] | None = None,
) -> int:
    with context.sessions() as session:
        return _audit_count(
            session,
            organisation_id=organisation_id,
            action=action,
            target_ids=target_ids,
        )


def test_concurrent_branch_head_cas_has_one_winner_and_one_audit(
    scan_services: ScanServiceContext,
) -> None:
    lineage = _create_lineage(scan_services)
    barrier = Barrier(2)

    def advance(revision_id: str) -> tuple[str, str]:
        with scan_services.sessions() as session:
            barrier.wait(timeout=10)
            try:
                event = advance_repository_branch_head(
                    session,
                    lineage.verifier,
                    repository_id=lineage.repository_id,
                    branch_id=lineage.branch_id,
                    expected_generation=1,
                    revision_id=revision_id,
                    verification_source="integration-git-provider",
                    source_event_ref=f"concurrent-{revision_id[:8]}",
                    proof_digest=(
                        "6" if revision_id == lineage.revision_ids[1] else "7"
                    )
                    * 64,
                )
                session.commit()
                return "advanced", event.id
            except ProvenanceError as exc:
                session.rollback()
                return "rejected", exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = tuple(
            future.result(timeout=30)
            for future in (
                pool.submit(advance, lineage.revision_ids[1]),
                pool.submit(advance, lineage.revision_ids[2]),
            )
        )

    advanced = [value for status, value in results if status == "advanced"]
    rejected = [value for status, value in results if status == "rejected"]
    assert len(advanced) == 1
    assert rejected == ["PROVENANCE_STALE_GENERATION"]
    with scan_services.sessions() as session:
        branch = session.get(RepositoryBranch, lineage.branch_id)
        assert branch is not None
        assert branch.head_generation == 2
        events = session.scalars(
            select(RepositoryBranchHeadEvent)
            .where(RepositoryBranchHeadEvent.branch_id == lineage.branch_id)
            .order_by(RepositoryBranchHeadEvent.generation)
        ).all()
        assert [event.generation for event in events] == [1, 2]
        assert events[1].id == advanced[0]
        assert branch.head_revision_id == events[1].revision_id
    assert (
        _count_action(
            scan_services,
            lineage.organisation_id,
            "provenance.repository_branch.head_advanced",
            (lineage.initial_head_id, advanced[0]),
        )
        == 2
    )


def test_concurrent_run_issue_allocates_distinct_ordered_sequences(
    scan_services: ScanServiceContext,
) -> None:
    lineage = _create_lineage(scan_services)
    barrier = Barrier(2)

    def issue() -> tuple[str, int]:
        with scan_services.sessions() as session:
            barrier.wait(timeout=10)
            run = issue_scan_run(
                session,
                lineage.issuer,
                trust_id=lineage.trust_id,
                branch_head_event_id=lineage.initial_head_id,
            )
            session.commit()
            return run.id, run.assessment_sequence

    with ThreadPoolExecutor(max_workers=2) as pool:
        issued = tuple(
            future.result(timeout=30)
            for future in (pool.submit(issue), pool.submit(issue))
        )
    assert {sequence for _, sequence in issued} == {1, 2}
    with scan_services.sessions() as session:
        runs = session.scalars(
            select(IssuedScanRun)
            .where(IssuedScanRun.branch_id == lineage.branch_id)
            .order_by(IssuedScanRun.assessment_sequence)
        ).all()
        assert [run.assessment_sequence for run in runs] == [1, 2]
        assert {run.id for run in runs} == {run_id for run_id, _ in issued}
        assert {run.branch_generation for run in runs} == {1}
    assert (
        _count_action(
            scan_services, lineage.organisation_id, "provenance.scan_run.issued"
        )
        == 2
    )


@pytest.mark.parametrize("retire_target", ["profile", "trust"])
def test_run_issuance_serializes_with_profile_retirement_or_trust_revocation(
    scan_services: ScanServiceContext, retire_target: str
) -> None:
    lineage = _create_lineage(scan_services)
    barrier = Barrier(2)

    def issue() -> tuple[str, str]:
        with scan_services.sessions() as session:
            barrier.wait(timeout=10)
            try:
                run = issue_scan_run(
                    session,
                    lineage.issuer,
                    trust_id=lineage.trust_id,
                    branch_head_event_id=lineage.initial_head_id,
                )
                session.commit()
                return "issued", run.id
            except ProvenanceError as exc:
                session.rollback()
                return "rejected", exc.code

    def retire_or_revoke() -> tuple[str, str]:
        with scan_services.sessions() as session:
            barrier.wait(timeout=10)
            if retire_target == "profile":
                target_id = retire_scan_profile(
                    session, lineage.provisioner, profile_id=lineage.profile_id
                ).id
            else:
                target_id = revoke_scan_profile_trust(
                    session, lineage.provisioner, trust_id=lineage.trust_id
                ).id
            session.commit()
            return "retired" if retire_target == "profile" else "revoked", target_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        issue_future = pool.submit(issue)
        state_future = pool.submit(retire_or_revoke)
        issue_result = issue_future.result(timeout=30)
        state_result = state_future.result(timeout=30)

    assert state_result[0] in {"retired", "revoked"}
    assert issue_result[0] == "issued" or issue_result == (
        "rejected",
        "PROVENANCE_PROFILE_RETIRED"
        if retire_target == "profile"
        else "PROVENANCE_TRUST_REQUIRED",
    )
    with scan_services.sessions() as session:
        runs = session.scalars(
            select(IssuedScanRun).where(
                IssuedScanRun.organisation_id == lineage.organisation_id,
                IssuedScanRun.trust_id == lineage.trust_id,
            )
        ).all()
        assert len(runs) == (1 if issue_result[0] == "issued" else 0)
        if runs:
            if retire_target == "profile":
                profile = session.get(ScanProfile, lineage.profile_id)
                assert profile is not None and profile.retired_at is not None
                assert runs[0].issued_at <= profile.retired_at
            else:
                trust = session.get(ScanProfileTrust, lineage.trust_id)
                assert trust is not None and trust.revoked_at is not None
                assert runs[0].issued_at <= trust.revoked_at
    expected_action = (
        "provenance.scan_profile.retired"
        if retire_target == "profile"
        else "provenance.scan_profile_trust.revoked"
    )
    expected_issue_audits = 1 if issue_result[0] == "issued" else 0
    assert _count_action(scan_services, lineage.organisation_id, expected_action) == 1
    assert (
        _count_action(
            scan_services, lineage.organisation_id, "provenance.scan_run.issued"
        )
        == expected_issue_audits
    )


@pytest.mark.parametrize("retire_target", ["profile", "trust"])
def test_issuance_waits_for_retirement_or_revocation_commit(
    scan_services: ScanServiceContext, retire_target: str
) -> None:
    lineage = _create_lineage(scan_services)
    state_locked = Event()
    release_state = Event()
    issue_lock_query_started = Event()
    issue_finished = Event()
    issue_thread_id: int | None = None
    lock_table = "scan_profiles" if retire_target == "profile" else "scan_profile_trust"

    def observe_issue_lock_query(
        _connection: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        normalized = statement.lower()
        if (
            get_ident() == issue_thread_id
            and f"from {lock_table}" in normalized
            and "for update" in normalized
        ):
            issue_lock_query_started.set()

    def retire_or_revoke() -> str:
        with scan_services.sessions() as session:
            if retire_target == "profile":
                retire_scan_profile(
                    session, lineage.provisioner, profile_id=lineage.profile_id
                )
            else:
                revoke_scan_profile_trust(
                    session, lineage.provisioner, trust_id=lineage.trust_id
                )
            state_locked.set()
            if not release_state.wait(timeout=15):
                raise TimeoutError("test did not release the held provenance row lock")
            session.commit()
            return "retired" if retire_target == "profile" else "revoked"

    def issue_while_locked() -> tuple[str, str]:
        nonlocal issue_thread_id
        issue_thread_id = get_ident()
        try:
            with scan_services.sessions() as session:
                try:
                    run = issue_scan_run(
                        session,
                        lineage.issuer,
                        trust_id=lineage.trust_id,
                        branch_head_event_id=lineage.initial_head_id,
                    )
                    session.commit()
                    return "issued", run.id
                except ProvenanceError as exc:
                    session.rollback()
                    return "rejected", exc.code
        finally:
            issue_finished.set()

    event.listen(
        scan_services.engine, "before_cursor_execute", observe_issue_lock_query
    )
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            state_future = pool.submit(retire_or_revoke)
            try:
                assert state_locked.wait(timeout=10)
                issue_future = pool.submit(issue_while_locked)
                assert issue_lock_query_started.wait(timeout=10)
                # The issue transaction reached the SELECT FOR UPDATE that conflicts
                # with the uncommitted retirement or revocation.
                assert not issue_finished.wait(timeout=0.2)
            finally:
                release_state.set()
            assert state_future.result(timeout=30) in {"retired", "revoked"}
            issue_result = issue_future.result(timeout=30)
    finally:
        release_state.set()
        event.remove(
            scan_services.engine, "before_cursor_execute", observe_issue_lock_query
        )

    expected_rejection = (
        "PROVENANCE_PROFILE_RETIRED"
        if retire_target == "profile"
        else "PROVENANCE_TRUST_REQUIRED"
    )
    assert issue_result == ("rejected", expected_rejection)
    with scan_services.sessions() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(IssuedScanRun)
                .where(
                    IssuedScanRun.organisation_id == lineage.organisation_id,
                    IssuedScanRun.trust_id == lineage.trust_id,
                )
            )
            == 0
        )
    assert (
        _count_action(
            scan_services, lineage.organisation_id, "provenance.scan_run.issued"
        )
        == 0
    )
    state_action = (
        "provenance.scan_profile.retired"
        if retire_target == "profile"
        else "provenance.scan_profile_trust.revoked"
    )
    assert _count_action(scan_services, lineage.organisation_id, state_action) == 1


def _receipt(lineage: _Lineage, run: IssuedScanRun) -> TrustedRunReceiptV1:
    issued_at = run.issued_at
    if issued_at.tzinfo is None:
        issued_at = issued_at.replace(tzinfo=UTC)
    started_at = issued_at.astimezone(UTC) + timedelta(seconds=1)
    return TrustedRunReceiptV1.model_validate(
        {
            "schemaVersion": "trusted-run-receipt-v1",
            "receiptId": str(uuid4()),
            "organizationId": lineage.organisation_id,
            "runId": run.id,
            "producerId": lineage.producer.actor_id,
            "profileDigest": run.profile_digest,
            "subjectType": run.subject_type,
            "subjectIdentity": run.subject_identity,
            "reportSha256": "e" * 64,
            "reportSizeBytes": 42,
            "startedAt": started_at,
            "completedAt": started_at + timedelta(seconds=1),
            "outcome": "succeeded",
            "analyzerOutcomes": [
                {"analyzer": "vulnerability_os", "outcome": "complete"},
                {"analyzer": "vulnerability_library", "outcome": "complete"},
            ],
        }
    )


def test_concurrent_exact_receipt_replay_creates_one_row_and_changed_replay_conflicts(
    scan_services: ScanServiceContext,
) -> None:
    lineage = _create_lineage(scan_services)
    with scan_services.sessions() as session:
        run = issue_scan_run(
            session,
            lineage.issuer,
            trust_id=lineage.trust_id,
            branch_head_event_id=lineage.initial_head_id,
        )
        session.commit()
        run_id = run.id
        receipt = _receipt(lineage, run)
    barrier = Barrier(2)

    def accept() -> str:
        with scan_services.sessions() as session:
            barrier.wait(timeout=10)
            stored = accept_scan_run_receipt(
                session,
                lineage.producer,
                run_id=run_id,
                receipt=receipt,
            )
            session.commit()
            return stored.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        receipt_ids = tuple(
            future.result(timeout=30)
            for future in (pool.submit(accept), pool.submit(accept))
        )
    assert receipt_ids == (receipt.receipt_id, receipt.receipt_id)
    with scan_services.sessions() as session:
        rows = session.scalars(
            select(ScanRunReceipt).where(
                ScanRunReceipt.organisation_id == lineage.organisation_id,
                ScanRunReceipt.issued_scan_run_id == run_id,
            )
        ).all()
        assert len(rows) == 1
        assert rows[0].id == receipt.receipt_id
        accepted_digest = rows[0].receipt_digest
    assert (
        _count_action(
            scan_services,
            lineage.organisation_id,
            "provenance.scan_run.receipt_accepted",
        )
        == 1
    )

    changed_values = receipt.model_dump(mode="json", by_alias=True, exclude_none=False)
    changed_values["reportSha256"] = "f" * 64
    changed_receipt = TrustedRunReceiptV1.model_validate(changed_values)
    with scan_services.sessions() as session:
        with pytest.raises(ProvenanceError) as conflict:
            accept_scan_run_receipt(
                session,
                lineage.producer,
                run_id=run_id,
                receipt=changed_receipt,
            )
        assert conflict.value.status_code == 409
        assert conflict.value.code == "PROVENANCE_RECEIPT_CONFLICT"
        session.rollback()

    with scan_services.sessions() as session:
        rows = session.scalars(
            select(ScanRunReceipt).where(
                ScanRunReceipt.organisation_id == lineage.organisation_id,
                ScanRunReceipt.issued_scan_run_id == run_id,
            )
        ).all()
        assert len(rows) == 1
        assert rows[0].receipt_digest == accepted_digest
    assert (
        _count_action(
            scan_services,
            lineage.organisation_id,
            "provenance.scan_run.receipt_accepted",
        )
        == 1
    )
