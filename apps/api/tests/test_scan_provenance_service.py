from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    ImmutableTargetRunCounter,
    IssuedScanRun,
    Organisation,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    ScanProfile,
    ScanProfileTrust,
    ScanRunReceipt,
    ServiceIdentity,
    new_id,
)
from repocheck_api.scan_provenance.core import (
    ScanProfileV1,
    TrustedRunReceiptV1,
    scan_profile_digest,
)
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
    load_scan_binding,
    register_repository_revision,
    retire_scan_profile,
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


def _administrator(organisation_id: str) -> Actor:
    return Actor(
        actor_type="user",
        actor_id=new_id(),
        organisation_id=organisation_id,
        role="administrator",
    )


def test_head_cas_and_assessment_sequences_keep_old_revisions_historical() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    try:
        with factory() as session:
            organisation = Organisation(
                id=new_id(), slug=f"prov-{uuid4().hex}", name="provenance", mode="real"
            )
            identities = {
                name: ServiceIdentity(
                    id=new_id(),
                    organisation_id=organisation.id,
                    name=name,
                    kind="integration",
                )
                for name in (
                    "provisioner",
                    "verifier",
                    "issuer",
                    "uploader",
                    "producer",
                )
            }
            session.add(organisation)
            session.add_all(identities.values())
            session.flush()
            provisioner = _actor(
                identities["provisioner"].id,
                organisation.id,
                "inventory:write",
                "scan-profiles:write",
            )
            verifier = _actor(
                identities["verifier"].id, organisation.id, "inventory:write"
            )
            issuer = _actor(identities["issuer"].id, organisation.id, "scan-runs:write")

            project = create_project(
                session, provisioner, slug="vulnweave", name="Repocheck"
            )
            repository = create_repository(
                session,
                provisioner,
                project_id=project.id,
                canonical_key="org/vulnweave",
                display_uri="https://example.invalid/org/vulnweave",
            )
            add_inventory_verifier(
                session,
                provisioner,
                repository_id=repository.id,
                service_identity_id=verifier.actor_id,
            )
            revision_1 = register_repository_revision(
                session,
                verifier,
                repository_id=repository.id,
                object_format="sha1",
                revision="a" * 40,
                verification_source="git-provider",
                verification_ref="event-1",
                verification_digest="1" * 64,
            )
            revision_2 = register_repository_revision(
                session,
                verifier,
                repository_id=repository.id,
                object_format="sha1",
                revision="b" * 40,
                verification_source="git-provider",
                verification_ref="event-2",
                verification_digest="2" * 64,
            )
            branch = create_repository_branch(
                session,
                verifier,
                repository_id=repository.id,
                canonical_ref="refs/heads/main",
            )
            head_1 = advance_repository_branch_head(
                session,
                verifier,
                repository_id=repository.id,
                branch_id=branch.id,
                expected_generation=0,
                revision_id=revision_1.id,
                verification_source="git-provider",
                source_event_ref="push-1",
                proof_digest="3" * 64,
            )
            no_op = advance_repository_branch_head(
                session,
                verifier,
                repository_id=repository.id,
                branch_id=branch.id,
                expected_generation=1,
                revision_id=revision_1.id,
                verification_source="git-provider",
                source_event_ref="duplicate-push-1",
                proof_digest="3" * 64,
            )
            assert no_op.id == head_1.id
            assert no_op.generation == 1

            with pytest.raises(ProvenanceError) as stale:
                advance_repository_branch_head(
                    session,
                    verifier,
                    repository_id=repository.id,
                    branch_id=branch.id,
                    expected_generation=0,
                    revision_id=revision_2.id,
                    verification_source="git-provider",
                    source_event_ref="stale-push",
                    proof_digest="4" * 64,
                )
            assert stale.value.status_code == 409

            head_2 = advance_repository_branch_head(
                session,
                verifier,
                repository_id=repository.id,
                branch_id=branch.id,
                expected_generation=1,
                revision_id=revision_2.id,
                verification_source="git-provider",
                source_event_ref="push-2",
                proof_digest="5" * 64,
            )
            assert head_2.generation == 2

            profile = _profile()
            profile_row = create_scan_profile(
                session,
                provisioner,
                profile_key="trivy-default",
                profile_version=1,
                profile=profile,
            )
            trust = create_scan_profile_trust(
                session,
                provisioner,
                scan_profile_id=profile_row.id,
                repository_id=repository.id,
                scope_subject_type="repository",
                scope_subject_identity=None,
                issuer_service_identity_id=identities["issuer"].id,
                report_uploader_service_identity_id=identities["uploader"].id,
                receipt_producer_service_identity_id=identities["producer"].id,
            )
            first_run = issue_scan_run(
                session,
                issuer,
                trust_id=trust.id,
                branch_head_event_id=head_2.id,
            )
            second_run = issue_scan_run(
                session,
                issuer,
                trust_id=trust.id,
                branch_head_event_id=head_2.id,
            )
            late_old_run = issue_scan_run(
                session,
                issuer,
                trust_id=trust.id,
                branch_head_event_id=head_1.id,
            )
            assert first_run.branch_generation == second_run.branch_generation == 2
            assert first_run.assessment_sequence == 1
            assert second_run.assessment_sequence == 2
            assert late_old_run.branch_generation == 1
            assert late_old_run.assessment_sequence == 1
            assert (
                late_old_run.branch_generation,
                late_old_run.assessment_sequence,
            ) < (first_run.branch_generation, first_run.assessment_sequence)

            persisted_branch = session.get(RepositoryBranch, branch.id)
            assert persisted_branch is not None
            assert persisted_branch.head_generation == 2
            assert persisted_branch.head_revision_id == revision_2.id
            assert session.scalars(
                select(RepositoryBranchHeadEvent).where(
                    RepositoryBranchHeadEvent.branch_id == branch.id
                )
            ).all() == [head_1, head_2]
            assert session.scalars(
                select(IssuedScanRun).where(IssuedScanRun.branch_id == branch.id)
            ).all() == [first_run, second_run, late_old_run]
            persisted_profile = session.scalar(
                select(ScanProfile).where(ScanProfile.id == profile_row.id)
            )
            assert persisted_profile is not None
            assert persisted_profile.profile_digest == scan_profile_digest(profile)
            assert session.get(ScanProfileTrust, trust.id) is not None

            producer = _actor(
                identities["producer"].id,
                organisation.id,
                "scan-receipts:write",
            )
            uploader = _actor(
                identities["uploader"].id,
                organisation.id,
                "scans:ingest",
            )
            receipt = TrustedRunReceiptV1.model_validate(
                {
                    "schemaVersion": "trusted-run-receipt-v1",
                    "receiptId": new_id(),
                    "organizationId": organisation.id,
                    "runId": first_run.id,
                    "producerId": producer.actor_id,
                    "profileDigest": first_run.profile_digest,
                    "subjectType": first_run.subject_type,
                    "subjectIdentity": first_run.subject_identity,
                    "reportSha256": "a" * 64,
                    "reportSizeBytes": 1,
                    "startedAt": datetime.now(UTC),
                    "completedAt": datetime.now(UTC),
                    "outcome": "succeeded",
                    "analyzerOutcomes": [
                        {"analyzer": "vulnerability_os", "outcome": "complete"},
                        {"analyzer": "vulnerability_library", "outcome": "complete"},
                    ],
                }
            )
            invalid_time = receipt.model_dump(
                mode="json", by_alias=True, exclude_none=False
            )
            invalid_time["startedAt"] = (
                (first_run.issued_at.replace(tzinfo=UTC) - timedelta(seconds=1))
                .isoformat()
                .replace("+00:00", "Z")
            )
            with pytest.raises(ProvenanceError) as time_mismatch:
                accept_scan_run_receipt(
                    session,
                    producer,
                    run_id=first_run.id,
                    receipt=TrustedRunReceiptV1.model_validate(invalid_time),
                )
            assert time_mismatch.value.status_code == 409

            invalid_analyzers = receipt.model_dump(
                mode="json", by_alias=True, exclude_none=False
            )
            invalid_analyzers["analyzerOutcomes"].append(
                {"analyzer": "misconfiguration_config", "outcome": "complete"}
            )
            with pytest.raises(ProvenanceError) as analyzer_mismatch:
                accept_scan_run_receipt(
                    session,
                    producer,
                    run_id=first_run.id,
                    receipt=TrustedRunReceiptV1.model_validate(invalid_analyzers),
                )
            assert analyzer_mismatch.value.status_code == 409

            retire_scan_profile(session, provisioner, profile_id=profile_row.id)
            with pytest.raises(ProvenanceError) as retired_issue:
                issue_scan_run(
                    session,
                    issuer,
                    trust_id=trust.id,
                    branch_head_event_id=head_2.id,
                )
            assert retired_issue.value.status_code == 409

            accepted_receipt = accept_scan_run_receipt(
                session,
                producer,
                run_id=first_run.id,
                receipt=receipt,
            )
            assert accepted_receipt.receipt_snapshot == receipt.model_dump(
                mode="json", by_alias=True, exclude_none=False
            )
            assert accepted_receipt.outcome == "succeeded"
            bound_run, bound_receipt, bound_profile = load_scan_binding(
                session,
                uploader,
                run_id=first_run.id,
                receipt_id=accepted_receipt.id,
            )
            assert bound_run.id == first_run.id
            assert bound_receipt.id == accepted_receipt.id
            assert bound_profile.id == profile_row.id
            # Receipt replay remains available after run expiry and keeps the original row.
            first_run.expires_at = datetime.now(UTC)
            session.flush()
            assert (
                accept_scan_run_receipt(
                    session, producer, run_id=first_run.id, receipt=receipt
                ).id
                == accepted_receipt.id
            )
            with pytest.raises(ProvenanceError) as wrong_producer:
                accept_scan_run_receipt(
                    session,
                    _actor(
                        identities["issuer"].id, organisation.id, "scan-receipts:write"
                    ),
                    run_id=first_run.id,
                    receipt=receipt,
                )
            assert wrong_producer.value.status_code == 403
            assert session.get(ScanRunReceipt, accepted_receipt.id) is not None

            filesystem_profile_data = profile.model_dump(
                mode="json", by_alias=True, exclude_none=False
            )
            filesystem_profile_data["subjectType"] = "filesystem"
            filesystem_profile = ScanProfileV1.model_validate(filesystem_profile_data)
            filesystem_profile_row = create_scan_profile(
                session,
                provisioner,
                profile_key="filesystem-trivy",
                profile_version=1,
                profile=filesystem_profile,
            )
            filesystem_trust = create_scan_profile_trust(
                session,
                provisioner,
                scan_profile_id=filesystem_profile_row.id,
                repository_id=repository.id,
                scope_subject_type="filesystem",
                scope_subject_identity=None,
                issuer_service_identity_id=identities["issuer"].id,
                report_uploader_service_identity_id=identities["uploader"].id,
                receipt_producer_service_identity_id=identities["producer"].id,
            )
            filesystem_run = issue_scan_run(
                session,
                issuer,
                trust_id=filesystem_trust.id,
                branch_head_event_id=head_2.id,
            )
            assert filesystem_run.subject_type == "filesystem"
            assert filesystem_run.repository_id == repository.id
            assert filesystem_run.repository_revision_id == revision_2.id
            assert filesystem_run.branch_id == branch.id
            assert filesystem_run.branch_generation == 2
            assert filesystem_run.branch_head_event_id == head_2.id
            session.commit()
    finally:
        engine.dispose()


@pytest.mark.parametrize("subject_type", ["artifact", "image", "sbom"])
def test_immutable_target_runs_use_exact_digest_counters_without_source_lineage(
    subject_type: str,
) -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = build_session_factory(engine)
    try:
        with factory() as session:
            organisation = Organisation(
                id=new_id(), slug=f"target-{uuid4().hex}", name="target", mode="real"
            )
            identity = ServiceIdentity(
                id=new_id(),
                organisation_id=organisation.id,
                name="immutable-runner",
                kind="integration",
            )
            session.add_all((organisation, identity))
            session.flush()
            actor = _actor(
                identity.id,
                organisation.id,
                "scan-profiles:write",
                "scan-runs:write",
            )
            profile_data = _profile().model_dump(
                mode="json", by_alias=True, exclude_none=False
            )
            profile_data["subjectType"] = subject_type
            profile = ScanProfileV1.model_validate(profile_data)
            profile_row = create_scan_profile(
                session,
                actor,
                profile_key=f"{subject_type}-profile",
                profile_version=1,
                profile=profile,
            )
            target_digest = f"sha256:{'b' * 64}"
            # The runner may not trust itself; an administrator grants the binding.
            trust = create_scan_profile_trust(
                session,
                _administrator(organisation.id),
                scan_profile_id=profile_row.id,
                repository_id=None,
                scope_subject_type=subject_type,
                scope_subject_identity=target_digest,
                issuer_service_identity_id=identity.id,
                report_uploader_service_identity_id=identity.id,
                receipt_producer_service_identity_id=identity.id,
            )
            first = issue_scan_run(
                session,
                actor,
                trust_id=trust.id,
                subject_type=subject_type,
                subject_identity=target_digest,
            )
            second = issue_scan_run(
                session,
                actor,
                trust_id=trust.id,
                subject_type=subject_type,
                subject_identity=target_digest,
            )
            assert first.assessment_sequence == 1
            assert second.assessment_sequence == 2
            for row in (first, second):
                assert row.repository_id is None
                assert row.repository_revision_id is None
                assert row.branch_id is None
                assert row.branch_head_event_id is None
                assert row.branch_generation is None
                assert row.immutable_target_counter_id is not None
                assert row.subject_identity == target_digest
            assert (
                first.immutable_target_counter_id == second.immutable_target_counter_id
            )
            counter = session.get(
                ImmutableTargetRunCounter, first.immutable_target_counter_id
            )
            assert counter is not None
            assert counter.subject_identity == target_digest
            other_digest = f"sha256:{'c' * 64}"
            other_trust = create_scan_profile_trust(
                session,
                _administrator(organisation.id),
                scan_profile_id=profile_row.id,
                repository_id=None,
                scope_subject_type=subject_type,
                scope_subject_identity=other_digest,
                issuer_service_identity_id=identity.id,
                report_uploader_service_identity_id=identity.id,
                receipt_producer_service_identity_id=identity.id,
            )
            other_target = issue_scan_run(
                session,
                actor,
                trust_id=other_trust.id,
                subject_type=subject_type,
                subject_identity=other_digest,
            )
            assert other_target.assessment_sequence == 1
            assert (
                other_target.immutable_target_counter_id
                != first.immutable_target_counter_id
            )
            session.commit()
    finally:
        engine.dispose()


def _grant_fixture(session):  # type: ignore[no-untyped-def]
    organisation = Organisation(
        id=new_id(), slug=f"grant-{uuid4().hex}", name="grants", mode="real"
    )
    granter = ServiceIdentity(
        id=new_id(), organisation_id=organisation.id, name="granter", kind="ci"
    )
    other = ServiceIdentity(
        id=new_id(), organisation_id=organisation.id, name="other", kind="ci"
    )
    session.add_all([organisation, granter, other])
    session.flush()
    actor = _actor(
        granter.id,
        organisation.id,
        "inventory:write",
        "scan-profiles:write",
        "scans:ingest",
        "scan-receipts:write",
    )
    project = create_project(session, actor, slug="self-grant", name="Self grant")
    repository = create_repository(
        session,
        actor,
        project_id=project.id,
        canonical_key="org/self-grant",
        display_uri="https://example.invalid/org/self-grant",
    )
    profile = create_scan_profile(
        session,
        actor,
        profile_key="trivy-default",
        profile_version=1,
        profile=_profile(),
    )
    return organisation, actor, other, repository, profile


def test_service_cannot_make_itself_an_inventory_verifier() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    try:
        with build_session_factory(engine)() as session:
            _, actor, other, repository, _ = _grant_fixture(session)
            with pytest.raises(ProvenanceError) as refused:
                add_inventory_verifier(
                    session,
                    actor,
                    repository_id=repository.id,
                    service_identity_id=actor.actor_id,
                )
            assert refused.value.status_code == 403
            assert refused.value.code == "PROVENANCE_SELF_GRANT"
            # Granting a different identity stays possible for automation.
            grant = add_inventory_verifier(
                session,
                actor,
                repository_id=repository.id,
                service_identity_id=other.id,
            )
            assert grant.service_identity_id == other.id
    finally:
        engine.dispose()


@pytest.mark.parametrize("role", ["issuer", "uploader", "producer"])
def test_service_cannot_name_itself_in_any_scan_profile_trust_role(role: str) -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    try:
        with build_session_factory(engine)() as session:
            _, actor, other, repository, profile = _grant_fixture(session)
            ids = {"issuer": other.id, "uploader": other.id, "producer": other.id}
            ids[role] = actor.actor_id
            with pytest.raises(ProvenanceError) as refused:
                create_scan_profile_trust(
                    session,
                    actor,
                    scan_profile_id=profile.id,
                    repository_id=repository.id,
                    scope_subject_type="repository",
                    scope_subject_identity=None,
                    issuer_service_identity_id=ids["issuer"],
                    report_uploader_service_identity_id=ids["uploader"],
                    receipt_producer_service_identity_id=ids["producer"],
                )
            assert refused.value.status_code == 403
            assert refused.value.code == "PROVENANCE_SELF_GRANT"
            assert session.scalar(select(ScanProfileTrust)) is None
    finally:
        engine.dispose()


def test_administrators_may_grant_any_identity_including_a_runner_it_trusts() -> None:
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    try:
        with build_session_factory(engine)() as session:
            organisation, actor, other, repository, profile = _grant_fixture(session)
            administrator = _administrator(organisation.id)
            add_inventory_verifier(
                session,
                administrator,
                repository_id=repository.id,
                service_identity_id=actor.actor_id,
            )
            trust = create_scan_profile_trust(
                session,
                administrator,
                scan_profile_id=profile.id,
                repository_id=repository.id,
                scope_subject_type="repository",
                scope_subject_identity=None,
                issuer_service_identity_id=actor.actor_id,
                report_uploader_service_identity_id=actor.actor_id,
                receipt_producer_service_identity_id=actor.actor_id,
            )
            assert trust.receipt_producer_service_identity_id == actor.actor_id
            assert other.id != actor.actor_id
    finally:
        engine.dispose()
