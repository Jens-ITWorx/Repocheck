from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, NoReturn, Protocol

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    Finding,
    ImmutableTargetDigestRunCounter,
    ImmutableTargetRunCounter,
    IssuedScanRun,
    Organisation,
    Project,
    Repository,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    RepositoryBranchRunCounter,
    RepositoryInventoryVerifier,
    RepositoryRevision,
    Scan,
    ScanProfile,
    ScanProfileTrust,
    ScanRunReceipt,
    ServiceIdentity,
    new_id,
)
from repocheck_api.scan_provenance.core import (
    IssuedScanRunV1,
    ScanProfileV1,
    ScanProvenanceError,
    TrustedRunReceiptV1,
    receipt_digest,
    scan_profile_digest,
)

_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class _TenantOwned(Protocol):
    organisation_id: str


class ProvenanceError(Exception):
    """Fixed, safe service failure for provenance operations."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _fail(status_code: int, code: str, message: str) -> NoReturn:
    raise ProvenanceError(status_code, code, message)


def _scope(actor: Actor, scope: str, *, allow_admin: bool = True) -> None:
    if actor.actor_type == "service" and scope in actor.scopes:
        return
    if allow_admin and actor.actor_type == "user" and actor.role == "administrator":
        return
    _fail(
        403, "PROVENANCE_FORBIDDEN", "The actor is not authorized for this operation."
    )


def _not_self_grant(actor: Actor, *identity_ids: str) -> None:
    """A service may grant trust to other identities, never to itself.

    Granting is a provisioning act, separate from running scans. A service that
    holds both kinds of scope could otherwise make its own uploads count as
    independently verified inventory or trusted receipts. Administrators are
    accountable humans and keep the full grant authority.
    """
    if actor.actor_type == "service" and actor.actor_id in identity_ids:
        _fail(
            403,
            "PROVENANCE_SELF_GRANT",
            "A service identity cannot grant trust to itself.",
        )


def _same_tenant[T: _TenantOwned](row: T | None, actor: Actor) -> T:
    if row is None or row.organisation_id != actor.organisation_id:
        _fail(
            404,
            "PROVENANCE_NOT_FOUND",
            "The requested provenance record was not found.",
        )
    return row


def _actor_fields(actor: Actor) -> dict[str, str]:
    return {
        "created_by_actor_type": actor.actor_type,
        "created_by_actor_id": actor.actor_id,
    }


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _valid_printable(value: object, maximum: int) -> bool:
    return type(value) is str and 1 <= len(value) <= maximum and value.isprintable()


def _audit(
    session: Session,
    actor: Actor,
    *,
    action: str,
    target_type: str,
    target_id: str,
    payload: dict[str, object] | None = None,
) -> None:
    session.add(
        AuditEvent(
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=session.info.get("request_id"),
            payload=payload or {},
        )
    )


def _require_service(actor: Actor, identity_id: str | None = None) -> str:
    if actor.actor_type != "service" or (
        identity_id is not None and actor.actor_id != identity_id
    ):
        _fail(403, "PROVENANCE_FORBIDDEN", "A bound service identity is required.")
    return actor.actor_id


def _active_service(
    session: Session, organisation_id: str, identity_id: str
) -> ServiceIdentity:
    row = session.scalar(
        select(ServiceIdentity)
        .where(
            ServiceIdentity.organisation_id == organisation_id,
            ServiceIdentity.id == identity_id,
        )
        .with_for_update()
    )
    row = _same_tenant(row, Actor("service", identity_id, organisation_id))
    if row.disabled_at is not None:
        _fail(
            409,
            "PROVENANCE_IDENTITY_INACTIVE",
            "A referenced service identity is inactive.",
        )
    return row


def _verifier_grant(
    session: Session, actor: Actor, repository_id: str
) -> RepositoryInventoryVerifier:
    _require_service(actor)
    _scope(actor, "inventory:write", allow_admin=False)
    grant = session.scalar(
        select(RepositoryInventoryVerifier).where(
            RepositoryInventoryVerifier.organisation_id == actor.organisation_id,
            RepositoryInventoryVerifier.repository_id == repository_id,
            RepositoryInventoryVerifier.service_identity_id == actor.actor_id,
            RepositoryInventoryVerifier.revoked_at.is_(None),
        )
    )
    if grant is None:
        _fail(
            403,
            "PROVENANCE_VERIFIER_REQUIRED",
            "An active repository verifier grant is required.",
        )
    _active_service(session, actor.organisation_id, actor.actor_id)
    return grant


def create_project(session: Session, actor: Actor, *, slug: str, name: str) -> Project:
    _scope(actor, "inventory:write")
    if (
        type(slug) is not str
        or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", slug) is None
        or not _valid_printable(name, 200)
    ):
        _fail(422, "PROVENANCE_INVALID", "The project is invalid.")
    row = Project(
        id=new_id(),
        organisation_id=actor.organisation_id,
        slug=slug,
        name=name,
        **_actor_fields(actor),
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.project.created",
        target_type="project",
        target_id=row.id,
    )
    return row


def create_repository(
    session: Session,
    actor: Actor,
    *,
    project_id: str,
    canonical_key: str,
    display_uri: str | None = None,
) -> Repository:
    _scope(actor, "inventory:write")
    if not _valid_printable(canonical_key, 512) or (
        display_uri is not None and not _valid_printable(display_uri, 1024)
    ):
        _fail(422, "PROVENANCE_INVALID", "The repository is invalid.")
    project = session.scalar(
        select(Project).where(
            Project.organisation_id == actor.organisation_id,
            Project.id == project_id,
        )
    )
    _same_tenant(project, actor)
    row = Repository(
        id=new_id(),
        organisation_id=actor.organisation_id,
        project_id=project_id,
        canonical_key=canonical_key,
        display_uri=display_uri,
        **_actor_fields(actor),
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.repository.created",
        target_type="repository",
        target_id=row.id,
        payload={"project_id": project_id},
    )
    return row


def add_inventory_verifier(
    session: Session,
    actor: Actor,
    *,
    repository_id: str,
    service_identity_id: str,
) -> RepositoryInventoryVerifier:
    _scope(actor, "inventory:write")
    _not_self_grant(actor, service_identity_id)
    repository = session.scalar(
        select(Repository).where(
            Repository.organisation_id == actor.organisation_id,
            Repository.id == repository_id,
        )
    )
    _same_tenant(repository, actor)
    _active_service(session, actor.organisation_id, service_identity_id)
    existing = session.scalar(
        select(RepositoryInventoryVerifier).where(
            RepositoryInventoryVerifier.organisation_id == actor.organisation_id,
            RepositoryInventoryVerifier.repository_id == repository_id,
            RepositoryInventoryVerifier.service_identity_id == service_identity_id,
        )
    )
    if existing is not None:
        if existing.revoked_at is None:
            return existing
        _fail(
            409, "PROVENANCE_GRANT_REVOKED", "The repository verifier grant is revoked."
        )
    row = RepositoryInventoryVerifier(
        id=new_id(),
        organisation_id=actor.organisation_id,
        repository_id=repository_id,
        service_identity_id=service_identity_id,
        granted_by_actor_type=actor.actor_type,
        granted_by_actor_id=actor.actor_id,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.inventory_verifier.granted",
        target_type="repository_inventory_verifier",
        target_id=row.id,
        payload={
            "repository_id": repository_id,
            "service_identity_id": service_identity_id,
        },
    )
    return row


def revoke_inventory_verifier(
    session: Session,
    actor: Actor,
    *,
    repository_id: str,
    grant_id: str,
) -> RepositoryInventoryVerifier:
    _scope(actor, "inventory:write")
    row = _same_tenant(
        session.scalar(
            select(RepositoryInventoryVerifier)
            .where(
                RepositoryInventoryVerifier.organisation_id == actor.organisation_id,
                RepositoryInventoryVerifier.repository_id == repository_id,
                RepositoryInventoryVerifier.id == grant_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        row.revoked_by_actor_type = actor.actor_type
        row.revoked_by_actor_id = actor.actor_id
        session.flush()
        _audit(
            session,
            actor,
            action="provenance.inventory_verifier.revoked",
            target_type="repository_inventory_verifier",
            target_id=row.id,
            payload={
                "repository_id": repository_id,
                "service_identity_id": row.service_identity_id,
            },
        )
    return row


def register_repository_revision(
    session: Session,
    actor: Actor,
    *,
    repository_id: str,
    object_format: str,
    revision: str,
    verification_source: str,
    verification_ref: str | None,
    verification_digest: str,
) -> RepositoryRevision:
    _scope(actor, "inventory:write", allow_admin=False)
    _verifier_grant(session, actor, repository_id)
    proof = verification_digest
    expected = 40 if object_format == "sha1" else 64 if object_format == "sha256" else 0
    if (
        not expected
        or len(revision) != expected
        or not (
            _HEX40.fullmatch(revision) if expected == 40 else _HEX64.fullmatch(revision)
        )
        or not _HEX64.fullmatch(proof)
    ):
        _fail(422, "PROVENANCE_INVALID", "The revision is invalid.")
    if not _valid_printable(verification_source, 120) or (
        verification_ref is not None and not _valid_printable(verification_ref, 256)
    ):
        _fail(422, "PROVENANCE_INVALID", "The revision is invalid.")
    existing = session.scalar(
        select(RepositoryRevision).where(
            RepositoryRevision.organisation_id == actor.organisation_id,
            RepositoryRevision.repository_id == repository_id,
            RepositoryRevision.object_format == object_format,
            RepositoryRevision.revision == revision,
        )
    )
    if existing is not None:
        if (
            existing.verified_by_service_identity_id == actor.actor_id
            and existing.verification_source == verification_source
            and existing.verification_ref == verification_ref
            and existing.verification_digest == proof
        ):
            return existing
        _fail(
            409,
            "PROVENANCE_REVISION_CONFLICT",
            "The revision already has different verification provenance.",
        )
    row = RepositoryRevision(
        id=new_id(),
        organisation_id=actor.organisation_id,
        repository_id=repository_id,
        object_format=object_format,
        revision=revision,
        verified_by_service_identity_id=actor.actor_id,
        verification_source=verification_source,
        verification_ref=verification_ref,
        verification_digest=proof,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.repository_revision.registered",
        target_type="repository_revision",
        target_id=row.id,
        payload={
            "repository_id": repository_id,
            "object_format": object_format,
            "revision": revision,
            "verification_source": verification_source,
            "verification_digest": proof,
        },
    )
    return row


def create_repository_branch(
    session: Session,
    actor: Actor,
    *,
    repository_id: str,
    canonical_ref: str,
    is_tracked: bool = False,
) -> RepositoryBranch:
    _scope(actor, "inventory:write", allow_admin=False)
    _verifier_grant(session, actor, repository_id)
    if not _valid_printable(canonical_ref, 256) or type(is_tracked) is not bool:
        _fail(422, "PROVENANCE_INVALID", "The branch is invalid.")
    row = RepositoryBranch(
        id=new_id(),
        organisation_id=actor.organisation_id,
        repository_id=repository_id,
        canonical_ref=canonical_ref,
        head_generation=0,
        head_revision_id=None,
        is_tracked=is_tracked,
        **_actor_fields(actor),
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.repository_branch.created",
        target_type="repository_branch",
        target_id=row.id,
        payload={"repository_id": repository_id, "is_tracked": is_tracked},
    )
    return row


def set_repository_branch_tracking(
    session: Session,
    actor: Actor,
    *,
    repository_id: str,
    branch_id: str,
    is_tracked: bool,
) -> RepositoryBranch:
    """Explicitly include or exclude one verified repository branch from rollup."""
    _scope(actor, "inventory:write")
    if type(is_tracked) is not bool:
        _fail(422, "PROVENANCE_INVALID", "The branch tracking update is invalid.")

    organisation = session.scalar(
        select(Organisation)
        .where(Organisation.id == actor.organisation_id)
        .with_for_update(key_share=True)
    )
    if organisation is None:
        _fail(
            404,
            "PROVENANCE_NOT_FOUND",
            "The requested provenance record was not found.",
        )

    branch = session.scalar(
        select(RepositoryBranch)
        .where(
            RepositoryBranch.organisation_id == actor.organisation_id,
            RepositoryBranch.repository_id == repository_id,
            RepositoryBranch.id == branch_id,
        )
        .with_for_update()
    )
    branch = _same_tenant(branch, actor)
    if branch.is_tracked == is_tracked:
        return branch

    branch.is_tracked = is_tracked
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.repository_branch.tracking_changed",
        target_type="repository_branch",
        target_id=branch.id,
        payload={
            "repository_id": repository_id,
            "is_tracked": is_tracked,
        },
    )
    from repocheck_api.findings.service import recompute_repository_operational_states

    recompute_repository_operational_states(
        session,
        organisation_id=actor.organisation_id,
        repository_id=repository_id,
    )
    from repocheck_api.risk.service import evaluate_findings

    finding_ids = tuple(
        session.scalars(
            select(Finding.id)
            .where(
                Finding.organisation_id == actor.organisation_id,
                Finding.repository_id == repository_id,
            )
            .order_by(Finding.id)
        )
    )
    evaluate_findings(
        session, organisation_id=actor.organisation_id, finding_ids=finding_ids
    )
    return branch


def get_repository_branch_head(
    session: Session, actor: Actor, *, repository_id: str, branch_id: str
) -> RepositoryBranchHeadEvent | None:
    _verifier_grant(session, actor, repository_id)
    row = session.execute(
        select(RepositoryBranch, RepositoryBranchHeadEvent)
        .outerjoin(
            RepositoryBranchHeadEvent,
            (
                RepositoryBranchHeadEvent.organisation_id
                == RepositoryBranch.organisation_id
            )
            & (
                RepositoryBranchHeadEvent.repository_id
                == RepositoryBranch.repository_id
            )
            & (RepositoryBranchHeadEvent.branch_id == RepositoryBranch.id)
            & (RepositoryBranchHeadEvent.generation == RepositoryBranch.head_generation)
            & (
                RepositoryBranchHeadEvent.revision_id
                == RepositoryBranch.head_revision_id
            ),
        )
        .where(
            RepositoryBranch.organisation_id == actor.organisation_id,
            RepositoryBranch.repository_id == repository_id,
            RepositoryBranch.id == branch_id,
        )
    ).one_or_none()
    branch = _same_tenant(row[0] if row is not None else None, actor)
    if branch.head_generation == 0:
        return None
    head = row[1] if row is not None else None
    if head is None:
        _fail(503, "PROVENANCE_UNAVAILABLE", "The current branch head is unavailable.")
    return head


def list_pull_request_scan_targets(
    session: Session, actor: Actor, *, repository_id: str
) -> dict[str, object]:
    """Waiting pull request checks of a repository, for its verified scan producer.

    Only a service holding ``scan-runs:write`` and an active inventory verifier
    grant for this repository may read them. The read is limited to commit
    identities and completed-scan profile digests; it grants nothing.
    """
    _scope(actor, "scan-runs:write", allow_admin=False)
    _verifier_grant(session, actor, repository_id)
    from repocheck_api.integrations.gitea import pull_request_scan_targets

    return pull_request_scan_targets(
        session, organisation_id=actor.organisation_id, repository_id=repository_id
    )


def advance_repository_branch_head(
    session: Session,
    actor: Actor,
    *,
    repository_id: str,
    branch_id: str,
    expected_generation: int,
    revision_id: str,
    verification_source: str,
    source_event_ref: str | None,
    proof_digest: str,
) -> RepositoryBranchHeadEvent:
    _scope(actor, "inventory:write", allow_admin=False)
    _verifier_grant(session, actor, repository_id)
    branch = session.scalar(
        select(RepositoryBranch)
        .where(
            RepositoryBranch.organisation_id == actor.organisation_id,
            RepositoryBranch.repository_id == repository_id,
            RepositoryBranch.id == branch_id,
        )
        .with_for_update()
    )
    branch = _same_tenant(branch, actor)
    revision = session.scalar(
        select(RepositoryRevision).where(
            RepositoryRevision.organisation_id == actor.organisation_id,
            RepositoryRevision.repository_id == repository_id,
            RepositoryRevision.id == revision_id,
        )
    )
    _same_tenant(revision, actor)
    proof = proof_digest
    if (
        type(expected_generation) is not int
        or expected_generation < 0
        or not _HEX64.fullmatch(proof)
        or not _valid_printable(verification_source, 120)
        or (
            source_event_ref is not None and not _valid_printable(source_event_ref, 256)
        )
    ):
        _fail(422, "PROVENANCE_INVALID", "The branch update is invalid.")
    if branch.head_generation != expected_generation:
        _fail(409, "PROVENANCE_STALE_GENERATION", "The branch generation is stale.")
    if branch.head_revision_id == revision_id:
        current_event = session.scalar(
            select(RepositoryBranchHeadEvent).where(
                RepositoryBranchHeadEvent.organisation_id == actor.organisation_id,
                RepositoryBranchHeadEvent.branch_id == branch_id,
                RepositoryBranchHeadEvent.generation == branch.head_generation,
            )
        )
        return _same_tenant(current_event, actor)
    generation = branch.head_generation + 1
    event = RepositoryBranchHeadEvent(
        id=new_id(),
        organisation_id=actor.organisation_id,
        repository_id=repository_id,
        branch_id=branch_id,
        revision_id=revision_id,
        generation=generation,
        expected_generation=expected_generation,
        verifier_service_identity_id=actor.actor_id,
        verification_source=verification_source,
        source_event_ref=source_event_ref,
        proof_digest=proof,
    )
    session.add(event)
    session.flush()
    counter = RepositoryBranchRunCounter(
        id=new_id(),
        organisation_id=actor.organisation_id,
        branch_id=branch_id,
        generation=generation,
        last_sequence=0,
    )
    session.add(counter)
    branch.head_generation = generation
    branch.head_revision_id = revision_id
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.repository_branch.head_advanced",
        target_type="repository_branch_head_event",
        target_id=event.id,
        payload={
            "repository_id": repository_id,
            "branch_id": branch_id,
            "revision_id": revision_id,
            "generation": generation,
            "expected_generation": expected_generation,
            "verification_source": verification_source,
            "proof_digest": proof,
        },
    )
    return event


def create_scan_profile(
    session: Session,
    actor: Actor,
    *,
    profile_key: str,
    profile_version: int,
    profile: ScanProfileV1,
) -> ScanProfile:
    _scope(actor, "scan-profiles:write")
    if not isinstance(profile, ScanProfileV1):
        _fail(422, "PROVENANCE_INVALID", "The scan profile is invalid.")
    snapshot = profile.model_dump(mode="json", by_alias=True, exclude_none=False)
    row = ScanProfile(
        id=new_id(),
        organisation_id=actor.organisation_id,
        profile_key=profile_key,
        profile_version=profile_version,
        profile_digest=scan_profile_digest(profile),
        profile_snapshot=snapshot,
        created_by_actor_type=actor.actor_type,
        created_by_actor_id=actor.actor_id,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.scan_profile.created",
        target_type="scan_profile",
        target_id=row.id,
        payload={
            "profile_key": profile_key,
            "profile_version": profile_version,
            "profile_digest": row.profile_digest,
        },
    )
    return row


def create_scan_profile_trust(
    session: Session,
    actor: Actor,
    *,
    scan_profile_id: str,
    repository_id: str | None,
    scope_subject_type: str,
    scope_subject_identity: str | None,
    issuer_service_identity_id: str,
    report_uploader_service_identity_id: str,
    receipt_producer_service_identity_id: str,
    authorized_by_grant: str | None = None,
) -> ScanProfileTrust:
    """Grant an issuer, uploader and receipt producer trust for one target.

    ``authorized_by_grant`` is for server-side flows only: a runtime scan grant
    or external assessment qualification that an administrator already
    created. It names that record, which the audit event keeps, and lets the
    flow's own issuer identity appear in the binding. No route passes it.
    """
    _scope(actor, "scan-profiles:write")
    if authorized_by_grant is None:
        _not_self_grant(
            actor,
            issuer_service_identity_id,
            report_uploader_service_identity_id,
            receipt_producer_service_identity_id,
        )
    profile = _same_tenant(
        session.scalar(
            select(ScanProfile)
            .where(
                ScanProfile.organisation_id == actor.organisation_id,
                ScanProfile.id == scan_profile_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if profile.retired_at is not None:
        _fail(409, "PROVENANCE_PROFILE_RETIRED", "The scan profile is retired.")
    checked_profile = ScanProfileV1.model_validate(profile.profile_snapshot)
    if checked_profile.subject_type != scope_subject_type:
        _fail(422, "PROVENANCE_INVALID", "The trust target does not match the profile.")
    if repository_id is not None:
        _same_tenant(
            session.scalar(
                select(Repository).where(
                    Repository.organisation_id == actor.organisation_id,
                    Repository.id == repository_id,
                )
            ),
            actor,
        )
        if (
            scope_subject_type not in {"repository", "filesystem"}
            or scope_subject_identity is not None
        ):
            _fail(422, "PROVENANCE_INVALID", "The repository trust target is invalid.")
    elif (
        scope_subject_type
        not in {"artifact", "image", "sbom", "runtime_image", "assessment_source"}
        or not isinstance(scope_subject_identity, str)
        or not scope_subject_identity.startswith("sha256:")
        or not _HEX64.fullmatch(scope_subject_identity[7:])
    ):
        _fail(422, "PROVENANCE_INVALID", "The immutable trust target is invalid.")
    for identity_id in (
        issuer_service_identity_id,
        report_uploader_service_identity_id,
        receipt_producer_service_identity_id,
    ):
        _active_service(session, actor.organisation_id, identity_id)
    row = ScanProfileTrust(
        id=new_id(),
        organisation_id=actor.organisation_id,
        repository_id=repository_id,
        scan_profile_id=scan_profile_id,
        scope_subject_type=scope_subject_type,
        scope_subject_identity=scope_subject_identity,
        issuer_service_identity_id=issuer_service_identity_id,
        report_uploader_service_identity_id=report_uploader_service_identity_id,
        receipt_producer_service_identity_id=receipt_producer_service_identity_id,
        granted_by_actor_type=actor.actor_type,
        granted_by_actor_id=actor.actor_id,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.scan_profile_trust.granted",
        target_type="scan_profile_trust",
        target_id=row.id,
        payload={
            "scan_profile_id": scan_profile_id,
            "repository_id": repository_id,
            "scope_subject_type": scope_subject_type,
            "issuer_service_identity_id": issuer_service_identity_id,
            "report_uploader_service_identity_id": report_uploader_service_identity_id,
            "receipt_producer_service_identity_id": receipt_producer_service_identity_id,
            **(
                {}
                if authorized_by_grant is None
                else {"authorized_by_grant": authorized_by_grant}
            ),
        },
    )
    return row


def _next_counter(
    session: Session, counter_model: type, where: dict[str, object]
) -> tuple[Any, int]:
    row = session.scalar(select(counter_model).filter_by(**where).with_for_update())
    if row is None and counter_model is ImmutableTargetRunCounter:
        dialect = session.get_bind().dialect.name
        statement = (pg_insert if dialect == "postgresql" else sqlite_insert)(
            counter_model
        ).values(id=new_id(), **where, last_sequence=0)
        statement = statement.on_conflict_do_nothing(
            index_elements=[
                "organisation_id",
                "scan_profile_id",
                "subject_type",
                "subject_identity",
            ]
        )
        session.execute(statement)
        row = session.scalar(select(counter_model).filter_by(**where).with_for_update())
    if row is None:
        _fail(
            409,
            "PROVENANCE_COUNTER_MISSING",
            "The assessment sequence counter is unavailable.",
        )
    row.last_sequence += 1
    session.flush()
    return row, row.last_sequence


def _next_immutable_digest_counter(
    session: Session,
    *,
    organisation_id: str,
    scan_profile_id: str,
    profile_digest: str,
    subject_type: str,
    subject_identity: str,
) -> tuple[ImmutableTargetDigestRunCounter, int]:
    where: dict[str, object] = {
        "organisation_id": organisation_id,
        "profile_digest": profile_digest,
        "subject_type": subject_type,
        "subject_identity": subject_identity,
    }
    row = session.scalar(
        select(ImmutableTargetDigestRunCounter).filter_by(**where).with_for_update()
    )
    if row is None:
        # Runs issued before this digest-keyed counter was introduced only
        # participated in the profile-keyed UNIQUE constraint. Seed above the
        # persisted immutable-run high-water mark so issuing under the same
        # profile cannot collide with one of those preserved rows. A seed does
        # not make those pointer-less runs authoritative for cross-profile
        # ordering; it only keeps the database uniqueness constraint intact.
        prior_sequence = session.scalar(
            select(func.coalesce(func.max(IssuedScanRun.assessment_sequence), 0))
            .join(
                ScanProfile,
                (ScanProfile.organisation_id == IssuedScanRun.organisation_id)
                & (ScanProfile.id == IssuedScanRun.scan_profile_id),
            )
            .where(
                IssuedScanRun.organisation_id == organisation_id,
                ScanProfile.profile_digest == profile_digest,
                IssuedScanRun.subject_type == subject_type,
                IssuedScanRun.subject_identity == subject_identity,
                IssuedScanRun.repository_id.is_(None),
            )
        )
        dialect = session.get_bind().dialect.name
        statement = (pg_insert if dialect == "postgresql" else sqlite_insert)(
            ImmutableTargetDigestRunCounter
        ).values(
            id=new_id(),
            **where,
            scan_profile_id=scan_profile_id,
            last_sequence=int(prior_sequence or 0),
        )
        statement = statement.on_conflict_do_nothing(
            index_elements=[
                "organisation_id",
                "profile_digest",
                "subject_type",
                "subject_identity",
            ]
        )
        session.execute(statement)
        row = session.scalar(
            select(ImmutableTargetDigestRunCounter).filter_by(**where).with_for_update()
        )
    if row is None:
        _fail(
            409,
            "PROVENANCE_COUNTER_MISSING",
            "The assessment sequence counter is unavailable.",
        )
    row.last_sequence += 1
    session.flush()
    return row, row.last_sequence


def issue_scan_run(
    session: Session,
    actor: Actor,
    *,
    trust_id: str,
    branch_head_event_id: str | None = None,
    subject_type: str | None = None,
    subject_identity: str | None = None,
    expires_in_seconds: int = 900,
    runtime_authorized: bool = False,
    assessment_authorized: bool = False,
) -> IssuedScanRun:
    if subject_type == "assessment_source" and not assessment_authorized:
        _fail(
            403,
            "PROVENANCE_ASSESSMENT_LEASE_REQUIRED",
            "An assessment lease is required.",
        )
    if subject_type == "runtime_image" and not runtime_authorized:
        _fail(403, "PROVENANCE_RUNTIME_LEASE_REQUIRED", "A runtime lease is required.")
    _scope(actor, "scan-runs:write", allow_admin=False)
    issuer_id = _require_service(actor)
    if type(expires_in_seconds) is not int or not 1 <= expires_in_seconds <= 900:
        _fail(422, "PROVENANCE_INVALID", "The run expiry is invalid.")
    trust = _same_tenant(
        session.scalar(
            select(ScanProfileTrust)
            .where(
                ScanProfileTrust.organisation_id == actor.organisation_id,
                ScanProfileTrust.id == trust_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if trust.scope_subject_type == "assessment_source" and not assessment_authorized:
        _fail(
            403,
            "PROVENANCE_ASSESSMENT_LEASE_REQUIRED",
            "An assessment lease is required.",
        )
    if trust.scope_subject_type == "runtime_image" and not runtime_authorized:
        _fail(403, "PROVENANCE_RUNTIME_LEASE_REQUIRED", "A runtime lease is required.")
    if trust.revoked_at is not None or trust.issuer_service_identity_id != issuer_id:
        _fail(
            403,
            "PROVENANCE_TRUST_REQUIRED",
            "The run issuer is not trusted for this target.",
        )
    _active_service(session, actor.organisation_id, issuer_id)
    _active_service(
        session, actor.organisation_id, trust.report_uploader_service_identity_id
    )
    _active_service(
        session, actor.organisation_id, trust.receipt_producer_service_identity_id
    )
    profile_row = _same_tenant(
        session.scalar(
            select(ScanProfile)
            .where(
                ScanProfile.organisation_id == actor.organisation_id,
                ScanProfile.id == trust.scan_profile_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if profile_row.retired_at is not None:
        _fail(409, "PROVENANCE_PROFILE_RETIRED", "The scan profile is retired.")
    profile = ScanProfileV1.model_validate(profile_row.profile_snapshot)
    now = datetime.now(UTC)
    expires = now + timedelta(seconds=expires_in_seconds)
    run_id = new_id()
    branch_id: str | None = None
    revision_id: str | None = None
    repository_id = trust.repository_id
    head_event: RepositoryBranchHeadEvent | None = None
    immutable_counter_id: str | None = None
    immutable_digest_counter_id: str | None = None
    generation: int | None = None
    sequence_domain = "repository-branch-generation-v1"
    if repository_id is not None:
        if branch_head_event_id is None:
            _fail(422, "PROVENANCE_INVALID", "A verified branch head is required.")
        head_event = _same_tenant(
            session.scalar(
                select(RepositoryBranchHeadEvent).where(
                    RepositoryBranchHeadEvent.organisation_id == actor.organisation_id,
                    RepositoryBranchHeadEvent.repository_id == repository_id,
                    RepositoryBranchHeadEvent.id == branch_head_event_id,
                )
            ),
            actor,
        )
        branch_id = head_event.branch_id
        revision_id = head_event.revision_id
        generation = head_event.generation
        revision = _same_tenant(
            session.scalar(
                select(RepositoryRevision).where(
                    RepositoryRevision.organisation_id == actor.organisation_id,
                    RepositoryRevision.repository_id == repository_id,
                    RepositoryRevision.id == revision_id,
                )
            ),
            actor,
        )
        object_identity = f"git:{revision.object_format}:{revision.revision}"
        chosen_type = subject_type or trust.scope_subject_type
        if chosen_type != trust.scope_subject_type or (
            subject_identity is not None and subject_identity != object_identity
        ):
            _fail(
                422,
                "PROVENANCE_INVALID",
                "The run target does not match its verified revision.",
            )
        subject_identity = object_identity
        _, sequence = _next_counter(
            session,
            RepositoryBranchRunCounter,
            {
                "organisation_id": actor.organisation_id,
                "branch_id": branch_id,
                "generation": generation,
            },
        )
    else:
        chosen_type = subject_type or trust.scope_subject_type
        if (
            chosen_type != trust.scope_subject_type
            or subject_identity != trust.scope_subject_identity
        ):
            _fail(
                422,
                "PROVENANCE_INVALID",
                "The run target does not match its immutable trust.",
            )
        subject_identity = trust.scope_subject_identity
        if subject_identity is None:
            _fail(
                422,
                "PROVENANCE_INVALID",
                "The immutable trust has no exact target identity.",
            )
        counter, _ = _next_counter(
            session,
            ImmutableTargetRunCounter,
            {
                "organisation_id": actor.organisation_id,
                "scan_profile_id": trust.scan_profile_id,
                "subject_type": chosen_type,
                "subject_identity": subject_identity,
            },
        )
        immutable_counter_id = counter.id
        digest_counter, sequence = _next_immutable_digest_counter(
            session,
            organisation_id=actor.organisation_id,
            scan_profile_id=profile_row.id,
            profile_digest=profile_row.profile_digest,
            subject_type=chosen_type,
            subject_identity=subject_identity,
        )
        immutable_digest_counter_id = digest_counter.id
        sequence_domain = "immutable-target-profile-digest-v1"
    run = IssuedScanRunV1.model_validate(
        {
            "schemaVersion": "issued-scan-run-v1",
            "organizationId": actor.organisation_id,
            "runId": run_id,
            "profile": profile.model_dump(
                mode="json", by_alias=True, exclude_none=False
            ),
            "profileDigest": profile_row.profile_digest,
            "receiptProducerId": trust.receipt_producer_service_identity_id,
            "repositoryId": repository_id,
            "revisionId": revision_id,
            "branchId": branch_id,
            "branchGeneration": generation,
            "assessmentSequence": sequence,
            "subjectType": chosen_type,
            "subjectIdentity": subject_identity,
            "issuedAt": now,
            "expiresAt": expires,
        }
    )
    run_snapshot = run.model_dump(mode="json", by_alias=True, exclude_none=False)
    run_digest = hashlib.sha256(
        json.dumps(
            run_snapshot,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    ).hexdigest()
    row = IssuedScanRun(
        id=run_id,
        organisation_id=actor.organisation_id,
        scan_profile_id=profile_row.id,
        profile_digest=profile_row.profile_digest,
        profile_snapshot=profile_row.profile_snapshot,
        trust_id=trust.id,
        trust_subject_type=trust.scope_subject_type,
        trust_subject_identity=trust.scope_subject_identity,
        immutable_target_counter_id=immutable_counter_id,
        immutable_target_digest_counter_id=immutable_digest_counter_id,
        issuer_service_identity_id=issuer_id,
        report_uploader_service_identity_id=trust.report_uploader_service_identity_id,
        receipt_producer_service_identity_id=trust.receipt_producer_service_identity_id,
        subject_type=chosen_type,
        subject_identity=subject_identity,
        repository_id=repository_id,
        repository_revision_id=revision_id,
        branch_id=branch_id,
        branch_head_event_id=head_event.id if head_event else None,
        branch_generation=generation,
        assessment_sequence=sequence,
        run_digest=run_digest,
        run_snapshot=run_snapshot,
        issued_at=now,
        expires_at=expires,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.scan_run.issued",
        target_type="issued_scan_run",
        target_id=row.id,
        payload={
            "trust_id": trust.id,
            "profile_digest": profile_row.profile_digest,
            "subject_type": chosen_type,
            "subject_identity": subject_identity,
            "repository_id": repository_id,
            "branch_id": branch_id,
            "branch_generation": generation,
            "assessment_sequence": sequence,
            "assessment_sequence_domain": sequence_domain,
        },
    )
    return row


def get_scan_run_status(
    session: Session, actor: Actor, *, run_id: str
) -> dict[str, object]:
    _scope(actor, "scan-runs:write", allow_admin=False)
    issuer_id = _require_service(actor)
    postgres = session.get_bind().dialect.name == "postgresql"
    if postgres and session.connection().get_isolation_level() != "READ COMMITTED":
        _fail(503, "PROVENANCE_UNAVAILABLE", "The scan run status is unavailable.")
    run = _same_tenant(
        session.scalar(
            select(IssuedScanRun)
            .where(
                IssuedScanRun.organisation_id == actor.organisation_id,
                IssuedScanRun.id == run_id,
                IssuedScanRun.issuer_service_identity_id == issuer_id,
            )
            .with_for_update()
        ),
        actor,
    )
    _active_service(session, actor.organisation_id, issuer_id)
    # A fresh statement snapshot sees an ingest that committed while we waited
    # on the run lock. An outer join in the locking statement cannot see it.
    scan = session.execute(
        select(Scan.id, Scan.status, Scan.receipt_id, Scan.evidence_id).where(
            Scan.organisation_id == run.organisation_id, Scan.issued_run_id == run.id
        )
    ).one_or_none()
    api_now = datetime.now(UTC)
    server_now = api_now
    if postgres:
        # Also respect the wall clock used by ingest when there is clock skew.
        db_now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        server_now = min(api_now, _utc(db_now))
    expires_at = _utc(run.expires_at)
    return {
        "scanRunId": run.id,
        "repositoryId": run.repository_id,
        "branchHeadEventId": run.branch_head_event_id,
        "scanId": scan.id if scan is not None else None,
        "scanStatus": scan.status if scan is not None else None,
        "receiptId": scan.receipt_id if scan is not None else None,
        "evidenceId": scan.evidence_id if scan is not None else None,
        "expiresAt": expires_at.isoformat().replace("+00:00", "Z"),
        "serverExpired": expires_at <= server_now,
        "cancelledAt": _utc(run.cancelled_at).isoformat().replace("+00:00", "Z")
        if run.cancelled_at is not None
        else None,
    }


def accept_scan_run_receipt(
    session: Session,
    actor: Actor,
    *,
    run_id: str,
    receipt: TrustedRunReceiptV1,
    runtime_authorized: bool = False,
    assessment_authorized: bool = False,
) -> ScanRunReceipt:
    _scope(actor, "scan-receipts:write", allow_admin=False)
    producer_id = _require_service(actor)
    run = _same_tenant(
        session.scalar(
            select(IssuedScanRun)
            .where(
                IssuedScanRun.organisation_id == actor.organisation_id,
                IssuedScanRun.id == run_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if run.subject_type == "assessment_source" and not assessment_authorized:
        _fail(
            403,
            "PROVENANCE_ASSESSMENT_LEASE_REQUIRED",
            "An assessment lease is required.",
        )
    if run.subject_type == "runtime_image" and not runtime_authorized:
        _fail(403, "PROVENANCE_RUNTIME_LEASE_REQUIRED", "A runtime lease is required.")
    if run.receipt_producer_service_identity_id != producer_id:
        _fail(
            403,
            "PROVENANCE_RECEIPT_PRODUCER_REQUIRED",
            "The receipt producer is not trusted for this run.",
        )
    _active_service(session, actor.organisation_id, producer_id)
    if not isinstance(receipt, TrustedRunReceiptV1):
        _fail(422, "PROVENANCE_INVALID", "The receipt is invalid.")
    if (
        receipt.organization_id != actor.organisation_id
        or receipt.run_id != run.id
        or receipt.producer_id != producer_id
        or receipt.profile_digest != run.profile_digest
        or receipt.subject_type != run.subject_type
        or receipt.subject_identity != run.subject_identity
    ):
        _fail(
            409,
            "PROVENANCE_RECEIPT_MISMATCH",
            "The receipt does not match the issued run.",
        )
    existing = session.scalar(
        select(ScanRunReceipt).where(
            ScanRunReceipt.organisation_id == actor.organisation_id,
            ScanRunReceipt.issued_scan_run_id == run.id,
        )
    )
    digest = receipt_digest(receipt)
    if existing is not None:
        if existing.receipt_digest == digest and existing.id == receipt.receipt_id:
            return existing
        _fail(
            409,
            "PROVENANCE_RECEIPT_CONFLICT",
            "A different receipt is already accepted for this run.",
        )
    now = datetime.now(UTC)
    if run.cancelled_at is not None or _utc(run.expires_at) <= now:
        _fail(409, "PROVENANCE_RUN_UNAVAILABLE", "The run is expired or cancelled.")
    try:
        profile = ScanProfileV1.model_validate(run.profile_snapshot)
    except ScanProvenanceError, ValueError, TypeError:
        _fail(
            409,
            "PROVENANCE_SNAPSHOT_INVALID",
            "The persisted profile snapshot is invalid.",
        )
    if (
        scan_profile_digest(profile) != run.profile_digest
        or profile.model_dump(mode="json", by_alias=True, exclude_none=False)
        != run.profile_snapshot
        or _utc(receipt.started_at) < _utc(run.issued_at)
        or _utc(receipt.completed_at) > _utc(run.expires_at)
        or any(
            item.analyzer not in profile.enabled_analyzers
            for item in receipt.analyzer_outcomes
        )
    ):
        _fail(
            409,
            "PROVENANCE_RECEIPT_MISMATCH",
            "The receipt does not match the issued run.",
        )
    receipt_snapshot = receipt.model_dump(
        mode="json", by_alias=True, exclude_none=False
    )
    row = ScanRunReceipt(
        id=receipt.receipt_id,
        organisation_id=actor.organisation_id,
        issued_scan_run_id=run.id,
        receipt_producer_service_identity_id=producer_id,
        profile_digest=receipt.profile_digest,
        subject_type=receipt.subject_type,
        subject_identity=receipt.subject_identity,
        report_digest=f"sha256:{receipt.report_sha256}",
        report_size_bytes=receipt.report_size_bytes,
        source_started_at=receipt.started_at,
        source_completed_at=receipt.completed_at,
        outcome=receipt.outcome,
        analyzer_outcomes=[
            item.model_dump(mode="json", by_alias=True)
            for item in receipt.analyzer_outcomes
        ],
        receipt_digest=digest,
        receipt_snapshot=receipt_snapshot,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        actor,
        action="provenance.scan_run.receipt_accepted",
        target_type="scan_run_receipt",
        target_id=row.id,
        payload={
            "issued_scan_run_id": run.id,
            "report_digest": row.report_digest,
            "report_size_bytes": row.report_size_bytes,
            "receipt_digest": row.receipt_digest,
        },
    )
    return row


def load_scan_binding(
    session: Session, actor: Actor, *, run_id: str, receipt_id: str
) -> tuple[IssuedScanRun, ScanRunReceipt, ScanProfile]:
    """Validate stored snapshots and uploader identity before v2 report admission."""
    _require_service(actor)
    run = _same_tenant(
        session.scalar(
            select(IssuedScanRun).where(
                IssuedScanRun.organisation_id == actor.organisation_id,
                IssuedScanRun.id == run_id,
            )
        ),
        actor,
    )
    receipt = _same_tenant(
        session.scalar(
            select(ScanRunReceipt).where(
                ScanRunReceipt.organisation_id == actor.organisation_id,
                ScanRunReceipt.id == receipt_id,
                ScanRunReceipt.issued_scan_run_id == run.id,
            )
        ),
        actor,
    )
    profile = _same_tenant(
        session.scalar(
            select(ScanProfile).where(
                ScanProfile.organisation_id == actor.organisation_id,
                ScanProfile.id == run.scan_profile_id,
            )
        ),
        actor,
    )
    if actor.actor_id != run.report_uploader_service_identity_id:
        _fail(
            403,
            "PROVENANCE_UPLOADER_REQUIRED",
            "The uploader is not trusted for this run.",
        )
    try:
        profile_value = ScanProfileV1.model_validate(profile.profile_snapshot)
        run_value = IssuedScanRunV1.model_validate(run.run_snapshot)
        receipt_value = TrustedRunReceiptV1.model_validate(receipt.receipt_snapshot)
    except ScanProvenanceError, ValueError, TypeError:
        _fail(
            409,
            "PROVENANCE_SNAPSHOT_INVALID",
            "The persisted provenance snapshot is invalid.",
        )
    if (
        profile_value.model_dump(mode="json", by_alias=True, exclude_none=False)
        != run_value.profile.model_dump(mode="json", by_alias=True, exclude_none=False)
        or scan_profile_digest(profile_value) != profile.profile_digest
        or run_value.run_id != run.id
        or run_value.profile_digest != run.profile_digest
        or run_value.organization_id != run.organisation_id
        or receipt_value.receipt_id != receipt.id
        or receipt_value.run_id != run.id
        or receipt_value.organization_id != run.organisation_id
        or receipt_value.profile_digest != run.profile_digest
        or receipt_value.report_sha256 != receipt.report_digest.removeprefix("sha256:")
        or receipt_value.report_size_bytes != receipt.report_size_bytes
        or receipt_digest(receipt_value) != receipt.receipt_digest
        or receipt_value.producer_id != run.receipt_producer_service_identity_id
    ):
        _fail(
            409,
            "PROVENANCE_SNAPSHOT_INVALID",
            "The persisted provenance snapshot is invalid.",
        )
    return run, receipt, profile


def retire_scan_profile(
    session: Session, actor: Actor, *, profile_id: str
) -> ScanProfile:
    _scope(actor, "scan-profiles:write")
    row = _same_tenant(
        session.scalar(
            select(ScanProfile)
            .where(
                ScanProfile.organisation_id == actor.organisation_id,
                ScanProfile.id == profile_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if row.retired_at is None:
        row.retired_at = datetime.now(UTC)
        row.retired_by_actor_type = actor.actor_type
        row.retired_by_actor_id = actor.actor_id
        session.flush()
        _audit(
            session,
            actor,
            action="provenance.scan_profile.retired",
            target_type="scan_profile",
            target_id=row.id,
            payload={"profile_digest": row.profile_digest},
        )
    return row


def revoke_scan_profile_trust(
    session: Session, actor: Actor, *, trust_id: str
) -> ScanProfileTrust:
    _scope(actor, "scan-profiles:write")
    row = _same_tenant(
        session.scalar(
            select(ScanProfileTrust)
            .where(
                ScanProfileTrust.organisation_id == actor.organisation_id,
                ScanProfileTrust.id == trust_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        row.revoked_by_actor_type = actor.actor_type
        row.revoked_by_actor_id = actor.actor_id
        session.flush()
        _audit(
            session,
            actor,
            action="provenance.scan_profile_trust.revoked",
            target_type="scan_profile_trust",
            target_id=row.id,
            payload={"scan_profile_id": row.scan_profile_id},
        )
    return row


def cancel_scan_run(session: Session, actor: Actor, *, run_id: str) -> IssuedScanRun:
    _scope(actor, "scan-runs:write")
    row = _same_tenant(
        session.scalar(
            select(IssuedScanRun)
            .where(
                IssuedScanRun.organisation_id == actor.organisation_id,
                IssuedScanRun.id == run_id,
            )
            .with_for_update()
        ),
        actor,
    )
    if row.cancelled_at is None:
        row.cancelled_at = datetime.now(UTC)
        row.cancelled_by_actor_type = actor.actor_type
        row.cancelled_by_actor_id = actor.actor_id
        session.flush()
        _audit(
            session,
            actor,
            action="provenance.scan_run.cancelled",
            target_type="issued_scan_run",
            target_id=row.id,
            payload={"run_digest": row.run_digest},
        )
    return row


__all__ = [
    "ProvenanceError",
    "accept_scan_run_receipt",
    "add_inventory_verifier",
    "advance_repository_branch_head",
    "cancel_scan_run",
    "create_project",
    "create_repository",
    "create_repository_branch",
    "create_scan_profile",
    "create_scan_profile_trust",
    "get_repository_branch_head",
    "get_scan_run_status",
    "issue_scan_run",
    "load_scan_binding",
    "register_repository_revision",
    "revoke_inventory_verifier",
    "retire_scan_profile",
    "revoke_scan_profile_trust",
    "set_repository_branch_tracking",
]
