"""Register retained SBOM evidence against a subject and read the inventory (S01/S02).

Registration is synchronous and bounded by the parser's limits: the original
document stays in evidence storage, unchanged, and each SBOM row is one
adapter-versioned, deterministic projection of it. Registering the same
evidence for the same subject again returns the current projection.
Reprocessing with a newer adapter adds a projection that supersedes the
previous one; nothing is rewritten. Component presence is inventory; it
creates no Finding and says nothing about reachability.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session, aliased

from repocheck_api.models import (
    AuditEvent,
    Component,
    ComponentDependency,
    ComponentOccurrence,
    EvidenceObject,
    RepositoryRevision,
    Sbom,
    new_id,
)
from repocheck_api.supply_chain.adapters import (
    DEFAULT_ENABLED,
    current_adapter,
    parse_current,
    parse_with,
)
from repocheck_api.supply_chain.common import (
    MAX_DOCUMENT_BYTES,
    ParsedSbom,
    SbomError,
)

LIST_LIMIT = 100
VERSION_LIMIT = 20
COMPONENT_PAGE_LIMIT = 500
USAGE_LIMIT = 200
DEPENDS_ON_LIMIT = 50
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_LOOKUP_CHUNK = 500


class SupplyChainError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


class VerifiedReader(Protocol):
    def get_verified(
        self, key: str, *, sha256: str, size_bytes: int, max_bytes: int = ...
    ) -> object: ...


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _subject(
    session: Session,
    organisation_id: str,
    artifact_digest: str | None,
    repository_id: str | None,
    revision: str | None,
) -> tuple[str, str, str | None, str | None]:
    """Return (kind, identity, repository_id, revision_id); exactly one form."""
    if artifact_digest is not None:
        if repository_id is not None or revision is not None:
            raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
        if not _DIGEST.fullmatch(artifact_digest):
            raise SupplyChainError(400, "SBOM_SUBJECT_INVALID")
        return "artifact", artifact_digest, None, None
    if repository_id is None or revision is None or not _REVISION.fullmatch(revision):
        raise SupplyChainError(400, "SBOM_SUBJECT_INVALID")
    row = session.scalar(
        select(RepositoryRevision).where(
            RepositoryRevision.organisation_id == organisation_id,
            RepositoryRevision.repository_id == repository_id,
            RepositoryRevision.revision == revision,
        )
    )
    if row is None:
        raise SupplyChainError(400, "SBOM_SUBJECT_INVALID")
    return (
        "repository_revision",
        f"git:{row.object_format}:{row.revision}",
        repository_id,
        row.id,
    )


def _read(reader: VerifiedReader, evidence: EvidenceObject) -> bytes:
    try:
        stream = reader.get_verified(
            evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            max_bytes=MAX_DOCUMENT_BYTES,
        )
        try:
            data = stream.read()  # type: ignore[attr-defined]
        finally:
            close = getattr(stream, "close", None)
            if close is not None:
                close()
    except Exception:
        # Store errors never reach the client; the bytes were not verified.
        raise SupplyChainError(503, "SBOM_EVIDENCE_UNAVAILABLE") from None
    if not isinstance(data, bytes) or len(data) != evidence.size_bytes:
        raise SupplyChainError(503, "SBOM_EVIDENCE_UNAVAILABLE")
    return data


def _current_filter():
    """Projections that no newer projection supersedes."""
    newer = aliased(Sbom)
    return ~exists().where(
        newer.organisation_id == Sbom.organisation_id,
        newer.supersedes_sbom_id == Sbom.id,
    )


def _evidence(
    session: Session, organisation_id: str, evidence_id: str
) -> EvidenceObject:
    evidence = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == organisation_id,
            EvidenceObject.id == evidence_id,
        )
    )
    if evidence is None:
        raise SupplyChainError(404, "SBOM_NOT_FOUND")
    if evidence.evidence_class != "sbom":
        raise SupplyChainError(400, "SBOM_EVIDENCE_INVALID")
    if evidence.size_bytes > MAX_DOCUMENT_BYTES:
        raise SupplyChainError(400, "SBOM_LIMIT_EXCEEDED")
    return evidence


def _parse(call) -> ParsedSbom:
    try:
        return call()
    except SbomError as exc:
        status = 503 if exc.code == "SBOM_ADAPTER_UNAVAILABLE" else 400
        raise SupplyChainError(status, exc.code) from None


def _project(
    session: Session,
    *,
    organisation_id: str,
    evidence: EvidenceObject,
    subject: tuple[str, str, str | None, str | None],
    parsed: ParsedSbom,
    actor_type: str,
    actor_id: str,
    request_id: str,
    now: datetime,
    supersedes: Sbom | None,
) -> Sbom:
    kind, identity, subject_repository, revision_id = subject
    sbom = Sbom(
        id=new_id(),
        organisation_id=organisation_id,
        evidence_id=evidence.id,
        subject_kind=kind,
        subject_identity=identity,
        repository_id=subject_repository,
        repository_revision_id=revision_id,
        format=parsed.format,
        spec_version=parsed.spec_version,
        adapter_version=parsed.adapter_version,
        serial_number=parsed.serial_number,
        component_count=len(parsed.components),
        dependency_count=len(parsed.edges),
        skipped_count=parsed.skipped,
        cycle_count=parsed.cycles,
        ignored_count=parsed.ignored,
        supersedes_sbom_id=supersedes.id if supersedes is not None else None,
        warnings=list(parsed.warnings),
        registered_by_actor_type=actor_type,
        registered_by_actor_id=actor_id,
        created_at=now,
    )
    session.add(sbom)
    session.flush()

    # Tenant-wide component identities, created once and reused.
    keys = sorted({component.identity_key for component in parsed.components})
    component_ids: dict[str, str] = {}
    for start in range(0, len(keys), _LOOKUP_CHUNK):
        chunk = keys[start : start + _LOOKUP_CHUNK]
        component_ids.update(
            session.execute(
                select(Component.identity_key, Component.id).where(
                    Component.organisation_id == organisation_id,
                    Component.identity_key.in_(chunk),
                )
            )
            .tuples()
            .all()
        )
    occurrence_ids: dict[str, str] = {}
    for parsed_component in parsed.components:
        component_id = component_ids.get(parsed_component.identity_key)
        if component_id is None:
            component_id = new_id()
            session.add(
                Component(
                    id=component_id,
                    organisation_id=organisation_id,
                    identity_key=parsed_component.identity_key,
                    purl=parsed_component.purl,
                    ecosystem=parsed_component.ecosystem,
                    group=parsed_component.group,
                    name=parsed_component.name,
                    version=parsed_component.version,
                    created_at=now,
                )
            )
            component_ids[parsed_component.identity_key] = component_id
        occurrence_id = new_id()
        occurrence_ids[parsed_component.bom_ref] = occurrence_id
        session.add(
            ComponentOccurrence(
                id=occurrence_id,
                organisation_id=organisation_id,
                sbom_id=sbom.id,
                component_id=component_id,
                bom_ref=parsed_component.bom_ref,
                is_root=parsed_component.is_root,
                direct=None
                if parsed.direct_refs is None or parsed_component.is_root
                else parsed_component.bom_ref in parsed.direct_refs,
                scope=parsed_component.scope,
                licenses=list(parsed_component.licenses),
            )
        )
    session.flush()
    session.add_all(
        ComponentDependency(
            organisation_id=organisation_id,
            sbom_id=sbom.id,
            from_occurrence_id=occurrence_ids[source],
            to_occurrence_id=occurrence_ids[target],
        )
        for source, target in parsed.edges
    )
    session.add(
        AuditEvent(
            id=new_id(),
            organisation_id=organisation_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action="sbom.reprocessed" if supersedes is not None else "sbom.registered",
            target_type="sbom",
            target_id=sbom.id,
            request_id=request_id,
            payload={
                "evidenceId": evidence.id,
                "subjectKind": kind,
                "subjectIdentity": identity,
                "format": parsed.format,
                "specVersion": parsed.spec_version,
                "adapterVersion": parsed.adapter_version,
                "supersedes": supersedes.id if supersedes is not None else None,
                "components": len(parsed.components),
                "dependencies": len(parsed.edges),
                "skipped": parsed.skipped,
                "ignored": parsed.ignored,
                "cycles": parsed.cycles,
            },
            occurred_at=now,
        )
    )
    session.flush()
    return sbom


def register_sbom(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    evidence_id: str,
    artifact_digest: str | None,
    repository_id: str | None,
    revision: str | None,
    reader: VerifiedReader,
    request_id: str,
    enabled_adapters: tuple[str, ...] = DEFAULT_ENABLED,
    now: datetime | None = None,
) -> tuple[dict[str, object], bool]:
    """Return (current sbom, created). The caller owns the transaction."""
    current = now or datetime.now(UTC)
    evidence = _evidence(session, organisation_id, evidence_id)
    subject = _subject(
        session, organisation_id, artifact_digest, repository_id, revision
    )
    existing = session.scalar(
        select(Sbom).where(
            Sbom.organisation_id == organisation_id,
            Sbom.evidence_id == evidence.id,
            Sbom.subject_identity == subject[1],
            _current_filter(),
        )
    )
    if existing is not None:
        # Upgrading an existing projection is an explicit reprocess, never a
        # side effect of registering again.
        return sbom_detail(
            session, organisation_id=organisation_id, sbom_id=existing.id
        ), False
    data = _read(reader, evidence)
    parsed = _parse(lambda: parse_current(data, enabled_adapters))
    sbom = _project(
        session,
        organisation_id=organisation_id,
        evidence=evidence,
        subject=subject,
        parsed=parsed,
        actor_type=actor_type,
        actor_id=actor_id,
        request_id=request_id,
        now=current,
        supersedes=None,
    )
    return sbom_detail(session, organisation_id=organisation_id, sbom_id=sbom.id), True


def reprocess_sbom(
    session: Session,
    *,
    organisation_id: str,
    sbom_id: str,
    actor_type: str,
    actor_id: str,
    reader: VerifiedReader,
    request_id: str,
    enabled_adapters: tuple[str, ...] = DEFAULT_ENABLED,
    now: datetime | None = None,
) -> dict[str, object]:
    """Project the retained document again with the current adapter version.

    Only the current projection can be reprocessed, and only when a newer
    adapter version is enabled for its format. The previous projection is kept
    unchanged; the new one records that it supersedes it.
    """
    current = now or datetime.now(UTC)
    previous = session.scalar(
        select(Sbom)
        .where(Sbom.organisation_id == organisation_id, Sbom.id == sbom_id)
        .with_for_update()
    )
    if previous is None:
        raise SupplyChainError(404, "SBOM_NOT_FOUND")
    if session.scalar(
        select(Sbom.id).where(
            Sbom.organisation_id == organisation_id,
            Sbom.supersedes_sbom_id == previous.id,
        )
    ):
        raise SupplyChainError(409, "SBOM_SUPERSEDED")
    try:
        target = current_adapter(previous.format, enabled_adapters)
    except SbomError as exc:
        raise SupplyChainError(503, exc.code) from None
    if target == previous.adapter_version:
        raise SupplyChainError(409, "SBOM_ALREADY_CURRENT")
    evidence = _evidence(session, organisation_id, previous.evidence_id)
    data = _read(reader, evidence)
    parsed = _parse(lambda: parse_with(data, target))
    sbom = _project(
        session,
        organisation_id=organisation_id,
        evidence=evidence,
        subject=(
            previous.subject_kind,
            previous.subject_identity,
            previous.repository_id,
            previous.repository_revision_id,
        ),
        parsed=parsed,
        actor_type=actor_type,
        actor_id=actor_id,
        request_id=request_id,
        now=current,
        supersedes=previous,
    )
    return sbom_detail(session, organisation_id=organisation_id, sbom_id=sbom.id)


def stale_sbom_ids(
    session: Session,
    *,
    organisation_id: str,
    enabled_adapters: tuple[str, ...] = DEFAULT_ENABLED,
    limit: int = 100,
) -> list[str]:
    """Current projections whose adapter is older than the current one, oldest first."""
    stale: list[str] = []
    for sbom_id, document_format, adapter in session.execute(
        select(Sbom.id, Sbom.format, Sbom.adapter_version)
        .where(Sbom.organisation_id == organisation_id, _current_filter())
        .order_by(Sbom.created_at, Sbom.id)
    ).tuples():
        try:
            target = current_adapter(document_format, enabled_adapters)
        except SbomError:
            continue
        if target != adapter:
            stale.append(sbom_id)
            if len(stale) >= limit:
                break
    return stale


def _summary(sbom: Sbom) -> dict[str, object]:
    return {
        "sbomId": sbom.id,
        "evidenceId": sbom.evidence_id,
        "subjectKind": sbom.subject_kind,
        "subjectIdentity": sbom.subject_identity,
        "repositoryId": sbom.repository_id,
        "format": sbom.format,
        "specVersion": sbom.spec_version,
        "adapterVersion": sbom.adapter_version,
        "componentCount": sbom.component_count,
        "dependencyCount": sbom.dependency_count,
        "skippedCount": sbom.skipped_count,
        "cycleCount": sbom.cycle_count,
        "ignoredCount": sbom.ignored_count,
        "supersedesSbomId": sbom.supersedes_sbom_id,
        "warnings": list(sbom.warnings),
        "createdAt": _utc(sbom.created_at).isoformat(),
    }


def list_sboms(session: Session, *, organisation_id: str) -> dict[str, object]:
    rows = session.scalars(
        select(Sbom)
        .where(Sbom.organisation_id == organisation_id, _current_filter())
        .order_by(Sbom.created_at.desc(), Sbom.id.desc())
        .limit(LIST_LIMIT + 1)
    ).all()
    return {
        "items": [_summary(row) for row in rows[:LIST_LIMIT]],
        "truncated": len(rows) > LIST_LIMIT,
    }


def _sbom(session: Session, organisation_id: str, sbom_id: str) -> Sbom:
    row = session.scalar(
        select(Sbom).where(Sbom.organisation_id == organisation_id, Sbom.id == sbom_id)
    )
    if row is None:
        raise SupplyChainError(404, "SBOM_NOT_FOUND")
    return row


def sbom_detail(
    session: Session, *, organisation_id: str, sbom_id: str
) -> dict[str, object]:
    sbom = _sbom(session, organisation_id, sbom_id)
    ecosystems = session.execute(
        select(Component.ecosystem, func.count())
        .join(
            ComponentOccurrence,
            (ComponentOccurrence.organisation_id == Component.organisation_id)
            & (ComponentOccurrence.component_id == Component.id),
        )
        .where(
            ComponentOccurrence.organisation_id == organisation_id,
            ComponentOccurrence.sbom_id == sbom.id,
        )
        .group_by(Component.ecosystem)
        .order_by(Component.ecosystem)
    ).all()
    superseded_by = session.scalar(
        select(Sbom.id).where(
            Sbom.organisation_id == organisation_id,
            Sbom.supersedes_sbom_id == sbom.id,
        )
    )
    return {
        **_summary(sbom),
        "serialNumber": sbom.serial_number,
        "supersededBySbomId": superseded_by,
        "ecosystems": {ecosystem: count for ecosystem, count in ecosystems},
    }


def sbom_versions(
    session: Session, *, organisation_id: str, sbom_id: str
) -> dict[str, object]:
    """Every projection of the same document for the same subject, oldest first."""
    sbom = _sbom(session, organisation_id, sbom_id)
    rows = session.scalars(
        select(Sbom)
        .where(
            Sbom.organisation_id == organisation_id,
            Sbom.evidence_id == sbom.evidence_id,
            Sbom.subject_identity == sbom.subject_identity,
        )
        .order_by(Sbom.created_at, Sbom.id)
        .limit(VERSION_LIMIT)
    ).all()
    superseded = {row.supersedes_sbom_id for row in rows if row.supersedes_sbom_id}
    return {
        "sbomId": sbom.id,
        "items": [
            {**_summary(row), "current": row.id not in superseded} for row in rows
        ],
    }


def list_sbom_components(
    session: Session,
    *,
    organisation_id: str,
    sbom_id: str,
    offset: int,
    limit: int,
) -> dict[str, object]:
    sbom = _sbom(session, organisation_id, sbom_id)
    if (
        not 0 <= offset <= sbom.component_count
        or not 1 <= limit <= COMPONENT_PAGE_LIMIT
    ):
        raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
    rows = session.execute(
        select(ComponentOccurrence, Component)
        .join(
            Component,
            (Component.organisation_id == ComponentOccurrence.organisation_id)
            & (Component.id == ComponentOccurrence.component_id),
        )
        .where(
            ComponentOccurrence.organisation_id == organisation_id,
            ComponentOccurrence.sbom_id == sbom.id,
        )
        .order_by(
            ComponentOccurrence.is_root.desc(),
            Component.name,
            Component.version,
            ComponentOccurrence.bom_ref,
        )
        .offset(offset)
        .limit(limit)
    ).all()
    occurrence_ids = [occurrence.id for occurrence, _ in rows]
    depends: dict[str, list[str]] = {
        occurrence_id: [] for occurrence_id in occurrence_ids
    }
    dependents: dict[str, int] = {}
    if occurrence_ids:
        edge_scope = (
            ComponentDependency.organisation_id == organisation_id,
            ComponentDependency.sbom_id == sbom.id,
        )
        for source, target_ref in session.execute(
            select(ComponentDependency.from_occurrence_id, ComponentOccurrence.bom_ref)
            .join(
                ComponentOccurrence,
                (
                    ComponentOccurrence.organisation_id
                    == ComponentDependency.organisation_id
                )
                & (ComponentOccurrence.sbom_id == ComponentDependency.sbom_id)
                & (ComponentOccurrence.id == ComponentDependency.to_occurrence_id),
            )
            .where(
                *edge_scope, ComponentDependency.from_occurrence_id.in_(occurrence_ids)
            )
        ):
            depends[source].append(target_ref)
        dependent_counts = session.execute(
            select(ComponentDependency.to_occurrence_id, func.count())
            .where(
                *edge_scope,
                ComponentDependency.to_occurrence_id.in_(occurrence_ids),
            )
            .group_by(ComponentDependency.to_occurrence_id)
        )
        dependents = {target: count for target, count in dependent_counts}
    items = []
    for occurrence, component in rows:
        targets = sorted(depends[occurrence.id])
        items.append(
            {
                "bomRef": occurrence.bom_ref,
                "componentId": component.id,
                "purl": component.purl,
                "ecosystem": component.ecosystem,
                "group": component.group,
                "name": component.name,
                "version": component.version,
                "isRoot": occurrence.is_root,
                "direct": occurrence.direct,
                "scope": occurrence.scope,
                "licenses": list(occurrence.licenses),
                "dependsOn": targets[:DEPENDS_ON_LIMIT],
                "dependsOnCount": len(targets),
                "dependentCount": dependents.get(occurrence.id, 0),
            }
        )
    next_offset = offset + len(items)
    return {
        "sbomId": sbom.id,
        "items": items,
        "offset": offset,
        "nextOffset": next_offset if next_offset < sbom.component_count else None,
    }


def component_usage(
    session: Session, *, organisation_id: str, purl: str
) -> dict[str, object]:
    """Which retained SBOMs list this exact PURL; presence only, never a finding."""
    if not 5 <= len(purl) <= 1024 or not purl.startswith("pkg:"):
        raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
    rows = session.execute(
        select(ComponentOccurrence, Sbom, Component)
        .join(
            Component,
            (Component.organisation_id == ComponentOccurrence.organisation_id)
            & (Component.id == ComponentOccurrence.component_id),
        )
        .join(
            Sbom,
            (Sbom.organisation_id == ComponentOccurrence.organisation_id)
            & (Sbom.id == ComponentOccurrence.sbom_id),
        )
        .where(
            ComponentOccurrence.organisation_id == organisation_id,
            Component.purl == purl,
            _current_filter(),
        )
        .order_by(Sbom.created_at.desc(), ComponentOccurrence.id)
        .limit(USAGE_LIMIT + 1)
    ).all()
    return {
        "purl": purl,
        "items": [
            {
                "sbomId": sbom.id,
                "subjectKind": sbom.subject_kind,
                "subjectIdentity": sbom.subject_identity,
                "bomRef": occurrence.bom_ref,
                "direct": occurrence.direct,
                "version": component.version,
                "registeredAt": _utc(sbom.created_at).isoformat(),
            }
            for occurrence, sbom, component in rows[:USAGE_LIMIT]
        ],
        "truncated": len(rows) > USAGE_LIMIT,
    }


__all__ = [
    "SupplyChainError",
    "component_usage",
    "list_sbom_components",
    "list_sboms",
    "register_sbom",
    "reprocess_sbom",
    "sbom_detail",
    "sbom_versions",
    "stale_sbom_ids",
]
