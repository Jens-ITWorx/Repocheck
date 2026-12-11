"""Bounded Software Graph queries over current SBOM readings (S03).

Everything here answers "where is it declared?", never "is it reachable?".
Each result carries ``evidence: declared_in_sbom`` and
``reachability: not_assessed`` so the two stay distinct in every client.
Queries run in the relational store with explicit bounds; a result that hit a
bound says which one.
"""

from __future__ import annotations

from collections import deque
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repocheck_api.models import (
    Component,
    ComponentDependency,
    ComponentOccurrence,
    Project,
    ProvenanceStatement,
    Repository,
    Sbom,
)
from repocheck_api.supply_chain.service import SupplyChainError, _current_filter

IMPACT_LIMIT = 500
BUILD_PROVENANCE_LIMIT = 20
BUILD_PROVENANCE_TOTAL_LIMIT = 500
SHARED_LIMIT = 100
PATH_LIMIT = 50
MAX_PATH_DEPTH = 32
PATH_STEP_BUDGET = 50_000
EVIDENCE = {"evidence": "declared_in_sbom", "reachability": "not_assessed"}


def _utc(value: datetime) -> str:
    stamp = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return stamp.isoformat()


def _component(session: Session, organisation_id: str, component_id: str) -> Component:
    component = session.scalar(
        select(Component).where(
            Component.organisation_id == organisation_id, Component.id == component_id
        )
    )
    if component is None:
        raise SupplyChainError(404, "SBOM_NOT_FOUND")
    return component


def _component_dto(component: Component) -> dict[str, object]:
    return {
        "componentId": component.id,
        "purl": component.purl,
        "ecosystem": component.ecosystem,
        "group": component.group,
        "name": component.name,
        "version": component.version,
    }


def _claim_time(value: datetime | None) -> str | None:
    if value is None:
        return None
    stamp = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return stamp.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _build_claims(
    session: Session, organisation_id: str, artifact_digests: set[str]
) -> tuple[dict[str, list[dict[str, object]]], bool]:
    """Read bounded retained claims, never infer a build or assess trust."""
    if not artifact_digests:
        return {}, False
    rows = list(
        session.execute(
            select(
                ProvenanceStatement.id,
                ProvenanceStatement.evidence_id,
                ProvenanceStatement.artifact_digest,
                ProvenanceStatement.statement_sha256,
                ProvenanceStatement.subject_binding,
                ProvenanceStatement.created_at,
                ProvenanceStatement.build_started_at,
                ProvenanceStatement.build_finished_at,
            )
            .where(
                ProvenanceStatement.organisation_id == organisation_id,
                ProvenanceStatement.artifact_digest.in_(artifact_digests),
            )
            .order_by(ProvenanceStatement.created_at.desc(), ProvenanceStatement.id)
            .limit(BUILD_PROVENANCE_TOTAL_LIMIT + 1)
        )
    )
    claims: dict[str, list[dict[str, object]]] = {}
    for row in rows[:BUILD_PROVENANCE_TOTAL_LIMIT]:
        claims.setdefault(row.artifact_digest, []).append(
            {
                "provenanceId": row.id,
                "evidenceId": row.evidence_id,
                "artifactDigest": row.artifact_digest,
                "statementDigest": "sha256:" + row.statement_sha256,
                "subjectBinding": row.subject_binding,
                "registeredAt": _claim_time(row.created_at),
                "buildStartedAt": _claim_time(row.build_started_at),
                "buildFinishedAt": _claim_time(row.build_finished_at),
            }
        )
    return claims, len(rows) > BUILD_PROVENANCE_TOTAL_LIMIT


def component_impact(
    session: Session,
    *,
    organisation_id: str,
    component_id: str,
    project_id: str | None = None,
    sbom_id: str | None = None,
    include_build_provenance: bool = False,
) -> dict[str, object]:
    """Subjects whose current SBOM reading declares this exact component."""
    component = _component(session, organisation_id, component_id)
    statement = (
        select(ComponentOccurrence, Sbom, Repository, Project)
        .join(
            Sbom,
            (Sbom.organisation_id == ComponentOccurrence.organisation_id)
            & (Sbom.id == ComponentOccurrence.sbom_id),
        )
        .outerjoin(
            Repository,
            (Repository.organisation_id == Sbom.organisation_id)
            & (Repository.id == Sbom.repository_id),
        )
        .outerjoin(
            Project,
            (Project.organisation_id == Repository.organisation_id)
            & (Project.id == Repository.project_id),
        )
        .where(
            ComponentOccurrence.organisation_id == organisation_id,
            ComponentOccurrence.component_id == component.id,
            _current_filter(),
        )
        .order_by(Sbom.created_at.desc(), Sbom.id, ComponentOccurrence.bom_ref)
    )
    if project_id is not None:
        statement = statement.where(Repository.project_id == project_id)
    if sbom_id is not None:
        if (
            session.scalar(
                select(Sbom.id).where(
                    Sbom.organisation_id == organisation_id, Sbom.id == sbom_id
                )
            )
            is None
        ):
            raise SupplyChainError(404, "SBOM_NOT_FOUND")
        statement = statement.where(Sbom.id == sbom_id)
    rows = session.execute(statement.limit(IMPACT_LIMIT + 1)).all()
    claims, claims_truncated = (
        _build_claims(
            session,
            organisation_id,
            {
                sbom.subject_identity
                for _, sbom, _, _ in rows[:IMPACT_LIMIT]
                if sbom.subject_kind == "artifact"
            },
        )
        if include_build_provenance
        else ({}, False)
    )
    remaining_claims = BUILD_PROVENANCE_TOTAL_LIMIT
    subjects = []
    by_project: dict[str, dict[str, object]] = {}
    for occurrence, sbom, repository, project in rows[:IMPACT_LIMIT]:
        candidates = claims.get(sbom.subject_identity, [])
        selected = candidates[: min(BUILD_PROVENANCE_LIMIT, remaining_claims)]
        remaining_claims -= len(selected)
        subjects.append(
            {
                "sbomId": sbom.id,
                "subjectKind": sbom.subject_kind,
                "subjectIdentity": sbom.subject_identity,
                "repositoryId": repository.id if repository is not None else None,
                "repositoryName": (repository.display_uri or repository.canonical_key)
                if repository is not None
                else None,
                "projectId": project.id if project is not None else None,
                "projectName": project.name if project is not None else None,
                "bomRef": occurrence.bom_ref,
                "isRoot": occurrence.is_root,
                "direct": occurrence.direct,
                "registeredAt": _utc(sbom.created_at),
                # Provenance is a retained claim, not proof that a build ran.
                # Docker config IDs and observed RepoDigests grant no artifact link.
                "builds": None,
                "deployments": None,
                "buildProvenance": {
                    "state": "not_authorized"
                    if not include_build_provenance
                    else "retained"
                    if selected
                    else "unknown",
                    "evidence": "provenance_claims",
                    "signatureTrust": "not_assessed",
                    "execution": "not_assessed",
                    "items": selected,
                    "truncated": include_build_provenance
                    and sbom.subject_kind == "artifact"
                    and (claims_truncated or len(candidates) > len(selected)),
                },
            }
        )
        if project is not None:
            entry = by_project.setdefault(
                project.id,
                {"projectId": project.id, "projectName": project.name, "subjects": 0},
            )
            entry["subjects"] = int(entry["subjects"]) + 1  # type: ignore[call-overload]
    return {
        "component": _component_dto(component),
        **EVIDENCE,
        "projectFilter": project_id,
        **({"sbomFilter": sbom_id} if sbom_id is not None else {}),
        "subjects": subjects,
        "projects": sorted(
            by_project.values(), key=lambda item: str(item["projectName"])
        ),
        "unscopedSubjects": sum(1 for item in subjects if item["projectId"] is None),
        "truncated": len(rows) > IMPACT_LIMIT,
    }


def shared_components(
    session: Session,
    *,
    organisation_id: str,
    query: str | None,
    offset: int,
    limit: int,
) -> dict[str, object]:
    """Components ranked by how many current SBOM readings declare them."""
    if not 1 <= limit <= SHARED_LIMIT or not 0 <= offset <= 10_000:
        raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
    if query is not None and not 2 <= len(query) <= 128:
        raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
    subjects = func.count(func.distinct(Sbom.id)).label("subjects")
    statement = (
        select(Component, subjects)
        .join(
            ComponentOccurrence,
            (ComponentOccurrence.organisation_id == Component.organisation_id)
            & (ComponentOccurrence.component_id == Component.id),
        )
        .join(
            Sbom,
            (Sbom.organisation_id == ComponentOccurrence.organisation_id)
            & (Sbom.id == ComponentOccurrence.sbom_id),
        )
        .where(Component.organisation_id == organisation_id, _current_filter())
        .group_by(Component.id)
        .order_by(subjects.desc(), Component.name, Component.version, Component.id)
    )
    if query is not None:
        # Plain, case-insensitive substring on name or PURL; no pattern syntax.
        needle = (
            query.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        pattern = f"%{needle}%"
        statement = statement.where(
            func.lower(Component.name).like(pattern, escape="\\")
            | func.lower(func.coalesce(Component.purl, "")).like(pattern, escape="\\")
        )
    rows = session.execute(statement.offset(offset).limit(limit + 1)).all()
    return {
        **EVIDENCE,
        "items": [
            {**_component_dto(component), "subjects": int(count)}
            for component, count in rows[:limit]
        ],
        "offset": offset,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def dependency_paths(
    session: Session,
    *,
    organisation_id: str,
    sbom_id: str,
    bom_ref: str,
    max_depth: int,
    limit: int,
) -> dict[str, object]:
    """Declared paths from the SBOM's root (or entry points) to one component.

    Shortest paths first. A path never revisits a node, so cycles terminate.
    The search stops at ``limit`` paths, ``max_depth`` edges or a fixed step
    budget, and reports which bound it reached. No path means the document
    declares none; it does not mean the component is unused.
    """
    if not 1 <= max_depth <= MAX_PATH_DEPTH or not 1 <= limit <= PATH_LIMIT:
        raise SupplyChainError(400, "SBOM_INVALID_REQUEST")
    sbom = session.scalar(
        select(Sbom).where(Sbom.organisation_id == organisation_id, Sbom.id == sbom_id)
    )
    if sbom is None:
        raise SupplyChainError(404, "SBOM_NOT_FOUND")
    nodes = {
        occurrence.id: (occurrence, component)
        for occurrence, component in session.execute(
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
        ).all()
    }
    target = next(
        (
            key
            for key, (occurrence, _) in nodes.items()
            if occurrence.bom_ref == bom_ref
        ),
        None,
    )
    if target is None:
        raise SupplyChainError(404, "SBOM_NOT_FOUND")
    children: dict[str, list[str]] = {key: [] for key in nodes}
    has_parent: set[str] = set()
    for source, destination in session.execute(
        select(
            ComponentDependency.from_occurrence_id, ComponentDependency.to_occurrence_id
        ).where(
            ComponentDependency.organisation_id == organisation_id,
            ComponentDependency.sbom_id == sbom.id,
        )
    ).tuples():
        children[source].append(destination)
        has_parent.add(destination)
    for key in children:
        children[key].sort(key=lambda child: nodes[child][0].bom_ref)
    roots = sorted(key for key, (occurrence, _) in nodes.items() if occurrence.is_root)
    start_kind = "root"
    if not roots:
        # Without a declared root, entry points are components nothing depends on.
        roots = sorted(key for key in nodes if key not in has_parent)
        start_kind = "entry_points"

    paths: list[list[str]] = []
    reason: str | None = None
    steps = 0
    depth_cut = False
    queue: deque[list[str]] = deque([root] for root in roots)
    while queue:
        path = queue.popleft()
        node = path[-1]
        if node == target:
            paths.append(path)
            if len(paths) >= limit:
                reason = "limit"
                break
            continue
        if len(path) - 1 >= max_depth:
            depth_cut = True
            continue
        for child in children[node]:
            steps += 1
            if steps > PATH_STEP_BUDGET:
                reason = "budget"
                break
            if child not in path:
                queue.append([*path, child])
        if reason == "budget":
            break
    if reason is None and depth_cut and not queue:
        reason = "depth"

    def step(key: str) -> dict[str, object]:
        occurrence, component = nodes[key]
        return {
            "bomRef": occurrence.bom_ref,
            "name": component.name,
            "version": component.version,
            "purl": component.purl,
        }

    return {
        "sbomId": sbom.id,
        "target": step(target),
        **EVIDENCE,
        "startsFrom": start_kind,
        "paths": [[step(key) for key in path] for path in paths],
        "truncated": reason is not None,
        "truncationReason": reason,
        "maxDepth": max_depth,
    }


__all__ = [
    "EVIDENCE",
    "IMPACT_LIMIT",
    "MAX_PATH_DEPTH",
    "PATH_LIMIT",
    "SHARED_LIMIT",
    "component_impact",
    "dependency_paths",
    "shared_components",
]
