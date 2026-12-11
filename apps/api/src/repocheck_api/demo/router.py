from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from repocheck_api.demo.story_index import (
    DemoEstateStoryIndex,
    DemoEvidenceStoryIndex,
    DemoPlatformStoryIndex,
    DemoStoryIndex,
)
from repocheck_api.identity.auth import Actor, current_actor
from repocheck_api.models import (
    AgentTask,
    AgentTaskOutcome,
    AuditEvent,
    Collector,
    Finding,
    FindingRemediation,
    Lesson,
    NexusCapture,
    Organisation,
    OrganisationMembership,
    PolicyEvaluation,
    ReleaseEvaluation,
    RuntimeHost,
    RuntimeInventorySnapshot,
    Scan,
    SecurityPassport,
    ServiceIdentity,
)

router = APIRouter(prefix="/api/v1/demo", tags=["demo"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)


class RuntimePlaceholder(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=80)
    workloads: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(
        max_length=20
    )


class DemoMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal["demo-v1"]
    definitionDigest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    organisationId: str
    source: Literal["synthetic_placeholder"] = "synthetic_placeholder"
    observed: Literal[False] = False
    runtimePlaceholders: list[RuntimePlaceholder] = Field(max_length=10)


def _error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "requestId": None,
                "details": {},
            }
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/metadata", response_model=DemoMetadata)
def metadata(
    request: Request,
    response: Response,
    actor: Actor = Depends(current_actor),
) -> DemoMetadata | JSONResponse:
    allowed = (actor.actor_type == "user" and actor.role in _READ_ROLES) or (
        actor.actor_type == "service"
        and bool(
            {"findings:read", "scans:read", "evidence:read"}.intersection(actor.scopes)
        )
    )
    if not allowed:
        return _error(403, "DEMO_ACCESS_DENIED", "Demo read access is not permitted.")
    if request.query_params:
        return _error(400, "DEMO_QUERY_INVALID", "The demo query is invalid.")

    from repocheck_api.demo.dataset import (
        DEMO_ORGANISATION_ID,
        DEMO_ORGANISATION_SLUG,
        DEMO_VERSION,
        check_public_demo_payload,
        definition_digest,
        runtime_placeholders,
    )

    if actor.organisation_id != DEMO_ORGANISATION_ID:
        return _error(404, "DEMO_NOT_FOUND", "The demo dataset was not found.")
    with request.app.state.session_factory() as session:
        organisation = session.get(Organisation, actor.organisation_id)
        if (
            organisation is None
            or organisation.mode != "demo"
            or organisation.slug != DEMO_ORGANISATION_SLUG
        ):
            return _error(404, "DEMO_NOT_FOUND", "The demo dataset was not found.")

    digest = definition_digest()
    digest = digest if digest.startswith("sha256:") else f"sha256:{digest}"
    if DEMO_VERSION != "demo-v1":
        return _error(500, "DEMO_UNAVAILABLE", "Demo metadata is unavailable.")
    payload = DemoMetadata(
        version="demo-v1",
        definitionDigest=digest,
        organisationId=actor.organisation_id,
        runtimePlaceholders=[
            RuntimePlaceholder.model_validate(item) for item in runtime_placeholders()
        ],
    )
    try:
        check_public_demo_payload(payload.model_dump())
    except ValueError:
        return _error(500, "DEMO_UNAVAILABLE", "Demo metadata is unavailable.")
    response.headers["Cache-Control"] = "no-store"
    return payload


@router.get(
    "/stories",
    response_model=DemoStoryIndex
    | DemoEstateStoryIndex
    | DemoPlatformStoryIndex
    | DemoEvidenceStoryIndex,
)
def stories(
    request: Request,
    response: Response,
    actor: Actor = Depends(current_actor),
) -> (
    DemoStoryIndex
    | DemoEstateStoryIndex
    | DemoPlatformStoryIndex
    | DemoEvidenceStoryIndex
    | JSONResponse
):
    """Read a seeded, synthetic navigation index; never seed or reset via HTTP."""
    from repocheck_api.demo.dataset import (
        DEMO_ORGANISATION_ID,
        DEMO_ORGANISATION_SLUG,
        check_public_demo_payload,
        estate_story_definition_digest,
        evidence_story_definition_digest,
        platform_story_definition_digest,
        story_definition_digest,
    )

    response.headers["Cache-Control"] = "no-store"
    if actor.actor_type != "user" or actor.role not in {
        "project_owner",
        "security_analyst",
        "administrator",
    }:
        return _error(403, "DEMO_ACCESS_DENIED", "Demo story access is not permitted.")
    if request.query_params:
        return _error(400, "DEMO_QUERY_INVALID", "The demo query is invalid.")
    if actor.organisation_id != DEMO_ORGANISATION_ID:
        return _error(404, "DEMO_NOT_FOUND", "The demo dataset was not found.")
    with request.app.state.session_factory() as session:
        organisation = session.get(Organisation, actor.organisation_id)
        if (
            organisation is None
            or organisation.mode != "demo"
            or organisation.slug != DEMO_ORGANISATION_SLUG
        ):
            return _error(404, "DEMO_NOT_FOUND", "The demo dataset was not found.")
        events = session.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organisation_id == actor.organisation_id,
                AuditEvent.action.in_(
                    [
                        "demo.stories.seeded",
                        "demo.estate.seeded",
                        "demo.platform.seeded",
                        "demo.evidence.seeded",
                    ]
                ),
                AuditEvent.target_type == "demo_story_profile",
                AuditEvent.target_id == actor.organisation_id,
            )
            .limit(5)
        ).all()
        if not events:
            return _error(
                404, "DEMO_STORIES_NOT_FOUND", "This demo has no seeded domain stories."
            )
        try:
            if len({event.action for event in events}) != len(events):
                raise ValueError("The demo story index must be unique")
            event = next(
                (item for item in events if item.action == "demo.evidence.seeded"),
                next(
                    (item for item in events if item.action == "demo.platform.seeded"),
                    next(
                        (
                            item
                            for item in events
                            if item.action == "demo.estate.seeded"
                        ),
                        events[0],
                    ),
                ),
            )
            index: (
                DemoStoryIndex
                | DemoEstateStoryIndex
                | DemoPlatformStoryIndex
                | DemoEvidenceStoryIndex
            )
            if event.action == "demo.evidence.seeded":
                index = DemoEvidenceStoryIndex.model_validate(event.payload)
                expected_digest = evidence_story_definition_digest()
            elif event.action == "demo.platform.seeded":
                index = DemoPlatformStoryIndex.model_validate(event.payload)
                expected_digest = platform_story_definition_digest()
            elif event.action == "demo.estate.seeded":
                index = DemoEstateStoryIndex.model_validate(event.payload)
                expected_digest = estate_story_definition_digest()
            else:
                index = DemoStoryIndex.model_validate(event.payload)
                expected_digest = story_definition_digest()
            if (
                index.organisationId != actor.organisation_id
                or index.definitionDigest != "sha256:" + expected_digest
                or event.actor_type != "user"
                or event.actor_id != index.actors.reviewerUserId
            ):
                raise ValueError("The demo story index has an invalid identity")
            references = [
                session.get(Finding, index.remediation.findingId),
                session.get(FindingRemediation, index.remediation.remediationId),
                session.get(Scan, index.remediation.fixScanId),
                session.get(Scan, index.remediation.regressionScanId),
                session.get(Lesson, index.learning.activeLessonId),
                session.get(Lesson, index.learning.proposedLessonId),
                session.get(PolicyEvaluation, index.policy.clean.evaluationId),
                session.get(PolicyEvaluation, index.policy.regression.evaluationId),
                session.get(ReleaseEvaluation, index.passport.releaseEvaluationId),
                session.get(SecurityPassport, index.passport.passportId),
            ]
            if any(
                item is None
                or getattr(item, "organisation_id", None) != actor.organisation_id
                for item in references
            ):
                raise ValueError("The demo story references are outside their tenant")
            remediation, clean, regression, release, passport = (
                references[1],
                references[6],
                references[7],
                references[8],
                references[9],
            )
            if (
                not isinstance(remediation, FindingRemediation)
                or remediation.finding_id != index.remediation.findingId
                or not isinstance(clean, PolicyEvaluation)
                or clean.target_scan_id != index.remediation.fixScanId
                or clean.decision != index.policy.clean.decision
                or not isinstance(regression, PolicyEvaluation)
                or regression.target_scan_id != index.remediation.regressionScanId
                or regression.decision != index.policy.regression.decision
                or not isinstance(release, ReleaseEvaluation)
                or release.artifact_digest != index.passport.artifactDigest
                or release.decision != index.passport.releaseDecision
                or not isinstance(passport, SecurityPassport)
                or passport.evaluation_id != index.passport.releaseEvaluationId
                or passport.artifact_digest != index.passport.artifactDigest
                or "sha256:" + passport.manifest_digest != index.passport.manifestDigest
            ):
                raise ValueError(
                    "The demo story records do not match their typed references"
                )
            members = set(
                session.scalars(
                    select(OrganisationMembership.user_id).where(
                        OrganisationMembership.organisation_id == actor.organisation_id,
                        OrganisationMembership.user_id.in_(
                            [index.actors.authorUserId, index.actors.reviewerUserId]
                        ),
                    )
                )
            )
            if members != {index.actors.authorUserId, index.actors.reviewerUserId}:
                raise ValueError("The demo story actors are outside their tenant")
            if isinstance(
                index,
                (DemoEstateStoryIndex, DemoPlatformStoryIndex, DemoEvidenceStoryIndex),
            ):
                for host in index.runtime.hosts:
                    collector = session.get(Collector, host.collectorId)
                    if (
                        collector is None
                        or collector.organisation_id != actor.organisation_id
                        or collector.stable_identity != host.hostIdentity
                    ):
                        raise ValueError("The demo runtime host is outside its tenant")
                    for snapshot_id in (host.snapshotId, host.previousSnapshotId):
                        if snapshot_id is None:
                            continue
                        snapshot = session.get(RuntimeInventorySnapshot, snapshot_id)
                        runtime_host = (
                            None
                            if snapshot is None
                            else session.get(RuntimeHost, snapshot.host_id)
                        )
                        if (
                            snapshot is None
                            or snapshot.organisation_id != actor.organisation_id
                            or runtime_host is None
                            or runtime_host.organisation_id != actor.organisation_id
                            or runtime_host.collector_id != host.collectorId
                        ):
                            raise ValueError("The demo inventory is outside its host")
                captures = [
                    session.get(NexusCapture, capture_id)
                    for capture_id in (
                        index.history.beforeCaptureId,
                        index.history.afterCaptureId,
                    )
                ]
                if any(
                    capture is None
                    or capture.organisation_id != actor.organisation_id
                    or capture.scene_type != index.history.sceneType
                    or "sha256:" + capture.scope_digest != index.history.scopeDigest
                    for capture in captures
                ):
                    raise ValueError("The demo history is outside its captured scope")
            if isinstance(index, (DemoPlatformStoryIndex, DemoEvidenceStoryIndex)):
                from repocheck_api.governance.policy_core import digest

                task = session.get(AgentTask, index.agents.taskId)
                identity = session.get(ServiceIdentity, index.agents.agentIdentityId)
                outcome = session.get(AgentTaskOutcome, index.agents.outcome.outcomeId)
                if (
                    task is None
                    or identity is None
                    or outcome is None
                    or any(
                        item.organisation_id != actor.organisation_id
                        for item in (task, identity, outcome)
                    )
                    or identity.kind != "agent"
                    or task.agent_identity_id != identity.id
                    or task.finding_id != index.agents.findingId
                    or "sha256:" + task.context_digest != index.agents.contextDigest
                    or digest(task.context) != task.context_digest
                    or outcome.task_id != task.id
                    or outcome.result != index.agents.outcome.result
                    or outcome.reason != index.agents.outcome.reason
                    or outcome.actor_type != "user"
                    or outcome.actor_id != index.actors.reviewerUserId
                    or digest(outcome.delta) != outcome.delta_digest
                ):
                    raise ValueError(
                        "The demo agent records are outside their retained scope"
                    )
            if isinstance(index, DemoEvidenceStoryIndex):
                from repocheck_api.passports.service import PassportError, get_passport
                from repocheck_api.passports.supplements import get_supplement
                from repocheck_api.supply_chain.artifact_evidence import (
                    ArtifactEvidenceError,
                    get_record,
                )

                e = index.evidence
                try:
                    retained_passport = get_passport(
                        session,
                        organisation_id=actor.organisation_id,
                        passport_id=e.passportId,
                    )
                    record = get_record(
                        session, actor.organisation_id, e.artifactEvidenceId
                    )
                    supplement = get_supplement(
                        session,
                        organisation_id=actor.organisation_id,
                        passport_id=e.passportId,
                        supplement_id=e.supplementId,
                    )
                except PassportError, ArtifactEvidenceError:
                    raise ValueError(
                        "The demo evidence records could not be verified"
                    ) from None
                trust = retained_passport["manifest"]["evaluation"]["input"].get(
                    "trust"
                )
                if (
                    retained_passport["artifactDigest"] != e.artifactDigest
                    or retained_passport["evaluationId"] != e.releaseEvaluationId
                    or retained_passport["manifestDigest"] != e.passportManifestDigest
                    or retained_passport["manifest"]["evaluation"]["decision"]
                    != e.releaseDecision
                    or not isinstance(trust, dict)
                    or trust["provenanceId"] != e.provenanceId
                    or trust["signatureValid"] is not False
                    or record["metadataDigest"] != e.artifactEvidenceMetadataDigest
                    or record["provenanceId"] != e.provenanceId
                    or record["artifactDigest"] != e.artifactDigest
                    or record["counts"] != e.counts.model_dump()
                    or supplement["manifestDigest"] != e.supplementManifestDigest
                    or supplement["manifest"]["artifactEvidence"]["recordId"]
                    != e.artifactEvidenceId
                ):
                    raise ValueError(
                        "The demo evidence records do not match their retained bindings"
                    )
            check_public_demo_payload(index.model_dump())
        except ValueError:
            return _error(
                500, "DEMO_UNAVAILABLE", "Demo stories could not be verified."
            )
    return index
