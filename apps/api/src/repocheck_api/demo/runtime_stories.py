"""Synthetic inventory via the real Collector protocol, without a Docker daemon."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, cast
from uuid import UUID, uuid5

from sqlalchemy.orm import Session

from repocheck_api.demo.dataset import (
    DEMO_ESTATE_PROFILE,
    DEMO_ORGANISATION_ID,
    check_public_demo_payload,
    estate_story_definition,
    estate_story_definition_digest,
)
from repocheck_api.demo.story_index import DemoEstateStoryIndex, DemoStoryIndex
from repocheck_api.evidence.storage import EvidenceReader, EvidenceStore
from repocheck_api.governance.policy import _audit
from repocheck_api.identity.auth import Actor
from repocheck_api.models import Organisation, OrganisationMembership, User
from repocheck_api.nexus import capture_schemas, captures
from repocheck_api.runtime import inventory, service
from repocheck_api.runtime.inventory_schemas import InventoryBody
from repocheck_api.runtime.schemas import EnrollBodyV2, EnrollmentBodyV2, HeartbeatBody


def _id(name: str) -> str:
    return str(uuid5(UUID(DEMO_ORGANISATION_ID), f"{DEMO_ESTATE_PROFILE}:{name}"))


class RuntimeStoryEvidenceStore(EvidenceStore, EvidenceReader, Protocol):
    pass


def seed_runtime_stories(
    session: Session,
    workflow_index: dict[str, object],
    *,
    store: RuntimeStoryEvidenceStore,
) -> dict[str, object]:
    """Caller owns the transaction; only canonical hashes of transient tokens persist."""
    workflow = DemoStoryIndex.model_validate(workflow_index)
    org = session.get(Organisation, DEMO_ORGANISATION_ID)
    reviewer = session.get(User, workflow.actors.reviewerUserId)
    membership = session.get(
        OrganisationMembership, (DEMO_ORGANISATION_ID, workflow.actors.reviewerUserId)
    )
    if (
        org is None
        or org.mode != "demo"
        or workflow.organisationId != org.id
        or reviewer is None
        or reviewer.disabled_at is not None
        or membership is None
        or membership.role != "administrator"
    ):
        raise ValueError("Runtime stories require the isolated demo reviewer.")
    actor = Actor("user", reviewer.id, org.id, "administrator")
    fixtures = estate_story_definition()
    check_public_demo_payload(fixtures)
    at = datetime.now(UTC)
    hosts: list[dict[str, object]] = []
    capture_history: dict[str, object] | None = None
    for fixture in cast(list[dict[str, Any]], fixtures["hosts"]):
        host_name = cast(str, fixture["hostIdentity"])
        facts = {
            "hostIdentity": host_name,
            "collectorVersion": "demo-synthetic-1",
            "protocolVersion": 1,
            "capabilities": ["heartbeat"],
        }
        enrollment = service.create_enrollment(
            session,
            actor,
            EnrollmentBodyV2(
                schemaVersion="collector-enrollment-request-v2",
                displayName=f"Synthetic demo {host_name}",
                hostIdentity=host_name,
                inventoryProfile="docker-list-v1",
            ),
            request_id=_id(f"{host_name}:enrollment"),
            now=at - timedelta(seconds=20),
        )
        enrolled = service.enroll(
            session,
            EnrollBodyV2.model_validate(
                {
                    "schemaVersion": "collector-enroll-v2",
                    **facts,
                    "enrollmentToken": enrollment["enrollmentToken"],
                    "inventoryProfile": "docker-list-v1",
                }
            ),
            request_id=_id(f"{host_name}:enroll"),
            now=at - timedelta(seconds=19),
        )
        identifier = str(enrolled["collectorId"])
        credential = str(enrolled["credential"])
        service.heartbeat(
            session,
            identifier,
            credential,
            HeartbeatBody.model_validate(
                {"schemaVersion": "collector-heartbeat-v1", **facts, "sequence": 1}
            ),
            request_id=_id(f"{host_name}:heartbeat"),
            now=at,
        )
        previous: str | None = None
        latest: dict[str, Any] | None = None
        for sequence, projection in enumerate(fixture["snapshots"], start=1):
            observed = at - timedelta(seconds=10 if sequence == 1 else 1)
            body = InventoryBody.model_validate(
                {
                    "schemaVersion": "collector-inventory-v1",
                    "snapshotId": _id(f"{host_name}:snapshot:{sequence}"),
                    "hostIdentity": host_name,
                    "credentialGeneration": enrolled["credentialGeneration"],
                    "sequence": sequence,
                    "collectionStartedAt": observed - timedelta(seconds=1),
                    "observedAt": observed,
                    "complete": True,
                    "gaps": [],
                    "docker": {"apiVersion": "1.44", "engineVersion": "synthetic-demo"},
                    **projection,
                }
            )
            if latest is not None:
                previous = str(latest["snapshotId"])
            latest = inventory.submit(
                session,
                identifier,
                credential,
                body,
                request_id=_id(f"{host_name}:inventory:{sequence}"),
                now=at,
            )
            if host_name == "nova-01":
                capture = captures.create(
                    session,
                    actor,
                    capture_schemas.CaptureRequest.model_validate(
                        {
                            "schemaVersion": "nexus-capture-request-v1",
                            "requestId": _id(f"nova-01:capture:{sequence}"),
                            "sceneType": "runtime_constellation",
                            "selector": {
                                "kind": "runtime",
                                "collectorIds": [identifier],
                            },
                        }
                    ),
                    lambda: store,
                    request_id=_id(f"nova-01:capture-audit:{sequence}"),
                )
                if sequence == 1:
                    capture_history = {
                        "beforeCaptureId": capture["captureId"],
                        "afterCaptureId": None,
                        "sceneType": "runtime_constellation",
                        "scopeDigest": capture["scopeDigest"],
                    }
                elif (
                    capture_history is not None
                    and capture_history["scopeDigest"] == capture["scopeDigest"]
                ):
                    capture_history["afterCaptureId"] = capture["captureId"]
                else:
                    raise ValueError(
                        "Synthetic captures must retain the same runtime scope."
                    )
        # Token strings are deliberately excluded from returned metadata and audits.
        del credential, enrollment, enrolled
        if latest is None:
            raise ValueError("Runtime fixture has no complete inventory.")
        hosts.append(
            {
                "collectorId": identifier,
                "hostIdentity": host_name,
                "snapshotId": latest["snapshotId"],
                "previousSnapshotId": previous,
                "workloadCount": latest["workloadCount"],
                "configCount": latest["imageCount"],
            }
        )
    if capture_history is None or capture_history["afterCaptureId"] is None:
        raise ValueError("Synthetic history requires both retained runtime captures.")
    index = {
        **workflow.model_dump(mode="json"),
        "schemaVersion": "demo-story-index-v2",
        "profile": DEMO_ESTATE_PROFILE,
        "definitionDigest": "sha256:" + estate_story_definition_digest(),
        "runtime": {
            "assessmentScope": "inventory_only",
            "overallClean": None,
            "hosts": hosts,
        },
        "history": capture_history,
    }
    result = DemoEstateStoryIndex.model_validate(index).model_dump(mode="json")
    check_public_demo_payload(result)
    _audit(
        session,
        organisation_id=org.id,
        actor_type="user",
        actor_id=reviewer.id,
        action="demo.estate.seeded",
        target_type="demo_story_profile",
        target_id=org.id,
        request_id=_id("estate-index"),
        payload=result,
        now=at,
    )
    return result
