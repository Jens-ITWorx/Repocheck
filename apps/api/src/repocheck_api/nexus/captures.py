"""Verified immutable server captures and explicit captured-time selection."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any

from sqlalchemy import func, select

from repocheck_api.browse.common import (
    PageRequest,
    decode_cursor,
    encode_cursor,
    timestamp_order_key,
    utc_text,
)
from repocheck_api.evidence import EvidenceError
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.governance.policy import _audit, _lock_organisation
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import (
    EvidenceObject,
    NexusCapture,
    NexusCaptureSourcePin,
    new_id,
)

from . import capture_schemas as schemas
from . import capture_sources
from .history_core import CaptureError, bounded, canonical, digest, instant

DAILY_QUOTA = 32
ACTIVE_QUOTA = 1024
READ_ROLES = {"project_owner", "security_analyst", "administrator"}


def now():
    return datetime.now(UTC)


def scope(actor, *, create=False):
    roles = {"security_analyst", "administrator"} if create else READ_ROLES
    if actor.actor_type != "user" or actor.role not in roles:
        raise CaptureError(403, "NEXUS_CAPTURE_ACCESS_DENIED")


def integrity():
    return CaptureError(503, "NEXUS_CAPTURE_INTEGRITY_ERROR")


def _require_raw(session, org, evidence_id):
    from repocheck_api.evidence.blob_retention import require_raw_admission

    try:
        require_raw_admission(session, org, evidence_id)
    except EvidenceError as exc:
        raise CaptureError(exc.status_code, exc.code) from None


def _row(session, org, identifier):
    row = session.scalar(
        select(NexusCapture).where(
            NexusCapture.organisation_id == org, NexusCapture.id == identifier
        )
    )
    if row is None:
        raise CaptureError(404, "NEXUS_CAPTURE_NOT_FOUND")
    return row


def verified(
    session, org, identifier, store, *, at=None, allow_expired=False
) -> tuple[NexusCapture, dict[str, Any]]:
    at = now() if at is None else instant(at)
    row = _row(session, org, identifier)
    if not allow_expired and instant(row.expires_at) <= at:
        raise CaptureError(410, "NEXUS_CAPTURE_EXPIRED")
    try:
        manifest = schemas.CaptureManifest.model_validate(row.manifest).model_dump(
            mode="json"
        )
        expected_scope = digest(
            {
                "organisationId": org,
                "sceneType": row.scene_type,
                "selector": row.selector,
            }
        )
        if (
            manifest != row.manifest
            or digest(manifest)[7:] != row.manifest_digest
            or manifest["captureId"] != row.id
            or manifest["organisationId"] != org
            or manifest["sceneType"] != row.scene_type
            or manifest["selector"] != row.selector
            or manifest["scopeDigest"] != expected_scope
            or expected_scope[7:] != row.scope_digest
            or manifest["capturedBy"]
            != {"actorType": "user", "actorId": row.captured_by_user_id}
            or manifest["captureStartedAt"] != instant_text(row.started_at)
            or manifest["capturedAt"] != instant_text(row.captured_at)
            or instant(row.expires_at) != instant(row.captured_at) + timedelta(days=365)
            or digest(
                {
                    "schemaVersion": "nexus-capture-request-v1",
                    "requestId": row.request_id,
                    "sceneType": row.scene_type,
                    "selector": row.selector,
                }
            )[7:]
            != row.request_digest
        ):
            raise integrity()
        raw = canonical(manifest)
        evidence = session.scalar(
            select(EvidenceObject).where(
                EvidenceObject.organisation_id == org,
                EvidenceObject.id == row.payload_evidence_id,
            )
        )
        if (
            evidence is None
            or not evidence.immutable
            or evidence.evidence_class != "export"
            or evidence.content_type != "application/json"
            or evidence.sha256 != row.manifest_digest
            or evidence.size_bytes != len(raw)
            or evidence.object_key != f"{org}/{evidence.sha256[:2]}/{evidence.sha256}"
        ):
            raise integrity()
        _require_raw(session, org, evidence.id)
        try:
            with store().get_verified(
                evidence.object_key,
                sha256=evidence.sha256,
                size_bytes=evidence.size_bytes,
                max_bytes=schemas.MAX_BYTES,
            ) as stream:
                stored = stream.read(schemas.MAX_BYTES + 1)
        except Exception:
            raise CaptureError(503, "NEXUS_CAPTURE_EVIDENCE_UNAVAILABLE") from None
        if stored != raw or hashlib.sha256(stored).hexdigest() != row.manifest_digest:
            raise integrity()
        expected_refs = {(r["kind"], r["id"]): r for r in manifest["sourceReferences"]}
        if len(expected_refs) != len(manifest["sourceReferences"]):
            raise integrity()
        pins = list(
            session.scalars(
                select(NexusCaptureSourcePin)
                .where(
                    NexusCaptureSourcePin.organisation_id == org,
                    NexusCaptureSourcePin.capture_id == row.id,
                )
                .limit(schemas.MAX_REFS + 1)
            )
        )
        if len(pins) > schemas.MAX_REFS:
            raise integrity()
        actual = {}
        for pin in pins:
            identity = (pin.source_kind, pin.source_id)
            ref = expected_refs.get(identity)
            if (
                ref is None
                or identity in actual
                or pin.source_digest != ref["digest"]
                or instant(pin.pin_until) != instant(ref["pinUntil"])
                or getattr(pin, pin.source_kind + "_id") != pin.source_id
            ):
                raise integrity()
            actual[identity] = pin
        for identity, ref in expected_refs.items():
            if instant(ref["pinUntil"]) <= at:
                continue
            if identity not in actual:
                raise integrity()
            model = capture_sources.SOURCE_MODELS[ref["kind"]]
            source = session.scalar(
                select(model).where(model.organisation_id == org, model.id == ref["id"])
            )
            if (
                source is None
                or capture_sources.source_digest(session, ref["kind"], source)
                != ref["digest"]
            ):
                raise integrity()
            if ref["kind"] == "evidence" and not source.immutable:
                raise integrity()
        return row, manifest
    except CaptureError:
        raise
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        raise integrity() from None


def detail_dto(row, manifest):
    value = {
        "schemaVersion": "nexus-capture-v1",
        "captureId": row.id,
        "organisationId": row.organisation_id,
        "sceneType": row.scene_type,
        "selector": row.selector,
        "scopeDigest": "sha256:" + row.scope_digest,
        "captureStartedAt": instant_text(row.started_at),
        "capturedAt": instant_text(row.captured_at),
        "capturedBy": manifest["capturedBy"],
        "manifestDigest": "sha256:" + row.manifest_digest,
        "payloadAvailableUntil": instant_text(row.expires_at),
        "historyAvailableUntil": instant_text(row.expires_at),
        "manifest": manifest,
    }
    return bounded(schemas.CaptureDetail.model_validate(value).model_dump(mode="json"))


def summary(row, manifest, at):
    coverage = manifest["coverage"]
    return {
        "captureId": row.id,
        "organisationId": row.organisation_id,
        "sceneType": row.scene_type,
        "selector": row.selector,
        "scopeDigest": "sha256:" + row.scope_digest,
        "captureStartedAt": instant_text(row.started_at),
        "capturedAt": instant_text(row.captured_at),
        "manifestDigest": "sha256:" + row.manifest_digest,
        "payloadAvailableUntil": instant_text(row.expires_at),
        "historyAvailableUntil": instant_text(row.expires_at),
        "available": instant(row.expires_at) > at,
        "partial": not coverage["complete"],
        "loadedNodeCount": coverage["loadedNodeCount"],
        "loadedEdgeCount": coverage["loadedEdgeCount"],
    }


def create(session, actor, request, store, request_id):
    scope(actor, create=True)
    _lock_organisation(session, actor.organisation_id)
    started = now()
    value = request.model_dump(mode="json")
    hashed = digest(value)[7:]
    existing = session.scalar(
        select(NexusCapture).where(
            NexusCapture.organisation_id == actor.organisation_id,
            NexusCapture.request_id == request.requestId,
        )
    )
    if existing:
        if existing.request_digest != hashed:
            raise CaptureError(409, "NEXUS_CAPTURE_REQUEST_CONFLICT")
        return detail_dto(
            *verified(session, actor.organisation_id, existing.id, store, at=started)
        )
    daily = session.scalar(
        select(func.count())
        .select_from(NexusCapture)
        .where(
            NexusCapture.organisation_id == actor.organisation_id,
            NexusCapture.captured_at
            >= started.replace(hour=0, minute=0, second=0, microsecond=0),
            NexusCapture.captured_at
            < started.replace(hour=0, minute=0, second=0, microsecond=0)
            + timedelta(days=1),
        )
    )
    active = session.scalar(
        select(func.count())
        .select_from(NexusCapture)
        .where(
            NexusCapture.organisation_id == actor.organisation_id,
            NexusCapture.expires_at > started,
        )
    )
    if daily >= DAILY_QUOTA or active >= ACTIVE_QUOTA:
        raise CaptureError(429, "NEXUS_CAPTURE_QUOTA_EXCEEDED")
    selector = value["selector"]
    facts, projected, references, partial = capture_sources.assemble(
        session, actor, selector, started
    )
    # A wall-clock correction must not invert the persisted capture interval.
    completed = max(started, now())
    expires = completed + timedelta(days=365)
    for ref in references:
        model = capture_sources.SOURCE_MODELS[ref["kind"]]
        source = session.scalar(
            select(model).where(
                model.organisation_id == actor.organisation_id, model.id == ref["id"]
            )
        )
        if source is None:
            raise integrity()
        if ref["kind"] == "evidence":
            _require_raw(session, actor.organisation_id, source.id)
        elif ref["kind"] in {"scan", "sbom"}:
            _require_raw(session, actor.organisation_id, source.evidence_id)
        ref["pinUntil"] = instant_text(
            capture_sources.pin_deadline(ref["kind"], source, expires)
        )
    identifier = new_id()
    scope_digest = digest(
        {
            "organisationId": actor.organisation_id,
            "sceneType": request.sceneType,
            "selector": selector,
        }
    )
    manifest = {
        "schemaVersion": "nexus-capture-manifest-v1",
        "captureId": identifier,
        "organisationId": actor.organisation_id,
        "sceneType": request.sceneType,
        "capturedBy": {"actorType": "user", "actorId": actor.actor_id},
        "projectionVersion": {
            "runtime_overview": schemas.OVERVIEW_PROJECTION_VERSION,
            "remediation_baseline": schemas.REMEDIATION_BASELINE_PROJECTION_VERSION,
        }.get(selector["kind"], schemas.PROJECTION_VERSION),
        "selector": selector,
        "scopeDigest": scope_digest,
        "captureStartedAt": instant_text(started),
        "capturedAt": instant_text(completed),
        "factsSchemaVersion": facts["schemaVersion"],
        "facts": facts,
        "sourceReferences": references,
        "coverage": {
            "complete": not partial,
            "partialReasons": partial,
            "loadedNodeCount": len(projected["entities"]),
            "loadedEdgeCount": len(projected["relations"]),
        },
        "projection": projected,
        "semantics": {
            "mode": "captured_projection",
            "asOfReconstruction": False,
            "sourceRawEvidenceAvailability": "not_checked",
            "riskRecalculated": False,
        },
    }
    manifest = schemas.CaptureManifest.model_validate(manifest).model_dump(mode="json")
    # Include the detail header in the transfer budget before writing evidence.
    raw = canonical(bounded(manifest))
    if len(raw) > schemas.MAX_BYTES - 2048:
        raise CaptureError(409, "NEXUS_CAPTURE_BUDGET_EXCEEDED")
    evidence, _ = ingest_evidence(
        session,
        store(),
        actor,
        BytesIO(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        content_type="application/json",
        evidence_class="export",
        request_id=request_id,
        max_bytes=schemas.MAX_BYTES,
    )
    evidence.retention_until = expires
    row = NexusCapture(
        id=identifier,
        organisation_id=actor.organisation_id,
        request_id=request.requestId,
        request_digest=hashed,
        scene_type=request.sceneType,
        selector=selector,
        scope_digest=scope_digest[7:],
        manifest=manifest,
        manifest_digest=digest(manifest)[7:],
        payload_evidence_id=evidence.id,
        started_at=started,
        captured_at=completed,
        expires_at=expires,
        captured_by_user_id=actor.actor_id,
    )
    session.add(row)
    session.flush()
    for ref in references:
        pin = NexusCaptureSourcePin(
            id=new_id(),
            organisation_id=actor.organisation_id,
            capture_id=identifier,
            source_kind=ref["kind"],
            source_id=ref["id"],
            source_digest=ref["digest"],
            pin_until=instant(ref["pinUntil"]),
        )
        setattr(pin, ref["kind"] + "_id", ref["id"])
        session.add(pin)
    session.flush()
    row, manifest = verified(
        session, actor.organisation_id, identifier, store, at=completed
    )
    _audit(
        session,
        organisation_id=actor.organisation_id,
        actor_type="user",
        actor_id=actor.actor_id,
        action="nexus.capture_created",
        target_type="nexus_capture",
        target_id=identifier,
        request_id=request_id,
        payload={"manifestDigest": digest(manifest), "scopeDigest": scope_digest},
        now=completed,
    )
    return detail_dto(row, manifest)


def detail(session, actor, identifier, store):
    scope(actor)
    return detail_dto(*verified(session, actor.organisation_id, identifier, store))


def listing(session, actor, store, *, scene_type, scope_digest, limit, cursor):
    scope(actor)
    at = now()
    filters = {"sceneType": scene_type, "scopeDigest": scope_digest}
    page = PageRequest(limit=limit, cursor=cursor)
    position = decode_cursor(
        page,
        organisation_id=actor.organisation_id,
        resource="nexus_captures",
        filters=filters,
    )
    ordering = timestamp_order_key(session, NexusCapture.captured_at)
    query = select(NexusCapture).where(
        NexusCapture.organisation_id == actor.organisation_id,
        NexusCapture.expires_at > at,
    )
    if scene_type:
        query = query.where(NexusCapture.scene_type == scene_type)
    if scope_digest:
        query = query.where(NexusCapture.scope_digest == scope_digest[7:])
    if position:
        query = query.where(
            (ordering < instant(position[0]))
            | ((ordering == instant(position[0])) & (NexusCapture.id < position[1]))
        )
    rows = list(
        session.scalars(
            query.order_by(ordering.desc(), NexusCapture.id.desc()).limit(limit + 1)
        )
    )
    items = [
        summary(*verified(session, actor.organisation_id, row.id, store, at=at), at)
        for row in rows[:limit]
    ]
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1]
        next_cursor = encode_cursor(
            page,
            organisation_id=actor.organisation_id,
            resource="nexus_captures",
            filters=filters,
            sort_value=utc_text(last.captured_at),
            item_id=last.id,
        )
    return {
        "schemaVersion": "nexus-capture-list-v1",
        "organisationId": actor.organisation_id,
        "items": items,
        "nextCursor": next_cursor,
    }


def select_at(session, actor, store, *, scene_type, scope_digest, requested_at):
    scope(actor)
    row = session.scalar(
        select(NexusCapture)
        .where(
            NexusCapture.organisation_id == actor.organisation_id,
            NexusCapture.scene_type == scene_type,
            NexusCapture.scope_digest == scope_digest[7:],
            NexusCapture.captured_at <= requested_at,
        )
        .order_by(NexusCapture.captured_at.desc(), NexusCapture.id.desc())
        .limit(1)
    )
    at = now()
    available = (
        "no_capture"
        if row is None
        else "expired"
        if instant(row.expires_at) <= at
        else "captured"
    )
    selected = None
    if available == "captured":
        selected = summary(
            *verified(session, actor.organisation_id, row.id, store, at=at), at
        )
    return {
        "schemaVersion": "nexus-capture-selection-v1",
        "organisationId": actor.organisation_id,
        "requestedAt": instant_text(requested_at),
        "availability": available,
        "capture": selected,
        "selection": "nearest_capture_at_or_before",
        "historicalReconstruction": False,
    }
