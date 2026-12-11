"""Bounded identities, immutable evidence verification and Lab execution errors."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from io import BytesIO

from sqlalchemy import func, select

from repocheck_api.evidence import EvidenceError
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.governance.policy import _audit
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import EvidenceObject, new_id

from .core import LabError, digest
from .core import canonical as canonical  # re-exported for sibling modules


def integrity():
    return LabError(503, "LAB_EXECUTION_INTEGRITY_ERROR")


def clock(session):
    result = (
        session.scalar(select(func.clock_timestamp()))
        if session.get_bind().dialect.name == "postgresql"
        else datetime.now(UTC)
    )
    if not isinstance(result, datetime):
        raise integrity()
    return utc(result)


def utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def audit(session, org, actor, action, identifier, payload, at):
    return _audit(
        session,
        organisation_id=org,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        action="lab." + action,
        target_type="lab_execution",
        target_id=identifier,
        request_id=new_id(),
        payload=payload,
        now=at,
    )


def candidate_identity(raw):
    sha = "sha256:" + hashlib.sha256(raw).hexdigest()
    return sha, digest(
        {
            "schemaVersion": "lab-candidate-v1",
            "files": [{"path": "app.py", "bytes": len(raw), "sha256": sha}],
        }
    )


def store_bytes(session, store, actor, raw, *, json=False):
    return ingest_evidence(
        session,
        store(),
        actor,
        BytesIO(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        content_type="application/json" if json else "application/octet-stream",
        evidence_class="export",
        max_bytes=1048576,
        # Candidate source is retained as exact bytes and never parsed here.
        allow_opaque=not json,
    )[0]


def read_bytes(
    session, store, org, identifier, *, maximum=1048576, classes=("export",)
):
    from repocheck_api.evidence.blob_retention import require_raw_admission

    try:
        require_raw_admission(session, org, identifier)
    except EvidenceError as exc:
        raise LabError(exc.status_code, exc.code) from None
    evidence = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == org, EvidenceObject.id == identifier
        )
    )
    if (
        evidence is None
        or not evidence.immutable
        or evidence.evidence_class not in classes
        or not 0 < evidence.size_bytes <= maximum
        or evidence.object_key != f"{org}/{evidence.sha256[:2]}/{evidence.sha256}"
    ):
        raise integrity()
    try:
        with store().get_verified(
            evidence.object_key,
            sha256=evidence.sha256,
            size_bytes=evidence.size_bytes,
            max_bytes=maximum,
        ) as source:
            raw = source.read(maximum + 1)
        if (
            len(raw) != evidence.size_bytes
            or hashlib.sha256(raw).hexdigest() != evidence.sha256
        ):
            raise ValueError
    except Exception:
        raise LabError(503, "LAB_EVIDENCE_UNAVAILABLE") from None
    return evidence, raw


def result_document(row):
    return {
        "schemaVersion": "lab-run-result-v1",
        "resultId": row.id,
        "receiptDigest": "sha256:" + row.receipt_digest,
        "qualificationId": row.qualification_id,
        "attemptId": row.attempt_id,
        "acceptedAt": instant_text(row.accepted_at),
        "scores": row.scores,
    }


def producer(qualification):
    return Actor(
        actor_type="service",
        actor_id=qualification.service_identity_id,
        organisation_id=qualification.organisation_id,
    )
