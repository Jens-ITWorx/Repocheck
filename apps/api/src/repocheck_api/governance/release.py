"""Release readiness for one immutable artifact digest (G03).

Readiness has two parts: a *preview* evaluated now from current evidence and
never stored, and *recorded* evaluations that are immutable and replayable.
Because the preview is computed on every read, an expired waiver stops
counting immediately; recording turns a preview into evidence. New evidence
(scan, SBOM, risk, exception) never edits an old record: it shows as
``changedSinceRecorded`` until a new evaluation is recorded.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import cast

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import BrowseError
from repocheck_api.browse.comparison import retained_scan_contents
from repocheck_api.models import (
    EvidenceObject,
    ExceptionExpiryNotice,
    FindingException,
    PolicyActivation,
    PolicyVersion,
    ProvenanceStatement,
    ProvenanceTrustRoot,
    ProvenanceVerification,
    ReleaseEvaluation,
    Sbom,
    Scan,
    new_id,
)
from repocheck_api.supply_chain.service import _current_filter

from .policy import (
    PolicyError,
    _audit,
    _definition,
    _exception,
    _integrity,
    _risk,
    _utc,
    active_policy,
)
from .policy_core import PolicyDefinitionError, evaluation_digest, instant_text
from .release_core import (
    INPUT_SCHEMA,
    MAX_FINDINGS,
    TRUST_INPUT_SCHEMA,
    ReleaseDefinitionV1,
    ReleaseFindingV1,
    ReleaseInputV1,
    evaluate_release,
    valid_digest,
)
from .release_trust import ReleaseTrustV2

KIND = "release"
EXPIRING_WINDOW = timedelta(days=7)


def _release_definition(definition: object) -> ReleaseDefinitionV1:
    if not isinstance(definition, ReleaseDefinitionV1):
        raise _integrity()
    return definition


def _latest_scan(session: Session, organisation_id: str, digest: str) -> Scan | None:
    return session.scalar(
        select(Scan)
        .where(
            Scan.organisation_id == organisation_id,
            Scan.target_type.in_(("image", "artifact")),
            Scan.target_identity == digest,
            Scan.status == "completed",
            Scan.issued_run_id.is_not(None),
        )
        .order_by(Scan.completed_at.desc(), Scan.id.desc())
        .limit(1)
    )


def _current_sbom(session: Session, organisation_id: str, digest: str) -> str | None:
    return session.scalar(
        select(Sbom.id)
        .where(
            Sbom.organisation_id == organisation_id,
            Sbom.subject_kind == "artifact",
            Sbom.subject_identity == digest,
            _current_filter(),
        )
        .order_by(Sbom.created_at.desc(), Sbom.id.desc())
        .limit(1)
    )


def build_release_input(
    session: Session,
    *,
    organisation_id: str,
    digest: str,
    now: datetime,
    schema_version: str = INPUT_SCHEMA,
) -> ReleaseInputV1:
    scan = _latest_scan(session, organisation_id, digest)
    findings: list[ReleaseFindingV1] = []
    coverage: dict[str, str] | None = None
    truncated = False
    if scan is not None:
        try:
            contents = retained_scan_contents(
                session, organisation_id=organisation_id, scan_id=scan.id
            )
        except BrowseError:
            raise _integrity() from None
        coverage = cast(dict[str, str], contents["coverage"])
        observed = cast(list[dict[str, str]], contents["findings"])
        truncated = len(observed) > MAX_FINDINGS
        for item in observed[:MAX_FINDINGS]:
            band, evaluation, known = _risk(session, organisation_id, item["findingId"])
            exception = _exception(session, organisation_id, item["findingId"], now)
            findings.append(
                ReleaseFindingV1(
                    finding_id=item["findingId"],
                    finding_type=item["type"],
                    severity=item["severity"],
                    risk_band=band,
                    risk_evaluation_id=evaluation,
                    known_exploited=known,
                    exception_id=None if exception is None else exception[0],
                    exception_expires_at=None if exception is None else exception[1],
                )
            )
    built = ReleaseInputV1(
        as_of=now,
        artifact_digest=digest,
        scan_id=None if scan is None else scan.id,
        scan_completed_at=None
        if scan is None or scan.completed_at is None
        else _utc(scan.completed_at),
        coverage=coverage,
        sbom_id=_current_sbom(session, organisation_id, digest),
        findings=tuple(findings),
        findings_truncated=truncated,
        schema_version=schema_version,
        trust=_trust_snapshot(session, organisation_id, digest, now)
        if schema_version == TRUST_INPUT_SCHEMA
        else None,
    )
    try:
        return ReleaseInputV1.from_dict(built.as_dict())
    except PolicyDefinitionError:
        raise _integrity() from None


def _trust_snapshot(
    session: Session, organisation_id: str, digest: str, now: datetime
) -> ReleaseTrustV2 | None:
    """Select one newest retained statement and its current tenant-owned key state.

    E02 supplies the independently computed signature decision. A preview adds no
    verification or audit writes; revocation/expiry is checked again immediately.
    A newer unverified statement never falls back to an older trusted statement.
    """
    from repocheck_api.supply_chain.verification import (
        ProvenanceServiceError,
        _root_state,
        load_key,
    )

    statement = session.scalar(
        select(ProvenanceStatement)
        .where(
            ProvenanceStatement.organisation_id == organisation_id,
            ProvenanceStatement.artifact_digest == digest,
        )
        .order_by(ProvenanceStatement.created_at.desc(), ProvenanceStatement.id.desc())
        .limit(1)
    )
    if statement is None:
        return None
    evidence = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == organisation_id,
            EvidenceObject.id == statement.evidence_id,
            EvidenceObject.evidence_class.in_(("provenance", "attestation")),
        )
    )
    if evidence is None:
        return None
    verification = session.scalar(
        select(ProvenanceVerification)
        .where(
            ProvenanceVerification.organisation_id == organisation_id,
            ProvenanceVerification.statement_id == statement.id,
        )
        .order_by(ProvenanceVerification.sequence.desc())
        .limit(1)
    )
    root_id = None if verification is None else verification.trust_root_id
    root = (
        None
        if root_id is None
        else session.scalar(
            select(ProvenanceTrustRoot).where(
                ProvenanceTrustRoot.organisation_id == organisation_id,
                ProvenanceTrustRoot.id == root_id,
            )
        )
    )
    matches = False
    if root is not None and verification is not None:
        try:
            loaded = load_key(root.public_key_pem)
            matches = (
                loaded.key_id == root.key_id == verification.key_id
                and loaded.algorithm == root.algorithm
                and verification.builder_id == statement.builder_id
            )
        except ProvenanceServiceError:
            pass
    facts = ReleaseTrustV2(
        provenance_id=statement.id,
        evidence_id=statement.evidence_id,
        statement_digest=f"sha256:{statement.statement_sha256}",
        evidence_digest=f"sha256:{evidence.sha256}",
        subject_binding=statement.subject_binding
        if any(subject.get("digest") == digest for subject in statement.subjects)
        else "uploader_declared",
        builder_id=statement.builder_id,
        verification_id=None if verification is None else verification.id,
        verification_result=None if verification is None else verification.result,
        signature_valid=False if verification is None else verification.signature_valid,
        verified_at=None if verification is None else _utc(verification.verified_at),
        verifier_version=None
        if verification is None
        else verification.verifier_version,
        trust_root_id=root_id,
        key_id=None
        if verification is None or verification.key_id is None
        else f"sha256:{verification.key_id}",
        root_state=None
        if root_id is None
        else "missing"
        if root is None
        else _root_state(root, now) or "active",
        root_builder_allowed=root is not None
        and (not root.builder_ids or statement.builder_id in root.builder_ids),
        root_key_matches=matches,
    )
    try:
        return ReleaseTrustV2.from_dict(facts.as_dict())
    except PolicyDefinitionError:
        raise _integrity() from None


def _policy_ref(row: PolicyVersion) -> dict[str, object]:
    return {
        "policyVersionId": row.id,
        "version": row.version,
        "title": row.title,
        "origin": row.origin,
        "definitionDigest": f"sha256:{row.definition_digest}",
    }


def _check_digest(digest: str) -> None:
    if not valid_digest(digest):
        # Tags and mutable references are refused: readiness is per digest.
        raise PolicyError(400, "POLICY_INVALID_REQUEST")


def evaluate_release_readiness(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    digest: str,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    _check_digest(digest)
    instant = _utc(now or datetime.now(UTC))
    row, active, activation = active_policy(session, organisation_id, KIND)
    definition = _release_definition(active)
    inputs = build_release_input(
        session,
        organisation_id=organisation_id,
        digest=digest,
        now=instant,
        schema_version=definition.input_schema,
    )
    result = evaluate_release(definition, inputs)
    final = evaluation_digest(row.definition_digest, inputs.digest, result)
    evaluation_id = new_id()
    audit = _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="release.evaluated",
        target_type="release_evaluation",
        target_id=evaluation_id,
        request_id=request_id,
        payload={
            "version": row.version,
            "artifactDigest": digest,
            "decision": result["decision"],
            "preExceptionDecision": result["preExceptionDecision"],
            "evaluationDigest": final,
        },
        now=instant,
    )
    record = ReleaseEvaluation(
        id=evaluation_id,
        organisation_id=organisation_id,
        policy_version_id=row.id,
        definition_digest=row.definition_digest,
        activation_id=None if activation is None else activation.id,
        artifact_digest=digest,
        scan_id=inputs.scan_id,
        input=inputs.as_dict(),
        input_digest=inputs.digest,
        evidence_digest=inputs.evidence_digest(),
        result=result,
        evaluation_digest=final,
        pre_exception_decision=cast(str, result["preExceptionDecision"]),
        decision=cast(str, result["decision"]),
        actor_type=actor_type,
        actor_id=actor_id,
        audit_event_id=audit.id,
        evaluated_at=instant,
    )
    session.add(record)
    session.flush()
    return _evaluation_dto(session, record, detail=True)


def _verified(
    session: Session, row: ReleaseEvaluation
) -> tuple[PolicyVersion, ReleaseDefinitionV1, ReleaseInputV1]:
    version = session.get(PolicyVersion, row.policy_version_id)
    if (
        version is None
        or version.kind != KIND
        or version.definition_digest != row.definition_digest
    ):
        raise _integrity()
    definition = _release_definition(_definition(version, row.organisation_id))
    try:
        inputs = ReleaseInputV1.from_dict(row.input)
        if inputs.schema_version != definition.input_schema:
            raise _integrity()
    except PolicyDefinitionError:
        raise _integrity() from None
    if (
        inputs.digest != row.input_digest
        or inputs.evidence_digest() != row.evidence_digest
        or inputs.artifact_digest != row.artifact_digest
        or inputs.scan_id != row.scan_id
        or evaluation_digest(row.definition_digest, row.input_digest, row.result)
        != row.evaluation_digest
        or row.result.get("decision") != row.decision
        or row.result.get("preExceptionDecision") != row.pre_exception_decision
    ):
        raise _integrity()
    return version, definition, inputs


def _evaluation_dto(
    session: Session, row: ReleaseEvaluation, *, detail: bool
) -> dict[str, object]:
    version, _, inputs = _verified(session, row)
    activation = (
        None
        if row.activation_id is None
        else session.scalar(
            select(PolicyActivation).where(
                PolicyActivation.organisation_id == row.organisation_id,
                PolicyActivation.id == row.activation_id,
            )
        )
    )
    if row.activation_id is not None and activation is None:
        raise _integrity()
    payload: dict[str, object] = {
        "evaluationId": row.id,
        "artifactDigest": row.artifact_digest,
        "policy": _policy_ref(version),
        "activationSequence": 0 if activation is None else activation.sequence,
        "scanId": row.scan_id,
        "sbomId": inputs.sbom_id,
        "decision": row.decision,
        "preExceptionDecision": row.pre_exception_decision,
        "evaluatedAt": instant_text(row.evaluated_at),
        "evaluatedBy": {"actorType": row.actor_type, "actorId": row.actor_id},
        "inputDigest": f"sha256:{row.input_digest}",
        "evidenceDigest": f"sha256:{row.evidence_digest}",
        "evaluationDigest": f"sha256:{row.evaluation_digest}",
    }
    if detail:
        payload["input"] = inputs.as_dict()
        payload["result"] = row.result
    return payload


def _latest_record(
    session: Session, organisation_id: str, digest: str
) -> ReleaseEvaluation | None:
    return session.scalar(
        select(ReleaseEvaluation)
        .where(
            ReleaseEvaluation.organisation_id == organisation_id,
            ReleaseEvaluation.artifact_digest == digest,
        )
        .order_by(ReleaseEvaluation.evaluated_at.desc(), ReleaseEvaluation.id.desc())
        .limit(1)
    )


def release_readiness(
    session: Session,
    *,
    organisation_id: str,
    digest: str,
    now: datetime | None = None,
) -> dict[str, object]:
    """Preview now (not stored) next to the newest recorded decision."""
    _check_digest(digest)
    instant = _utc(now or datetime.now(UTC))
    row, active, _ = active_policy(session, organisation_id, KIND)
    definition = _release_definition(active)
    inputs = build_release_input(
        session,
        organisation_id=organisation_id,
        digest=digest,
        now=instant,
        schema_version=definition.input_schema,
    )
    result = evaluate_release(definition, inputs)
    recorded = _latest_record(session, organisation_id, digest)
    changed = recorded is None or (
        recorded.evidence_digest != inputs.evidence_digest()
        or recorded.policy_version_id != row.id
        or recorded.decision != result["decision"]
    )
    expiring = [
        {
            "findingId": item.finding_id,
            "exceptionId": item.exception_id,
            "expiresAt": instant_text(item.exception_expires_at),
        }
        for item in inputs.findings
        if item.exception_expires_at is not None
        and instant < item.exception_expires_at <= instant + EXPIRING_WINDOW
    ]
    return {
        "artifactDigest": digest,
        "preview": {
            "policy": _policy_ref(row),
            "evaluatedAt": instant_text(instant),
            "decision": result["decision"],
            "preExceptionDecision": result["preExceptionDecision"],
            "input": inputs.as_dict(),
            "result": result,
        },
        "recorded": None
        if recorded is None
        else _evaluation_dto(session, recorded, detail=False),
        "changedSinceRecorded": changed,
        "exceptionsExpiringSoon": expiring,
        # Informational history; v2's decision uses its own retained trust facts.
        "provenance": _provenance_summary(session, organisation_id, digest),
    }


def _provenance_summary(
    session: Session, organisation_id: str, digest: str
) -> dict[str, object]:
    rows = session.scalars(
        select(ProvenanceStatement)
        .where(
            ProvenanceStatement.organisation_id == organisation_id,
            ProvenanceStatement.artifact_digest == digest,
        )
        .order_by(ProvenanceStatement.created_at.desc(), ProvenanceStatement.id.desc())
        .limit(20)
    ).all()
    latest = rows[0] if rows else None
    from repocheck_api.supply_chain.verification import latest_results

    results = latest_results(session, organisation_id, [row.id for row in rows])
    return {
        "count": len(rows),
        # The release policy does not use provenance yet; trust is information.
        "verification": "unverified",
        "trust": {
            "trusted": sum(
                1 for item in results.values() if item["result"] == "trusted"
            ),
            "latestResult": None
            if latest is None or latest.id not in results
            else results[latest.id]["result"],
        },
        "latest": None
        if latest is None
        else {
            "provenanceId": latest.id,
            "predicateType": latest.predicate_type,
            "builderId": latest.builder_id,
            "subjectBinding": latest.subject_binding,
        },
    }


def _record(
    session: Session, organisation_id: str, evaluation_id: str
) -> ReleaseEvaluation:
    row = session.scalar(
        select(ReleaseEvaluation).where(
            ReleaseEvaluation.organisation_id == organisation_id,
            ReleaseEvaluation.id == evaluation_id,
        )
    )
    if row is None:
        raise PolicyError(404, "POLICY_NOT_FOUND")
    return row


def get_release_evaluation(
    session: Session, *, organisation_id: str, evaluation_id: str
) -> dict[str, object]:
    return _evaluation_dto(
        session, _record(session, organisation_id, evaluation_id), detail=True
    )


def replay_release_evaluation(
    session: Session, *, organisation_id: str, evaluation_id: str
) -> dict[str, object]:
    row = _record(session, organisation_id, evaluation_id)
    _, definition, inputs = _verified(session, row)
    result = evaluate_release(definition, inputs)
    replayed = evaluation_digest(row.definition_digest, row.input_digest, result)
    return {
        "evaluationId": row.id,
        "reproducible": replayed == row.evaluation_digest,
        "decision": row.decision,
        "replayedDecision": result["decision"],
        "storedEvaluationDigest": f"sha256:{row.evaluation_digest}",
        "replayedEvaluationDigest": f"sha256:{replayed}",
    }


def list_release_evaluations(
    session: Session,
    *,
    organisation_id: str,
    digest: str | None,
    offset: int,
    limit: int,
) -> dict[str, object]:
    query = select(ReleaseEvaluation).where(
        ReleaseEvaluation.organisation_id == organisation_id
    )
    if digest is not None:
        _check_digest(digest)
        query = query.where(ReleaseEvaluation.artifact_digest == digest)
    rows = session.scalars(
        query.order_by(
            ReleaseEvaluation.evaluated_at.desc(), ReleaseEvaluation.id.desc()
        )
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "items": [_evaluation_dto(session, row, detail=False) for row in rows[:limit]],
        "offset": offset,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def record_exception_expiries(
    session: Session, *, now: datetime, limit: int = 100
) -> int:
    """Announce each approved exception once as expiring (7 days) and once as expired.

    Expiry itself is never stored on the exception: it is derived at read time,
    so a waiver stops counting the instant it expires even if this sweep is late.
    The notices only make the moment visible in the audit trail.
    """
    instant = _utc(now)
    recorded = 0
    for kind, condition in (
        ("expired", FindingException.expires_at <= instant),
        (
            "expiring",
            (FindingException.expires_at > instant)
            & (FindingException.expires_at <= instant + EXPIRING_WINDOW),
        ),
    ):
        noticed = (
            select(ExceptionExpiryNotice.id)
            .where(
                ExceptionExpiryNotice.organisation_id
                == FindingException.organisation_id,
                ExceptionExpiryNotice.exception_id == FindingException.id,
                ExceptionExpiryNotice.kind == kind,
            )
            .exists()
        )
        rows = session.scalars(
            select(FindingException)
            .where(FindingException.status == "active", condition, ~noticed)
            .order_by(FindingException.expires_at, FindingException.id)
            .limit(limit)
        ).all()
        for exception in rows:
            audit = _audit(
                session,
                organisation_id=exception.organisation_id,
                actor_type="system",
                actor_id=None,
                action=f"exception.{kind}",
                target_type="finding_exception",
                target_id=exception.id,
                request_id=f"exception-expiry:{kind}",
                payload={
                    "findingId": exception.finding_id,
                    "expiresAt": instant_text(_utc(exception.expires_at)),
                },
                now=instant,
            )
            session.add(
                ExceptionExpiryNotice(
                    id=new_id(),
                    organisation_id=exception.organisation_id,
                    exception_id=exception.id,
                    kind=kind,
                    expires_at=exception.expires_at,
                    audit_event_id=audit.id,
                    recorded_at=instant,
                )
            )
            recorded += 1
    session.flush()
    return recorded


def exception_expiry_overview(
    session: Session, *, organisation_id: str, now: datetime | None = None
) -> dict[str, object]:
    """Approved exceptions expiring within 7 days or expired in the last 30 days."""
    instant = _utc(now or datetime.now(UTC))
    rows = session.scalars(
        select(FindingException)
        .where(
            FindingException.organisation_id == organisation_id,
            FindingException.status == "active",
            FindingException.expires_at > instant - timedelta(days=30),
            FindingException.expires_at <= instant + EXPIRING_WINDOW,
        )
        .order_by(FindingException.expires_at, FindingException.id)
        .limit(100)
    ).all()
    return {
        "assessedAt": instant_text(instant),
        "items": [
            {
                "exceptionId": row.id,
                "findingId": row.finding_id,
                "kind": row.kind,
                "expiresAt": instant_text(_utc(row.expires_at)),
                "state": "expired" if _utc(row.expires_at) <= instant else "expiring",
            }
            for row in rows
        ],
    }
