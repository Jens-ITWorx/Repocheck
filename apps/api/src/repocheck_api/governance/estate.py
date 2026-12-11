"""Host-bound current estate previews and independently retained decisions."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import BrowseError
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EstateEvaluation,
    PolicyActivation,
    PolicyVersion,
    RuntimeInventorySnapshot,
    new_id,
)
from repocheck_api.risk.core import RiskIntegrityError
from repocheck_api.risk.service import RiskNotEvaluatedError, get_finding_risk
from repocheck_api.runtime import inventory, read_model
from repocheck_api.runtime.service import CollectorError, _collector, _dto, utc
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
)

from .estate_core import (
    MAX_BYTES,
    UNASSESSED,
    EstateDefinitionV1,
    EstateInputV1,
    evaluate_estate,
)
from .policy import (
    PolicyError,
    _audit,
    _definition,
    _exception,
    _lock_organisation,
    active_policy,
)
from .policy_core import (
    PolicyDefinitionError,
    canonical_json,
    evaluation_digest,
    instant_text,
)


def _integrity() -> PolicyError:
    return PolicyError(503, "ESTATE_INTEGRITY_ERROR")


def _bounded(value):
    if len(canonical_json(value).encode()) > MAX_BYTES:
        raise PolicyError(409, "ESTATE_BUDGET_EXCEEDED")
    return value


_ranked = read_model.ranked


def _snapshot(session: Session, row: RuntimeInventorySnapshot | None):
    if row is None:
        return None
    inventory._verified(session, row)
    return {
        "snapshotId": row.id,
        "manifestDigest": "sha256:" + row.manifest_digest,
        "receivedAt": instant_text(row.received_at),
        "observedAt": instant_text(row.observed_at),
        "credentialGeneration": row.credential_generation,
        "complete": row.complete,
    }


def build_input(
    session: Session, actor: Actor, collector_id: str, instant: datetime
) -> EstateInputV1:
    from repocheck_api.runtime.service import require_human

    require_human(actor)
    return build_input_for_scope(session, actor.organisation_id, collector_id, instant)


def build_input_for_scope(
    session: Session, organisation_id: str, collector_id: str, instant: datetime
) -> EstateInputV1:
    """Internal fact assembly after a human scope check or a fenced system job."""
    collector = _collector(session, organisation_id, collector_id)
    host = inventory._host(session, collector)
    assessed = inventory.status_for_collector(session, collector, now=instant)
    complete = None if host is None else inventory._latest(session, host, complete=True)
    attempt = None if host is None else inventory._latest(session, host)
    data = None if complete is None else inventory._verified(session, complete)
    running: dict[str, list[str]] = {}
    if data is not None:
        for workload in data["workloads"]:
            if workload["state"] == "running":
                running.setdefault(workload["imageConfigDigest"], []).append(
                    workload["containerId"]
                )
    latest = (
        _ranked(
            session,
            organisation_id,
            collector_id,
            sorted(running),
            None if host is None else host.credential_generation,
            completed=False,
        )
        if running
        else {}
    )
    accepted = (
        _ranked(
            session,
            organisation_id,
            collector_id,
            sorted(running),
            None if host is None else host.credential_generation,
            completed=True,
        )
        if running
        else {}
    )
    configs = []
    total = 0
    for config, workloads in sorted(running.items()):
        last = latest.get(config)
        latest_fact = None
        if last is not None:
            if host is None:
                raise _integrity()
            latest_fact = read_model.latest_attempt(session, last, host)
        job = accepted.get(config)
        scan_fact = None
        findings = []
        if job is not None:
            if host is None:
                raise _integrity()
            scan_fact, retained = read_model.completed_scan(session, job, host)
            for finding in retained["findings"]:
                if finding["type"] != "vulnerability":
                    continue
                total += 1
                if total > 1000:
                    raise PolicyError(409, "ESTATE_BUDGET_EXCEEDED")
                try:
                    risk = cast(
                        dict[str, Any] | None,
                        get_finding_risk(
                            session,
                            organisation_id=organisation_id,
                            finding_id=finding["findingId"],
                        ),
                    )
                except RiskNotEvaluatedError:
                    risk = None
                known = None
                if risk is not None:
                    known = next(
                        (
                            item["input"]
                            for item in risk["contributions"]
                            if item["key"] == "known_exploited"
                        ),
                        None,
                    )
                exception = _exception(
                    session, organisation_id, finding["findingId"], instant
                )
                findings.append(
                    {
                        "findingId": finding["findingId"],
                        "severity": finding["severity"],
                        "riskBand": None if risk is None else risk["band"],
                        "riskEvaluationId": None
                        if risk is None
                        else risk["evaluationId"],
                        "riskEvaluationDigest": None
                        if risk is None
                        else risk["evaluationDigest"],
                        "riskCurrent": False if risk is None else risk["isCurrent"],
                        "knownExploited": known,
                        "exception": None
                        if exception is None
                        else {
                            "exceptionId": exception[0],
                            "expiresAt": instant_text(exception[1]),
                        },
                    }
                )
        configs.append(
            {
                "configDigest": config,
                "workloadIds": sorted(set(workloads)),
                "scan": scan_fact,
                "latestAttempt": latest_fact,
                "findings": sorted(findings, key=lambda f: f["findingId"]),
            }
        )
    value = {
        "schemaVersion": "estate-input-v1",
        "organisationId": organisation_id,
        "collectorId": collector.id,
        "runtimeHostId": None if host is None else host.id,
        "hostIdentity": collector.stable_identity,
        "assessedAt": instant_text(instant),
        "collector": {
            "status": _dto(collector, instant)["status"],
            "credentialGeneration": None
            if host is None
            else host.credential_generation,
            "lastSeenAt": None
            if collector.last_seen_at is None
            else instant_text(collector.last_seen_at),
        },
        "inventory": {
            "freshness": assessed["freshness"],
            "lastComplete": _snapshot(session, complete),
            "lastAttempt": _snapshot(session, attempt),
        },
        "configs": configs,
        "unassessed": UNASSESSED,
    }
    return EstateInputV1.from_dict(_bounded(value))


def _policy(row: PolicyVersion):
    return {
        "policyVersionId": row.id,
        "kind": "estate",
        "version": row.version,
        "definitionDigest": "sha256:" + row.definition_digest,
    }


def _current(session: Session, actor: Actor, collector_id: str, now: datetime | None):
    instant = utc(now or datetime.now(UTC))
    version, definition, activation = active_policy(
        session, actor.organisation_id, "estate"
    )
    if not isinstance(definition, EstateDefinitionV1):
        raise _integrity()
    inputs = build_input(session, actor, collector_id, instant)
    result = evaluate_estate(definition, inputs)
    _bounded({"input": inputs.as_dict(), "result": result})
    return instant, version, definition, activation, inputs, result


def _record(session: Session, org: str, collector_id: str, evaluation_id: str):
    row = session.scalar(
        select(EstateEvaluation).where(
            EstateEvaluation.organisation_id == org,
            EstateEvaluation.collector_id == collector_id,
            EstateEvaluation.id == evaluation_id,
        )
    )
    if row is None:
        raise PolicyError(404, "ESTATE_NOT_FOUND")
    return row


def _verified(session: Session, row: EstateEvaluation):
    version = session.get(PolicyVersion, row.policy_version_id)
    if (
        version is None
        or version.kind != "estate"
        or version.definition_digest != row.definition_digest
    ):
        raise _integrity()
    definition = _definition(version, row.organisation_id)
    if not isinstance(definition, EstateDefinitionV1):
        raise _integrity()
    inputs = EstateInputV1.from_dict(row.input)
    result = evaluate_estate(definition, inputs)
    expected_snapshot = (
        None
        if inputs.inventory.lastComplete is None
        else inputs.inventory.lastComplete.snapshotId
    )
    if (
        inputs.organisationId != row.organisation_id
        or inputs.collectorId != row.collector_id
        or inputs.runtimeHostId != row.host_id
        or expected_snapshot != row.snapshot_id
        or inputs.assessedAt != instant_text(row.evaluated_at)
        or inputs.digest != row.input_digest
        or inputs.evidence_digest() != row.evidence_digest
        or result != row.result
        or result["decision"] != row.decision
        or result["preExceptionDecision"] != row.pre_exception_decision
        or evaluation_digest(row.definition_digest, row.input_digest, result)
        != row.evaluation_digest
    ):
        raise _integrity()
    scheduled_provenance = None
    if row.actor_type == "system":
        from .estate_jobs import provenance

        scheduled_provenance = provenance(session, row)
    elif (
        row.actor_type != "user"
        or row.scheduled_job_id is not None
        or row.scheduled_attempt_id is not None
    ):
        raise _integrity()
    audit = session.get(AuditEvent, row.audit_event_id)
    if (
        audit is None
        or audit.organisation_id != row.organisation_id
        or audit.actor_type != row.actor_type
        or audit.actor_id != row.actor_id
        or audit.action != "estate.evaluated"
        or audit.target_type != "estate_evaluation"
        or audit.target_id != row.id
        or instant_text(audit.occurred_at) != inputs.assessedAt
        or audit.payload
        != {
            "collectorId": row.collector_id,
            "version": version.version,
            "decision": row.decision,
            "evaluationDigest": row.evaluation_digest,
            **(
                {"scheduledProvenance": scheduled_provenance}
                if scheduled_provenance is not None
                else {}
            ),
        }
    ):
        raise _integrity()
    sequence = 0
    if row.activation_id is not None:
        activation = session.scalar(
            select(PolicyActivation).where(
                PolicyActivation.organisation_id == row.organisation_id,
                PolicyActivation.id == row.activation_id,
            )
        )
        if (
            activation is None
            or activation.kind != "estate"
            or activation.policy_version_id != version.id
            or activation.definition_digest != row.definition_digest
        ):
            raise _integrity()
        sequence = activation.sequence
    return version, definition, inputs, result, sequence


def _dto_record(session: Session, row: EstateEvaluation, *, detail: bool):
    version, definition, inputs, result, sequence = _verified(session, row)
    value = {
        "schemaVersion": "estate-evaluation-v1"
        if detail
        else "estate-evaluation-summary-v1",
        "evaluationId": row.id,
        "collectorId": row.collector_id,
        "hostIdentity": inputs.hostIdentity,
        "policy": _policy(version),
        "activationSequence": sequence,
        "snapshotId": row.snapshot_id,
        "decision": row.decision,
        "preExceptionDecision": row.pre_exception_decision,
        "evaluatedAt": instant_text(row.evaluated_at),
        "evaluatedBy": {"actorType": row.actor_type, "actorId": row.actor_id},
        "inputDigest": "sha256:" + row.input_digest,
        "evidenceDigest": "sha256:" + row.evidence_digest,
        "evaluationDigest": "sha256:" + row.evaluation_digest,
        "actionCount": sum(not action["waived"] for action in result["actions"]),
        "assessmentScope": "vulnerability_only",
        "overallClean": None,
    }
    if row.actor_type == "system":
        from .estate_jobs import provenance

        value["schemaVersion"] = (
            "estate-evaluation-v2" if detail else "estate-evaluation-summary-v2"
        )
        value["scheduledProvenance"] = provenance(session, row)
    if detail:
        value.update(
            {
                "definition": definition.as_dict(),
                "input": inputs.as_dict(),
                "result": result,
            }
        )
    return _bounded(value)


def readiness(
    session: Session, actor: Actor, collector_id: str, *, now: datetime | None = None
):
    instant, version, _, _, inputs, result = _current(session, actor, collector_id, now)
    record = session.scalar(
        select(EstateEvaluation)
        .where(
            EstateEvaluation.organisation_id == actor.organisation_id,
            EstateEvaluation.collector_id == collector_id,
        )
        .order_by(EstateEvaluation.evaluated_at.desc(), EstateEvaluation.id.desc())
        .limit(1)
    )
    recorded = None if record is None else _dto_record(session, record, detail=False)
    # Exclude the evaluation instant alone from change detection, but compare
    # the entire result: waiver/scan-age boundaries still invalidate immediately.
    changed = (
        record is None
        or record.evidence_digest != inputs.evidence_digest()
        or record.policy_version_id != version.id
        or record.result != result
    )
    return _bounded(
        {
            "schemaVersion": "estate-readiness-v1",
            "collectorId": collector_id,
            "hostIdentity": inputs.hostIdentity,
            "assessedAt": instant_text(instant),
            "assessmentScope": "vulnerability_only",
            "overallClean": None,
            "preview": {
                "policy": _policy(version),
                "inputDigest": "sha256:" + inputs.digest,
                "evidenceDigest": "sha256:" + inputs.evidence_digest(),
                "decision": result["decision"],
                "preExceptionDecision": result["preExceptionDecision"],
                "input": inputs.as_dict(),
                "result": result,
            },
            "recorded": recorded,
            "changedSinceRecorded": changed,
        }
    )


def _persist_evaluation(
    session,
    *,
    organisation_id,
    collector_id,
    instant,
    version,
    activation,
    inputs,
    result,
    actor_type,
    actor_id,
    request_id,
    scheduled_job_id=None,
    scheduled_attempt_id=None,
    scheduled_provenance=None,
):
    identifier = new_id()
    final = evaluation_digest(version.definition_digest, inputs.digest, result)
    audit = _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="estate.evaluated",
        target_type="estate_evaluation",
        target_id=identifier,
        request_id=request_id,
        payload={
            "collectorId": collector_id,
            "version": version.version,
            "decision": result["decision"],
            "evaluationDigest": final,
            **(
                {"scheduledProvenance": scheduled_provenance}
                if scheduled_provenance is not None
                else {}
            ),
        },
        now=instant,
    )
    row = EstateEvaluation(
        id=identifier,
        organisation_id=organisation_id,
        collector_id=collector_id,
        host_id=inputs.runtimeHostId,
        snapshot_id=None
        if inputs.inventory.lastComplete is None
        else inputs.inventory.lastComplete.snapshotId,
        policy_version_id=version.id,
        definition_digest=version.definition_digest,
        activation_id=None if activation is None else activation.id,
        input=inputs.as_dict(),
        input_digest=inputs.digest,
        evidence_digest=inputs.evidence_digest(),
        result=result,
        evaluation_digest=final,
        decision=result["decision"],
        pre_exception_decision=result["preExceptionDecision"],
        actor_type=actor_type,
        actor_id=actor_id,
        scheduled_job_id=scheduled_job_id,
        scheduled_attempt_id=scheduled_attempt_id,
        audit_event_id=audit.id,
        evaluated_at=instant,
    )
    session.add(row)
    session.flush()
    return row


def evaluate(
    session: Session,
    actor: Actor,
    collector_id: str,
    request_id: str,
    *,
    now: datetime | None = None,
):
    _lock_organisation(session, actor.organisation_id)
    instant, version, _, activation, inputs, result = _current(
        session, actor, collector_id, now
    )
    row = _persist_evaluation(
        session,
        organisation_id=actor.organisation_id,
        collector_id=collector_id,
        instant=instant,
        version=version,
        activation=activation,
        inputs=inputs,
        result=result,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        request_id=request_id,
    )
    return _dto_record(session, row, detail=True)


def history(session: Session, actor: Actor, collector_id: str, limit: int, offset: int):
    _collector(session, actor.organisation_id, collector_id)
    rows = session.scalars(
        select(EstateEvaluation)
        .where(
            EstateEvaluation.organisation_id == actor.organisation_id,
            EstateEvaluation.collector_id == collector_id,
        )
        .order_by(EstateEvaluation.evaluated_at.desc(), EstateEvaluation.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return _bounded(
        {
            "schemaVersion": "estate-evaluation-list-v1",
            "collectorId": collector_id,
            "items": [_dto_record(session, row, detail=False) for row in rows[:limit]],
            "nextOffset": offset + limit if len(rows) > limit else None,
        }
    )


def evaluation_reference(session: Session, actor: Actor, evaluation_id: str):
    reference = session.execute(
        select(EstateEvaluation.collector_id, EstateEvaluation.evaluation_digest)
        .join(AuditEvent, AuditEvent.id == EstateEvaluation.audit_event_id)
        .where(
            EstateEvaluation.organisation_id == actor.organisation_id,
            EstateEvaluation.id == evaluation_id,
            AuditEvent.organisation_id == actor.organisation_id,
            AuditEvent.target_type == "estate_evaluation",
            AuditEvent.target_id == EstateEvaluation.id,
            AuditEvent.action == "estate.evaluated",
            AuditEvent.actor_type == EstateEvaluation.actor_type,
            AuditEvent.actor_id == EstateEvaluation.actor_id,
            AuditEvent.payload["collectorId"].as_string()
            == EstateEvaluation.collector_id,
            AuditEvent.payload["evaluationDigest"].as_string()
            == EstateEvaluation.evaluation_digest,
        )
    ).one_or_none()
    if reference is None:
        raise PolicyError(404, "ESTATE_NOT_FOUND")
    return {
        "schemaVersion": "estate-evaluation-reference-v1",
        "organisationId": actor.organisation_id,
        "collectorId": reference.collector_id,
        "evaluationId": evaluation_id,
        "evaluationDigest": "sha256:" + reference.evaluation_digest,
    }


def detail(session: Session, actor: Actor, collector_id: str, evaluation_id: str):
    return _dto_record(
        session,
        _record(session, actor.organisation_id, collector_id, evaluation_id),
        detail=True,
    )


def replay(session: Session, actor: Actor, collector_id: str, evaluation_id: str):
    row = _record(session, actor.organisation_id, collector_id, evaluation_id)
    _, _, _, result, _ = _verified(session, row)
    replayed = evaluation_digest(row.definition_digest, row.input_digest, result)
    value = {
        "schemaVersion": "estate-replay-v1",
        "collectorId": collector_id,
        "evaluationId": row.id,
        "reproducible": replayed == row.evaluation_digest,
        "storedEvaluationDigest": "sha256:" + row.evaluation_digest,
        "replayedEvaluationDigest": "sha256:" + replayed,
    }

    if row.actor_type == "system":
        from .estate_jobs import provenance

        value["schemaVersion"] = "estate-replay-v2"
        value["scheduledProvenance"] = provenance(session, row)
    return value


def actions(session: Session, actor: Actor, collector_id: str, limit: int, offset: int):
    current = readiness(session, actor, collector_id)
    preview = current["preview"]
    snapshot = preview["input"]["inventory"]["lastComplete"]
    items = [item for item in preview["result"]["actions"] if not item["waived"]]
    return _bounded(
        {
            "schemaVersion": "estate-action-list-v1",
            "collectorId": collector_id,
            "hostIdentity": current["hostIdentity"],
            "assessedAt": current["assessedAt"],
            "decision": preview["decision"],
            "policy": preview["policy"],
            "snapshotId": snapshot["snapshotId"] if snapshot is not None else None,
            "manifestDigest": snapshot["manifestDigest"]
            if snapshot is not None
            else None,
            "recordedEvaluationId": None
            if current["recorded"] is None
            else current["recorded"]["evaluationId"],
            "changedSinceRecorded": current["changedSinceRecorded"],
            "items": items[offset : offset + limit],
            "nextOffset": offset + limit if len(items) > offset + limit else None,
            "assessmentScope": "vulnerability_only",
            "overallClean": None,
        }
    )


def safely(operation):
    try:
        return operation()
    except PolicyError as exc:
        if exc.code.startswith("ESTATE_"):
            raise
        if exc.code == "POLICY_INTEGRITY_ERROR":
            raise _integrity() from None
        raise
    except CollectorError as exc:
        if exc.code == "RUNTIME_FINDINGS_TOO_LARGE":
            raise PolicyError(409, "ESTATE_BUDGET_EXCEEDED") from None
        if exc.status_code == 404:
            raise PolicyError(404, "ESTATE_NOT_FOUND") from None
        raise _integrity() from None
    except (
        ScanProvenanceIntegrityError,
        RiskIntegrityError,
        BrowseError,
        PolicyDefinitionError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
    ):
        raise _integrity() from None
