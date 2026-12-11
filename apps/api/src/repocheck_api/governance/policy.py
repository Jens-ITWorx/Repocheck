"""Policy versions, audited activation and immutable evaluations (G01).

The service gathers accepted inputs (the retained scan comparison, the current
verified Risk evaluation and T02 exceptions), records them as one canonical
input, and hands that input to the pure evaluator in ``policy_core``. Stored
evaluations are never updated: activating another version changes only later
decisions, and every stored decision can be replayed from its own record.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import cast

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.browse.comparison import compare_scans
from repocheck_api.models import (
    AuditEvent,
    FindingException,
    FindingScanAssessment,
    FindingScope,
    Organisation,
    PolicyActivation,
    PolicyEvaluation,
    PolicyVersion,
    Scan,
    new_id,
)
from repocheck_api.risk.core import RiskIntegrityError
from repocheck_api.risk.service import RiskNotEvaluatedError, get_finding_risk

from .estate_core import BUILTIN as ESTATE_BUILTIN
from .estate_core import EstateDefinitionV1
from .policy_core import (
    BUILTIN_DEFINITIONS,
    DEFAULT_VERSION,
    INTRODUCED,
    MAX_INTRODUCED,
    FindingInputV1,
    PolicyDefinitionError,
    PolicyDefinitionV1,
    PolicyInputV1,
    builtin_id,
    evaluate,
    evaluation_digest,
    instant_text,
)
from .release_core import (
    DEFAULT_RELEASE_VERSION,
    RELEASE_BUILTINS,
    VERIFIED_RELEASE_POLICY,
    ReleaseDefinitionV1,
)

type Definition = PolicyDefinitionV1 | ReleaseDefinitionV1 | EstateDefinitionV1

POLICY_ADMIN_ROLES = frozenset({"administrator"})
EVALUATE_ROLES = frozenset({"security_analyst", "administrator"})
KIND = "pull_request"
DEFAULT_VERSIONS = {
    "pull_request": DEFAULT_VERSION,
    "release": DEFAULT_RELEASE_VERSION,
    "estate": "estate-v1",
}
LIST_LIMIT = 100
_PAGE = 250


class PolicyError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


def _integrity() -> PolicyError:
    return PolicyError(500, "POLICY_INTEGRITY_ERROR")


def _now() -> datetime:
    return datetime.now(UTC)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def ensure_builtin_policies(session: Session) -> None:
    """Insert missing built-in versions; an existing row must match the code."""
    builtins: tuple[Definition, ...] = (
        *BUILTIN_DEFINITIONS,
        *RELEASE_BUILTINS,
        VERIFIED_RELEASE_POLICY,
        ESTATE_BUILTIN,
    )
    for definition in builtins:
        row = session.get(PolicyVersion, builtin_id(definition.version))
        if row is None:
            try:
                with session.begin_nested():
                    session.add(
                        PolicyVersion(
                            id=builtin_id(definition.version),
                            organisation_id=None,
                            kind=definition.kind,
                            version=definition.version,
                            title=definition.title,
                            definition=definition.as_dict(),
                            definition_digest=definition.digest,
                            origin="builtin",
                            created_by_user_id=None,
                            created_at=_now(),
                        )
                    )
            except IntegrityError:
                # A concurrent request inserted the same deterministic row.
                pass
            row = session.get(PolicyVersion, builtin_id(definition.version))
        if row is None or row.definition_digest != definition.digest:
            raise _integrity()


def parse_definition(value: object) -> Definition:
    """Dispatch on the declared kind; each kind has its own exact schema."""
    if type(value) is dict and value.get("kind") == "estate":
        return EstateDefinitionV1.from_dict(value)
    if type(value) is dict and value.get("kind") == "release":
        return ReleaseDefinitionV1.from_dict(value)
    return PolicyDefinitionV1.from_dict(value)


def _definition(row: PolicyVersion, organisation_id: str) -> Definition:
    if row.organisation_id not in (None, organisation_id):
        raise _integrity()
    try:
        definition = parse_definition(row.definition)
    except PolicyDefinitionError:
        raise _integrity() from None
    if (
        definition.digest != row.definition_digest
        or definition.version != row.version
        or definition.kind != row.kind
        or definition.title != row.title
    ):
        raise _integrity()
    return definition


def _pull_request(definition: Definition) -> PolicyDefinitionV1:
    if not isinstance(definition, PolicyDefinitionV1):
        raise _integrity()
    return definition


def _visible_version(
    session: Session, organisation_id: str, version_id: str
) -> PolicyVersion | None:
    row = session.get(PolicyVersion, version_id)
    if row is None or row.organisation_id not in (None, organisation_id):
        return None
    return row


def _latest_activation(
    session: Session, organisation_id: str, kind: str = KIND
) -> PolicyActivation | None:
    return session.scalar(
        select(PolicyActivation)
        .where(
            PolicyActivation.organisation_id == organisation_id,
            PolicyActivation.kind == kind,
        )
        .order_by(PolicyActivation.sequence.desc())
        .limit(1)
    )


def _active(
    session: Session, organisation_id: str, kind: str = KIND
) -> tuple[PolicyVersion, Definition, PolicyActivation | None]:
    activation = _latest_activation(session, organisation_id, kind)
    version_id = (
        builtin_id(DEFAULT_VERSIONS[kind])
        if activation is None
        else activation.policy_version_id
    )
    row = _visible_version(session, organisation_id, version_id)
    if row is None or row.kind != kind:
        raise _integrity()
    if activation is not None and activation.definition_digest != row.definition_digest:
        raise _integrity()
    return row, _definition(row, organisation_id), activation


def active_policy(
    session: Session, organisation_id: str, kind: str = KIND
) -> tuple[PolicyVersion, Definition, PolicyActivation | None]:
    """The verified version that decides new evaluations for this organisation."""
    ensure_builtin_policies(session)
    return _active(session, organisation_id, kind)


def _version_dto(row: PolicyVersion, definition: Definition) -> dict[str, object]:
    return {
        "policyVersionId": row.id,
        "kind": row.kind,
        "version": row.version,
        "title": row.title,
        "origin": row.origin,
        "definitionDigest": f"sha256:{row.definition_digest}",
        "definition": definition.as_dict(),
        "createdAt": instant_text(row.created_at),
    }


def list_policies(
    session: Session, *, organisation_id: str, kind: str = KIND
) -> dict[str, object]:
    ensure_builtin_policies(session)
    row, definition, activation = _active(session, organisation_id, kind)
    rows = session.scalars(
        select(PolicyVersion)
        .where(
            (PolicyVersion.organisation_id.is_(None))
            | (PolicyVersion.organisation_id == organisation_id),
            PolicyVersion.kind == kind,
        )
        .order_by(PolicyVersion.created_at, PolicyVersion.id)
        .limit(LIST_LIMIT + 1)
    ).all()
    return {
        "kind": kind,
        "active": {
            **_version_dto(row, definition),
            "activationSequence": 0 if activation is None else activation.sequence,
            "activatedAt": None
            if activation is None
            else instant_text(activation.activated_at),
        },
        "versions": [
            _version_dto(item, _definition(item, organisation_id))
            for item in rows[:LIST_LIMIT]
        ],
        "truncated": len(rows) > LIST_LIMIT,
        # Built-ins remain discoverable when the bounded history is full of
        # older registered versions. The active record is independently returned.
        "builtinVersions": [
            _version_dto(item, _definition(item, organisation_id))
            for item in session.scalars(
                select(PolicyVersion)
                .where(
                    PolicyVersion.organisation_id.is_(None), PolicyVersion.kind == kind
                )
                .order_by(PolicyVersion.created_at, PolicyVersion.id)
                .limit(16)
            )
        ],
    }


def _audit(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str | None,
    action: str,
    target_type: str,
    target_id: str,
    request_id: str,
    payload: dict[str, object],
    now: datetime,
) -> AuditEvent:
    audit = AuditEvent(
        id=new_id(),
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        request_id=request_id,
        payload=payload,
        occurred_at=now,
    )
    session.add(audit)
    session.flush()
    return audit


def _lock_organisation(session: Session, organisation_id: str) -> None:
    organisation = session.scalar(
        select(Organisation)
        .where(Organisation.id == organisation_id)
        .with_for_update(key_share=True)
    )
    if organisation is None:
        raise PolicyError(404, "POLICY_NOT_FOUND")


def register_policy_version(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    definition: object,
    request_id: str,
) -> dict[str, object]:
    if actor_type != "user" or actor_role not in POLICY_ADMIN_ROLES:
        raise PolicyError(403, "POLICY_ACCESS_DENIED")
    try:
        parsed = parse_definition(definition)
    except PolicyDefinitionError:
        raise PolicyError(400, "POLICY_DEFINITION_INVALID") from None
    ensure_builtin_policies(session)
    _lock_organisation(session, organisation_id)
    taken = session.scalar(
        select(func.count())
        .select_from(PolicyVersion)
        .where(
            PolicyVersion.version == parsed.version,
            (PolicyVersion.organisation_id.is_(None))
            | (PolicyVersion.organisation_id == organisation_id),
        )
    )
    if taken:
        raise PolicyError(409, "POLICY_VERSION_EXISTS")
    now = _now()
    row = PolicyVersion(
        id=new_id(),
        organisation_id=organisation_id,
        kind=parsed.kind,
        version=parsed.version,
        title=parsed.title,
        definition=parsed.as_dict(),
        definition_digest=parsed.digest,
        origin="registered",
        created_by_user_id=actor_id,
        created_at=now,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="policy.version_created",
        target_type="policy_version",
        target_id=row.id,
        request_id=request_id,
        payload={"version": row.version, "definitionDigest": row.definition_digest},
        now=now,
    )
    return _version_dto(row, parsed)


def _activation_dto(session: Session, row: PolicyActivation) -> dict[str, object]:
    version = session.get(PolicyVersion, row.policy_version_id)
    previous = (
        None
        if row.previous_policy_version_id is None
        else session.get(PolicyVersion, row.previous_policy_version_id)
    )
    if version is None:
        raise _integrity()
    return {
        "activationId": row.id,
        "sequence": row.sequence,
        "policyVersionId": row.policy_version_id,
        "version": version.version,
        "previousPolicyVersionId": row.previous_policy_version_id,
        "previousVersion": None if previous is None else previous.version,
        "actorId": row.actor_id,
        "activatedAt": instant_text(row.activated_at),
    }


def activate_policy_version(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    policy_version_id: str,
    expected_sequence: int,
    request_id: str,
) -> dict[str, object]:
    """Append an activation; rolling back is activating an older version."""
    if actor_type != "user" or actor_role not in POLICY_ADMIN_ROLES:
        raise PolicyError(403, "POLICY_ACCESS_DENIED")
    ensure_builtin_policies(session)
    _lock_organisation(session, organisation_id)
    row = _visible_version(session, organisation_id, policy_version_id)
    if row is None:
        raise PolicyError(404, "POLICY_NOT_FOUND")
    _definition(row, organisation_id)
    # Each kind has its own activation history and sequence.
    current_row, _, current = _active(session, organisation_id, row.kind)
    if (0 if current is None else current.sequence) != expected_sequence:
        raise PolicyError(409, "POLICY_ACTIVATION_CONFLICT")
    if row.id == current_row.id:
        raise PolicyError(409, "POLICY_ALREADY_ACTIVE")
    now = _now()
    activation_id = new_id()
    audit = _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="policy.activated",
        target_type="policy_activation",
        target_id=activation_id,
        request_id=request_id,
        payload={
            "kind": row.kind,
            "sequence": expected_sequence + 1,
            "version": row.version,
            "previousVersion": current_row.version,
            "definitionDigest": row.definition_digest,
        },
        now=now,
    )
    activation = PolicyActivation(
        id=activation_id,
        organisation_id=organisation_id,
        kind=row.kind,
        sequence=expected_sequence + 1,
        policy_version_id=row.id,
        definition_digest=row.definition_digest,
        previous_policy_version_id=current_row.id,
        actor_id=actor_id,
        audit_event_id=audit.id,
        activated_at=now,
    )
    session.add(activation)
    session.flush()
    return _activation_dto(session, activation)


def list_activations(
    session: Session, *, organisation_id: str, kind: str = KIND
) -> dict[str, object]:
    rows = session.scalars(
        select(PolicyActivation)
        .where(
            PolicyActivation.organisation_id == organisation_id,
            PolicyActivation.kind == kind,
        )
        .order_by(PolicyActivation.sequence.desc())
        .limit(LIST_LIMIT + 1)
    ).all()
    return {
        "items": [_activation_dto(session, row) for row in rows[:LIST_LIMIT]],
        "truncated": len(rows) > LIST_LIMIT,
    }


def _repository_id(session: Session, organisation_id: str, scan_id: str) -> str | None:
    return session.scalar(
        select(FindingScope.repository_id)
        .join(
            FindingScanAssessment,
            (FindingScanAssessment.organisation_id == FindingScope.organisation_id)
            & (FindingScanAssessment.scope_id == FindingScope.id),
        )
        .where(
            FindingScanAssessment.organisation_id == organisation_id,
            FindingScanAssessment.scan_id == scan_id,
        )
        .limit(1)
    )


def _comparison(
    session: Session, organisation_id: str, baseline_id: str, target_id: str
) -> tuple[str, list[str], list[dict[str, object]]]:
    items: list[dict[str, object]] = []
    cursor: str | None = None
    while True:
        try:
            page = compare_scans(
                session,
                organisation_id=organisation_id,
                baseline_scan_id=baseline_id,
                target_scan_id=target_id,
                page=PageRequest(limit=_PAGE, cursor=cursor),
            )
        except BrowseError:
            raise _integrity() from None
        items.extend(cast(list[dict[str, object]], page["items"]))
        cursor = cast(str | None, page["nextCursor"])
        if cursor is None:
            return (
                cast(str, page["status"]),
                cast(list[str], page["reasons"]),
                items,
            )


def _risk(
    session: Session, organisation_id: str, finding_id: str
) -> tuple[str | None, str | None, bool | None]:
    try:
        risk = get_finding_risk(
            session, organisation_id=organisation_id, finding_id=finding_id
        )
    except RiskNotEvaluatedError:
        return None, None, None
    except RiskIntegrityError:
        raise _integrity() from None
    if risk is None:
        return None, None, None
    known: bool | None = None
    for contribution in cast(list[dict[str, object]], risk["contributions"]):
        if contribution["key"] == "known_exploited":
            known = cast(bool | None, contribution["input"])
    return cast(str, risk["band"]), cast(str, risk["evaluationId"]), known


def _exception(
    session: Session, organisation_id: str, finding_id: str, now: datetime
) -> tuple[str, datetime] | None:
    """The approved exception that decides this Finding at ``now``.

    An unexpired approval wins; otherwise the most recently expired approval is
    recorded so an expired required exception is visible instead of silent.
    Requested, rejected and revoked exceptions never apply.
    """
    rows = session.scalars(
        select(FindingException).where(
            FindingException.organisation_id == organisation_id,
            FindingException.finding_id == finding_id,
            FindingException.status == "active",
        )
    ).all()
    if not rows:
        return None
    live = [row for row in rows if _utc(row.expires_at) > now]
    chosen = max(live or rows, key=lambda row: (_utc(row.expires_at), row.id))
    return chosen.id, _utc(chosen.expires_at)


def build_policy_input(
    session: Session,
    *,
    organisation_id: str,
    target: Scan,
    baseline: Scan,
    now: datetime,
) -> PolicyInputV1:
    both = target.status == "completed" and baseline.status == "completed"
    status: str | None = None
    reasons: tuple[str, ...] = ()
    introduced: list[FindingInputV1] = []
    truncated = False
    if both:
        status, raw_reasons, items = _comparison(
            session, organisation_id, baseline.id, target.id
        )
        reasons = tuple(raw_reasons)
        selected = sorted(
            (item for item in items if item["classification"] in INTRODUCED),
            key=lambda item: cast(str, item["findingId"]),
        )
        truncated = len(selected) > MAX_INTRODUCED
        for item in selected[:MAX_INTRODUCED]:
            finding_id = cast(str, item["findingId"])
            projection = cast(dict[str, object], item["target"])
            band, evaluation, known = _risk(session, organisation_id, finding_id)
            exception = _exception(session, organisation_id, finding_id, now)
            introduced.append(
                FindingInputV1(
                    finding_id=finding_id,
                    finding_type=cast(str, item["type"]),
                    classification=cast(str, item["classification"]),
                    severity=cast(str, projection["scannerSeverity"]),
                    risk_band=band,
                    risk_evaluation_id=evaluation,
                    known_exploited=known,
                    exception_id=None if exception is None else exception[0],
                    exception_expires_at=None if exception is None else exception[1],
                )
            )
    built = PolicyInputV1(
        as_of=now,
        target_scan_id=target.id,
        baseline_scan_id=baseline.id,
        repository_id=_repository_id(session, organisation_id, target.id),
        target_status=target.status,
        baseline_status=baseline.status,
        target_completed_at=None
        if target.completed_at is None
        else _utc(target.completed_at),
        comparison_status=status,
        comparison_reasons=reasons,
        introduced=tuple(introduced),
        introduced_truncated=truncated,
    )
    # Round-trip through the strict parser: what is stored is what is replayed.
    try:
        return PolicyInputV1.from_dict(built.as_dict())
    except PolicyDefinitionError:
        raise _integrity() from None


def evaluate_policy(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    target_scan_id: str,
    baseline_scan_id: str,
    request_id: str,
    now: datetime | None = None,
) -> dict[str, object]:
    if target_scan_id == baseline_scan_id:
        raise PolicyError(400, "POLICY_INVALID_REQUEST")
    ensure_builtin_policies(session)
    scans = {
        scan.id: scan
        for scan in session.scalars(
            select(Scan).where(
                Scan.organisation_id == organisation_id,
                Scan.id.in_((target_scan_id, baseline_scan_id)),
            )
        )
    }
    if len(scans) != 2:
        raise PolicyError(404, "POLICY_SCAN_NOT_FOUND")
    instant = _utc(now or _now())
    row, active, activation = _active(session, organisation_id)
    definition = _pull_request(active)
    inputs = build_policy_input(
        session,
        organisation_id=organisation_id,
        target=scans[target_scan_id],
        baseline=scans[baseline_scan_id],
        now=instant,
    )
    result = evaluate(definition, inputs)
    input_digest = inputs.digest
    final = evaluation_digest(row.definition_digest, input_digest, result)
    evaluation_id = new_id()
    audit = _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="policy.evaluated",
        target_type="policy_evaluation",
        target_id=evaluation_id,
        request_id=request_id,
        payload={
            "version": row.version,
            "targetScanId": target_scan_id,
            "baselineScanId": baseline_scan_id,
            "decision": result["decision"],
            "preExceptionDecision": result["preExceptionDecision"],
            "evaluationDigest": final,
        },
        now=instant,
    )
    evaluation = PolicyEvaluation(
        id=evaluation_id,
        organisation_id=organisation_id,
        kind=KIND,
        policy_version_id=row.id,
        definition_digest=row.definition_digest,
        activation_id=None if activation is None else activation.id,
        target_scan_id=target_scan_id,
        baseline_scan_id=baseline_scan_id,
        repository_id=inputs.repository_id,
        input=inputs.as_dict(),
        input_digest=input_digest,
        result=result,
        evaluation_digest=final,
        pre_exception_decision=cast(str, result["preExceptionDecision"]),
        decision=cast(str, result["decision"]),
        actor_type=actor_type,
        actor_id=actor_id,
        audit_event_id=audit.id,
        evaluated_at=instant,
    )
    session.add(evaluation)
    session.flush()
    return _evaluation_dto(session, evaluation, detail=True)


def _verified(
    session: Session, row: PolicyEvaluation
) -> tuple[PolicyVersion, PolicyDefinitionV1, PolicyInputV1]:
    version = session.get(PolicyVersion, row.policy_version_id)
    if version is None or version.definition_digest != row.definition_digest:
        raise _integrity()
    definition = _pull_request(_definition(version, row.organisation_id))
    try:
        inputs = PolicyInputV1.from_dict(row.input)
    except PolicyDefinitionError:
        raise _integrity() from None
    if (
        inputs.digest != row.input_digest
        or inputs.target_scan_id != row.target_scan_id
        or inputs.baseline_scan_id != row.baseline_scan_id
        or evaluation_digest(row.definition_digest, row.input_digest, row.result)
        != row.evaluation_digest
        or row.result.get("decision") != row.decision
        or row.result.get("preExceptionDecision") != row.pre_exception_decision
    ):
        raise _integrity()
    return version, definition, inputs


def _evaluation_dto(
    session: Session, row: PolicyEvaluation, *, detail: bool
) -> dict[str, object]:
    version, definition, inputs = _verified(session, row)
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
        "kind": row.kind,
        "policy": {
            "policyVersionId": version.id,
            "version": version.version,
            "title": version.title,
            "origin": version.origin,
            "definitionDigest": f"sha256:{version.definition_digest}",
        },
        "activationSequence": 0 if activation is None else activation.sequence,
        "targetScanId": row.target_scan_id,
        "baselineScanId": row.baseline_scan_id,
        "repositoryId": row.repository_id,
        "decision": row.decision,
        "preExceptionDecision": row.pre_exception_decision,
        "evaluatedAt": instant_text(row.evaluated_at),
        "evaluatedBy": {"actorType": row.actor_type, "actorId": row.actor_id},
        "inputDigest": f"sha256:{row.input_digest}",
        "evaluationDigest": f"sha256:{row.evaluation_digest}",
    }
    if detail:
        payload["definition"] = definition.as_dict()
        payload["input"] = inputs.as_dict()
        payload["result"] = row.result
    return payload


def _evaluation(
    session: Session, organisation_id: str, evaluation_id: str
) -> PolicyEvaluation:
    row = session.scalar(
        select(PolicyEvaluation).where(
            PolicyEvaluation.organisation_id == organisation_id,
            PolicyEvaluation.id == evaluation_id,
        )
    )
    if row is None:
        raise PolicyError(404, "POLICY_NOT_FOUND")
    return row


def get_policy_evaluation(
    session: Session, *, organisation_id: str, evaluation_id: str
) -> dict[str, object]:
    return _evaluation_dto(
        session, _evaluation(session, organisation_id, evaluation_id), detail=True
    )


def replay_policy_evaluation(
    session: Session, *, organisation_id: str, evaluation_id: str
) -> dict[str, object]:
    """Re-run the pure evaluator on the stored version and input; never writes."""
    row = _evaluation(session, organisation_id, evaluation_id)
    _, definition, inputs = _verified(session, row)
    result = evaluate(definition, inputs)
    replayed = evaluation_digest(row.definition_digest, row.input_digest, result)
    return {
        "evaluationId": row.id,
        "reproducible": replayed == row.evaluation_digest,
        "decision": row.decision,
        "replayedDecision": result["decision"],
        "storedEvaluationDigest": f"sha256:{row.evaluation_digest}",
        "replayedEvaluationDigest": f"sha256:{replayed}",
    }


def list_policy_evaluations(
    session: Session,
    *,
    organisation_id: str,
    target_scan_id: str | None,
    offset: int,
    limit: int,
    baseline_scan_id: str | None = None,
) -> dict[str, object]:
    query = select(PolicyEvaluation).where(
        PolicyEvaluation.organisation_id == organisation_id
    )
    if target_scan_id is not None:
        query = query.where(PolicyEvaluation.target_scan_id == target_scan_id)
    if baseline_scan_id is not None:
        query = query.where(PolicyEvaluation.baseline_scan_id == baseline_scan_id)
    rows = session.scalars(
        query.order_by(PolicyEvaluation.evaluated_at.desc(), PolicyEvaluation.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "items": [_evaluation_dto(session, row, detail=False) for row in rows[:limit]],
        "offset": offset,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }
