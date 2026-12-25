"""Transactional persistence and verification for immutable Risk v1 results."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast
from uuid import UUID

from sqlalchemy import Table, bindparam, func, select, tuple_, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from repocheck_api.adapters.sdk import FindingType, Severity
from repocheck_api.models import (
    Finding,
    FindingRiskContext,
    FindingRiskCursor,
    Organisation,
    OrganisationRiskModelSelection,
    RiskEvaluation,
    RiskModelActivation,
    RiskModelVersion,
    new_id,
)
from repocheck_api.risk.core import (
    DEFAULT_RISK_MODEL_ID,
    DEFAULT_RISK_MODEL_VERSION,
    RiskContextV1,
    RiskContextV2,
    RiskInputV1,
    RiskIntegrityError,
    RiskModelDefinitionV1,
    RiskResultV1,
    evaluate_risk,
    risk_v1_definition,
)

if TYPE_CHECKING:
    from repocheck_api.risk.intelligence_context import ContextSourceReads

_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_FINDING_TYPES = frozenset({"vulnerability", "misconfiguration", "secret", "license"})
_SEVERITIES = frozenset({"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
_STATES = frozenset({"active", "resolved", "historical"})
_OPERATIONAL_STATES = frozenset({"active", "resolved", "untracked", "historical"})
_METADATA_KEYS = frozenset(
    {
        "schemaVersion",
        "scannerSeverity",
        "title",
        "description",
        "fixedVersions",
        "references",
        "location",
    }
)
_LOCATION_KEYS = frozenset({"path", "resource", "startLine", "endLine"})
_DEFAULT_DEFINITION_DIGEST = (
    "cb5aaa0dfc864a064de932efb861ee81525b405184e651f14727e3366e992dd5"
)


class RiskNotEvaluatedError(Exception):
    """A known Finding has no current Risk evaluation."""

    def __init__(self) -> None:
        super().__init__("Finding risk has not been evaluated.")


def _invalid() -> RiskIntegrityError:
    return RiskIntegrityError()


def _canonical_uuid(value: object) -> str:
    if type(value) is not str:
        raise _invalid()
    try:
        parsed = UUID(value)
    except ValueError, AttributeError, TypeError:
        raise _invalid() from None
    if str(parsed) != value:
        raise _invalid()
    return value


def _digest(value: object) -> str:
    if type(value) is not str or _HEX_64.fullmatch(value) is None:
        raise _invalid()
    return value


def _bounded_json_value(value: object, *, depth: int, nodes: list[int]) -> None:
    nodes[0] += 1
    if depth > 16 or nodes[0] > 10_000:
        raise _invalid()
    if value is None or type(value) in (bool, int):
        if type(value) is int and not -(2**63) <= value < 2**63:
            raise _invalid()
        return
    if type(value) is str:
        if len(value) > 8192:
            raise _invalid()
        return
    if type(value) is list:
        list_items = cast(list[object], value)
        if len(list_items) > 256:
            raise _invalid()
        for item in list_items:
            _bounded_json_value(item, depth=depth + 1, nodes=nodes)
        return
    if type(value) is dict:
        mapping = cast(dict[object, object], value)
        if len(mapping) > 256:
            raise _invalid()
        for key, item in mapping.items():
            if type(key) is not str or len(key) > 128:
                raise _invalid()
            _bounded_json_value(item, depth=depth + 1, nodes=nodes)
        return
    raise _invalid()


def _canonical_json(value: object) -> str:
    try:
        _bounded_json_value(value, depth=0, nodes=[0])
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        if len(encoded.encode("utf-8")) > 65_536:
            raise _invalid()
        return encoded
    except RiskIntegrityError:
        raise
    except Exception:
        raise _invalid() from None


def _canonical_digest(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _exact_dict(value: object, expected: frozenset[str]) -> dict[str, object]:
    if type(value) is not dict:
        raise _invalid()
    payload = cast(dict[object, object], value)
    if set(payload) != expected:
        raise _invalid()
    _bounded_json_value(payload, depth=0, nodes=[0])
    return cast(dict[str, object], payload)


def _checked_metadata(finding: Finding) -> tuple[Severity, bool | None]:
    metadata = _exact_dict(finding.metadata_snapshot, _METADATA_KEYS)
    if metadata["schemaVersion"] != "finding-metadata-v1":
        raise _invalid()
    severity = metadata["scannerSeverity"]
    if type(severity) is not str or severity not in _SEVERITIES:
        raise _invalid()
    title = metadata["title"]
    description = metadata["description"]
    if type(title) is not str or len(title) > 512:
        raise _invalid()
    if description is not None and (
        type(description) is not str or len(description) > 4096
    ):
        raise _invalid()
    for text_value in (title, description):
        if text_value is not None:
            try:
                text_value.encode("utf-8")
            except UnicodeEncodeError:
                raise _invalid() from None

    fixed_versions = metadata["fixedVersions"]
    if type(fixed_versions) is not list or len(fixed_versions) > 16:
        raise _invalid()
    for version in fixed_versions:
        if type(version) is not str or not 1 <= len(version) <= 256:
            raise _invalid()

    references = metadata["references"]
    if type(references) is not list or len(references) > 20:
        raise _invalid()
    for reference in references:
        if type(reference) is not str or not 1 <= len(reference) <= 2048:
            raise _invalid()

    location = _exact_dict(metadata["location"], _LOCATION_KEYS)
    for key in ("path", "resource"):
        item = location[key]
        if item is not None and (type(item) is not str or len(item) > 1024):
            raise _invalid()
    for key in ("startLine", "endLine"):
        item = location[key]
        if item is not None and (type(item) is not int or not 1 <= item <= 2**31 - 1):
            raise _invalid()
    if (
        type(location["startLine"]) is int
        and type(location["endLine"]) is int
        and location["endLine"] < location["startLine"]
    ):
        raise _invalid()

    expected_digest = _canonical_digest(metadata)
    if _digest(finding.metadata_digest) != expected_digest:
        raise _invalid()
    return cast(Severity, severity), bool(fixed_versions)


def _lock_organisation(session: Session, organisation_id: str) -> Organisation:
    canonical_id = _canonical_uuid(organisation_id)
    organisation = session.scalar(
        select(Organisation)
        .where(Organisation.id == canonical_id)
        .with_for_update(key_share=True)
    )
    if organisation is None:
        raise _invalid()
    return organisation


def _verify_model_row(row: RiskModelVersion) -> RiskModelDefinitionV1:
    try:
        model_id = _canonical_uuid(row.id)
        version = row.version
        digest = _digest(row.definition_digest)
        if type(version) is not str:
            raise _invalid()
        definition = RiskModelDefinitionV1.from_dict(
            cast(dict[str, object], row.definition)
        )
        if definition.version != version or definition.definition_digest != digest:
            raise _invalid()
        if model_id == DEFAULT_RISK_MODEL_ID:
            if (
                version != DEFAULT_RISK_MODEL_VERSION
                or digest != _DEFAULT_DEFINITION_DIGEST
                or definition.as_dict() != risk_v1_definition().as_dict()
            ):
                raise _invalid()
        elif version == DEFAULT_RISK_MODEL_VERSION:
            raise _invalid()
        return definition
    except RiskIntegrityError:
        raise
    except Exception:
        raise _invalid() from None


def _verify_default_model(row: RiskModelVersion | None) -> RiskModelVersion | None:
    if row is None:
        return None
    definition = _verify_model_row(row)
    if (
        row.id != DEFAULT_RISK_MODEL_ID
        or row.version != DEFAULT_RISK_MODEL_VERSION
        or row.definition_digest != _DEFAULT_DEFINITION_DIGEST
        or definition.as_dict() != risk_v1_definition().as_dict()
    ):
        raise _invalid()
    return row


def ensure_default_risk_model(session: Session) -> RiskModelVersion:
    """Return the exact immutable default, inserting it for a create_all test DB."""

    by_id = session.get(RiskModelVersion, DEFAULT_RISK_MODEL_ID)
    if by_id is not None:
        verified = _verify_default_model(by_id)
        if verified is None:
            raise _invalid()
        return verified

    by_version = session.scalar(
        select(RiskModelVersion).where(
            RiskModelVersion.version == DEFAULT_RISK_MODEL_VERSION
        )
    )
    if by_version is not None:
        _verify_default_model(by_version)
        raise _invalid()

    definition = risk_v1_definition()
    if definition.definition_digest != _DEFAULT_DEFINITION_DIGEST:
        raise _invalid()
    candidate = RiskModelVersion(
        id=DEFAULT_RISK_MODEL_ID,
        version=DEFAULT_RISK_MODEL_VERSION,
        definition=definition.as_dict(),
        definition_digest=definition.definition_digest,
    )
    try:
        with session.begin_nested():
            session.add(candidate)
            session.flush()
        return candidate
    except IntegrityError:
        row = session.get(RiskModelVersion, DEFAULT_RISK_MODEL_ID)
        if row is None:
            row = session.scalar(
                select(RiskModelVersion).where(
                    RiskModelVersion.version == DEFAULT_RISK_MODEL_VERSION
                )
            )
        verified = _verify_default_model(row)
        if verified is None:
            raise
        return verified


def register_risk_model_version(
    session: Session, *, model: RiskModelDefinitionV1
) -> RiskModelVersion:
    """Register a global immutable risk definition by its immutable version."""

    if type(model) is not RiskModelDefinitionV1:
        raise _invalid()
    model.__post_init__()
    definition = model.as_dict()
    definition_digest = model.definition_digest
    if model.version == DEFAULT_RISK_MODEL_VERSION:
        row = ensure_default_risk_model(session)
        checked = _verify_model_row(row)
        if checked.as_dict() != definition:
            raise _invalid()
        return row

    existing = session.scalar(
        select(RiskModelVersion).where(RiskModelVersion.version == model.version)
    )
    if existing is not None:
        existing_model = _verify_model_row(existing)
        if (
            existing_model.as_dict() != definition
            or existing.definition_digest != definition_digest
        ):
            raise _invalid()
        return existing

    candidate = RiskModelVersion(
        id=new_id(),
        version=model.version,
        definition=definition,
        definition_digest=definition_digest,
    )
    try:
        with session.begin_nested():
            session.add(candidate)
            session.flush()
        return candidate
    except IntegrityError:
        existing = session.scalar(
            select(RiskModelVersion).where(RiskModelVersion.version == model.version)
        )
        if existing is None:
            existing = session.get(RiskModelVersion, candidate.id)
        if existing is None:
            raise
        existing_model = _verify_model_row(existing)
        if (
            existing_model.as_dict() != definition
            or existing.definition_digest != definition_digest
        ):
            raise _invalid() from None
        return existing


def _load_model(
    session: Session, *, model_id: str, expected_digest: str | None = None
) -> tuple[RiskModelVersion, RiskModelDefinitionV1]:
    canonical_id = _canonical_uuid(model_id)
    row = session.get(RiskModelVersion, canonical_id)
    if row is None:
        raise _invalid()
    definition = _verify_model_row(row)
    if expected_digest is not None and row.definition_digest != _digest(
        expected_digest
    ):
        raise _invalid()
    if row.retired_at is not None:
        raise _invalid()
    return row, definition


def _selected_model(
    session: Session,
    organisation_id: str,
    *,
    lock: bool = True,
    seed_default: bool = True,
) -> tuple[RiskModelVersion, RiskModelDefinitionV1, int, RiskModelActivation | None]:
    selection_query = select(OrganisationRiskModelSelection).where(
        OrganisationRiskModelSelection.organisation_id == organisation_id
    )
    if lock:
        selection_query = selection_query.with_for_update()
    selection = session.scalar(selection_query)
    if selection is None:
        default = session.get(RiskModelVersion, DEFAULT_RISK_MODEL_ID)
        if default is None and seed_default:
            default = ensure_default_risk_model(session)
        if default is None:
            raise _invalid()
        definition = _verify_model_row(default)
        if default.retired_at is not None:
            raise _invalid()
        return default, definition, 0, None

    if (
        selection.organisation_id != organisation_id
        or type(selection.activation_sequence) is not int
        or selection.activation_sequence < 1
    ):
        raise _invalid()
    model, definition = _load_model(
        session,
        model_id=selection.model_version_id,
        expected_digest=selection.model_definition_digest,
    )
    activation = session.scalar(
        select(RiskModelActivation).where(
            RiskModelActivation.organisation_id == organisation_id,
            RiskModelActivation.id == selection.activation_id,
            RiskModelActivation.model_version_id == selection.model_version_id,
            RiskModelActivation.model_definition_digest
            == selection.model_definition_digest,
            RiskModelActivation.sequence == selection.activation_sequence,
        )
    )
    if activation is None or activation.reason != "model_activation":
        raise _invalid()
    _canonical_uuid(activation.id)
    return model, definition, selection.activation_sequence, activation


def _load_context(
    session: Session,
    *,
    organisation: Organisation,
    finding_id: str,
    lock: bool = True,
) -> RiskContextV1:
    context_query = select(FindingRiskContext).where(
        FindingRiskContext.organisation_id == organisation.id,
        FindingRiskContext.finding_id == finding_id,
    )
    if lock:
        context_query = context_query.with_for_update()
    row = session.scalar(context_query)
    if row is None:
        return RiskContextV1()
    context = _checked_context_row(
        row, organisation=organisation, finding_id=finding_id
    )
    _context_sources(
        session, organisation_id=organisation.id, finding_id=finding_id, context=context
    )
    return context


def _checked_context_row(
    row: FindingRiskContext, *, organisation: Organisation, finding_id: str
) -> RiskContextV1:
    """Verify a stored context projection except for its V2 provenance rows."""

    if row.organisation_id != organisation.id or row.finding_id != finding_id:
        raise _invalid()
    _canonical_uuid(row.id)
    payload = cast(dict[str, object], row.snapshot)
    context = RiskContextV1.from_dict(payload)
    if row.context_digest != context.context_digest:
        raise _invalid()
    if context.data_mode == "synthetic" and organisation.mode != "demo":
        raise _invalid()
    return context


def _context_sources(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    context: RiskContextV1,
    reads: ContextSourceReads | None = None,
) -> dict[str, object] | None:
    # Keep the immutable core independent of persistence and avoid import cycles.
    from repocheck_api.risk.intelligence_context import get_context_sources

    if reads is None:
        return get_context_sources(
            session,
            organisation_id=organisation_id,
            finding_id=finding_id,
            context=context,
        )
    return get_context_sources(
        session,
        organisation_id=organisation_id,
        finding_id=finding_id,
        context=context,
        reads=reads,
    )


def _build_input(
    finding: Finding,
    *,
    context: RiskContextV1,
    model_activation_sequence: int,
) -> RiskInputV1:
    if (
        _canonical_uuid(finding.organisation_id) != finding.organisation_id
        or _canonical_uuid(finding.id) != finding.id
        or finding.finding_type not in _FINDING_TYPES
        or finding.state not in _STATES
        or finding.operational_state not in _OPERATIONAL_STATES
        or type(finding.last_event_sequence) is not int
        or finding.last_event_sequence < 1
    ):
        raise _invalid()
    severity, fix_available = _checked_metadata(finding)
    try:
        return RiskInputV1(
            organisation_id=finding.organisation_id,
            finding_id=finding.id,
            finding_type=cast(FindingType, finding.finding_type),
            state=finding.state,
            operational_state=finding.operational_state,
            finding_event_sequence=finding.last_event_sequence,
            metadata_digest=finding.metadata_digest,
            scanner_severity=severity,
            reported_fix_available=fix_available,
            context=context,
            model_activation_sequence=model_activation_sequence,
        )
    except RiskIntegrityError:
        raise
    except Exception:
        raise _invalid() from None


def _verify_evaluation(
    session: Session,
    row: RiskEvaluation,
    *,
    expected_organisation_id: str | None = None,
    expected_finding_id: str | None = None,
    reads: ContextSourceReads | None = None,
) -> tuple[RiskResultV1, RiskModelVersion]:
    try:
        _canonical_uuid(row.id)
        _canonical_uuid(row.organisation_id)
        _canonical_uuid(row.finding_id)
        if expected_organisation_id is not None and (
            row.organisation_id != expected_organisation_id
        ):
            raise _invalid()
        if expected_finding_id is not None and row.finding_id != expected_finding_id:
            raise _invalid()
        model, definition = _load_model(
            session,
            model_id=row.model_version_id,
            expected_digest=row.model_definition_digest,
        )
        input_snapshot = cast(dict[str, object], row.input_snapshot)
        inputs = RiskInputV1.from_dict(input_snapshot)
        if (
            inputs.organisation_id != row.organisation_id
            or inputs.finding_id != row.finding_id
            or inputs.input_digest != _digest(row.input_digest)
        ):
            raise _invalid()
        _context_sources(
            session,
            organisation_id=row.organisation_id,
            finding_id=row.finding_id,
            context=inputs.context,
            reads=reads,
        )
        expected = evaluate_risk(inputs, model=definition)
        expected_snapshot = expected.as_dict()
        if (
            row.model_definition_digest != definition.definition_digest
            or _canonical_json(row.input_snapshot)
            != _canonical_json(expected_snapshot["inputSnapshot"])
            or row.input_digest != expected.input_digest
            or row.evaluation_digest != expected.evaluation_digest
            or _canonical_json(row.contributions)
            != _canonical_json(expected_snapshot["contributions"])
            or row.score != expected.score
            or row.band != expected.band
        ):
            raise _invalid()
        return expected, model
    except RiskIntegrityError:
        raise
    except Exception:
        raise _invalid() from None


def _new_evaluation(
    *,
    organisation_id: str,
    finding_id: str,
    model: RiskModelVersion,
    result: RiskResultV1,
) -> RiskEvaluation:
    payload = result.as_dict()
    return RiskEvaluation(
        id=new_id(),
        organisation_id=organisation_id,
        finding_id=finding_id,
        model_version_id=model.id,
        model_definition_digest=model.definition_digest,
        input_digest=result.input_digest,
        evaluation_digest=result.evaluation_digest,
        input_snapshot=cast(dict[str, object], payload["inputSnapshot"]),
        contributions=cast(list[dict[str, object]], payload["contributions"]),
        score=result.score,
        band=result.band,
    )


# Findings evaluated per prefetch/flush round trip. Each Finding's evaluation
# is decided exactly as for a single Finding; the batch only replaces the
# per-Finding lookups with one locked query per table.
_BATCH_SIZE = 500


def _evaluate_locked(
    session: Session,
    *,
    organisation: Organisation,
    findings: Sequence[Finding],
) -> tuple[RiskEvaluation, ...]:
    if not findings:
        return ()
    selected = _selected_model(session, organisation.id)
    persisted: list[RiskEvaluation] = []
    for start in range(0, len(findings), _BATCH_SIZE):
        persisted.extend(
            _evaluate_batch(
                session,
                organisation=organisation,
                findings=findings[start : start + _BATCH_SIZE],
                selected=selected,
            )
        )
    return tuple(persisted)


def _evaluate_batch(
    session: Session,
    *,
    organisation: Organisation,
    findings: Sequence[Finding],
    selected: tuple[
        RiskModelVersion, RiskModelDefinitionV1, int, RiskModelActivation | None
    ],
) -> list[RiskEvaluation]:
    from repocheck_api.risk.intelligence_context import BatchContextSourceReads

    model, definition, activation_sequence, _ = selected
    finding_ids = [item.id for item in findings]
    contexts: dict[str, RiskContextV1] = {}
    context_rows = session.scalars(
        select(FindingRiskContext)
        .where(
            FindingRiskContext.organisation_id == organisation.id,
            FindingRiskContext.finding_id.in_(finding_ids),
        )
        .order_by(FindingRiskContext.finding_id)
        .with_for_update()
    ).all()
    for context_row in context_rows:
        _canonical_uuid(context_row.id)
        if context_row.finding_id in contexts:
            raise _invalid()
        context = RiskContextV1.from_dict(cast(dict[str, object], context_row.snapshot))
        if (
            context_row.organisation_id != organisation.id
            or context_row.context_digest != context.context_digest
            or (context.data_mode == "synthetic" and organisation.mode != "demo")
        ):
            raise _invalid()
        contexts[context_row.finding_id] = context
    # One prefetch answers every V2 provenance read of this batch; a read it
    # cannot answer falls back to the single-row query.
    reads = BatchContextSourceReads(
        session,
        organisation_id=organisation.id,
        findings=findings,
        contexts=[item for item in contexts.values() if type(item) is RiskContextV2],
    )
    for finding_id, context in contexts.items():
        _context_sources(
            session,
            organisation_id=organisation.id,
            finding_id=finding_id,
            context=context,
            reads=reads,
        )

    prepared: list[tuple[Finding, RiskResultV1]] = []
    for finding in findings:
        if finding.organisation_id != organisation.id:
            raise _invalid()
        inputs = _build_input(
            finding,
            context=contexts.get(finding.id, RiskContextV1()),
            model_activation_sequence=activation_sequence,
        )
        prepared.append((finding, evaluate_risk(inputs, model=definition)))

    for finding, result in prepared:
        _context_sources(
            session,
            organisation_id=organisation.id,
            finding_id=finding.id,
            context=result.input.context,
            reads=reads,
        )
    existing = {
        (row.finding_id, row.input_digest): row
        for row in session.scalars(
            select(RiskEvaluation)
            .where(
                RiskEvaluation.organisation_id == organisation.id,
                RiskEvaluation.model_version_id == model.id,
                tuple_(RiskEvaluation.finding_id, RiskEvaluation.input_digest).in_(
                    [(finding.id, result.input_digest) for finding, result in prepared]
                ),
            )
            .order_by(RiskEvaluation.finding_id, RiskEvaluation.input_digest)
            .with_for_update()
        )
    }
    cursors = {
        row.finding_id: row
        for row in session.scalars(
            select(FindingRiskCursor)
            .where(
                FindingRiskCursor.organisation_id == organisation.id,
                FindingRiskCursor.finding_id.in_(finding_ids),
            )
            .order_by(FindingRiskCursor.finding_id)
            .with_for_update()
        )
    }

    persisted: list[RiskEvaluation] = []
    created = False
    for finding, result in prepared:
        row = existing.get((finding.id, result.input_digest))
        if row is not None:
            expected, _ = _verify_evaluation(
                session,
                row,
                expected_organisation_id=organisation.id,
                expected_finding_id=finding.id,
                reads=reads,
            )
            if expected.as_dict() != result.as_dict():
                raise _invalid()
        else:
            row = _new_evaluation(
                organisation_id=organisation.id,
                finding_id=finding.id,
                model=model,
                result=result,
            )
            session.add(row)
            created = True
        persisted.append(row)
    if created:
        # Cursors reference the evaluations: insert those first.
        session.flush()

    moved: list[tuple[FindingRiskCursor, str]] = []
    for finding, evaluation in zip(findings, persisted, strict=True):
        cursor = cursors.get(finding.id)
        if cursor is None:
            session.add(
                FindingRiskCursor(
                    id=new_id(),
                    organisation_id=organisation.id,
                    finding_id=finding.id,
                    evaluation_id=evaluation.id,
                )
            )
            continue
        if cursor.organisation_id != organisation.id or cursor.finding_id != finding.id:
            raise _invalid()
        _canonical_uuid(cursor.id)
        if cursor.evaluation_id != evaluation.id:
            moved.append((cursor, evaluation.id))
    session.flush()
    if moved:
        # The same UPDATE the ORM issued per cursor (new evaluation, transaction
        # time), sent as one executemany instead of one round trip per row.
        table = cast(Table, FindingRiskCursor.__table__)
        session.execute(
            update(table)
            .where(
                table.c.organisation_id == bindparam("b_organisation_id"),
                table.c.id == bindparam("b_id"),
            )
            .values(evaluation_id=bindparam("b_evaluation_id"), updated_at=func.now()),
            [
                {
                    "b_organisation_id": organisation.id,
                    "b_id": cursor.id,
                    "b_evaluation_id": evaluation_id,
                }
                for cursor, evaluation_id in moved
            ],
        )
        for cursor, evaluation_id in moved:
            set_committed_value(cursor, "evaluation_id", evaluation_id)
            session.expire(cursor, ["updated_at"])
    return persisted


def _finding_rows(
    session: Session, *, organisation_id: str, finding_ids: Sequence[str] | None = None
) -> list[Finding]:
    query = select(Finding).where(Finding.organisation_id == organisation_id)
    if finding_ids is not None:
        query = query.where(Finding.id.in_(finding_ids))
    rows = session.scalars(query.order_by(Finding.id).with_for_update()).all()
    return list(rows)


def _normalise_finding_ids(finding_ids: Sequence[str]) -> tuple[str, ...]:
    if isinstance(finding_ids, (str, bytes)) or not isinstance(finding_ids, Sequence):
        raise _invalid()
    checked = {_canonical_uuid(value) for value in finding_ids}
    return tuple(sorted(checked))


def evaluate_findings(
    session: Session, *, organisation_id: str, finding_ids: Sequence[str]
) -> tuple[str, ...]:
    """Evaluate current aggregate Finding facts and move exact tenant cursors."""

    canonical_org = _canonical_uuid(organisation_id)
    checked_ids = _normalise_finding_ids(finding_ids)
    if not checked_ids:
        return ()
    organisation = _lock_organisation(session, canonical_org)
    selected: (
        tuple[RiskModelVersion, RiskModelDefinitionV1, int, RiskModelActivation | None]
        | None
    ) = None
    evaluation_ids: list[str] = []
    # Lock and evaluate the Findings in ascending ID batches instead of loading
    # every Finding of a large scan at once.
    for start in range(0, len(checked_ids), _BATCH_SIZE):
        batch_ids = checked_ids[start : start + _BATCH_SIZE]
        findings = _finding_rows(
            session, organisation_id=canonical_org, finding_ids=batch_ids
        )
        if tuple(item.id for item in findings) != batch_ids:
            raise _invalid()
        if selected is None:
            selected = _selected_model(session, organisation.id)
        rows = _evaluate_batch(
            session, organisation=organisation, findings=findings, selected=selected
        )
        evaluation_ids.extend(row.id for row in rows)
    return tuple(evaluation_ids)


def recalculate_organisation_risk(
    session: Session, *, organisation_id: str
) -> tuple[str, ...]:
    """Idempotently recalculate all current Finding aggregates in one tenant."""

    canonical_org = _canonical_uuid(organisation_id)
    organisation = _lock_organisation(session, canonical_org)
    findings = _finding_rows(session, organisation_id=canonical_org)
    rows = _evaluate_locked(session, organisation=organisation, findings=findings)
    return tuple(row.id for row in rows)


def set_finding_risk_context(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    context: RiskContextV1,
) -> RiskEvaluation:
    """Update the current trusted context projection and evaluate the Finding."""

    canonical_org = _canonical_uuid(organisation_id)
    canonical_finding = _canonical_uuid(finding_id)
    if type(context) not in (RiskContextV1, RiskContextV2):
        raise _invalid()
    context.__post_init__()
    snapshot = context.as_dict()

    organisation = _lock_organisation(session, canonical_org)
    finding = session.scalar(
        select(Finding)
        .where(
            Finding.organisation_id == canonical_org,
            Finding.id == canonical_finding,
        )
        .with_for_update()
    )
    if finding is None:
        raise _invalid()
    _build_input(finding, context=RiskContextV1(), model_activation_sequence=0)
    if context.data_mode == "synthetic" and organisation.mode != "demo":
        raise _invalid()
    _context_sources(
        session,
        organisation_id=canonical_org,
        finding_id=canonical_finding,
        context=context,
    )

    context_row = session.scalar(
        select(FindingRiskContext)
        .where(
            FindingRiskContext.organisation_id == canonical_org,
            FindingRiskContext.finding_id == canonical_finding,
        )
        .with_for_update()
    )
    context_digest = context.context_digest
    if context_row is None:
        context_row = FindingRiskContext(
            id=new_id(),
            organisation_id=canonical_org,
            finding_id=canonical_finding,
            snapshot=snapshot,
            context_digest=context_digest,
        )
        session.add(context_row)
        session.flush()
    else:
        existing_context = RiskContextV1.from_dict(
            cast(dict[str, object], context_row.snapshot)
        )
        if (
            context_row.context_digest != existing_context.context_digest
            or context_row.organisation_id != canonical_org
            or context_row.finding_id != canonical_finding
        ):
            raise _invalid()
        _context_sources(
            session,
            organisation_id=canonical_org,
            finding_id=canonical_finding,
            context=existing_context,
        )
        if context_row.context_digest != context_digest:
            context_row.snapshot = snapshot
            context_row.context_digest = context_digest
            context_row.updated_at = func.now()
            session.flush()

    evaluated = _evaluate_locked(
        session,
        organisation=organisation,
        findings=(finding,),
    )
    if len(evaluated) != 1:
        raise _invalid()
    return evaluated[0]


def activate_risk_model_version(
    session: Session, *, organisation_id: str, model_version_id: str
) -> RiskModelActivation | None:
    """Append a model activation and atomically recalculate the tenant."""

    canonical_org = _canonical_uuid(organisation_id)
    canonical_model = _canonical_uuid(model_version_id)
    organisation = _lock_organisation(session, canonical_org)
    model, _ = _load_model(session, model_id=canonical_model)
    selection = session.scalar(
        select(OrganisationRiskModelSelection)
        .where(OrganisationRiskModelSelection.organisation_id == canonical_org)
        .with_for_update()
    )
    if selection is None:
        current_model = ensure_default_risk_model(session)
        current_sequence = 0
        current_activation: RiskModelActivation | None = None
    else:
        current_model, _ = _load_model(
            session,
            model_id=selection.model_version_id,
            expected_digest=selection.model_definition_digest,
        )
        if selection.organisation_id != canonical_org:
            raise _invalid()
        activation = session.scalar(
            select(RiskModelActivation).where(
                RiskModelActivation.organisation_id == canonical_org,
                RiskModelActivation.id == selection.activation_id,
                RiskModelActivation.sequence == selection.activation_sequence,
                RiskModelActivation.model_version_id == selection.model_version_id,
                RiskModelActivation.model_definition_digest
                == selection.model_definition_digest,
            )
        )
        if activation is None:
            raise _invalid()
        current_sequence = selection.activation_sequence
        current_activation = activation
    if current_model.id == model.id:
        return current_activation

    maximum_sequence = session.scalar(
        select(func.max(RiskModelActivation.sequence)).where(
            RiskModelActivation.organisation_id == canonical_org
        )
    )
    sequence = cast(int | None, maximum_sequence) or 0
    if sequence < current_sequence:
        raise _invalid()
    activation_row = RiskModelActivation(
        id=new_id(),
        organisation_id=canonical_org,
        sequence=sequence + 1,
        model_version_id=model.id,
        model_definition_digest=model.definition_digest,
        reason="model_activation",
    )
    session.add(activation_row)
    session.flush()

    if selection is None:
        selection = OrganisationRiskModelSelection(
            id=new_id(),
            organisation_id=canonical_org,
            model_version_id=model.id,
            model_definition_digest=model.definition_digest,
            activation_sequence=activation_row.sequence,
            activation_id=activation_row.id,
        )
        session.add(selection)
    else:
        selection.model_version_id = model.id
        selection.model_definition_digest = model.definition_digest
        selection.activation_sequence = activation_row.sequence
        selection.activation_id = activation_row.id
        selection.updated_at = func.now()
    session.flush()

    findings = _finding_rows(session, organisation_id=canonical_org)
    _evaluate_locked(session, organisation=organisation, findings=findings)
    return activation_row


def _utc_text(value: datetime) -> str:
    if not isinstance(value, datetime):
        raise _invalid()
    instant = (
        value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    )
    return instant.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _response_payload(
    session: Session,
    row: RiskEvaluation,
    *,
    result: RiskResultV1,
    model: RiskModelVersion,
    is_current: bool,
) -> dict[str, object]:
    payload = result.as_dict()
    return {
        "evaluationId": row.id,
        "organisationId": row.organisation_id,
        "findingId": row.finding_id,
        "modelVersion": model.version,
        "modelDefinitionDigest": f"sha256:{row.model_definition_digest}",
        "inputDigest": f"sha256:{row.input_digest}",
        "evaluationDigest": f"sha256:{row.evaluation_digest}",
        "score": row.score,
        "band": row.band,
        # Keep the exact canonical core snapshot, including its bare nested digests.
        "inputSnapshot": payload["inputSnapshot"],
        "contributions": payload["contributions"],
        "evaluatedAt": _utc_text(row.evaluated_at),
        "isCurrent": is_current,
        "contextSources": _context_sources(
            session,
            organisation_id=row.organisation_id,
            finding_id=row.finding_id,
            context=result.input.context,
        ),
    }


def _current_input(
    session: Session, *, organisation: Organisation, finding: Finding
) -> tuple[RiskInputV1, RiskModelVersion, RiskModelDefinitionV1]:
    model, definition, activation_sequence, _ = _selected_model(
        session, organisation.id, lock=False, seed_default=False
    )
    context = _load_context(
        session,
        organisation=organisation,
        finding_id=finding.id,
        lock=False,
    )
    inputs = _build_input(
        finding,
        context=context,
        model_activation_sequence=activation_sequence,
    )
    return inputs, model, definition


def get_finding_risk(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    evaluation_id: str | None = None,
) -> dict[str, object] | None:
    """Read and verify one current or historical explanation without writing."""

    try:
        canonical_org = _canonical_uuid(organisation_id)
        canonical_finding = _canonical_uuid(finding_id)
        canonical_evaluation = (
            None if evaluation_id is None else _canonical_uuid(evaluation_id)
        )
    except RiskIntegrityError:
        return None
    organisation = session.get(Organisation, canonical_org)
    if organisation is None:
        return None
    finding = session.scalar(
        select(Finding).where(
            Finding.organisation_id == canonical_org,
            Finding.id == canonical_finding,
        )
    )
    if finding is None:
        return None

    cursor = session.scalar(
        select(FindingRiskCursor).where(
            FindingRiskCursor.organisation_id == canonical_org,
            FindingRiskCursor.finding_id == canonical_finding,
        )
    )
    if canonical_evaluation is None:
        if cursor is None:
            raise RiskNotEvaluatedError()
        selected_evaluation_id = cursor.evaluation_id
    else:
        selected_evaluation_id = canonical_evaluation
    row = session.scalar(
        select(RiskEvaluation).where(
            RiskEvaluation.organisation_id == canonical_org,
            RiskEvaluation.finding_id == canonical_finding,
            RiskEvaluation.id == selected_evaluation_id,
        )
    )
    if row is None:
        if canonical_evaluation is None:
            raise _invalid()
        return None
    result, model = _verify_evaluation(
        session,
        row,
        expected_organisation_id=canonical_org,
        expected_finding_id=canonical_finding,
    )
    is_current = cursor is not None and cursor.evaluation_id == row.id
    if is_current:
        inputs, current_model, definition = _current_input(
            session,
            organisation=organisation,
            finding=finding,
        )
        expected_current = evaluate_risk(inputs, model=definition)
        if (
            current_model.id != model.id
            or current_model.definition_digest != model.definition_digest
            or expected_current.as_dict() != result.as_dict()
        ):
            raise _invalid()
    return _response_payload(
        session, row, result=result, model=model, is_current=is_current
    )


CurrentRiskSummary = dict[str, object] | RiskIntegrityError | None


def current_risk_summaries(
    session: Session, *, organisation_id: str, findings: Sequence[Finding]
) -> dict[str, CurrentRiskSummary]:
    """Verify the current Risk of many Findings of one tenant without writing.

    Every Finding passes exactly the checks of a current ``get_finding_risk``
    read, but each relation is read once for the whole batch instead of once
    per Finding, and an identical context is verified once instead of three
    times. Per Finding the value is the summary projection, ``None`` when it
    has no current evaluation, or the ``RiskIntegrityError`` a single read
    raises, so callers can fail exactly where the per-Finding read would.
    Tenant-wide failures (unknown tenant, corrupt model selection) raise.
    """

    if not findings:
        return {}
    canonical_org = _canonical_uuid(organisation_id)
    organisation = session.get(Organisation, canonical_org)
    if organisation is None:
        raise _invalid()
    summaries: dict[str, CurrentRiskSummary] = {}
    by_id: dict[str, Finding] = {}
    for finding in findings:
        if finding.organisation_id != canonical_org:
            raise _invalid()
        try:
            by_id[_canonical_uuid(finding.id)] = finding
        except RiskIntegrityError as error:
            summaries[finding.id] = error
    if not by_id:
        return summaries

    cursors = {
        cursor.finding_id: cursor
        for cursor in session.scalars(
            select(FindingRiskCursor).where(
                FindingRiskCursor.organisation_id == canonical_org,
                FindingRiskCursor.finding_id.in_(sorted(by_id)),
            )
        )
    }
    for finding_id in by_id:
        if finding_id not in cursors:
            summaries[finding_id] = None
    if not cursors:
        return summaries

    evaluations = {
        row.id: row
        for row in session.scalars(
            select(RiskEvaluation).where(
                RiskEvaluation.organisation_id == canonical_org,
                RiskEvaluation.id.in_(
                    sorted({cursor.evaluation_id for cursor in cursors.values()})
                ),
            )
        )
    }
    model, definition, activation_sequence, _ = _selected_model(
        session, canonical_org, lock=False, seed_default=False
    )
    contexts: dict[str, RiskContextV1 | RiskIntegrityError] = {}
    for context_row in session.scalars(
        select(FindingRiskContext).where(
            FindingRiskContext.organisation_id == canonical_org,
            FindingRiskContext.finding_id.in_(sorted(cursors)),
        )
    ):
        if context_row.finding_id in contexts:
            # A single read would see an arbitrary one of duplicate rows.
            contexts[context_row.finding_id] = _invalid()
            continue
        try:
            contexts[context_row.finding_id] = _checked_context_row(
                context_row,
                organisation=organisation,
                finding_id=context_row.finding_id,
            )
        except RiskIntegrityError as error:
            contexts[context_row.finding_id] = error

    from repocheck_api.risk.intelligence_context import BatchContextSourceReads

    reads = BatchContextSourceReads(
        session,
        organisation_id=canonical_org,
        findings=by_id.values(),
        contexts=[item for item in contexts.values() if type(item) is RiskContextV2],
    )
    for finding_id, cursor in cursors.items():
        try:
            row = evaluations.get(cursor.evaluation_id)
            if row is None or row.finding_id != finding_id:
                raise _invalid()
            result, evaluated_model = _verify_evaluation(
                session,
                row,
                expected_organisation_id=canonical_org,
                expected_finding_id=finding_id,
                reads=reads,
            )
            context = contexts.get(finding_id, RiskContextV1())
            if isinstance(context, RiskIntegrityError):
                raise context
            evaluated_context = result.input.context
            if (
                type(context) is not type(evaluated_context)
                or context.as_dict() != evaluated_context.as_dict()
            ):
                # Only a context identical to the verified one may skip its proof.
                _context_sources(
                    session,
                    organisation_id=canonical_org,
                    finding_id=finding_id,
                    context=context,
                    reads=reads,
                )
            inputs = _build_input(
                by_id[finding_id],
                context=context,
                model_activation_sequence=activation_sequence,
            )
            expected_current = evaluate_risk(inputs, model=definition)
            if (
                model.id != evaluated_model.id
                or model.definition_digest != evaluated_model.definition_digest
                or expected_current.as_dict() != result.as_dict()
            ):
                raise _invalid()
            _utc_text(row.evaluated_at)
            summaries[finding_id] = {
                "evaluationId": row.id,
                "modelVersion": evaluated_model.version,
                "score": row.score,
                "band": row.band,
            }
        except RiskIntegrityError as error:
            summaries[finding_id] = error
    return summaries


def list_finding_risk_history(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    limit: int,
    offset: int,
) -> dict[str, object] | None:
    try:
        organisation_id = _canonical_uuid(organisation_id)
        finding_id = _canonical_uuid(finding_id)
    except RiskIntegrityError:
        return None
    exists = session.scalar(
        select(Finding.id).where(
            Finding.organisation_id == organisation_id, Finding.id == finding_id
        )
    )
    if exists is None:
        return None
    rows = session.scalars(
        select(RiskEvaluation)
        .where(
            RiskEvaluation.organisation_id == organisation_id,
            RiskEvaluation.finding_id == finding_id,
        )
        .order_by(RiskEvaluation.evaluated_at.desc(), RiskEvaluation.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    items = []
    for row in rows[:limit]:
        result, model = _verify_evaluation(
            session,
            row,
            expected_organisation_id=organisation_id,
            expected_finding_id=finding_id,
        )
        items.append(
            {
                "evaluationId": row.id,
                "evaluatedAt": _utc_text(row.evaluated_at),
                "modelVersion": model.version,
                "score": result.score,
                "band": result.band,
            }
        )
    return {
        "schemaVersion": "finding-risk-history-v1",
        "organisationId": organisation_id,
        "findingId": finding_id,
        "offset": offset,
        "items": items,
        "nextOffset": offset + limit
        if len(rows) > limit and offset + limit <= 100_000
        else None,
    }


__all__ = [
    "RiskNotEvaluatedError",
    "RiskIntegrityError",
    "activate_risk_model_version",
    "ensure_default_risk_model",
    "evaluate_findings",
    "get_finding_risk",
    "list_finding_risk_history",
    "recalculate_organisation_risk",
    "register_risk_model_version",
    "set_finding_risk_context",
]
