from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from repocheck_api.db import Base
from repocheck_api.models import (
    Finding,
    FindingRiskContext,
    FindingRiskCursor,
    Organisation,
    OrganisationRiskModelSelection,
    RiskEvaluation,
    RiskModelActivation,
    RiskModelVersion,
)
from sqlalchemy import (
    ForeignKeyConstraint,
    Table,
    UniqueConstraint,
    create_engine,
    event,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session


def _table(model: type[Base]) -> Table:
    return cast(Table, model.__table__)


def _digest(char: str) -> str:
    return char * 64


def _finding(organisation_id: str, fingerprint: str) -> Finding:
    now = datetime.now(UTC)
    return Finding(
        id=str(uuid4()),
        organisation_id=organisation_id,
        finding_type="vulnerability",
        fingerprint_version="canonical-vulnerability-v1",
        fingerprint=fingerprint,
        identity_snapshot={"schemaVersion": "finding-identity-v1"},
        lineage_kind="immutable",
        repository_id=None,
        subject_type="image",
        subject_identity=f"sha256:{fingerprint}",
        state="active",
        operational_state="historical",
        metadata_snapshot={"schemaVersion": "finding-metadata-v1"},
        metadata_digest=_digest("d"),
        first_seen_at=now,
        last_seen_at=now,
    )


def _enable_sqlite_foreign_keys(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection: Any, _record: Any) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _seed_valid_rows(session: Session) -> dict[str, str]:
    organisation_a = Organisation(
        id=str(uuid4()), slug=f"risk-a-{uuid4().hex}", name="Risk A", mode="real"
    )
    organisation_b = Organisation(
        id=str(uuid4()), slug=f"risk-b-{uuid4().hex}", name="Risk B", mode="real"
    )
    version = RiskModelVersion(
        id=str(uuid4()),
        version="risk-v1-test",
        definition={"schemaVersion": "risk-model-definition-v1"},
        definition_digest=_digest("a"),
        activated_at=datetime.now(UTC),
    )
    session.add_all((organisation_a, organisation_b, version))
    session.flush()
    finding_a = _finding(organisation_a.id, _digest("1"))
    finding_a2 = _finding(organisation_a.id, _digest("2"))
    finding_b = _finding(organisation_b.id, _digest("3"))
    session.add_all((finding_a, finding_a2, finding_b))
    session.flush()
    activation = RiskModelActivation(
        id=str(uuid4()),
        organisation_id=organisation_a.id,
        sequence=1,
        model_version_id=version.id,
        model_definition_digest=version.definition_digest,
        reason="model_activation",
    )
    context = FindingRiskContext(
        id=str(uuid4()),
        organisation_id=organisation_a.id,
        finding_id=finding_a.id,
        snapshot={"schemaVersion": "risk-context-v1", "dataMode": "unknown"},
        context_digest=_digest("b"),
    )
    session.add_all((activation, context))
    session.flush()
    selection = OrganisationRiskModelSelection(
        id=str(uuid4()),
        organisation_id=organisation_a.id,
        model_version_id=version.id,
        model_definition_digest=version.definition_digest,
        activation_sequence=activation.sequence,
        activation_id=activation.id,
    )
    evaluation = RiskEvaluation(
        id=str(uuid4()),
        organisation_id=organisation_a.id,
        finding_id=finding_a.id,
        model_version_id=version.id,
        model_definition_digest=version.definition_digest,
        input_digest=_digest("c"),
        evaluation_digest=_digest("e"),
        input_snapshot={"schemaVersion": "risk-input-v1"},
        contributions=[],
        score=24,
        band="low",
    )
    session.add_all((selection, evaluation))
    session.flush()
    cursor = FindingRiskCursor(
        id=str(uuid4()),
        organisation_id=organisation_a.id,
        finding_id=finding_a.id,
        evaluation_id=evaluation.id,
    )
    session.add(cursor)
    session.flush()
    return {
        "organisation_a": organisation_a.id,
        "organisation_b": organisation_b.id,
        "model_id": version.id,
        "model_digest": version.definition_digest,
        "finding_a": finding_a.id,
        "finding_a2": finding_a2.id,
        "finding_b": finding_b.id,
        "activation_id": activation.id,
        "evaluation_id": evaluation.id,
    }


def test_risk_models_bind_tenant_finding_model_and_cursor_exactly(
    tmp_path: Path,
) -> None:
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'risk-models.db'}")
    _enable_sqlite_foreign_keys(engine)
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            ids = _seed_valid_rows(session)
            session.commit()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        FindingRiskContext(
                            id=str(uuid4()),
                            organisation_id=ids["organisation_b"],
                            finding_id=ids["finding_a"],
                            snapshot={"schemaVersion": "risk-context-v1"},
                            context_digest=_digest("f"),
                        )
                    )
                    session.flush()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        FindingRiskContext(
                            id=str(uuid4()),
                            organisation_id=ids["organisation_a"],
                            finding_id=ids["finding_a"],
                            snapshot={"schemaVersion": "risk-context-v1"},
                            context_digest=_digest("g"),
                        )
                    )
                    session.flush()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        RiskModelVersion(
                            id=str(uuid4()),
                            version=f"invalid-{uuid4().hex}",
                            definition={"schemaVersion": "risk-model-definition-v1"},
                            definition_digest=_digest("g"),
                        )
                    )
                    session.flush()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        RiskModelActivation(
                            id=str(uuid4()),
                            organisation_id=ids["organisation_a"],
                            sequence=2,
                            model_version_id=ids["model_id"],
                            model_definition_digest=_digest("f"),
                            reason="model_activation",
                        )
                    )
                    session.flush()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        OrganisationRiskModelSelection(
                            id=str(uuid4()),
                            organisation_id=ids["organisation_a"],
                            model_version_id=ids["model_id"],
                            model_definition_digest=ids["model_digest"],
                            activation_sequence=2,
                            activation_id=ids["activation_id"],
                        )
                    )
                    session.flush()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        RiskEvaluation(
                            id=str(uuid4()),
                            organisation_id=ids["organisation_a"],
                            finding_id=ids["finding_a"],
                            model_version_id=ids["model_id"],
                            model_definition_digest=_digest("f"),
                            input_digest=_digest("4"),
                            evaluation_digest=_digest("5"),
                            input_snapshot={},
                            contributions=[],
                            score=25,
                            band="low",
                        )
                    )
                    session.flush()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        FindingRiskCursor(
                            id=str(uuid4()),
                            organisation_id=ids["organisation_a"],
                            finding_id=ids["finding_a2"],
                            evaluation_id=ids["evaluation_id"],
                        )
                    )
                    session.flush()

            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.add(
                        RiskEvaluation(
                            id=str(uuid4()),
                            organisation_id=ids["organisation_a"],
                            finding_id=ids["finding_a"],
                            model_version_id=ids["model_id"],
                            model_definition_digest=ids["model_digest"],
                            input_digest=_digest("6"),
                            evaluation_digest=_digest("7"),
                            input_snapshot={},
                            contributions=[],
                            score=25,
                            band="low",
                        )
                    )
                    session.flush()

        tenant_models = (
            FindingRiskContext,
            RiskModelActivation,
            OrganisationRiskModelSelection,
            RiskEvaluation,
            FindingRiskCursor,
        )
        for model in tenant_models:
            constraints = _table(model).constraints
            assert ("organisation_id", "id") in {
                tuple(constraint.columns.keys())
                for constraint in constraints
                if isinstance(constraint, UniqueConstraint)
            }
            assert any(
                isinstance(constraint, ForeignKeyConstraint)
                and tuple(element.parent.name for element in constraint.elements)
                == ("organisation_id",)
                and tuple(
                    element.target_fullname.split(".")[-1]
                    for element in constraint.elements
                )
                == ("id",)
                for constraint in constraints
            )
    finally:
        engine.dispose()
