"""Add deterministic versioned risk models and current-risk projections.

Revision ID: 20261001_0008
Revises: 20261001_0007
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261001_0008"
down_revision = "20261001_0007"
branch_labels = None
depends_on = None

_DEFAULT_MODEL_ID = "da10cfa1-7178-5291-a14f-bc4dca9ba4af"
_DEFAULT_MODEL_VERSION = "risk-v1"
_DEFAULT_MODEL_DIGEST = (
    "cb5aaa0dfc864a064de932efb861ee81525b405184e651f14727e3366e992dd5"
)
_DEFAULT_MODEL_DEFINITION: dict[str, object] = {
    "schemaVersion": "risk-model-definition-v1",
    "version": "risk-v1",
    "algorithm": "additive-bounded-v1",
    "severityWeights": {
        "UNKNOWN": 5,
        "LOW": 5,
        "MEDIUM": 12,
        "HIGH": 22,
        "CRITICAL": 30,
    },
    "knownExploitedWeight": 25,
    "epssThresholds": [
        {"maximum": "0.01", "inclusive": False, "weight": 0},
        {"maximum": "0.05", "inclusive": True, "weight": 3},
        {"maximum": "0.20", "inclusive": True, "weight": 6},
        {"maximum": "0.50", "inclusive": True, "weight": 10},
        {"maximum": "1", "inclusive": True, "weight": 15},
    ],
    "runtimeWeights": {
        "not_running": 0,
        "development_test": 3,
        "production_internal": 7,
        "production_external": 15,
    },
    "assetCriticalityWeights": {"low": 0, "normal": 3, "high": 7, "critical": 10},
    "fixAvailableWeight": 5,
    "scoreCap": 100,
    "bands": [
        {"maximum": 24, "band": "low"},
        {"maximum": 49, "band": "moderate"},
        {"maximum": 69, "band": "high"},
        {"maximum": 84, "band": "severe"},
        {"maximum": 100, "band": "immediate"},
    ],
}


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _create_risk_model_versions() -> None:
    op.create_table(
        "risk_model_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("definition", sa.JSON(), nullable=False),
        sa.Column("definition_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "activated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "version IS NOT NULL AND length(version) BETWEEN 1 AND 64",
            name="ck_risk_model_versions_version",
        ),
        sa.CheckConstraint(
            "definition_digest IS NOT NULL AND length(definition_digest) = 64 "
            "AND definition_digest = lower(definition_digest) AND "
            + _sha256_hex_check("definition_digest"),
            name="ck_risk_model_versions_definition_digest",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("version", name="uq_risk_model_versions_version"),
        sa.UniqueConstraint(
            "id", "definition_digest", name="uq_risk_model_versions_id_digest"
        ),
    )
    version_table = sa.table(
        "risk_model_versions",
        sa.Column("id", sa.String(length=36)),
        sa.Column("version", sa.String(length=64)),
        sa.Column("definition", sa.JSON()),
        sa.Column("definition_digest", sa.String(length=64)),
        sa.Column("activated_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.get_bind().execute(
        version_table.insert().values(
            id=_DEFAULT_MODEL_ID,
            version=_DEFAULT_MODEL_VERSION,
            definition=_DEFAULT_MODEL_DEFINITION,
            definition_digest=_DEFAULT_MODEL_DIGEST,
            activated_at=sa.func.now(),
            created_at=sa.func.now(),
        )
    )


def _create_finding_risk_contexts() -> None:
    op.create_table(
        "finding_risk_contexts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=False),
        sa.Column("context_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "context_digest IS NOT NULL AND length(context_digest) = 64 "
            "AND context_digest = lower(context_digest) AND "
            + _sha256_hex_check("context_digest"),
            name="ck_finding_risk_contexts_digest",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_finding_risk_contexts_organisation_id_organisations",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_risk_contexts_org_finding",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_risk_contexts_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "finding_id", name="uq_finding_risk_contexts_finding"
        ),
    )


def _create_risk_model_activations() -> None:
    op.create_table(
        "risk_model_activations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=False),
        sa.Column("model_definition_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "reason",
            sa.String(length=32),
            server_default="model_activation",
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "sequence IS NOT NULL AND sequence > 0",
            name="ck_risk_model_activations_sequence_positive",
        ),
        sa.CheckConstraint(
            "reason IS NOT NULL AND reason = 'model_activation'",
            name="ck_risk_model_activations_reason",
        ),
        sa.CheckConstraint(
            "model_definition_digest IS NOT NULL AND "
            "length(model_definition_digest) = 64 AND "
            "model_definition_digest = lower(model_definition_digest) AND "
            + _sha256_hex_check("model_definition_digest"),
            name="ck_risk_model_activations_model_digest",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_risk_model_activations_organisation_id_organisations",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["model_version_id", "model_definition_digest"],
            ["risk_model_versions.id", "risk_model_versions.definition_digest"],
            name="fk_risk_model_activations_model_digest",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_risk_model_activations_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "sequence", name="uq_risk_model_activations_sequence"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "model_version_id",
            "model_definition_digest",
            "sequence",
            name="uq_risk_model_activations_exact_selection",
        ),
    )


def _create_organisation_risk_model_selections() -> None:
    op.create_table(
        "organisation_risk_model_selections",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=False),
        sa.Column("model_definition_digest", sa.String(length=64), nullable=False),
        sa.Column("activation_sequence", sa.BigInteger(), nullable=False),
        sa.Column("activation_id", sa.String(length=36), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "activation_sequence IS NOT NULL AND activation_sequence > 0",
            name="ck_organisation_risk_model_selections_sequence_positive",
        ),
        sa.CheckConstraint(
            "model_definition_digest IS NOT NULL AND "
            "length(model_definition_digest) = 64 AND "
            "model_definition_digest = lower(model_definition_digest) AND "
            + _sha256_hex_check("model_definition_digest"),
            name="ck_organisation_risk_model_selections_model_digest",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_organisation_risk_model_selections_org",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["model_version_id", "model_definition_digest"],
            ["risk_model_versions.id", "risk_model_versions.definition_digest"],
            name="fk_organisation_risk_model_selections_model_digest",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "organisation_id",
                "activation_id",
                "model_version_id",
                "model_definition_digest",
                "activation_sequence",
            ],
            [
                "risk_model_activations.organisation_id",
                "risk_model_activations.id",
                "risk_model_activations.model_version_id",
                "risk_model_activations.model_definition_digest",
                "risk_model_activations.sequence",
            ],
            name="fk_organisation_risk_model_selections_exact_activation",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organisation_id", name="uq_organisation_risk_model_selections_org"
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_organisation_risk_model_selections_org_id"
        ),
    )


def _create_risk_evaluations() -> None:
    op.create_table(
        "risk_evaluations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=False),
        sa.Column("model_definition_digest", sa.String(length=64), nullable=False),
        sa.Column("input_digest", sa.String(length=64), nullable=False),
        sa.Column("evaluation_digest", sa.String(length=64), nullable=False),
        sa.Column("input_snapshot", sa.JSON(), nullable=False),
        sa.Column("contributions", sa.JSON(), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("band", sa.String(length=16), nullable=False),
        sa.Column(
            "evaluated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "input_digest IS NOT NULL AND length(input_digest) = 64 "
            "AND input_digest = lower(input_digest) AND "
            + _sha256_hex_check("input_digest"),
            name="ck_risk_evaluations_input_digest",
        ),
        sa.CheckConstraint(
            "evaluation_digest IS NOT NULL AND length(evaluation_digest) = 64 "
            "AND evaluation_digest = lower(evaluation_digest) AND "
            + _sha256_hex_check("evaluation_digest"),
            name="ck_risk_evaluations_evaluation_digest",
        ),
        sa.CheckConstraint(
            "model_definition_digest IS NOT NULL AND "
            "length(model_definition_digest) = 64 AND "
            "model_definition_digest = lower(model_definition_digest) AND "
            + _sha256_hex_check("model_definition_digest"),
            name="ck_risk_evaluations_model_digest",
        ),
        sa.CheckConstraint(
            "score IS NOT NULL AND band IS NOT NULL AND ("
            "(score BETWEEN 0 AND 24 AND band = 'low') OR "
            "(score BETWEEN 25 AND 49 AND band = 'moderate') OR "
            "(score BETWEEN 50 AND 69 AND band = 'high') OR "
            "(score BETWEEN 70 AND 84 AND band = 'severe') OR "
            "(score BETWEEN 85 AND 100 AND band = 'immediate'))",
            name="ck_risk_evaluations_score_band",
        ),
        sa.CheckConstraint(
            "band IS NOT NULL AND band IN ('low', 'moderate', 'high', 'severe', 'immediate')",
            name="ck_risk_evaluations_band",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_risk_evaluations_organisation_id_organisations",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_risk_evaluations_org_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["model_version_id", "model_definition_digest"],
            ["risk_model_versions.id", "risk_model_versions.definition_digest"],
            name="fk_risk_evaluations_model_digest",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organisation_id", "id", name="uq_risk_evaluations_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "id",
            name="uq_risk_evaluations_exact_cursor",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "model_version_id",
            "input_digest",
            name="uq_risk_evaluations_replay",
        ),
    )


def _create_finding_risk_cursors() -> None:
    op.create_table(
        "finding_risk_cursors",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("evaluation_id", sa.String(length=36), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_finding_risk_cursors_organisation_id_organisations",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_risk_cursors_org_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id", "evaluation_id"],
            [
                "risk_evaluations.organisation_id",
                "risk_evaluations.finding_id",
                "risk_evaluations.id",
            ],
            name="fk_finding_risk_cursors_exact_evaluation",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_risk_cursors_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "finding_id", name="uq_finding_risk_cursors_finding"
        ),
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("risk v1 migration supports PostgreSQL and SQLite only")
    _create_risk_model_versions()
    _create_finding_risk_contexts()
    _create_risk_model_activations()
    _create_organisation_risk_model_selections()
    _create_risk_evaluations()
    _create_finding_risk_cursors()


def _assert_safe_downgrade(connection: sa.Connection) -> None:
    for table_name in (
        "finding_risk_contexts",
        "risk_model_activations",
        "organisation_risk_model_selections",
        "risk_evaluations",
        "finding_risk_cursors",
    ):
        table = sa.table(table_name)
        if connection.execute(
            sa.select(sa.literal(1)).select_from(table).limit(1)
        ).first():
            raise RuntimeError("cannot downgrade while risk records exist")

    table = sa.table(
        "risk_model_versions",
        sa.Column("id", sa.String(length=36)),
        sa.Column("version", sa.String(length=64)),
        sa.Column("definition", sa.JSON()),
        sa.Column("definition_digest", sa.String(length=64)),
        sa.Column("retired_at", sa.DateTime(timezone=True)),
    )
    rows = connection.execute(sa.select(table)).mappings().all()
    if len(rows) != 1:
        raise RuntimeError(
            "cannot downgrade with nondefault or altered default risk model"
        )
    row = rows[0]
    if (
        row["id"] != _DEFAULT_MODEL_ID
        or row["version"] != _DEFAULT_MODEL_VERSION
        or row["definition"] != _DEFAULT_MODEL_DEFINITION
        or row["definition_digest"] != _DEFAULT_MODEL_DIGEST
        or row["retired_at"] is not None
    ):
        raise RuntimeError(
            "cannot downgrade with nondefault or altered default risk model"
        )


def downgrade() -> None:
    connection = op.get_bind()
    # Run every guard before the first DDL operation so failed downgrades preserve
    # both schema and evidence.
    _assert_safe_downgrade(connection)
    op.drop_table("finding_risk_cursors")
    op.drop_table("risk_evaluations")
    op.drop_table("organisation_risk_model_selections")
    op.drop_table("risk_model_activations")
    op.drop_table("finding_risk_contexts")
    op.drop_table("risk_model_versions")
