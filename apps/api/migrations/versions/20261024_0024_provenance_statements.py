"""Add parsed, unverified provenance statements bound to artifact digests.

Revision ID: 20261024_0024
Revises: 20261024_0023
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0024"
down_revision = "20261024_0023"
branch_labels = None
depends_on = None

_PREDICATES = ("https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2")
_BINDINGS = ("statement_subject", "uploader_declared")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Provenance migration requires PostgreSQL or SQLite")
    op.create_table(
        "provenance_statements",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("evidence_id", sa.String(36), nullable=False),
        sa.Column("artifact_digest", sa.String(71), nullable=False),
        sa.Column("subject_binding", sa.String(20), nullable=False),
        sa.Column("envelope", sa.String(12), nullable=False),
        sa.Column("statement_type", sa.String(64), nullable=False),
        sa.Column("predicate_type", sa.String(64), nullable=False),
        sa.Column("parser_version", sa.String(32), nullable=False),
        sa.Column("statement_sha256", sa.String(64), nullable=False),
        sa.Column("builder_id", sa.String(2048)),
        sa.Column("build_type", sa.String(2048)),
        sa.Column("invocation_id", sa.String(256)),
        sa.Column("build_started_at", sa.DateTime(timezone=True)),
        sa.Column("build_finished_at", sa.DateTime(timezone=True)),
        sa.Column("subjects", sa.JSON(), nullable=False),
        sa.Column("subject_count", sa.Integer(), nullable=False),
        sa.Column("materials", sa.JSON(), nullable=False),
        sa.Column("material_count", sa.Integer(), nullable=False),
        sa.Column("materials_truncated", sa.Boolean(), nullable=False),
        sa.Column("verification", sa.String(16), nullable=False),
        sa.Column("registered_by_actor_type", sa.String(30), nullable=False),
        sa.Column("registered_by_actor_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_provenance_statements_evidence",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_provenance_statements_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "evidence_id",
            "artifact_digest",
            name="uq_provenance_statements_binding",
        ),
        sa.CheckConstraint(
            "length(artifact_digest) = 71 AND "
            "substr(artifact_digest, 1, 7) = 'sha256:' AND "
            f"({_hex_check('substr(artifact_digest, 8)')}) AND "
            "length(statement_sha256) = 64 AND "
            f"({_hex_check('statement_sha256')})",
            name="ck_provenance_statements_digests",
        ),
        sa.CheckConstraint(
            _in("predicate_type", _PREDICATES)
            + " AND envelope IN ('statement', 'dsse') AND "
            + _in("subject_binding", _BINDINGS)
            + " AND verification = 'unverified'",
            name="ck_provenance_statements_kinds",
        ),
        sa.CheckConstraint(
            "subject_count >= 0 AND material_count >= 0",
            name="ck_provenance_statements_counts",
        ),
    )
    op.create_index(
        "ix_provenance_statements_artifact",
        "provenance_statements",
        ["organisation_id", "artifact_digest", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_provenance_statements_artifact", table_name="provenance_statements"
    )
    # Raw evidence stays; only the parsed projection is dropped.
    op.drop_table("provenance_statements")
