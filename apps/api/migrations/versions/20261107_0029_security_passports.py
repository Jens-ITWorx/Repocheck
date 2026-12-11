"""Retained metadata-only Security Passports and evidence retention pins.

Revision ID: 20261107_0029
Revises: 20261029_0028
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0029"
down_revision = "20261029_0028"
branch_labels = None
depends_on = None


def _hex(column: str) -> str:
    for character in "0123456789abcdef":
        column = f"replace({column}, '{character}', '')"
    return f"{column} = ''"


def upgrade() -> None:
    op.create_table(
        "security_passports",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("evaluation_id", sa.String(36), nullable=False),
        sa.Column("artifact_digest", sa.String(71), nullable=False),
        sa.Column("manifest_json", sa.Text(), nullable=False),
        sa.Column("manifest_digest", sa.String(64), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_security_passports_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "evaluation_id", name="uq_security_passports_evaluation"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evaluation_id"],
            ["release_evaluations.organisation_id", "release_evaluations.id"],
            name="fk_security_passports_evaluation",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_security_passports_actor"
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND " + _hex("manifest_digest"),
            name="ck_security_passports_digest",
        ),
    )
    op.create_index(
        "ix_security_passports_artifact",
        "security_passports",
        ["organisation_id", "artifact_digest", "created_at"],
    )
    op.create_table(
        "security_passport_evidence_pins",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("passport_id", sa.String(36), nullable=False),
        sa.Column("evidence_id", sa.String(36), nullable=False),
        sa.PrimaryKeyConstraint("organisation_id", "passport_id", "evidence_id"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "passport_id"],
            ["security_passports.organisation_id", "security_passports.id"],
            name="fk_security_passport_pins_passport",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_security_passport_pins_evidence",
            ondelete="RESTRICT",
        ),
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM security_passports LIMIT 1"))
        .first()
    ):
        raise RuntimeError(
            "Security Passport history must be retained; downgrade refused"
        )
    op.drop_table("security_passport_evidence_pins")
    op.drop_index("ix_security_passports_artifact", table_name="security_passports")
    op.drop_table("security_passports")
