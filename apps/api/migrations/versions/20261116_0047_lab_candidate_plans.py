"""Prospective supplied-candidate plans and immutable run-request reservations."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261116_0047"
down_revision = "20261116_0046"
branch_labels = None
depends_on = None


def _hex(column):
    for character in "0123456789abcdef":
        column = f"replace({column}, '{character}', '')"
    return column + " = ''"


def upgrade() -> None:
    op.create_table(
        "lab_candidate_plans",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.Column("challenge_version_id", sa.String(36), nullable=False),
        sa.Column("profile_id", sa.String(36), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("manifest_digest", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by_user_id", sa.String(36), nullable=False),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_lab_candidate_plans_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "request_id", name="uq_lab_candidate_plans_request"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_org",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "challenge_version_id"],
            ["lab_challenge_versions.organisation_id", "lab_challenge_versions.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_challenge",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["lab_execution_profiles.organisation_id", "lab_execution_profiles.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_profile",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "created_by_user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plans_creator",
        ),
        *(
            sa.CheckConstraint(
                "length(" + field + ") = 64 AND " + _hex(field),
                name="ck_lab_candidate_plans_" + suffix,
            )
            for field, suffix in (
                ("request_digest", "request"),
                ("manifest_digest", "manifest"),
            )
        ),
    )
    op.create_index(
        "ix_lab_candidate_plans_history",
        "lab_candidate_plans",
        ["organisation_id", "created_at", "id"],
    )
    op.create_table(
        "lab_candidate_plan_slots",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("plan_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("variant_key", sa.String(16), nullable=False),
        sa.Column("replication", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organisation_id", "plan_id"],
            ["lab_candidate_plans.organisation_id", "lab_candidate_plans.id"],
            ondelete="RESTRICT",
            name="fk_lab_candidate_plan_slots_plan",
        ),
        sa.UniqueConstraint(
            "organisation_id", "request_id", name="uq_lab_candidate_plan_slots_request"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "plan_id",
            "ordinal",
            name="uq_lab_candidate_plan_slots_ordinal",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "plan_id",
            "variant_key",
            "replication",
            name="uq_lab_candidate_plan_slots_replication",
        ),
        sa.CheckConstraint(
            "ordinal BETWEEN 1 AND 4 AND replication BETWEEN 1 AND 2 AND variant_key IN ('baseline','variant')",
            name="ck_lab_candidate_plan_slots_assignment",
        ),
    )


def downgrade() -> None:
    for table in ("lab_candidate_plans", "lab_candidate_plan_slots"):
        if (
            op.get_bind()
            .execute(sa.select(sa.literal(1)).select_from(sa.table(table)).limit(1))
            .first()
            is not None
        ):
            raise RuntimeError(
                "Candidate plan history must be retained; downgrade refused"
            )
    op.drop_table("lab_candidate_plan_slots")
    op.drop_table("lab_candidate_plans")
