"""Immutable scoped challenge contracts and source evidence retention.

Revision ID: 20261107_0035
Revises: 20261107_0034
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0035"
down_revision = "20261107_0034"
branch_labels = None
depends_on = None


def _hex(column):
    expression = column
    for char in "0123456789abcdef":
        expression = f"replace({expression}, '{char}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    op.create_table(
        "lab_challenge_versions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("challenge_key", sa.String(64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("manifest_digest", sa.String(64), nullable=False),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.Column("starting_tree_digest", sa.String(64), nullable=False),
        sa.Column("source_evidence_id", sa.String(36), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("registered_by_user_id", sa.String(36), nullable=False),
        sa.Column("withdrawn_at", sa.DateTime(timezone=True)),
        sa.Column("withdrawn_by_user_id", sa.String(36)),
        sa.UniqueConstraint("organisation_id", "id", name="uq_lab_challenges_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "challenge_key",
            "version",
            name="uq_lab_challenges_version",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            ondelete="RESTRICT",
            name="fk_lab_challenges_org",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "source_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_lab_challenges_source",
        ),
        sa.CheckConstraint(
            "challenge_key = 'python-http-upload-v1' AND version BETWEEN 1 AND 1000000",
            name="ck_lab_challenges_contract",
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND " + _hex("manifest_digest"),
            name="ck_lab_challenges_manifest_digest",
        ),
        sa.CheckConstraint(
            "length(request_digest) = 64 AND " + _hex("request_digest"),
            name="ck_lab_challenges_request_digest",
        ),
        sa.CheckConstraint(
            "length(starting_tree_digest) = 64 AND " + _hex("starting_tree_digest"),
            name="ck_lab_challenges_tree_digest",
        ),
        sa.CheckConstraint(
            "length(registered_by_user_id) = 36 AND ((withdrawn_at IS NULL AND withdrawn_by_user_id IS NULL) OR (withdrawn_at IS NOT NULL AND withdrawn_by_user_id IS NOT NULL AND length(withdrawn_by_user_id) = 36))",
            name="ck_lab_challenges_actors",
        ),
    )
    op.create_index(
        "ix_lab_challenges_org_registered",
        "lab_challenge_versions",
        ["organisation_id", "registered_at", "id"],
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM lab_challenge_versions LIMIT 1"))
        .first()
        is not None
    ):
        raise RuntimeError(
            "Agent Lab challenge history must be retained; downgrade refused"
        )
    op.drop_index(
        "ix_lab_challenges_org_registered", table_name="lab_challenge_versions"
    )
    op.drop_table("lab_challenge_versions")
