"""Revisioned local human access and explicit, initially empty project grants."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261108_0042"
down_revision = "20261108_0041"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # An inline ADD COLUMN check avoids rebuilding a parent already referenced
    # by retained sessions and historical domain rows on SQLite.
    op.add_column(
        "organisation_memberships",
        sa.Column(
            "revision",
            sa.BigInteger(),
            sa.CheckConstraint(
                "revision BETWEEN 1 AND 9007199254740991", name="ck_membership_revision"
            ),
            server_default="1",
            nullable=False,
        ),
    )
    op.create_table(
        "project_memberships",
        sa.Column("organisation_id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), primary_key=True),
        sa.Column("project_id", sa.String(36), primary_key=True),
        sa.ForeignKeyConstraint(
            ["organisation_id", "user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            name="fk_project_memberships_org_user",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_project_memberships_org_project",
            ondelete="RESTRICT",
        ),
    )


def downgrade() -> None:
    connection = op.get_bind()
    for query in (
        "SELECT 1 FROM project_memberships LIMIT 1",
        "SELECT 1 FROM organisation_memberships WHERE revision <> 1 LIMIT 1",
        "SELECT 1 FROM audit_events WHERE action = 'human_access.membership_changed' LIMIT 1",
    ):
        if connection.execute(sa.text(query)).first() is not None:
            raise RuntimeError(
                "Human access history must be retained; downgrade refused"
            )
    op.drop_table("project_memberships")
    op.drop_column("organisation_memberships", "revision")
