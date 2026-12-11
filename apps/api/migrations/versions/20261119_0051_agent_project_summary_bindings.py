"""Bind a summary-only agent identity to one tenant project."""

import sqlalchemy as sa
from alembic import op

revision = "20261119_0051"
down_revision = "20261118_0050"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agent_project_summary_bindings",
        sa.Column("service_identity_id", sa.String(36), primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_agent_summary_identity_same_org",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_agent_summary_project_same_org",
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_agent_summary_project",
        "agent_project_summary_bindings",
        ["organisation_id", "project_id"],
    )


def downgrade() -> None:
    op.drop_table("agent_project_summary_bindings")
