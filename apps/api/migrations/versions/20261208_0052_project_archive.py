"""Support reversible removal of projects from the active portfolio."""

import sqlalchemy as sa
from alembic import context, op

revision = "20261208_0052"
down_revision = "20261119_0051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "project_archives",
        sa.Column("organisation_id", sa.String(36), primary_key=True),
        sa.Column("project_id", sa.String(36), primary_key=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_project_archives_org_project",
            ondelete="RESTRICT",
        ),
    )


def downgrade() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "Verify empty project archive state online before downgrade."
        )
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(sa.text("LOCK TABLE project_archives IN ACCESS EXCLUSIVE MODE"))
    if (
        bind.execute(sa.text("SELECT 1 FROM project_archives LIMIT 1")).first()
        is not None
    ):
        raise RuntimeError("Restore archived projects before downgrading.")
    op.drop_table("project_archives")
