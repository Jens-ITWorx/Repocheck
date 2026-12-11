"""Add operational Finding work items and their append-only timeline.

Revision ID: 20261024_0013
Revises: 20261014_0012
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0013"
down_revision = "20261014_0012"
branch_labels = None
depends_on = None

_STATUSES = (
    "untriaged",
    "triaged",
    "fix_planned",
    "remediating",
    "verifying",
    "closed",
)
_KINDS = (
    "status_changed",
    "assigned",
    "planned",
    "lifecycle_closed",
    "lifecycle_reopened",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _finding_fk(name: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["organisation_id", "finding_id"],
        ["findings.organisation_id", "findings.id"],
        name=name,
        ondelete="RESTRICT",
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Finding work migration requires PostgreSQL or SQLite")
    op.create_table(
        "finding_work_items",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("assignee_user_id", sa.String(36)),
        sa.Column("due_on", sa.Date()),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("organisation_id", "finding_id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["assignee_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        _finding_fk("fk_finding_work_items_finding"),
        sa.CheckConstraint(
            _in("status", _STATUSES), name="ck_finding_work_items_status"
        ),
        sa.CheckConstraint("version > 0", name="ck_finding_work_items_version"),
    )
    op.create_index(
        "ix_finding_work_items_assignee",
        "finding_work_items",
        ["organisation_id", "assignee_user_id", "status"],
    )
    op.create_table(
        "finding_work_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("actor_type", sa.String(30), nullable=False),
        sa.Column("actor_id", sa.String(36)),
        sa.Column("previous", sa.JSON(), nullable=False),
        sa.Column("current", sa.JSON(), nullable=False),
        sa.Column("note", sa.String(500)),
        sa.Column("audit_event_id", sa.String(36)),
        sa.Column("request_id", sa.String(120)),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        _finding_fk("fk_finding_work_events_finding"),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "sequence",
            name="uq_finding_work_events_sequence",
        ),
        sa.CheckConstraint("sequence > 0", name="ck_finding_work_events_sequence"),
        sa.CheckConstraint(_in("kind", _KINDS), name="ck_finding_work_events_kind"),
        sa.CheckConstraint(
            "(actor_type = 'user' AND actor_id IS NOT NULL AND audit_event_id IS NOT NULL "
            "AND kind IN ('status_changed', 'assigned', 'planned')) OR "
            "(actor_type = 'system' AND actor_id IS NULL AND audit_event_id IS NULL "
            "AND kind IN ('lifecycle_closed', 'lifecycle_reopened'))",
            name="ck_finding_work_events_actor",
        ),
        sa.CheckConstraint(
            "note IS NULL OR length(note) BETWEEN 1 AND 500",
            name="ck_finding_work_events_note",
        ),
    )
    op.create_index(
        "ix_finding_work_events_finding",
        "finding_work_events",
        ["organisation_id", "finding_id", "sequence"],
    )


def downgrade() -> None:
    op.drop_index("ix_finding_work_events_finding", table_name="finding_work_events")
    op.drop_table("finding_work_events")
    op.drop_index("ix_finding_work_items_assignee", table_name="finding_work_items")
    op.drop_table("finding_work_items")
