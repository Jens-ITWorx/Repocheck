"""Attribute lesson retrievals to the agent tasks they served (L04).

Existing tasks are backfilled from their frozen context package
(``lessonRetrievalId``), so every earlier task-preparation retrieval is
attributed without inventing anything.

Revision ID: 20261024_0026
Revises: 20261024_0025
"""

from __future__ import annotations

import json

import sqlalchemy as sa
from alembic import op

revision = "20261024_0026"
down_revision = "20261024_0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Lesson attribution migration requires PostgreSQL or SQLite")
    table = op.create_table(
        "lesson_task_retrievals",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("retrieval_id", sa.String(36), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("purpose", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("organisation_id", "retrieval_id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "retrieval_id"],
            ["lesson_retrievals.organisation_id", "lesson_retrievals.id"],
            name="fk_lesson_task_retrievals_retrieval",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "task_id"],
            ["agent_tasks.organisation_id", "agent_tasks.id"],
            name="fk_lesson_task_retrievals_task",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "purpose IN ('task_preparation', 'agent_request')",
            name="ck_lesson_task_retrievals_purpose",
        ),
    )
    op.create_index(
        "ix_lesson_task_retrievals_task",
        "lesson_task_retrievals",
        ["organisation_id", "task_id"],
    )
    known = {
        (org, retrieval)
        for org, retrieval in bind.execute(
            sa.text("SELECT organisation_id, id FROM lesson_retrievals")
        )
    }
    tasks = sa.table(
        "agent_tasks",
        sa.column("id", sa.String(36)),
        sa.column("organisation_id", sa.String(36)),
        sa.column("context", sa.JSON()),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    rows = []
    for task_id, org, context, created in bind.execute(
        sa.select(
            tasks.c.id, tasks.c.organisation_id, tasks.c.context, tasks.c.created_at
        )
    ):
        values = json.loads(context) if isinstance(context, str) else context
        retrieval = (
            values.get("lessonRetrievalId") if isinstance(values, dict) else None
        )
        if isinstance(retrieval, str) and (org, retrieval) in known:
            rows.append(
                {
                    "organisation_id": org,
                    "retrieval_id": retrieval,
                    "task_id": task_id,
                    "purpose": "task_preparation",
                    "created_at": created,
                }
            )
    if rows:
        op.bulk_insert(table, rows)


def downgrade() -> None:
    bind = op.get_bind()
    # Preparation links can be rebuilt from task contexts; agent requests cannot.
    if bind.execute(
        sa.text(
            "SELECT 1 FROM lesson_task_retrievals WHERE purpose = 'agent_request' LIMIT 1"
        )
    ).first():
        raise RuntimeError("Refusing to drop agent lesson-request attribution")
    op.drop_index("ix_lesson_task_retrievals_task", table_name="lesson_task_retrievals")
    op.drop_table("lesson_task_retrievals")
