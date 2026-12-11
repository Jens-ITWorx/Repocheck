"""Add bounded agent remediation tasks and their event history.

Revision ID: 20261024_0022
Revises: 20261024_0021
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0022"
down_revision = "20261024_0021"
branch_labels = None
depends_on = None

_STATUSES = ("prepared", "started", "cancelled")
_EVENTS = ("prepared", "started", "branch_linked", "pr_linked", "cancelled")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _org() -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Agent task migration requires PostgreSQL or SQLite")
    op.create_table(
        "agent_tasks",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("repository_id", sa.String(36), nullable=False),
        sa.Column("base_revision", sa.String(64), nullable=False),
        sa.Column("agent_identity_id", sa.String(36), nullable=False),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("idempotency_key", sa.String(64), nullable=False),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.Column("context_digest", sa.String(64), nullable=False),
        sa.Column("created_by_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("provider", sa.String(64)),
        sa.Column("model", sa.String(128)),
        sa.Column("harness", sa.String(64)),
        sa.Column("harness_version", sa.String(64)),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("branch_name", sa.String(200)),
        sa.Column("pull_request_id", sa.String(36)),
        sa.Column("cancelled_at", sa.DateTime(timezone=True)),
        sa.Column("cancelled_by_user_id", sa.String(36)),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["cancelled_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_agent_tasks_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "agent_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_agent_tasks_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "pull_request_id"],
            ["gitea_pull_requests.organisation_id", "gitea_pull_requests.id"],
            name="fk_agent_tasks_pull_request",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_agent_tasks_org_id"),
        sa.UniqueConstraint(
            "organisation_id", "idempotency_key", name="uq_agent_tasks_idempotency"
        ),
        sa.CheckConstraint(_in("status", _STATUSES), name="ck_agent_tasks_status"),
        sa.CheckConstraint(
            "length(base_revision) IN (40, 64) AND length(context_digest) = 64 AND "
            f"({_hex_check('context_digest')})",
            name="ck_agent_tasks_values",
        ),
        sa.CheckConstraint("expires_at > created_at", name="ck_agent_tasks_expiry"),
        sa.CheckConstraint(
            "(status = 'prepared' AND started_at IS NULL) OR "
            "(status = 'started' AND started_at IS NOT NULL AND provider IS NOT NULL "
            "AND model IS NOT NULL AND harness IS NOT NULL) OR "
            "(status = 'cancelled' AND cancelled_at IS NOT NULL AND cancelled_by_user_id IS NOT NULL)",
            name="ck_agent_tasks_state",
        ),
        sa.CheckConstraint("version > 0", name="ck_agent_tasks_version"),
    )
    op.create_index(
        "ix_agent_tasks_finding",
        "agent_tasks",
        ["organisation_id", "finding_id", "created_at"],
    )
    op.create_table(
        "agent_task_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "task_id"],
            ["agent_tasks.organisation_id", "agent_tasks.id"],
            name="fk_agent_task_events_task",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "task_id", "sequence", name="uq_agent_task_events_seq"
        ),
        sa.CheckConstraint(_in("kind", _EVENTS), name="ck_agent_task_events_kind"),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_agent_task_events_actor"
        ),
        sa.CheckConstraint("sequence > 0", name="ck_agent_task_events_sequence"),
    )


def downgrade() -> None:
    if op.get_bind().execute(sa.text("SELECT 1 FROM agent_tasks LIMIT 1")).first():
        raise RuntimeError("Refusing to drop agent task history")
    op.drop_table("agent_task_events")
    op.drop_index("ix_agent_tasks_finding", table_name="agent_tasks")
    op.drop_table("agent_tasks")
