"""Add server-computed agent task outcomes.

Revision ID: 20261024_0023
Revises: 20261024_0022
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0023"
down_revision = "20261024_0022"
branch_labels = None
depends_on = None

_RESULTS = ("fixed", "not_fixed", "inconclusive")
_REASONS = (
    "pull_request_not_linked",
    "head_not_scanned",
    "head_scan_failed",
    "baseline_not_scanned",
    "evidence_not_independent",
    "comparison_not_authoritative",
    "finding_not_in_baseline",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Agent outcome migration requires PostgreSQL or SQLite")
    op.create_table(
        "agent_task_outcomes",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("head_sha", sa.String(64)),
        sa.Column("target_scan_id", sa.String(36)),
        sa.Column("baseline_scan_id", sa.String(36)),
        sa.Column("result", sa.String(12), nullable=False),
        sa.Column("reason", sa.String(40)),
        sa.Column("delta", sa.JSON(), nullable=False),
        sa.Column("delta_digest", sa.String(64), nullable=False),
        sa.Column("policy_check_id", sa.String(36)),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "task_id"],
            ["agent_tasks.organisation_id", "agent_tasks.id"],
            name="fk_agent_task_outcomes_task",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "target_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_agent_task_outcomes_target",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "baseline_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_agent_task_outcomes_baseline",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_agent_task_outcomes_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "task_id", "sequence", name="uq_agent_task_outcomes_seq"
        ),
        sa.CheckConstraint(
            _in("result", _RESULTS), name="ck_agent_task_outcomes_result"
        ),
        sa.CheckConstraint(
            "(result = 'inconclusive' AND "
            + _in("reason", _REASONS)
            + ") OR (result != 'inconclusive' AND reason IS NULL "
            "AND target_scan_id IS NOT NULL AND baseline_scan_id IS NOT NULL)",
            name="ck_agent_task_outcomes_reason",
        ),
        sa.CheckConstraint(
            "sequence > 0 AND (head_sha IS NULL OR length(head_sha) IN (40, 64)) "
            "AND length(delta_digest) = 64 AND "
            f"({_hex_check('delta_digest')})",
            name="ck_agent_task_outcomes_values",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_agent_task_outcomes_actor"
        ),
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM agent_task_outcomes LIMIT 1"))
        .first()
    ):
        raise RuntimeError("Refusing to drop agent outcome history")
    op.drop_table("agent_task_outcomes")
