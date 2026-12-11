"""Add generated lesson candidates and structured lesson feedback.

Revision ID: 20261024_0025
Revises: 20261024_0024
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0025"
down_revision = "20261024_0024"
branch_labels = None
depends_on = None

_STATUSES = ("open", "promoted", "dismissed", "superseded")
_REASONS = (
    "false_positive",
    "not_generalisable",
    "temporary_workaround",
    "duplicate",
    "contradicts_policy",
)
_CONFIDENCES = ("low", "medium", "high")
_KINDS = ("relevant", "irrelevant", "ambiguous", "conflict", "false_positive")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Lesson candidate migration requires PostgreSQL or SQLite")
    op.create_table(
        "lesson_candidates",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("pattern_key", sa.String(160), nullable=False),
        sa.Column("generator_version", sa.String(32), nullable=False),
        sa.Column("signals", sa.JSON(), nullable=False),
        sa.Column("suggestion", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("flags", sa.JSON(), nullable=False),
        sa.Column("confidence", sa.String(8), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by_user_id", sa.String(36)),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("dismiss_reason", sa.String(32)),
        sa.Column("lesson_id", sa.String(36)),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["decided_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "lesson_id"],
            ["lessons.organisation_id", "lessons.id"],
            name="fk_lesson_candidates_lesson",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_lesson_candidates_org_id"
        ),
        sa.CheckConstraint(
            _in("status", _STATUSES), name="ck_lesson_candidates_status"
        ),
        sa.CheckConstraint(
            _in("confidence", _CONFIDENCES), name="ck_lesson_candidates_confidence"
        ),
        sa.CheckConstraint(
            "(status = 'promoted' AND lesson_id IS NOT NULL AND decided_by_user_id IS NOT NULL) OR "
            "(status = 'dismissed' AND lesson_id IS NULL AND decided_by_user_id IS NOT NULL AND "
            + _in("dismiss_reason", _REASONS)
            + ") OR (status IN ('open', 'superseded') AND lesson_id IS NULL "
            "AND dismiss_reason IS NULL)",
            name="ck_lesson_candidates_decision",
        ),
        sa.CheckConstraint(
            "length(pattern_key) BETWEEN 3 AND 160", name="ck_lesson_candidates_pattern"
        ),
    )
    op.create_index(
        "ix_lesson_candidates_pattern",
        "lesson_candidates",
        ["organisation_id", "pattern_key", "status"],
    )
    op.create_table(
        "lesson_feedback",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("lesson_version_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("retrieval_key", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            name="fk_lesson_feedback_version",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "lesson_version_id",
            "actor_type",
            "actor_id",
            "retrieval_key",
            name="uq_lesson_feedback_once",
        ),
        sa.CheckConstraint(_in("kind", _KINDS), name="ck_lesson_feedback_kind"),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_lesson_feedback_actor"
        ),
    )
    op.create_index(
        "ix_lesson_feedback_version",
        "lesson_feedback",
        ["organisation_id", "lesson_version_id"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.execute(
        sa.text(
            "SELECT 1 FROM lesson_candidates WHERE status IN ('promoted', 'dismissed') "
            "UNION ALL SELECT 1 FROM lesson_feedback LIMIT 1"
        )
    ).first():
        raise RuntimeError("Refusing to drop reviewed candidates or lesson feedback")
    op.drop_index("ix_lesson_feedback_version", table_name="lesson_feedback")
    op.drop_table("lesson_feedback")
    op.drop_index("ix_lesson_candidates_pattern", table_name="lesson_candidates")
    op.drop_table("lesson_candidates")
