"""Add curated lessons, immutable lesson versions, retrievals and use-references.

Revision ID: 20261024_0021
Revises: 20261024_0020
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0021"
down_revision = "20261024_0020"
branch_labels = None
depends_on = None

_STATUSES = ("proposed", "active", "rejected", "superseded", "deprecated")
_CONFIDENCES = ("low", "medium", "high")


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
        raise RuntimeError("Lesson migration requires PostgreSQL or SQLite")
    op.create_table(
        "lessons",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("project_id", sa.String(36)),
        sa.Column("created_by_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_lessons_project",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_lessons_org_id"),
        sa.UniqueConstraint("organisation_id", "key", name="uq_lessons_org_key"),
        sa.CheckConstraint("length(key) BETWEEN 3 AND 64", name="ck_lessons_key"),
    )
    op.create_table(
        "lesson_versions",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("lesson_id", sa.String(36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(120), nullable=False),
        sa.Column("problem", sa.String(2000), nullable=False),
        sa.Column("instruction", sa.String(1000), nullable=False),
        sa.Column("applies_to", sa.JSON(), nullable=False),
        sa.Column("exceptions", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("contradicts", sa.JSON(), nullable=False),
        sa.Column("confidence", sa.String(8), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("author_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reviewed_by_user_id", sa.String(36)),
        sa.Column("reviewed_at", sa.DateTime(timezone=True)),
        sa.Column("status_changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(["author_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["reviewed_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "lesson_id"],
            ["lessons.organisation_id", "lessons.id"],
            name="fk_lesson_versions_lesson",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_lesson_versions_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "lesson_id",
            "version",
            name="uq_lesson_versions_number",
        ),
        sa.CheckConstraint("version > 0", name="ck_lesson_versions_version"),
        sa.CheckConstraint(_in("status", _STATUSES), name="ck_lesson_versions_status"),
        sa.CheckConstraint(
            _in("confidence", _CONFIDENCES), name="ck_lesson_versions_confidence"
        ),
        sa.CheckConstraint(
            "length(title) BETWEEN 1 AND 120 AND length(instruction) BETWEEN 1 AND 1000 "
            "AND length(problem) BETWEEN 1 AND 2000",
            name="ck_lesson_versions_text",
        ),
        sa.CheckConstraint(
            f"length(content_digest) = 64 AND ({_hex_check('content_digest')})",
            name="ck_lesson_versions_digest",
        ),
        sa.CheckConstraint(
            "(status = 'proposed' AND reviewed_by_user_id IS NULL AND reviewed_at IS NULL) OR "
            "(status != 'proposed' AND reviewed_by_user_id IS NOT NULL AND reviewed_at IS NOT NULL "
            "AND reviewed_by_user_id != author_user_id)",
            name="ck_lesson_versions_review",
        ),
    )
    op.create_index(
        "ix_lesson_versions_status",
        "lesson_versions",
        ["organisation_id", "status", "lesson_id"],
    )
    op.create_table(
        "lesson_retrievals",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("project_id", sa.String(36)),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("query_digest", sa.String(64), nullable=False),
        sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_lesson_retrievals_org_id"
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_lesson_retrievals_actor"
        ),
        sa.CheckConstraint(
            f"length(query_digest) = 64 AND ({_hex_check('query_digest')})",
            name="ck_lesson_retrievals_digest",
        ),
    )
    op.create_index(
        "ix_lesson_retrievals_recent",
        "lesson_retrievals",
        ["organisation_id", "retrieved_at"],
    )
    op.create_table(
        "lesson_uses",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("retrieval_id", sa.String(36), nullable=False),
        sa.Column("lesson_version_id", sa.String(36), nullable=False),
        sa.Column("rank", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("organisation_id", "retrieval_id", "lesson_version_id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["organisation_id", "retrieval_id"],
            ["lesson_retrievals.organisation_id", "lesson_retrievals.id"],
            name="fk_lesson_uses_retrieval",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            name="fk_lesson_uses_version",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("rank > 0", name="ck_lesson_uses_rank"),
    )
    op.create_index(
        "ix_lesson_uses_version",
        "lesson_uses",
        ["organisation_id", "lesson_version_id"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.execute(sa.text("SELECT 1 FROM lessons LIMIT 1")).first():
        raise RuntimeError("Refusing to drop curated lessons and their history")
    op.drop_index("ix_lesson_uses_version", table_name="lesson_uses")
    op.drop_table("lesson_uses")
    op.drop_index("ix_lesson_retrievals_recent", table_name="lesson_retrievals")
    op.drop_table("lesson_retrievals")
    op.drop_index("ix_lesson_versions_status", table_name="lesson_versions")
    op.drop_table("lesson_versions")
    op.drop_table("lessons")
