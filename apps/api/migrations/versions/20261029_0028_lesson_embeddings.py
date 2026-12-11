"""Add lesson embeddings for semantic search (L02).

The JSON vector is the portable copy. On PostgreSQL where the pgvector
extension is installed in the server image, the extension is enabled and a
``vector(384)`` column with an HNSW cosine index is added; without it the API
computes similarity itself, so this migration never requires pgvector.

Revision ID: 20261029_0028
Revises: 20261029_0027
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261029_0028"
down_revision = "20261029_0027"
branch_labels = None
depends_on = None


def _hex(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _pgvector_available(bind: sa.engine.Connection) -> bool:
    if bind.dialect.name != "postgresql":
        return False
    return bool(
        bind.execute(
            sa.text("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'")
        ).first()
    )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Lesson embedding migration requires PostgreSQL or SQLite")
    op.create_table(
        "lesson_embeddings",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("lesson_version_id", sa.String(36), nullable=False),
        sa.Column("model", sa.String(80), nullable=False),
        sa.Column("dimensions", sa.Integer(), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("embedding", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("organisation_id", "lesson_version_id", "model"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            name="fk_lesson_embeddings_version",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "dimensions BETWEEN 1 AND 4096", name="ck_lesson_embeddings_dimensions"
        ),
        sa.CheckConstraint(
            f"length(content_digest) = 64 AND ({_hex('content_digest')})",
            name="ck_lesson_embeddings_digest",
        ),
    )
    if _pgvector_available(bind):
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")
        op.execute("ALTER TABLE lesson_embeddings ADD COLUMN embedding_v vector(384)")
        op.execute(
            "CREATE INDEX ix_lesson_embeddings_hnsw ON lesson_embeddings "
            "USING hnsw (embedding_v vector_cosine_ops)"
        )


def downgrade() -> None:
    # Derived data only: vectors are recomputed from lesson versions.
    op.drop_table("lesson_embeddings")
