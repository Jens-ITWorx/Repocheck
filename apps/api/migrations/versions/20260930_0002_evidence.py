"""immutable evidence metadata

Revision ID: 20260930_0002
Revises: 20260930_0001
"""

import sqlalchemy as sa
from alembic import op

revision = "20260930_0002"
down_revision = "20260930_0001"
branch_labels = None
depends_on = None


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    op.create_table(
        "evidence_objects",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(length=36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("object_key", sa.String(length=512), nullable=False),
        sa.Column("content_type", sa.String(length=120), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("evidence_class", sa.String(length=40), nullable=False),
        sa.Column("source_identity", sa.String(length=256), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column(
            "immutable",
            sa.Boolean(),
            server_default=sa.true(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "length(sha256) = 64",
            name="ck_evidence_objects_sha256_length",
        ),
        sa.CheckConstraint(
            "sha256 = lower(sha256)",
            name="ck_evidence_objects_sha256_lowercase",
        ),
        sa.CheckConstraint(
            _sha256_hex_check("sha256"),
            name="ck_evidence_objects_sha256_hex",
        ),
        sa.CheckConstraint(
            "size_bytes >= 0",
            name="ck_evidence_objects_size_nonnegative",
        ),
        sa.CheckConstraint(
            "immutable = true",
            name="ck_evidence_objects_immutable",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "sha256",
            name="uq_evidence_objects_org_sha256",
        ),
        sa.UniqueConstraint("object_key", name="uq_evidence_objects_object_key"),
    )
    op.create_index(
        "ix_evidence_objects_organisation_id",
        "evidence_objects",
        ["organisation_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_evidence_objects_organisation_id",
        table_name="evidence_objects",
    )
    op.drop_table("evidence_objects")
