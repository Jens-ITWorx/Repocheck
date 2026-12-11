"""Retain referenced evidence identities while retiring their raw bytes."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261116_0049"
down_revision = "20261116_0048"
branch_labels = None
depends_on = None


def _hex(column):
    for character in "0123456789abcdef":
        column = f"replace({column}, '{character}', '')"
    return column + " = ''"


def upgrade() -> None:
    op.create_table(
        "evidence_blob_retirements",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("evidence_id", sa.String(36), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("object_key", sa.String(512), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("metadata_digest", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.String(32), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("prepared_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "prepared_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column(
            "started_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column(
            "completed_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
        ),
        sa.UniqueConstraint(
            "organisation_id", "request_id", name="uq_blob_retirement_request"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            ondelete="RESTRICT",
            name="fk_blob_retirement_evidence",
        ),
        sa.CheckConstraint(
            "policy_version = 'referenced-raw-report-v1'",
            name="ck_blob_retirement_policy",
        ),
        sa.CheckConstraint(
            "status IN ('prepared','started','deleted','already_missing','cancelled')",
            name="ck_blob_retirement_status",
        ),
        sa.CheckConstraint(
            "size_bytes BETWEEN 1 AND 104857600", name="ck_blob_retirement_size"
        ),
        sa.CheckConstraint(
            "(status IN ('prepared','started') AND completed_at IS NULL AND completed_by_user_id IS NULL) OR (status IN ('deleted','already_missing','cancelled') AND completed_at IS NOT NULL AND completed_by_user_id IS NOT NULL)",
            name="ck_blob_retirement_completion",
        ),
        sa.CheckConstraint(
            "(status IN ('prepared','cancelled') AND started_at IS NULL AND started_by_user_id IS NULL) OR (status IN ('started','deleted','already_missing') AND started_at IS NOT NULL AND started_by_user_id IS NOT NULL)",
            name="ck_blob_retirement_started",
        ),
        *(
            sa.CheckConstraint(
                "length(" + field + ") = 64 AND " + _hex(field),
                name="ck_blob_retirement_" + field,
            )
            for field in ("sha256", "metadata_digest")
        ),
    )
    for suffix, field in (("evidence", "evidence_id"), ("digest", "sha256")):
        op.create_index(
            "uq_blob_retirement_active_" + suffix,
            "evidence_blob_retirements",
            ["organisation_id", field],
            unique=True,
            postgresql_where=sa.text("status <> 'cancelled'"),
            sqlite_where=sa.text("status <> 'cancelled'"),
        )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM evidence_blob_retirements LIMIT 1"))
        .first()
        is not None
    ):
        raise RuntimeError(
            "Raw evidence retirement proof must be retained; downgrade refused"
        )
    op.drop_table("evidence_blob_retirements")
