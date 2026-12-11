"""Durable, explicit orphan-report disposal with retained immutable metadata."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261116_0044"
down_revision = "20261116_0043"
branch_labels = None
depends_on = None


def _hex(column):
    value = column
    for char in "0123456789abcdef":
        value = f"replace({value}, '{char}', '')"
    return f"{value} = ''"


def upgrade() -> None:
    op.create_table(
        "evidence_disposals",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        *(
            sa.Column(name, sa.String(36), nullable=False)
            for name in ("request_id", "evidence_id", "actor_id")
        ),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("object_key", sa.String(512), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("metadata_digest", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.String(32), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("completed_by_user_id", sa.String(36)),
        sa.Column("apply_started_at", sa.DateTime(timezone=True)),
        sa.Column("started_by_user_id", sa.String(36)),
        sa.UniqueConstraint(
            "organisation_id", "request_id", name="uq_evidence_disposals_request"
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'deleted', 'already_missing', 'protected', 'cancelled')",
            name="ck_evidence_disposals_status",
        ),
        sa.CheckConstraint(
            "(status = 'pending' AND completed_at IS NULL AND completed_by_user_id IS NULL) OR (status <> 'pending' AND completed_at IS NOT NULL AND completed_by_user_id IS NOT NULL)",
            name="ck_evidence_disposals_completion",
        ),
        sa.CheckConstraint(
            "size_bytes >= 0 AND size_bytes <= 104857600",
            name="ck_evidence_disposals_size",
        ),
        sa.CheckConstraint(
            "length(sha256) = 64 AND " + _hex("sha256"),
            name="ck_evidence_disposals_sha256",
        ),
        sa.CheckConstraint(
            "length(metadata_digest) = 64 AND " + _hex("metadata_digest"),
            name="ck_evidence_disposals_metadata",
        ),
        sa.CheckConstraint(
            "policy_version = 'orphan-raw-report-v1'",
            name="ck_evidence_disposals_policy",
        ),
        sa.CheckConstraint(
            "(apply_started_at IS NULL AND started_by_user_id IS NULL) OR (apply_started_at IS NOT NULL AND started_by_user_id IS NOT NULL)",
            name="ck_evidence_disposals_started",
        ),
        sa.CheckConstraint(
            "status NOT IN ('deleted', 'already_missing') OR apply_started_at IS NOT NULL",
            name="ck_evidence_disposals_retired",
        ),
        sa.CheckConstraint(
            "status NOT IN ('protected', 'cancelled') OR apply_started_at IS NULL",
            name="ck_evidence_disposals_unstarted",
        ),
    )
    op.create_index(
        "ix_evidence_disposals_pending",
        "evidence_disposals",
        ["organisation_id", "sha256", "status"],
    )
    op.create_index(
        "ix_evidence_disposals_evidence",
        "evidence_disposals",
        ["organisation_id", "evidence_id"],
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM evidence_disposals LIMIT 1"))
        .first()
        is not None
    ):
        raise RuntimeError(
            "Evidence disposal history must be retained; downgrade refused"
        )
    op.drop_table("evidence_disposals")
