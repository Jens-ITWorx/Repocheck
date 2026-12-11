"""Atomic retirement receipts for expired incomplete Collector payloads."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261116_0046"
down_revision = "20261116_0045"
branch_labels = None
depends_on = None


def _hex(column):
    for character in "0123456789abcdef":
        column = f"replace({column}, '{character}', '')"
    return column + " = ''"


def upgrade() -> None:
    op.create_table(
        "runtime_inventory_retirements",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        *(
            sa.Column(field, sa.String(64), nullable=False)
            for field in (
                "source_manifest_digest",
                "source_metadata_digest",
                "projection_digest",
            )
        ),
        sa.Column("retired_bytes", sa.BigInteger(), nullable=False),
        sa.Column("policy_version", sa.String(32), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_by_user_id", sa.String(36), nullable=False),
        sa.UniqueConstraint(
            "organisation_id", "request_id", name="uq_inventory_retirement_request"
        ),
        sa.UniqueConstraint(
            "organisation_id", "snapshot_id", name="uq_inventory_retirement_snapshot"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["retired_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            ondelete="RESTRICT",
            name="fk_inventory_retirement_snapshot",
        ),
        sa.CheckConstraint(
            "policy_version = 'incomplete-inventory-v1'",
            name="ck_inventory_retirement_policy",
        ),
        sa.CheckConstraint(
            "retired_bytes > 0 AND retired_bytes <= 1048576",
            name="ck_inventory_retirement_bytes",
        ),
        *(
            sa.CheckConstraint(
                "length(" + field + ") = 64 AND " + _hex(field),
                name="ck_inventory_retirement_" + suffix,
            )
            for field, suffix in (
                ("source_manifest_digest", "manifest"),
                ("source_metadata_digest", "metadata"),
                ("projection_digest", "projection"),
            )
        ),
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM runtime_inventory_retirements LIMIT 1"))
        .first()
        is not None
    ):
        raise RuntimeError("Retirement proof must be retained; downgrade refused")
    op.drop_table("runtime_inventory_retirements")
