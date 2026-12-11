"""Retained normalized Collector history, without deleting any detailed payload."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261116_0045"
down_revision = "20261116_0044"
branch_labels = None
depends_on = None


def _hex(column):
    value = column
    for character in "0123456789abcdef":
        value = f"replace({value}, '{character}', '')"
    return value + " = ''"


def upgrade() -> None:
    op.create_table(
        "runtime_inventory_history_receipts",
        sa.Column("organisation_id", sa.String(36), primary_key=True),
        sa.Column("snapshot_id", sa.String(36), primary_key=True),
        sa.Column("projection_version", sa.String(40), nullable=False),
        *(
            sa.Column(field, sa.String(64), nullable=False)
            for field in (
                "source_manifest_digest",
                "source_metadata_digest",
                "projection_digest",
            )
        ),
        sa.Column("projection_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("history_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.String(120), nullable=False),
        sa.ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            ondelete="RESTRICT",
            name="fk_runtime_history_snapshot",
        ),
        sa.CheckConstraint(
            "projection_version = 'collector-normalized-history-v1'",
            name="ck_runtime_history_version",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_runtime_history_actor"
        ),
        *(
            sa.CheckConstraint(
                "length(" + field + ") = 64 AND " + _hex(field),
                name="ck_runtime_history_" + suffix,
            )
            for field, suffix in (
                ("source_manifest_digest", "manifest"),
                ("source_metadata_digest", "metadata"),
                ("projection_digest", "projection"),
            )
        ),
    )
    op.create_index(
        "ix_runtime_history_retention",
        "runtime_inventory_history_receipts",
        ["organisation_id", "history_until"],
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM runtime_inventory_history_receipts LIMIT 1"))
        .first()
        is not None
    ):
        raise RuntimeError(
            "Normalized inventory history must be retained; downgrade refused"
        )
    op.drop_table("runtime_inventory_history_receipts")
