"""Explicit inventory grants and immutable host-bound Docker projections.

Revision ID: 20261107_0031
Revises: 20261107_0030
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0031"
down_revision = "20261107_0030"
branch_labels = None
depends_on = None


def _hex(column: str) -> str:
    for character in "0123456789abcdef":
        column = f"replace({column}, '{character}', '')"
    return f"{column} = ''"


def upgrade() -> None:
    for name in ("collectors", "collector_enrollments", "collector_credentials"):
        with op.batch_alter_table(name) as batch:
            batch.add_column(
                sa.Column("inventory_profile", sa.String(40), nullable=True)
            )
            if name == "collector_credentials":
                batch.create_unique_constraint(
                    "uq_collector_credentials_org_id", ["organisation_id", "id"]
                )
    op.create_table(
        "runtime_hosts",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("collector_id", sa.String(36), nullable=False),
        sa.Column("credential_generation", sa.String(36), nullable=False),
        sa.Column("last_sequence", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_runtime_hosts_collector",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "credential_generation"],
            ["collector_credentials.organisation_id", "collector_credentials.id"],
            name="fk_runtime_hosts_generation",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_runtime_hosts_org_id"),
        sa.UniqueConstraint(
            "organisation_id", "collector_id", name="uq_runtime_hosts_collector"
        ),
        sa.CheckConstraint(
            "revision >= 0 AND last_sequence >= 0 AND last_sequence <= 9007199254740991",
            name="ck_runtime_hosts_sequences",
        ),
    )
    op.create_table(
        "runtime_inventory_snapshots",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("host_id", sa.String(36), nullable=False),
        sa.Column("credential_generation", sa.String(36), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("manifest_json", sa.Text(), nullable=False),
        sa.Column("manifest_digest", sa.String(64), nullable=False),
        sa.Column("acknowledgement", sa.JSON(), nullable=False),
        sa.Column("complete", sa.Boolean(), nullable=False),
        sa.Column("collection_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_runtime_snapshots_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "host_id",
            "credential_generation",
            "sequence",
            name="uq_runtime_snapshots_sequence",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "host_id",
            "revision",
            name="uq_runtime_snapshots_revision",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_runtime_snapshots_host",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "credential_generation"],
            ["collector_credentials.organisation_id", "collector_credentials.id"],
            name="fk_runtime_snapshots_generation",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "sequence BETWEEN 1 AND 9007199254740991 AND revision >= 1",
            name="ck_runtime_snapshots_sequence",
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND " + _hex("manifest_digest"),
            name="ck_runtime_snapshots_digest",
        ),
    )
    op.create_index(
        "ix_runtime_snapshots_host",
        "runtime_inventory_snapshots",
        ["organisation_id", "host_id", "revision"],
    )
    op.create_table(
        "runtime_inventory_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("host_id", sa.String(36), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.Column("previous_snapshot_id", sa.String(36)),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("subject_id", sa.String(71), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_runtime_events_host",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_runtime_events_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "previous_snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_runtime_events_previous",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "kind IN ('workload_appeared','workload_disappeared','workload_changed','image_appeared','image_disappeared','image_changed')",
            name="ck_runtime_events_kind",
        ),
    )
    op.create_index(
        "ix_runtime_events_host",
        "runtime_inventory_events",
        ["organisation_id", "host_id", "occurred_at"],
    )


def downgrade() -> None:
    for name in (
        "runtime_inventory_events",
        "runtime_inventory_snapshots",
        "runtime_hosts",
    ):
        table = sa.table(name, sa.column("id"))
        if op.get_bind().execute(sa.select(table.c.id).limit(1)).first():
            raise RuntimeError(
                "Runtime inventory history must be retained; downgrade refused"
            )
    for name in ("collectors", "collector_enrollments", "collector_credentials"):
        table = sa.table(name, sa.column("inventory_profile"))
        if (
            op.get_bind()
            .execute(
                sa.select(table.c.inventory_profile)
                .where(table.c.inventory_profile.is_not(None))
                .limit(1)
            )
            .first()
        ):
            raise RuntimeError(
                "Inventory grant history must be retained; downgrade refused"
            )
    op.drop_index("ix_runtime_events_host", table_name="runtime_inventory_events")
    op.drop_table("runtime_inventory_events")
    op.drop_index("ix_runtime_snapshots_host", table_name="runtime_inventory_snapshots")
    op.drop_table("runtime_inventory_snapshots")
    op.drop_table("runtime_hosts")
    for name in ("collector_credentials", "collector_enrollments", "collectors"):
        with op.batch_alter_table(name) as batch:
            if name == "collector_credentials":
                batch.drop_constraint("uq_collector_credentials_org_id", type_="unique")
            batch.drop_column("inventory_profile")
