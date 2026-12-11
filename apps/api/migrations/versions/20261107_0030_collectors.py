"""Single-host Collector identity, single-use enrollment and narrow credentials.

Revision ID: 20261107_0030
Revises: 20261107_0029
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0030"
down_revision = "20261107_0029"
branch_labels = None
depends_on = None


def _hex(column: str) -> str:
    for character in "0123456789abcdef":
        column = f"replace({column}, '{character}', '')"
    return f"{column} = ''"


def upgrade() -> None:
    op.create_table(
        "collectors",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("service_identity_id", sa.String(36), nullable=False),
        sa.Column("stable_identity", sa.String(128), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("version", sa.String(80), nullable=False),
        sa.Column("protocol_version", sa.Integer(), nullable=False),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True)),
        sa.Column("last_sequence", sa.BigInteger(), nullable=False),
        sa.Column("last_heartbeat_digest", sa.String(64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_collectors_service_identity",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_collectors_org_id"),
        sa.UniqueConstraint(
            "organisation_id", "stable_identity", name="uq_collectors_org_stable"
        ),
        sa.CheckConstraint(
            "last_sequence >= 0 AND last_sequence <= 9007199254740991",
            name="ck_collectors_sequence",
        ),
        sa.CheckConstraint(
            "protocol_version BETWEEN 1 AND 999", name="ck_collectors_protocol"
        ),
    )
    op.create_index(
        "ix_collectors_org_created", "collectors", ["organisation_id", "created_at"]
    )
    op.create_table(
        "collector_enrollments",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("host_identity", sa.String(128), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        sa.Column("cancelled_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("token_hash", name="uq_collector_enrollments_hash"),
        sa.CheckConstraint(
            "length(token_hash) = 64 AND " + _hex("token_hash"),
            name="ck_collector_enrollments_hash",
        ),
    )
    op.create_index(
        "ix_collector_enrollments_host",
        "collector_enrollments",
        ["organisation_id", "host_identity"],
    )
    op.create_table(
        "collector_credentials",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("collector_id", sa.String(36), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_collector_credentials_collector",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("token_hash", name="uq_collector_credentials_hash"),
        sa.CheckConstraint(
            "length(token_hash) = 64 AND " + _hex("token_hash"),
            name="ck_collector_credentials_hash",
        ),
    )


def downgrade() -> None:
    for table in ("collectors", "collector_enrollments", "collector_credentials"):
        history = sa.table(table, sa.column("id"))
        if op.get_bind().execute(sa.select(history.c.id).limit(1)).first():
            raise RuntimeError(
                "Collector identity/enrollment history must be retained; downgrade refused"
            )
    op.drop_table("collector_credentials")
    op.drop_index("ix_collector_enrollments_host", table_name="collector_enrollments")
    op.drop_table("collector_enrollments")
    op.drop_index("ix_collectors_org_created", table_name="collectors")
    op.drop_table("collectors")
