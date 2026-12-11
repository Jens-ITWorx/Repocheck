"""Retain tenant-bound threat intelligence and durable refresh state.

Revision ID: 20261014_0010
Revises: 20261009_0009
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261014_0010"
down_revision = "20261009_0009"
branch_labels = None
depends_on = None


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("intelligence migration requires PostgreSQL or SQLite")
    op.create_table(
        "threat_intel_snapshots",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("source_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id", "provider", "id", name="uq_intel_snapshot_binding"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "provider",
            "content_digest",
            name="uq_intel_snapshot_content",
        ),
        sa.CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')", name="ck_intel_snapshot_provider"
        ),
        sa.CheckConstraint(
            "length(content_digest) = 64 AND " + _hex_check("content_digest"),
            name="ck_intel_snapshot_digest",
        ),
        sa.CheckConstraint("source_at <= fetched_at", name="ck_intel_snapshot_time"),
    )
    op.create_table(
        "threat_intel_records",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("source_date", sa.String(10), nullable=False),
        sa.Column("source_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "provider", "snapshot_id"],
            [
                "threat_intel_snapshots.organisation_id",
                "threat_intel_snapshots.provider",
                "threat_intel_snapshots.id",
            ],
            name="fk_intel_record_snapshot",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "provider",
            "cve_id",
            "source_at",
            name="uq_intel_record_source",
        ),
        sa.CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')", name="ck_intel_record_provider"
        ),
        sa.CheckConstraint(
            "length(cve_id) BETWEEN 13 AND 32", name="ck_intel_record_cve"
        ),
        sa.CheckConstraint("length(source_date) = 10", name="ck_intel_record_date"),
    )
    op.create_index(
        "ix_intel_record_lookup",
        "threat_intel_records",
        ["organisation_id", "provider", "cve_id", "source_at"],
    )
    op.create_table(
        "threat_intel_provider_states",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False),
        sa.Column("last_error_code", sa.String(48), nullable=True),
        sa.Column("refresh_token", sa.String(64), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("organisation_id", "provider"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "provider", "snapshot_id"],
            [
                "threat_intel_snapshots.organisation_id",
                "threat_intel_snapshots.provider",
                "threat_intel_snapshots.id",
            ],
            name="fk_intel_state_snapshot",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')", name="ck_intel_state_provider"
        ),
        sa.CheckConstraint(
            "consecutive_failures BETWEEN 0 AND 31", name="ck_intel_state_failures"
        ),
        sa.CheckConstraint(
            "last_error_code IS NULL OR last_error_code = 'INTELLIGENCE_PROVIDER_UNAVAILABLE'",
            name="ck_intel_state_error",
        ),
        sa.CheckConstraint(
            "last_success_at IS NULL OR last_success_at <= last_attempt_at",
            name="ck_intel_state_success_time",
        ),
        sa.CheckConstraint(
            "next_attempt_at >= last_attempt_at", name="ck_intel_state_retry_time"
        ),
        sa.CheckConstraint(
            "(refresh_token IS NULL AND lease_expires_at IS NULL) OR (refresh_token IS NOT NULL AND lease_expires_at IS NOT NULL)",
            name="ck_intel_state_lease_pair",
        ),
        sa.CheckConstraint(
            "refresh_token IS NULL OR (length(refresh_token) = 64 AND "
            + _hex_check("refresh_token")
            + ")",
            name="ck_intel_state_lease_token",
        ),
    )


def downgrade() -> None:
    connection = op.get_bind()
    tables = (
        "threat_intel_provider_states",
        "threat_intel_records",
        "threat_intel_snapshots",
    )
    # Check every table before any DDL, including failure-only operational history.
    for name in tables:
        if connection.execute(
            sa.select(sa.literal(1)).select_from(sa.table(name)).limit(1)
        ).first():
            raise RuntimeError("cannot downgrade while intelligence history exists")
    for name in tables:
        op.drop_table(name)
