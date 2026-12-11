"""Retain exact Finding intelligence context and restrict referenced feed removal.

Revision ID: 20261014_0011
Revises: 20261014_0010
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261014_0011"
down_revision = "20261014_0010"
branch_labels = None
depends_on = None


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("risk context migration requires PostgreSQL or SQLite")
    op.create_table(
        "risk_context_versions",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_risk_context_version_finding",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "id",
            "cve_id",
            name="uq_risk_context_version_binding",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "content_digest",
            name="uq_risk_context_version_content",
        ),
        sa.CheckConstraint(
            "length(content_digest) = 64 AND " + _hex_check("content_digest"),
            name="ck_risk_context_version_digest",
        ),
        sa.CheckConstraint(
            "length(cve_id) BETWEEN 13 AND 32", name="ck_risk_context_version_cve"
        ),
        sa.CheckConstraint(
            "length(CAST(payload AS TEXT)) BETWEEN 2 AND 8192 AND CAST(payload AS TEXT) <> 'null'",
            name="ck_risk_context_version_payload",
        ),
    )
    op.create_index(
        "ix_risk_context_version_finding",
        "risk_context_versions",
        ["organisation_id", "finding_id"],
    )
    op.create_table(
        "risk_context_intel_sources",
        sa.Column("context_id", sa.String(36), nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.Column("source_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("context_id", "provider"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id", "context_id", "cve_id"],
            [
                "risk_context_versions.organisation_id",
                "risk_context_versions.finding_id",
                "risk_context_versions.id",
                "risk_context_versions.cve_id",
            ],
            name="fk_risk_context_source_context",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "provider", "snapshot_id"],
            [
                "threat_intel_snapshots.organisation_id",
                "threat_intel_snapshots.provider",
                "threat_intel_snapshots.id",
            ],
            name="fk_risk_context_source_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "provider", "cve_id", "source_at"],
            [
                "threat_intel_records.organisation_id",
                "threat_intel_records.provider",
                "threat_intel_records.cve_id",
                "threat_intel_records.source_at",
            ],
            name="fk_risk_context_source_record",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "provider IN ('cisa-kev', 'first-epss')",
            name="ck_risk_context_source_provider",
        ),
        sa.CheckConstraint(
            "length(cve_id) BETWEEN 13 AND 32", name="ck_risk_context_source_cve"
        ),
    )
    op.create_index(
        "ix_risk_context_source_snapshot",
        "risk_context_intel_sources",
        ["organisation_id", "provider", "snapshot_id"],
    )


def downgrade() -> None:
    connection = op.get_bind()
    tables = ("risk_context_intel_sources", "risk_context_versions")
    for name in tables:
        if connection.execute(
            sa.select(sa.literal(1)).select_from(sa.table(name)).limit(1)
        ).first():
            raise RuntimeError("cannot downgrade while risk context history exists")
    for name in tables:
        op.drop_table(name)
