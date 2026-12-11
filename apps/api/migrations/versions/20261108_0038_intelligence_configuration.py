"""Human opt-in configuration for the existing durable intelligence providers.

Revision ID: 20261108_0038
Revises: 20261108_0037
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261108_0038"
down_revision = "20261108_0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "threat_intel_provider_configurations",
        sa.Column("organisation_id", sa.String(36), nullable=False, primary_key=True),
        sa.Column("provider", sa.String(16), nullable=False, primary_key=True),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("requested_cves", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by_user_id", sa.String(36), nullable=False),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_intel_configuration_org",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "updated_by_user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            name="fk_intel_configuration_member",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "provider IN ('cisa-kev','first-epss')",
            name="ck_intel_configuration_provider",
        ),
        sa.CheckConstraint(
            "revision BETWEEN 1 AND 9007199254740991",
            name="ck_intel_configuration_revision",
        ),
    )
    op.create_index(
        "ix_intel_configuration_due",
        "threat_intel_provider_configurations",
        ["enabled", "updated_at", "organisation_id", "provider"],
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM threat_intel_provider_configurations LIMIT 1"))
        .first()
    ):
        raise RuntimeError(
            "Intelligence configuration must be retained; downgrade refused"
        )
    op.drop_table("threat_intel_provider_configurations")
