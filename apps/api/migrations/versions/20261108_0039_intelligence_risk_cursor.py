"""Bounded, fair progress for canonical retained-intelligence risk application.

Revision ID: 20261108_0039
Revises: 20261108_0038
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261108_0039"
down_revision = "20261108_0038"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intelligence_risk_cursors",
        sa.Column("organisation_id", sa.String(36), nullable=False, primary_key=True),
        sa.Column("after_finding_id", sa.String(36), nullable=True),
        sa.Column("last_pass_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_intel_risk_cursor_org",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "after_finding_id IS NULL OR length(after_finding_id) = 36",
            name="ck_intel_risk_cursor_id",
        ),
    )
    op.create_index(
        "ix_intel_risk_cursor_fairness",
        "intelligence_risk_cursors",
        ["last_pass_at", "organisation_id"],
    )


def downgrade() -> None:
    # Progress is rebuildable. Canonical risk contexts, evaluations, source pins
    # and audit records are separate and are never deleted by this downgrade.
    op.drop_table("intelligence_risk_cursors")
