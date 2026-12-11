"""Permit explicit complete inventory retirement while preserving older receipts."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261116_0048"
down_revision = "20261116_0047"
branch_labels = None
depends_on = None


def _policy(expression: str) -> None:
    with op.batch_alter_table("runtime_inventory_retirements") as batch:
        batch.drop_constraint("ck_inventory_retirement_policy", type_="check")
        batch.create_check_constraint("ck_inventory_retirement_policy", expression)


def upgrade() -> None:
    _policy("policy_version IN ('incomplete-inventory-v1', 'complete-inventory-v1')")


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM runtime_inventory_retirements WHERE policy_version='complete-inventory-v1' LIMIT 1"
            )
        )
        .first()
        is not None
    ):
        raise RuntimeError(
            "Complete inventory retirement proof must be retained; downgrade refused"
        )
    _policy("policy_version = 'incomplete-inventory-v1'")
