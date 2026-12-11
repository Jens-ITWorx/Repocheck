"""Keep separate policy checks for each head and merge base pair."""

import sqlalchemy as sa
from alembic import context, op

revision = "20261118_0050"
down_revision = "20261116_0049"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("policy_checks") as table:
        table.drop_constraint("uq_policy_checks_head", type_="unique")
        table.create_unique_constraint(
            "uq_policy_checks_commit_pair",
            ["pull_request_id", "head_sha", "baseline_sha"],
        )


def downgrade() -> None:
    if not context.is_offline_mode():
        duplicate = (
            op.get_bind()
            .execute(
                sa.text(
                    "SELECT 1 FROM policy_checks GROUP BY pull_request_id, head_sha HAVING count(*) > 1 LIMIT 1"
                )
            )
            .scalar()
        )
        if duplicate is not None:
            raise RuntimeError(
                "Cannot downgrade Gitea check history with multiple merge bases for a head."
            )
    with op.batch_alter_table("policy_checks") as table:
        table.drop_constraint("uq_policy_checks_commit_pair", type_="unique")
        table.create_unique_constraint(
            "uq_policy_checks_head", ["pull_request_id", "head_sha"]
        )
