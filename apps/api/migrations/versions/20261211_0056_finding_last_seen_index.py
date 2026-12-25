"""Index the Finding Explorer order by last-seen time."""

from alembic import op

revision = "20261211_0056"
down_revision = "20261210_0055"
branch_labels = None
depends_on = None

_NAME = "ix_findings_org_last_seen"
_COLUMNS = ["organisation_id", "last_seen_at", "id"]


def upgrade() -> None:
    op.create_index(_NAME, "findings", _COLUMNS)


def downgrade() -> None:
    # Lookup metadata only: dropping this index changes no stored data.
    op.drop_index(_NAME, table_name="findings")
