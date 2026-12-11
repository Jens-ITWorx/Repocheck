"""Index the Finding Explorer order, repository filter and audit target lookups."""

from alembic import op

revision = "20261210_0055"
down_revision = "20261209_0054"
branch_labels = None
depends_on = None

_INDEXES = (
    (
        "ix_findings_org_first_seen",
        "findings",
        ["organisation_id", "first_seen_at", "id"],
    ),
    ("ix_findings_org_repository", "findings", ["organisation_id", "repository_id"]),
    (
        "ix_audit_events_org_target",
        "audit_events",
        ["organisation_id", "target_id", "target_type"],
    ),
)


def upgrade() -> None:
    for name, table, columns in _INDEXES:
        op.create_index(name, table, columns)


def downgrade() -> None:
    # Lookup metadata only: dropping these indexes changes no stored data.
    for name, table, _ in reversed(_INDEXES):
        op.drop_index(name, table_name=table)
