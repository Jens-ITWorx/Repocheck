"""Add the idempotent outbound notification outbox."""

import sqlalchemy as sa
from alembic import op

revision = "20261209_0053"
down_revision = "20261208_0052"
branch_labels = None
depends_on = None

_KINDS = (
    "work_overdue",
    "work_assigned",
    "exception_review",
    "exception_expiring",
    "exception_expired",
    "scan_failed",
    "status_delivery_failed",
    "test",
)
_STATUSES = ("queued", "delivered", "failed")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def upgrade() -> None:
    op.create_table(
        "notification_outbox",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("dedupe_key", sa.String(160), nullable=False),
        sa.Column("title", sa.String(120), nullable=False),
        sa.Column("body", sa.String(500), nullable=False),
        sa.Column("target_path", sa.String(200)),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_status_code", sa.Integer()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint(
            "organisation_id", "dedupe_key", name="uq_notification_outbox_dedupe"
        ),
        sa.CheckConstraint(_in("kind", _KINDS), name="ck_notification_outbox_kind"),
        sa.CheckConstraint(
            _in("status", _STATUSES), name="ck_notification_outbox_status"
        ),
        sa.CheckConstraint(
            "attempts >= 0 AND length(dedupe_key) BETWEEN 1 AND 160 "
            "AND length(title) BETWEEN 1 AND 120 AND length(body) BETWEEN 1 AND 500 "
            "AND (target_path IS NULL OR length(target_path) BETWEEN 1 AND 200)",
            name="ck_notification_outbox_values",
        ),
    )
    op.create_index(
        "ix_notification_outbox_due",
        "notification_outbox",
        ["status", "next_attempt_at"],
    )
    op.create_index(
        "ix_notification_outbox_recent",
        "notification_outbox",
        ["organisation_id", "created_at"],
    )


def downgrade() -> None:
    # The outbox only holds transient delivery state derived from retained
    # records; dropping it loses no product evidence.
    op.drop_index("ix_notification_outbox_recent", table_name="notification_outbox")
    op.drop_index("ix_notification_outbox_due", table_name="notification_outbox")
    op.drop_table("notification_outbox")
