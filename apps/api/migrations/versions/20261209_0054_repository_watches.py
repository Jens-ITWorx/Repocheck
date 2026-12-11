"""Add scheduled repository watches and the failed-assessment notification kind."""

import sqlalchemy as sa
from alembic import context, op

revision = "20261209_0054"
down_revision = "20261209_0053"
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
_DECISIONS = (
    "enqueued",
    "manual",
    "unchanged",
    "running",
    "profile_unavailable",
    "provider_not_allowed",
    "queue_full",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _hex(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _sha(column: str) -> str:
    return f"{column} IS NULL OR (length({column}) = 40 AND ({_hex(column)}))"


def upgrade() -> None:
    op.create_table(
        "repository_watches",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column("repository_id", sa.String(36), nullable=False),
        sa.Column("profile_id", sa.String(36), nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("repository_url", sa.String(512), nullable=False),
        sa.Column("branch", sa.String(200), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("next_due_at", sa.DateTime(timezone=True)),
        sa.Column("last_checked_at", sa.DateTime(timezone=True)),
        sa.Column("last_decision", sa.String(32)),
        sa.Column("last_resolved_sha", sa.String(40)),
        sa.Column("last_assessment_id", sa.String(36)),
        sa.Column("last_completed_sha", sa.String(40)),
        sa.Column("last_completed_at", sa.DateTime(timezone=True)),
        sa.Column("created_by_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_repository_watches_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "repository_url",
            "branch",
            name="uq_repository_watches_target",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_repository_watches_project",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_watches_repository",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["assessment_profiles.organisation_id", "assessment_profiles.id"],
            name="fk_repository_watches_profile",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "last_assessment_id"],
            ["external_assessment_jobs.organisation_id", "external_assessment_jobs.id"],
            name="fk_repository_watches_assessment",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            _in("provider", ("github", "gitea")), name="ck_repository_watches_provider"
        ),
        sa.CheckConstraint(
            "interval_seconds BETWEEN 21600 AND 604800 AND revision >= 1 "
            "AND ((enabled AND next_due_at IS NOT NULL) "
            "OR (NOT enabled AND next_due_at IS NULL)) "
            "AND length(repository_url) BETWEEN 1 AND 512 "
            "AND length(branch) BETWEEN 1 AND 200",
            name="ck_repository_watches_state",
        ),
        sa.CheckConstraint(
            "last_decision IS NULL OR " + _in("last_decision", _DECISIONS),
            name="ck_repository_watches_decision",
        ),
        sa.CheckConstraint(
            f"({_sha('last_resolved_sha')}) AND ({_sha('last_completed_sha')}) "
            "AND ((last_completed_sha IS NULL) = (last_completed_at IS NULL))",
            name="ck_repository_watches_shas",
        ),
    )
    op.create_index(
        "ix_repository_watches_due",
        "repository_watches",
        ["enabled", "next_due_at", "id"],
    )
    op.create_index(
        "ix_repository_watches_project",
        "repository_watches",
        ["organisation_id", "project_id"],
    )
    with op.batch_alter_table("notification_outbox") as table:
        table.drop_constraint("ck_notification_outbox_kind", type_="check")
        table.create_check_constraint(
            "ck_notification_outbox_kind",
            _in("kind", (*_KINDS[:-1], "assessment_failed", _KINDS[-1])),
        )


def downgrade() -> None:
    if not context.is_offline_mode():
        queued = (
            op.get_bind()
            .execute(
                sa.text(
                    "SELECT 1 FROM notification_outbox "
                    "WHERE kind = 'assessment_failed' LIMIT 1"
                )
            )
            .scalar()
        )
        if queued is not None:
            # Outbox rows are transient delivery state derived from retained
            # assessment records; removing them loses no product evidence.
            op.execute(
                "DELETE FROM notification_outbox WHERE kind = 'assessment_failed'"
            )
    with op.batch_alter_table("notification_outbox") as table:
        table.drop_constraint("ck_notification_outbox_kind", type_="check")
        table.create_check_constraint(
            "ck_notification_outbox_kind", _in("kind", _KINDS)
        )
    # Watches are scheduling configuration only; every assessment they queued
    # remains an ordinary retained external assessment after downgrade.
    op.drop_index("ix_repository_watches_project", table_name="repository_watches")
    op.drop_index("ix_repository_watches_due", table_name="repository_watches")
    op.drop_table("repository_watches")
