"""Add Gitea bindings, webhook deliveries, pull request checks and status outbox.

Revision ID: 20261024_0019
Revises: 20261024_0018
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0019"
down_revision = "20261024_0018"
branch_labels = None
depends_on = None

_OUTCOMES = (
    "accepted",
    "duplicate_head",
    "ignored_event",
    "ignored_unbound",
    "ignored_stale",
)
_CHECK_STATUSES = ("waiting", "evaluated", "evidence_missing", "superseded")
_REASONS = ("target_scan_missing", "baseline_scan_missing")
_DECISIONS = ("pass", "warn", "block")
_STATES = ("pending", "success", "warning", "failure", "error")
_DELIVERY_STATUSES = ("queued", "delivered", "failed", "superseded")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _org() -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Gitea check migration requires PostgreSQL or SQLite")
    op.create_table(
        "gitea_repository_bindings",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("repository_id", sa.String(36), nullable=False),
        sa.Column("gitea_repository_id", sa.BigInteger(), nullable=False),
        sa.Column("full_name", sa.String(256), nullable=False),
        sa.Column("created_by_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disabled_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_gitea_repository_bindings_repository",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_gitea_repository_bindings_org_id"
        ),
        sa.UniqueConstraint(
            "gitea_repository_id", name="uq_gitea_repository_bindings_provider"
        ),
        sa.CheckConstraint(
            "gitea_repository_id > 0 AND length(full_name) BETWEEN 3 AND 256",
            name="ck_gitea_repository_bindings_identity",
        ),
    )
    op.create_table(
        "gitea_webhook_deliveries",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("delivery_id", sa.String(64), nullable=False),
        sa.Column("event", sa.String(40), nullable=False),
        sa.Column("binding_id", sa.String(36)),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["binding_id"], ["gitea_repository_bindings.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("delivery_id", name="uq_gitea_webhook_deliveries_delivery"),
        sa.CheckConstraint(
            _in("outcome", _OUTCOMES), name="ck_gitea_webhook_deliveries_outcome"
        ),
        sa.CheckConstraint(
            "length(delivery_id) BETWEEN 1 AND 64 AND length(event) BETWEEN 1 AND 40",
            name="ck_gitea_webhook_deliveries_text",
        ),
    )
    op.create_table(
        "gitea_pull_requests",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("binding_id", sa.String(36), nullable=False),
        sa.Column("number", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(8), nullable=False),
        sa.Column("head_sha", sa.String(64), nullable=False),
        sa.Column("baseline_sha", sa.String(64), nullable=False),
        sa.Column("base_ref", sa.String(255), nullable=False),
        sa.Column("from_fork", sa.Boolean(), nullable=False),
        sa.Column("provider_updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["organisation_id", "binding_id"],
            [
                "gitea_repository_bindings.organisation_id",
                "gitea_repository_bindings.id",
            ],
            name="fk_gitea_pull_requests_binding",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_gitea_pull_requests_org_id"
        ),
        sa.UniqueConstraint(
            "binding_id", "number", name="uq_gitea_pull_requests_number"
        ),
        sa.CheckConstraint("number > 0", name="ck_gitea_pull_requests_number"),
        sa.CheckConstraint(
            "state IN ('open', 'closed')", name="ck_gitea_pull_requests_state"
        ),
        sa.CheckConstraint(
            "length(head_sha) IN (40, 64) AND length(baseline_sha) IN (40, 64) "
            "AND length(base_ref) BETWEEN 1 AND 255",
            name="ck_gitea_pull_requests_refs",
        ),
    )
    op.create_table(
        "policy_checks",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("pull_request_id", sa.String(36), nullable=False),
        sa.Column("head_sha", sa.String(64), nullable=False),
        sa.Column("baseline_sha", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("decision", sa.String(8)),
        sa.Column("reason", sa.String(32)),
        sa.Column("policy_evaluation_id", sa.String(36)),
        sa.Column("policy_version_id", sa.String(36)),
        sa.Column("definition_digest", sa.String(64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("wait_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["organisation_id", "pull_request_id"],
            ["gitea_pull_requests.organisation_id", "gitea_pull_requests.id"],
            name="fk_policy_checks_pull_request",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "policy_evaluation_id"],
            ["policy_evaluations.organisation_id", "policy_evaluations.id"],
            name="fk_policy_checks_evaluation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_policy_checks_version",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_policy_checks_org_id"),
        sa.UniqueConstraint(
            "pull_request_id", "head_sha", name="uq_policy_checks_head"
        ),
        sa.CheckConstraint(
            _in("status", _CHECK_STATUSES), name="ck_policy_checks_status"
        ),
        sa.CheckConstraint(
            "(status = 'evaluated' AND policy_evaluation_id IS NOT NULL "
            "AND decision IS NOT NULL AND reason IS NULL) OR "
            "(status = 'evidence_missing' AND policy_evaluation_id IS NULL "
            "AND decision IS NOT NULL AND policy_version_id IS NOT NULL AND "
            + _in("reason", _REASONS)
            + ") OR (status IN ('waiting', 'superseded') AND decision IS NULL)",
            name="ck_policy_checks_decision",
        ),
        sa.CheckConstraint(
            "decision IS NULL OR " + _in("decision", _DECISIONS),
            name="ck_policy_checks_decision_value",
        ),
        sa.CheckConstraint(
            "length(head_sha) IN (40, 64) AND length(baseline_sha) IN (40, 64)",
            name="ck_policy_checks_refs",
        ),
    )
    op.create_index(
        "ix_policy_checks_waiting", "policy_checks", ["status", "wait_until"]
    )
    op.create_table(
        "commit_status_deliveries",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("check_id", sa.String(36), nullable=False),
        sa.Column("commit_sha", sa.String(64), nullable=False),
        sa.Column("state", sa.String(8), nullable=False),
        sa.Column("description", sa.String(140), nullable=False),
        sa.Column("target_path", sa.String(120)),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_error", sa.String(40)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("id"),
        _org(),
        sa.ForeignKeyConstraint(
            ["organisation_id", "check_id"],
            ["policy_checks.organisation_id", "policy_checks.id"],
            name="fk_commit_status_deliveries_check",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_commit_status_deliveries_org_id"
        ),
        sa.CheckConstraint(
            _in("state", _STATES), name="ck_commit_status_deliveries_state"
        ),
        sa.CheckConstraint(
            _in("status", _DELIVERY_STATUSES),
            name="ck_commit_status_deliveries_status",
        ),
        sa.CheckConstraint(
            "attempts >= 0 AND length(description) BETWEEN 1 AND 140 "
            "AND length(commit_sha) IN (40, 64)",
            name="ck_commit_status_deliveries_values",
        ),
    )
    op.create_index(
        "ix_commit_status_deliveries_due",
        "commit_status_deliveries",
        ["status", "next_attempt_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_commit_status_deliveries_due", table_name="commit_status_deliveries"
    )
    op.drop_table("commit_status_deliveries")
    op.drop_index("ix_policy_checks_waiting", table_name="policy_checks")
    op.drop_table("policy_checks")
    op.drop_table("gitea_pull_requests")
    op.drop_table("gitea_webhook_deliveries")
    op.drop_table("gitea_repository_bindings")
