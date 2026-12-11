"""Add evidence-verified Finding remediation attempts and their history.

Revision ID: 20261024_0015
Revises: 20261024_0014
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0015"
down_revision = "20261024_0014"
branch_labels = None
depends_on = None

_STATUSES = ("planned", "verification_pending", "verified", "failed", "cancelled")
_EVENT_KINDS = ("created", "fix_submitted", "verification_recorded", "cancelled")
_RESULTS = ("verified", "failed", "inconclusive")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _remediation_fk(name: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["organisation_id", "remediation_id"],
        ["finding_remediations.organisation_id", "finding_remediations.id"],
        name=name,
        ondelete="RESTRICT",
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Remediation migration requires PostgreSQL or SQLite")
    op.create_table(
        "finding_remediations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("strategy", sa.String(2000), nullable=False),
        sa.Column("fix_versions", sa.JSON(), nullable=False),
        sa.Column("baseline_assessment_id", sa.String(36), nullable=False),
        sa.Column("baseline_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("baseline_scan_profile_id", sa.String(36), nullable=False),
        sa.Column("fix_revision_id", sa.String(36)),
        sa.Column("fix_revision", sa.String(64)),
        sa.Column("pull_request_url", sa.String(500)),
        sa.Column("created_by_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_remediations_finding",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_remediations_org_id"
        ),
        sa.CheckConstraint(
            _in("status", _STATUSES), name="ck_finding_remediations_status"
        ),
        sa.CheckConstraint(
            "length(strategy) BETWEEN 1 AND 2000",
            name="ck_finding_remediations_strategy",
        ),
        sa.CheckConstraint(
            "(fix_revision_id IS NULL AND fix_revision IS NULL) OR "
            "(fix_revision_id IS NOT NULL AND fix_revision IS NOT NULL AND "
            "length(fix_revision) IN (40, 64))",
            name="ck_finding_remediations_fix_pair",
        ),
        sa.CheckConstraint(
            "(status = 'planned' AND fix_revision_id IS NULL) OR "
            "(status IN ('verification_pending', 'verified', 'failed') AND "
            "fix_revision_id IS NOT NULL) OR status = 'cancelled'",
            name="ck_finding_remediations_fix_status",
        ),
        sa.CheckConstraint(
            "(status IN ('verified', 'failed', 'cancelled')) = (closed_at IS NOT NULL)",
            name="ck_finding_remediations_closed",
        ),
        sa.CheckConstraint(
            "pull_request_url IS NULL OR length(pull_request_url) BETWEEN 9 AND 500",
            name="ck_finding_remediations_pull_request",
        ),
        sa.CheckConstraint("version > 0", name="ck_finding_remediations_version"),
    )
    op.create_index(
        "ix_finding_remediations_finding",
        "finding_remediations",
        ["organisation_id", "finding_id", "created_at"],
    )
    op.create_table(
        "finding_remediation_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("remediation_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column("note", sa.String(500)),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        _remediation_fk("fk_finding_remediation_events_remediation"),
        sa.UniqueConstraint(
            "organisation_id",
            "remediation_id",
            "sequence",
            name="uq_finding_remediation_events_sequence",
        ),
        sa.CheckConstraint(
            "sequence > 0", name="ck_finding_remediation_events_sequence"
        ),
        sa.CheckConstraint(
            _in("kind", _EVENT_KINDS), name="ck_finding_remediation_events_kind"
        ),
        sa.CheckConstraint(
            "note IS NULL OR length(note) BETWEEN 1 AND 500",
            name="ck_finding_remediation_events_note",
        ),
    )
    op.create_table(
        "finding_remediation_verifications",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("remediation_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column("fix_revision", sa.String(64), nullable=False),
        sa.Column("assessment_id", sa.String(36)),
        sa.Column("scan_id", sa.String(36)),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("requested_by_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        _remediation_fk("fk_finding_remediation_verifications_remediation"),
        sa.UniqueConstraint(
            "organisation_id",
            "remediation_id",
            "sequence",
            name="uq_finding_remediation_verifications_sequence",
        ),
        sa.CheckConstraint(
            _in("result", _RESULTS),
            name="ck_finding_remediation_verifications_result",
        ),
        sa.CheckConstraint(
            "result = 'inconclusive' OR assessment_id IS NOT NULL",
            name="ck_finding_remediation_verifications_evidence",
        ),
        sa.CheckConstraint(
            "length(reason) BETWEEN 1 AND 64",
            name="ck_finding_remediation_verifications_reason",
        ),
    )


def downgrade() -> None:
    op.drop_table("finding_remediation_verifications")
    op.drop_table("finding_remediation_events")
    op.drop_index("ix_finding_remediations_finding", table_name="finding_remediations")
    op.drop_table("finding_remediations")
