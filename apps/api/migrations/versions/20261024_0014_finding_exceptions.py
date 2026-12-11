"""Add expiring, separately approved Finding exceptions and their history.

Revision ID: 20261024_0014
Revises: 20261024_0013
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0014"
down_revision = "20261024_0013"
branch_labels = None
depends_on = None

_KINDS = ("accepted_risk", "not_affected", "false_positive", "suppression")
_STATUSES = ("requested", "active", "rejected", "revoked")
_VEX = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
_EVENT_KINDS = ("requested", "approved", "rejected", "revoked")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Finding exception migration requires PostgreSQL or SQLite")
    op.create_table(
        "finding_exceptions",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("justification", sa.String(2000), nullable=False),
        sa.Column("vex_justification", sa.String(64)),
        sa.Column("compensating_controls", sa.String(2000)),
        sa.Column("evidence_ids", sa.JSON(), nullable=False),
        sa.Column("owner_user_id", sa.String(36), nullable=False),
        sa.Column("requested_by_user_id", sa.String(36), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("review_on", sa.Date()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by_user_id", sa.String(36)),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_by_user_id", sa.String(36)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("renews_exception_id", sa.String(36)),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_exceptions_finding",
            ondelete="RESTRICT",
        ),
        *(
            sa.ForeignKeyConstraint([column], ["users.id"], ondelete="RESTRICT")
            for column in (
                "owner_user_id",
                "requested_by_user_id",
                "decided_by_user_id",
                "revoked_by_user_id",
            )
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_exceptions_org_id"
        ),
        sa.CheckConstraint(_in("kind", _KINDS), name="ck_finding_exceptions_kind"),
        sa.CheckConstraint(
            _in("status", _STATUSES), name="ck_finding_exceptions_status"
        ),
        sa.CheckConstraint(
            "(kind = 'not_affected' AND "
            + _in("vex_justification", _VEX)
            + ") OR (kind != 'not_affected' AND vex_justification IS NULL)",
            name="ck_finding_exceptions_vex",
        ),
        sa.CheckConstraint(
            "kind != 'accepted_risk' OR compensating_controls IS NOT NULL",
            name="ck_finding_exceptions_controls",
        ),
        sa.CheckConstraint(
            "length(justification) BETWEEN 1 AND 2000 AND "
            "(compensating_controls IS NULL OR "
            "length(compensating_controls) BETWEEN 1 AND 2000)",
            name="ck_finding_exceptions_text",
        ),
        sa.CheckConstraint(
            "expires_at > requested_at", name="ck_finding_exceptions_expiry"
        ),
        sa.CheckConstraint(
            "(status = 'requested' AND decided_by_user_id IS NULL AND decided_at IS NULL) OR "
            "(status IN ('active', 'rejected') AND decided_by_user_id IS NOT NULL "
            "AND decided_at IS NOT NULL AND decided_by_user_id != requested_by_user_id) OR "
            "(status = 'revoked' AND revoked_by_user_id IS NOT NULL AND revoked_at IS NOT NULL "
            "AND (decided_by_user_id IS NULL OR decided_by_user_id != requested_by_user_id))",
            name="ck_finding_exceptions_decision",
        ),
        sa.CheckConstraint("version > 0", name="ck_finding_exceptions_version"),
    )
    op.create_index(
        "ix_finding_exceptions_finding",
        "finding_exceptions",
        ["organisation_id", "finding_id", "requested_at"],
    )
    op.create_table(
        "finding_exception_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("exception_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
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
        sa.ForeignKeyConstraint(
            ["organisation_id", "exception_id"],
            ["finding_exceptions.organisation_id", "finding_exceptions.id"],
            name="fk_finding_exception_events_exception",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "exception_id",
            "sequence",
            name="uq_finding_exception_events_sequence",
        ),
        sa.CheckConstraint("sequence > 0", name="ck_finding_exception_events_sequence"),
        sa.CheckConstraint(
            _in("kind", _EVENT_KINDS), name="ck_finding_exception_events_kind"
        ),
        sa.CheckConstraint(
            "note IS NULL OR length(note) BETWEEN 1 AND 500",
            name="ck_finding_exception_events_note",
        ),
    )


def downgrade() -> None:
    op.drop_table("finding_exception_events")
    op.drop_index("ix_finding_exceptions_finding", table_name="finding_exceptions")
    op.drop_table("finding_exceptions")
