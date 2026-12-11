"""Add versioned policy definitions, activations and immutable evaluations.

Revision ID: 20261024_0018
Revises: 20261024_0017
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0018"
down_revision = "20261024_0017"
branch_labels = None
depends_on = None

_KINDS = ("pull_request",)
_DECISIONS = ("pass", "warn", "block")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Policy migration requires PostgreSQL or SQLite")
    op.create_table(
        "policy_versions",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36)),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("title", sa.String(120), nullable=False),
        sa.Column("definition", sa.JSON(), nullable=False),
        sa.Column("definition_digest", sa.String(64), nullable=False),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("created_by_user_id", sa.String(36)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "id", "definition_digest", name="uq_policy_versions_id_digest"
        ),
        sa.UniqueConstraint(
            "organisation_id", "version", name="uq_policy_versions_org_version"
        ),
        sa.CheckConstraint(_in("kind", _KINDS), name="ck_policy_versions_kind"),
        sa.CheckConstraint(
            "(origin = 'builtin' AND organisation_id IS NULL "
            "AND created_by_user_id IS NULL) OR "
            "(origin = 'registered' AND organisation_id IS NOT NULL "
            "AND created_by_user_id IS NOT NULL)",
            name="ck_policy_versions_origin",
        ),
        sa.CheckConstraint(
            f"length(definition_digest) = 64 AND ({_hex_check('definition_digest')})",
            name="ck_policy_versions_digest",
        ),
        sa.CheckConstraint(
            "length(version) BETWEEN 1 AND 64 AND length(title) BETWEEN 1 AND 120",
            name="ck_policy_versions_text",
        ),
    )
    op.create_table(
        "policy_activations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("policy_version_id", sa.String(36), nullable=False),
        sa.Column("definition_digest", sa.String(64), nullable=False),
        sa.Column("previous_policy_version_id", sa.String(36)),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["previous_policy_version_id"], ["policy_versions.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_policy_activations_version",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_policy_activations_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "kind",
            "sequence",
            name="uq_policy_activations_sequence",
        ),
        sa.CheckConstraint(_in("kind", _KINDS), name="ck_policy_activations_kind"),
        sa.CheckConstraint("sequence > 0", name="ck_policy_activations_sequence"),
    )
    op.create_table(
        "policy_evaluations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("policy_version_id", sa.String(36), nullable=False),
        sa.Column("definition_digest", sa.String(64), nullable=False),
        sa.Column("activation_id", sa.String(36)),
        sa.Column("target_scan_id", sa.String(36), nullable=False),
        sa.Column("baseline_scan_id", sa.String(36), nullable=False),
        sa.Column("repository_id", sa.String(36)),
        sa.Column("input", sa.JSON(), nullable=False),
        sa.Column("input_digest", sa.String(64), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("evaluation_digest", sa.String(64), nullable=False),
        sa.Column("pre_exception_decision", sa.String(8), nullable=False),
        sa.Column("decision", sa.String(8), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_policy_evaluations_version",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_policy_evaluations_activation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "target_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_policy_evaluations_target",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "baseline_scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_policy_evaluations_baseline",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_policy_evaluations_org_id"
        ),
        sa.CheckConstraint(_in("kind", _KINDS), name="ck_policy_evaluations_kind"),
        sa.CheckConstraint(
            _in("decision", _DECISIONS)
            + " AND "
            + _in("pre_exception_decision", _DECISIONS),
            name="ck_policy_evaluations_decision",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_policy_evaluations_actor"
        ),
        sa.CheckConstraint(
            "target_scan_id != baseline_scan_id", name="ck_policy_evaluations_pair"
        ),
        sa.CheckConstraint(
            "length(input_digest) = 64 AND length(evaluation_digest) = 64 AND "
            f"({_hex_check('input_digest')}) AND "
            f"({_hex_check('evaluation_digest')})",
            name="ck_policy_evaluations_digests",
        ),
    )
    op.create_index(
        "ix_policy_evaluations_target",
        "policy_evaluations",
        ["organisation_id", "target_scan_id", "evaluated_at"],
    )
    op.create_index(
        "ix_policy_evaluations_recent",
        "policy_evaluations",
        ["organisation_id", "evaluated_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    # Recorded decisions are evidence; refuse to drop them silently.
    if bind.execute(sa.text("SELECT COUNT(*) FROM policy_evaluations")).scalar():
        raise RuntimeError("Refusing to drop recorded policy evaluations")
    op.drop_index("ix_policy_evaluations_recent", table_name="policy_evaluations")
    op.drop_index("ix_policy_evaluations_target", table_name="policy_evaluations")
    op.drop_table("policy_evaluations")
    op.drop_table("policy_activations")
    op.drop_table("policy_versions")
