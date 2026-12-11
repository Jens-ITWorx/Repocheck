"""Retain explicit project SLA policy versions and audited selections.

Revision ID: 20261014_0012
Revises: 20261014_0011
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261014_0012"
down_revision = "20261014_0011"
branch_labels = None
depends_on = None


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _project_fk(name: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["organisation_id", "project_id"],
        ["projects.organisation_id", "projects.id"],
        name=name,
        ondelete="RESTRICT",
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("SLA migration requires PostgreSQL or SQLite")
    op.create_index(
        "ix_findings_action_queue",
        "findings",
        ["organisation_id", "operational_state", "first_seen_at", "id"],
    )
    op.create_table(
        "project_sla_policy_versions",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("definition", sa.JSON(), nullable=False),
        sa.Column("created_by_actor_type", sa.String(30), nullable=False),
        sa.Column("created_by_actor_id", sa.String(36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        _project_fk("fk_sla_policy_project"),
        sa.UniqueConstraint(
            "organisation_id", "project_id", "version", name="uq_sla_policy_version"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "project_id",
            "id",
            "content_digest",
            name="uq_sla_policy_binding",
        ),
        sa.CheckConstraint(
            "length(version) BETWEEN 1 AND 64", name="ck_sla_policy_version"
        ),
        sa.CheckConstraint(
            "length(content_digest) = 64 AND " + _hex_check("content_digest"),
            name="ck_sla_policy_digest",
        ),
        sa.CheckConstraint(
            "length(CAST(definition AS TEXT)) BETWEEN 2 AND 2048 AND CAST(definition AS TEXT) <> 'null'",
            name="ck_sla_policy_definition",
        ),
        sa.CheckConstraint(
            "created_by_actor_type = 'user'", name="ck_sla_policy_actor"
        ),
    )
    op.create_index(
        "ix_sla_policy_project",
        "project_sla_policy_versions",
        ["organisation_id", "project_id"],
    )
    op.create_table(
        "project_sla_policy_activations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("policy_version_id", sa.String(36), nullable=True),
        sa.Column("content_digest", sa.String(64), nullable=True),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("actor_type", sa.String(30), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column(
            "activated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        _project_fk("fk_sla_activation_project"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id", "policy_version_id", "content_digest"],
            [
                "project_sla_policy_versions.organisation_id",
                "project_sla_policy_versions.project_id",
                "project_sla_policy_versions.id",
                "project_sla_policy_versions.content_digest",
            ],
            name="fk_sla_activation_policy",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "project_id",
            "sequence",
            name="uq_sla_activation_sequence",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "project_id",
            "id",
            "sequence",
            name="uq_sla_activation_binding",
        ),
        sa.CheckConstraint("sequence > 0", name="ck_sla_activation_sequence"),
        sa.CheckConstraint(
            "(action = 'activate' AND policy_version_id IS NOT NULL AND content_digest IS NOT NULL) OR (action = 'deactivate' AND policy_version_id IS NULL AND content_digest IS NULL)",
            name="ck_sla_activation_action",
        ),
        sa.CheckConstraint(
            "content_digest IS NULL OR (length(content_digest) = 64 AND "
            + _hex_check("content_digest")
            + ")",
            name="ck_sla_activation_digest",
        ),
        sa.CheckConstraint("actor_type = 'user'", name="ck_sla_activation_actor"),
    )
    op.create_table(
        "project_sla_policy_selections",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column("activation_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("organisation_id", "project_id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        _project_fk("fk_sla_selection_project"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id", "activation_id", "sequence"],
            [
                "project_sla_policy_activations.organisation_id",
                "project_sla_policy_activations.project_id",
                "project_sla_policy_activations.id",
                "project_sla_policy_activations.sequence",
            ],
            name="fk_sla_selection_activation",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("sequence > 0", name="ck_sla_selection_sequence"),
    )


def downgrade() -> None:
    connection = op.get_bind()
    tables = (
        "project_sla_policy_selections",
        "project_sla_policy_activations",
        "project_sla_policy_versions",
    )
    for name in tables:
        if connection.execute(
            sa.select(sa.literal(1)).select_from(sa.table(name)).limit(1)
        ).first():
            raise RuntimeError("cannot downgrade while SLA policy history exists")
    for name in tables:
        op.drop_table(name)
    op.drop_index("ix_findings_action_queue", table_name="findings")
