"""Retained host estate policy evaluations and the estate policy kind.
Revision ID: 20261107_0033
Revises: 20261107_0032
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0033"
down_revision = "20261107_0032"
branch_labels = None
depends_on = None

_CHECKS = {
    "policy_versions": {
        "ck_policy_versions_kind": "kind IN ('pull_request', 'release', 'estate')",
        "ck_policy_versions_digest": "length(definition_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(definition_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_policy_versions_origin": "(origin = 'builtin' AND organisation_id IS NULL AND created_by_user_id IS NULL) OR (origin = 'registered' AND organisation_id IS NOT NULL AND created_by_user_id IS NOT NULL)",
        "ck_policy_versions_text": "length(version) BETWEEN 1 AND 64 AND length(title) BETWEEN 1 AND 120",
    },
    "policy_activations": {
        "ck_policy_activations_kind": "kind IN ('pull_request', 'release', 'estate')",
        "ck_policy_activations_sequence": "sequence > 0",
    },
}


def _kinds(upgrade: bool) -> None:
    for table, checks in _CHECKS.items():
        with op.batch_alter_table(table) as batch:
            for name, expression in checks.items():
                batch.drop_constraint(name, type_="check")
                batch.create_check_constraint(
                    name,
                    expression if upgrade else expression.replace(", 'estate'", ""),
                )


def upgrade() -> None:
    _kinds(True)
    op.create_table(
        "estate_evaluations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("collector_id", sa.String(36), nullable=False),
        sa.Column("host_id", sa.String(36), nullable=True),
        sa.Column("snapshot_id", sa.String(36), nullable=True),
        sa.Column("policy_version_id", sa.String(36), nullable=False),
        sa.Column("definition_digest", sa.String(64), nullable=False),
        sa.Column("activation_id", sa.String(36), nullable=True),
        sa.Column("input", sa.JSON(), nullable=False),
        sa.Column("input_digest", sa.String(64), nullable=False),
        sa.Column("evidence_digest", sa.String(64), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("evaluation_digest", sa.String(64), nullable=False),
        sa.Column("pre_exception_decision", sa.String(8), nullable=False),
        sa.Column("decision", sa.String(8), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], name=None, ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint(*["id"]),
        sa.CheckConstraint("actor_type = 'user'", name="ck_estate_evaluations_actor"),
        sa.CheckConstraint(
            "decision IN ('pass','warn','block') AND pre_exception_decision IN ('pass','warn','block')",
            name="ck_estate_evaluations_decision",
        ),
        sa.CheckConstraint(
            "length(definition_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(definition_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(input_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(input_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(evidence_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(evidence_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(evaluation_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(evaluation_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_estate_evaluations_digests",
        ),
        sa.CheckConstraint(
            "snapshot_id IS NULL OR host_id IS NOT NULL",
            name="ck_estate_evaluations_snapshot_host",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_estate_evaluations_activation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_estate_evaluations_collector",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_estate_evaluations_host",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_estate_evaluations_policy",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_estate_evaluations_snapshot",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_estate_evaluations_org_id"
        ),
    )
    op.create_index(
        "ix_estate_evaluations_host_history",
        "estate_evaluations",
        ["organisation_id", "collector_id", "evaluated_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    for name in ("estate_evaluations", "policy_versions", "policy_activations"):
        table = (
            sa.table(name, sa.column("kind"))
            if name != "estate_evaluations"
            else sa.table(name)
        )
        query = sa.select(sa.literal(1)).select_from(table).limit(1)
        if name != "estate_evaluations":
            query = query.where(table.c.kind == "estate")
        if bind.execute(query).first():
            raise RuntimeError(
                "Estate policy history must be retained; downgrade refused"
            )
    op.drop_index("ix_estate_evaluations_host_history", table_name="estate_evaluations")
    op.drop_table("estate_evaluations")
    _kinds(False)
