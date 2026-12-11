"""Add the release policy kind, release evaluations and exception expiry notices.

Revision ID: 20261024_0020
Revises: 20261024_0019
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0020"
down_revision = "20261024_0019"
branch_labels = None
depends_on = None

_KINDS_V1 = "kind IN ('pull_request')"
_KINDS_V2 = "kind IN ('pull_request', 'release')"
_DECISIONS = ("pass", "warn", "block")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _kinds(check: str) -> None:
    for table in ("policy_versions", "policy_activations"):
        # SQLite rebuilds the table to change a check; PostgreSQL alters it in
        # place (a rebuild would drop keys that foreign keys depend on).
        recreate = "always" if op.get_bind().dialect.name == "sqlite" else "auto"
        with op.batch_alter_table(table, recreate=recreate) as batch:
            batch.drop_constraint(f"ck_{table}_kind", type_="check")
            batch.create_check_constraint(f"ck_{table}_kind", check)


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Release readiness migration requires PostgreSQL or SQLite")
    _kinds(_KINDS_V2)
    op.create_table(
        "release_evaluations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("policy_version_id", sa.String(36), nullable=False),
        sa.Column("definition_digest", sa.String(64), nullable=False),
        sa.Column("activation_id", sa.String(36)),
        sa.Column("artifact_digest", sa.String(71), nullable=False),
        sa.Column("scan_id", sa.String(36)),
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
            name="fk_release_evaluations_version",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_release_evaluations_activation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_release_evaluations_scan",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_release_evaluations_org_id"
        ),
        sa.CheckConstraint(
            "length(artifact_digest) = 71 AND "
            "substr(artifact_digest, 1, 7) = 'sha256:' AND "
            f"({_hex_check('substr(artifact_digest, 8)')})",
            name="ck_release_evaluations_digest",
        ),
        sa.CheckConstraint(
            _in("decision", _DECISIONS)
            + " AND "
            + _in("pre_exception_decision", _DECISIONS),
            name="ck_release_evaluations_decision",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')", name="ck_release_evaluations_actor"
        ),
        sa.CheckConstraint(
            "length(input_digest) = 64 AND length(evaluation_digest) = 64 AND "
            "length(evidence_digest) = 64 AND "
            f"({_hex_check('input_digest')}) AND "
            f"({_hex_check('evaluation_digest')}) AND "
            f"({_hex_check('evidence_digest')})",
            name="ck_release_evaluations_digests",
        ),
    )
    op.create_index(
        "ix_release_evaluations_artifact",
        "release_evaluations",
        ["organisation_id", "artifact_digest", "evaluated_at"],
    )
    op.create_table(
        "exception_expiry_notices",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("exception_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("audit_event_id", sa.String(36), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"], ["audit_events.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "exception_id"],
            ["finding_exceptions.organisation_id", "finding_exceptions.id"],
            name="fk_exception_expiry_notices_exception",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "exception_id",
            "kind",
            name="uq_exception_expiry_notices_once",
        ),
        sa.CheckConstraint(
            "kind IN ('expiring', 'expired')", name="ck_exception_expiry_notices_kind"
        ),
    )


def downgrade() -> None:
    bind = op.get_bind()
    # Release decisions and release versions are history; refuse to drop them.
    if (
        bind.execute(sa.text("SELECT 1 FROM release_evaluations LIMIT 1")).first()
        or bind.execute(
            sa.text(
                "SELECT 1 FROM policy_activations WHERE kind = 'release' "
                "UNION ALL SELECT 1 FROM policy_versions WHERE kind = 'release' "
                "AND origin = 'registered' LIMIT 1"
            )
        ).first()
    ):
        raise RuntimeError("Downgrade would discard release policy history")
    op.drop_table("exception_expiry_notices")
    op.drop_index("ix_release_evaluations_artifact", table_name="release_evaluations")
    op.drop_table("release_evaluations")
    bind.execute(sa.text("DELETE FROM policy_versions WHERE kind = 'release'"))
    _kinds(_KINDS_V1)
