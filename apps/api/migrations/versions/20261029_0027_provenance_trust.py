"""Add provenance trust roots and append-only verification decisions (E02).

Revision ID: 20261029_0027
Revises: 20261024_0026
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261029_0027"
down_revision = "20261024_0026"
branch_labels = None
depends_on = None

_ALGORITHMS = ("ecdsa-p256-sha256", "ed25519")
_RESULTS = ("trusted", "untrusted", "unverified")
_REASONS = (
    "trusted_key",
    "not_signed",
    "no_signatures",
    "no_trusted_key",
    "key_revoked",
    "key_expired",
    "key_not_yet_valid",
    "builder_not_allowed",
    "statement_changed",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _hex(column: str) -> str:
    # Same nested replace as the model: works on PostgreSQL and SQLite alike.
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("Provenance trust migration requires PostgreSQL or SQLite")
    op.create_table(
        "provenance_trust_roots",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("algorithm", sa.String(24), nullable=False),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("public_key_pem", sa.String(4096), nullable=False),
        sa.Column("builder_ids", sa.JSON(), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True)),
        sa.Column("created_by_user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_by_user_id", sa.String(36)),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_provenance_trust_roots_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "key_id", name="uq_provenance_trust_roots_key"
        ),
        sa.UniqueConstraint(
            "organisation_id", "name", name="uq_provenance_trust_roots_name"
        ),
        sa.CheckConstraint(
            _in("algorithm", _ALGORITHMS), name="ck_provenance_trust_roots_algorithm"
        ),
        sa.CheckConstraint(
            f"length(key_id) = 64 AND ({_hex('key_id')})",
            name="ck_provenance_trust_roots_key_id",
        ),
        sa.CheckConstraint(
            "valid_until IS NULL OR valid_until > valid_from",
            name="ck_provenance_trust_roots_validity",
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoked_by_user_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by_user_id IS NOT NULL)",
            name="ck_provenance_trust_roots_revocation",
        ),
    )
    op.create_table(
        "provenance_verifications",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("statement_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("verifier_version", sa.String(32), nullable=False),
        sa.Column("result", sa.String(12), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("signature_count", sa.Integer(), nullable=False),
        sa.Column("signature_valid", sa.Boolean(), nullable=False),
        sa.Column("trust_root_id", sa.String(36)),
        sa.Column("key_id", sa.String(64)),
        sa.Column("builder_id", sa.String(512)),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "statement_id"],
            ["provenance_statements.organisation_id", "provenance_statements.id"],
            name="fk_provenance_verifications_statement",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "trust_root_id"],
            ["provenance_trust_roots.organisation_id", "provenance_trust_roots.id"],
            name="fk_provenance_verifications_root",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "statement_id",
            "sequence",
            name="uq_provenance_verifications_seq",
        ),
        sa.CheckConstraint(
            _in("result", _RESULTS), name="ck_provenance_verifications_result"
        ),
        sa.CheckConstraint(
            _in("reason", _REASONS), name="ck_provenance_verifications_reason"
        ),
        sa.CheckConstraint(
            "(result = 'trusted' AND reason = 'trusted_key' AND trust_root_id IS NOT NULL "
            "AND signature_valid) OR (result != 'trusted' AND reason != 'trusted_key')",
            name="ck_provenance_verifications_trusted",
        ),
        sa.CheckConstraint(
            "sequence > 0 AND signature_count >= 0",
            name="ck_provenance_verifications_values",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'service')",
            name="ck_provenance_verifications_actor",
        ),
    )


def downgrade() -> None:
    bind = op.get_bind()
    # Trust decisions are audit evidence; refuse to drop them silently.
    if bind.execute(
        sa.text(
            "SELECT 1 FROM provenance_verifications UNION ALL "
            "SELECT 1 FROM provenance_trust_roots LIMIT 1"
        )
    ).first():
        raise RuntimeError("Refusing to drop provenance trust roots or verifications")
    op.drop_table("provenance_verifications")
    op.drop_table("provenance_trust_roots")
