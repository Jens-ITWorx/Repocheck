"""Add federated identities and browser login persistence.

Revision ID: 20261009_0009
Revises: 20261001_0008
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261009_0009"
down_revision = "20261001_0008"
branch_labels = None
depends_on = None


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError(
            "browser identity migration supports PostgreSQL and SQLite only"
        )

    op.create_table(
        "federated_identities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("issuer", sa.String(length=512), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_federated_identities_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "issuer", "subject", name="uq_federated_identities_issuer_subject"
        ),
        sa.UniqueConstraint("id", "user_id", name="uq_federated_identities_id_user"),
    )
    op.create_index(
        "ix_federated_identities_user_id", "federated_identities", ["user_id"]
    )

    op.create_table(
        "browser_sessions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("secret_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("federated_identity_id", sa.String(length=36), nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("provider_role", sa.String(length=32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "length(secret_hash) = 64 AND secret_hash = lower(secret_hash) AND "
            + _sha256_hex_check("secret_hash"),
            name="ck_browser_sessions_secret_hash",
        ),
        sa.CheckConstraint(
            "provider_role IN ('Administrator', 'SupportAgent', 'ReadOnly')",
            name="ck_browser_sessions_provider_role",
        ),
        sa.CheckConstraint(
            "expires_at > created_at", name="ck_browser_sessions_expiry"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "user_id"],
            [
                "organisation_memberships.organisation_id",
                "organisation_memberships.user_id",
            ],
            name="fk_browser_sessions_org_user_membership",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["federated_identity_id", "user_id"],
            ["federated_identities.id", "federated_identities.user_id"],
            name="fk_browser_sessions_identity_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("secret_hash", name="uq_browser_sessions_secret_hash"),
    )
    op.create_index("ix_browser_sessions_user_id", "browser_sessions", ["user_id"])
    op.create_index(
        "ix_browser_sessions_expires_at", "browser_sessions", ["expires_at"]
    )

    op.create_table(
        "oidc_login_transactions",
        sa.Column("state_hash", sa.String(length=64), nullable=False),
        sa.Column("binding_hash", sa.String(length=64), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("pkce_verifier", sa.String(length=128), nullable=False),
        sa.Column("requested_organisation_id", sa.String(length=36), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "length(state_hash) = 64 AND state_hash = lower(state_hash) AND "
            + _sha256_hex_check("state_hash"),
            name="ck_oidc_login_transactions_state_hash",
        ),
        sa.CheckConstraint(
            "length(binding_hash) = 64 AND binding_hash = lower(binding_hash) AND "
            + _sha256_hex_check("binding_hash"),
            name="ck_oidc_login_transactions_binding_hash",
        ),
        sa.CheckConstraint(
            "expires_at > created_at", name="ck_oidc_login_transactions_expiry"
        ),
        sa.PrimaryKeyConstraint("state_hash"),
    )
    op.create_index(
        "ix_oidc_login_transactions_expires_at",
        "oidc_login_transactions",
        ["expires_at"],
    )


def _assert_safe_downgrade(connection: sa.Connection) -> None:
    for table_name, label in (
        ("federated_identities", "federated identity"),
        ("browser_sessions", "browser session"),
        ("oidc_login_transactions", "OIDC login transaction"),
    ):
        table = sa.table(table_name)
        if connection.execute(
            sa.select(sa.literal(1)).select_from(table).limit(1)
        ).first():
            raise RuntimeError(f"cannot downgrade while {label} records exist")


def downgrade() -> None:
    connection = op.get_bind()
    # Check every table before dropping anything so a failed downgrade is atomic
    # with respect to the schema even on databases with nontransactional DDL.
    _assert_safe_downgrade(connection)
    op.drop_table("oidc_login_transactions")
    op.drop_table("browser_sessions")
    op.drop_table("federated_identities")
