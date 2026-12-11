"""Additive issuance-time Passport evidence verification snapshots."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261108_0041"
down_revision = "20261108_0040"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        # A unique index is a valid composite FK target without rebuilding the
        # already pinned parent table under SQLite foreign_keys=ON.
        op.create_index(
            "uq_security_passports_exact_manifest",
            "security_passports",
            ["organisation_id", "id", "manifest_digest"],
            unique=True,
        )
    else:
        with op.batch_alter_table("security_passports") as batch:
            batch.create_unique_constraint(
                "uq_security_passports_exact_manifest",
                ["organisation_id", "id", "manifest_digest"],
            )
    op.create_table(
        "security_passport_evidence_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "passport_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "passport_manifest_digest",
            sa.String(length=64),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "request_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "artifact_digest", sa.String(length=71), nullable=False, primary_key=False
        ),
        sa.Column("manifest_json", sa.Text(), nullable=False, primary_key=False),
        sa.Column(
            "manifest_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "provenance_id", sa.String(length=36), nullable=True, primary_key=False
        ),
        sa.Column(
            "provenance_metadata_digest",
            sa.String(length=64),
            nullable=True,
            primary_key=False,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "created_by_user_id",
            sa.String(length=36),
            nullable=False,
            primary_key=False,
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(passport_manifest_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(passport_manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_passport_snapshots_digests",
        ),
        sa.CheckConstraint(
            "(provenance_id IS NULL AND provenance_metadata_digest IS NULL) OR (provenance_id IS NOT NULL AND provenance_metadata_digest IS NOT NULL AND length(provenance_metadata_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(provenance_metadata_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''))",
            name="ck_passport_snapshots_provenance",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "passport_id", "passport_manifest_digest"],
            [
                "security_passports.organisation_id",
                "security_passports.id",
                "security_passports.manifest_digest",
            ],
            name="fk_passport_snapshots_exact_passport",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "provenance_id"],
            ["provenance_statements.organisation_id", "provenance_statements.id"],
            name="fk_passport_snapshots_provenance",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_passport_snapshots_org_id"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "request_id"], name="uq_passport_snapshots_request"
        ),
    )
    op.create_index(
        "ix_passport_snapshots_daily",
        "security_passport_evidence_snapshots",
        ["organisation_id", "created_at"],
    )
    op.create_index(
        "ix_passport_snapshots_history",
        "security_passport_evidence_snapshots",
        ["organisation_id", "passport_id", "created_at", "id"],
    )
    op.create_table(
        "security_passport_snapshot_evidence_pins",
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=True
        ),
        sa.Column(
            "snapshot_id", sa.String(length=36), nullable=False, primary_key=True
        ),
        sa.Column(
            "evidence_id", sa.String(length=36), nullable=False, primary_key=True
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_passport_snapshot_pins_evidence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "security_passport_evidence_snapshots.organisation_id",
                "security_passport_evidence_snapshots.id",
            ],
            name="fk_passport_snapshot_pins_snapshot",
            ondelete="RESTRICT",
        ),
    )


def downgrade() -> None:
    for table in (
        "security_passport_evidence_snapshots",
        "security_passport_snapshot_evidence_pins",
    ):
        if (
            op.get_bind().execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first()  # noqa: S608 - fixed table names
            is not None
        ):
            raise RuntimeError(
                "Passport evidence snapshot history must be retained; downgrade refused"
            )
    op.drop_table("security_passport_snapshot_evidence_pins")
    op.drop_table("security_passport_evidence_snapshots")
    if op.get_bind().dialect.name == "sqlite":
        op.drop_index(
            "uq_security_passports_exact_manifest", table_name="security_passports"
        )
    else:
        with op.batch_alter_table("security_passports") as batch:
            batch.drop_constraint(
                "uq_security_passports_exact_manifest", type_="unique"
            )
