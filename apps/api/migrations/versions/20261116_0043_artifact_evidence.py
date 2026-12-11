"""Immutable attributable artifact claims and separate Passport supplements."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261116_0043"
down_revision = "20261108_0042"
branch_labels = None
depends_on = None


def _hex(column):
    value = column
    for char in "0123456789abcdef":
        value = f"replace({value}, '{char}', '')"
    return f"{value} = ''"


def upgrade() -> None:
    op.create_table(
        "artifact_evidence_records",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        *(
            sa.Column(name, sa.String(36), nullable=False)
            for name in (
                "request_id",
                "evidence_id",
                "provenance_id",
                "repository_id",
                "repository_revision_id",
                "created_by_actor_id",
            )
        ),
        sa.Column("artifact_digest", sa.String(71), nullable=False),
        sa.Column("statement_json", sa.Text(), nullable=False),
        sa.Column("statement_digest", sa.String(64), nullable=False),
        sa.Column("metadata_digest", sa.String(64), nullable=False),
        sa.Column("created_by_actor_type", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_artifact_evidence_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "request_id", name="uq_artifact_evidence_request"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "metadata_digest",
            name="uq_artifact_evidence_exact",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_artifact_evidence_object",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "provenance_id"],
            ["provenance_statements.organisation_id", "provenance_statements.id"],
            name="fk_artifact_evidence_provenance",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id", "repository_revision_id"],
            [
                "repository_revisions.organisation_id",
                "repository_revisions.repository_id",
                "repository_revisions.id",
            ],
            name="fk_artifact_evidence_revision",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "created_by_actor_type IN ('user', 'service')",
            name="ck_artifact_evidence_actor",
        ),
        sa.CheckConstraint(
            "length(artifact_digest) = 71 AND artifact_digest LIKE 'sha256:%'",
            name="ck_artifact_evidence_artifact",
        ),
        sa.CheckConstraint(
            "length(statement_digest) = 64 AND " + _hex("statement_digest"),
            name="ck_artifact_evidence_statement",
        ),
        sa.CheckConstraint(
            "length(metadata_digest) = 64 AND " + _hex("metadata_digest"),
            name="ck_artifact_evidence_metadata",
        ),
    )
    op.create_index(
        "ix_artifact_evidence_artifact",
        "artifact_evidence_records",
        ["organisation_id", "artifact_digest", "created_at", "id"],
    )
    op.create_table(
        "security_passport_supplements",
        sa.Column("id", sa.String(36), primary_key=True),
        *(
            sa.Column(name, sa.String(36), nullable=False)
            for name in (
                "organisation_id",
                "request_id",
                "passport_id",
                "artifact_evidence_id",
                "created_by_user_id",
            )
        ),
        *(
            sa.Column(name, sa.String(64), nullable=False)
            for name in (
                "passport_manifest_digest",
                "artifact_evidence_metadata_digest",
                "manifest_digest",
            )
        ),
        sa.Column("artifact_digest", sa.String(71), nullable=False),
        sa.Column("manifest_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_passport_supplements_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "request_id", name="uq_passport_supplements_request"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "passport_id", "passport_manifest_digest"],
            [
                "security_passports.organisation_id",
                "security_passports.id",
                "security_passports.manifest_digest",
            ],
            name="fk_passport_supplements_parent",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "organisation_id",
                "artifact_evidence_id",
                "artifact_evidence_metadata_digest",
            ],
            [
                "artifact_evidence_records.organisation_id",
                "artifact_evidence_records.id",
                "artifact_evidence_records.metadata_digest",
            ],
            name="fk_passport_supplements_record",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND " + _hex("manifest_digest"),
            name="ck_passport_supplements_manifest",
        ),
    )
    op.create_index(
        "ix_passport_supplements_history",
        "security_passport_supplements",
        ["organisation_id", "passport_id", "created_at", "id"],
    )
    op.create_index(
        "ix_passport_supplements_daily",
        "security_passport_supplements",
        ["organisation_id", "created_at"],
    )
    op.create_table(
        "security_passport_supplement_evidence_pins",
        *(
            sa.Column(name, sa.String(36), primary_key=True)
            for name in ("organisation_id", "supplement_id", "evidence_id")
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "supplement_id"],
            [
                "security_passport_supplements.organisation_id",
                "security_passport_supplements.id",
            ],
            name="fk_passport_supplement_pin_parent",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_passport_supplement_pin_object",
            ondelete="RESTRICT",
        ),
    )


def downgrade() -> None:
    for query in (
        "SELECT 1 FROM security_passport_supplements LIMIT 1",
        "SELECT 1 FROM artifact_evidence_records LIMIT 1",
    ):
        if op.get_bind().execute(sa.text(query)).first() is not None:
            raise RuntimeError(
                "Artifact evidence history must be retained; downgrade refused"
            )
    op.drop_table("security_passport_supplement_evidence_pins")
    op.drop_table("security_passport_supplements")
    op.drop_table("artifact_evidence_records")
