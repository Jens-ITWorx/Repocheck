"""durable scan ingest and processing records

Revision ID: 20261001_0003
Revises: 20260930_0002
"""

import sqlalchemy as sa
from alembic import op

revision = "20261001_0003"
down_revision = "20260930_0002"
branch_labels = None
depends_on = None


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    # SQLite cannot ALTER TABLE to add a constraint, so Alembic's batch mode
    # recreates the table there while using a direct ALTER on PostgreSQL.
    with op.batch_alter_table("evidence_objects") as batch_op:
        batch_op.create_unique_constraint(
            "uq_evidence_objects_org_id",
            ["organisation_id", "id"],
        )

    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(length=36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("source_identity", sa.String(length=256), nullable=False),
        sa.Column("source_kind", sa.String(length=40), nullable=False),
        sa.Column("scanner_version", sa.String(length=128), nullable=False),
        sa.Column("adapter_hint", sa.String(length=80)),
        sa.Column("report_format", sa.String(length=80), nullable=False),
        sa.Column("report_digest", sa.String(length=71), nullable=False),
        sa.Column("target_type", sa.String(length=40), nullable=False),
        sa.Column("target_identity", sa.String(length=256), nullable=False),
        sa.Column("scope_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("scope_fingerprint_version", sa.String(length=40), nullable=False),
        sa.Column("request_digest", sa.String(length=64), nullable=False),
        sa.Column("request_digest_version", sa.String(length=40), nullable=False),
        sa.Column("execution_fingerprint", sa.String(length=64)),
        sa.Column("execution_fingerprint_version", sa.String(length=40)),
        sa.Column("source_started_at", sa.DateTime(timezone=True)),
        sa.Column("source_completed_at", sa.DateTime(timezone=True)),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("error_stage", sa.String(length=40)),
        sa.Column("error_code", sa.String(length=80)),
        sa.Column("safe_error_summary", sa.String(length=240)),
        sa.Column("adapter_version", sa.String(length=80)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_scans_org_evidence",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_scans_organisation_id_id",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "execution_fingerprint",
            name="uq_scans_org_execution_fingerprint",
        ),
        sa.CheckConstraint(
            "status IN ('accepted', 'processing', 'completed', 'failed')",
            name="ck_scans_status",
        ),
        sa.CheckConstraint(
            "length(report_digest) = 71 AND substr(report_digest, 1, 7) = 'sha256:'",
            name="ck_scans_report_digest_format",
        ),
        sa.CheckConstraint(
            _sha256_hex_check("substr(report_digest, 8)"),
            name="ck_scans_report_digest_hex",
        ),
        sa.CheckConstraint(
            "length(scope_fingerprint) = 64",
            name="ck_scans_scope_fingerprint_length",
        ),
        sa.CheckConstraint(
            "scope_fingerprint = lower(scope_fingerprint) AND "
            + _sha256_hex_check("scope_fingerprint"),
            name="ck_scans_scope_fingerprint_hex",
        ),
        sa.CheckConstraint(
            "length(request_digest) = 64",
            name="ck_scans_request_digest_length",
        ),
        sa.CheckConstraint(
            "request_digest = lower(request_digest) AND "
            + _sha256_hex_check("request_digest"),
            name="ck_scans_request_digest_hex",
        ),
        sa.CheckConstraint(
            "(execution_fingerprint IS NULL AND execution_fingerprint_version IS NULL) "
            "OR (execution_fingerprint IS NOT NULL AND "
            "length(execution_fingerprint) = 64 AND "
            "execution_fingerprint = lower(execution_fingerprint) AND "
            + _sha256_hex_check("execution_fingerprint")
            + " AND execution_fingerprint_version IS NOT NULL)",
            name="ck_scans_execution_fingerprint_pair",
        ),
        sa.CheckConstraint(
            "source_completed_at IS NULL OR source_started_at IS NULL "
            "OR source_completed_at >= source_started_at",
            name="ck_scans_source_time_order",
        ),
        sa.CheckConstraint(
            "completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at",
            name="ck_scans_processing_time_order",
        ),
    )
    op.create_index(
        "ix_scans_org_source_target_scope",
        "scans",
        [
            "organisation_id",
            "source_identity",
            "target_type",
            "target_identity",
            "scope_fingerprint",
        ],
    )

    op.create_table(
        "scan_ingest_keys",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(length=36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("actor_type", sa.String(length=30), nullable=False),
        sa.Column("actor_id", sa.String(length=36), nullable=False),
        sa.Column("endpoint", sa.String(length=120), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("request_digest", sa.String(length=64), nullable=False),
        sa.Column("request_digest_version", sa.String(length=40), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_scan_ingest_keys_org_scan",
            ondelete="CASCADE",
            deferrable=True,
            initially="DEFERRED",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "actor_type",
            "actor_id",
            "endpoint",
            "key_hash",
            name="uq_scan_ingest_keys_scope_hash",
        ),
        sa.CheckConstraint(
            "length(key_hash) = 64", name="ck_scan_ingest_keys_hash_length"
        ),
        sa.CheckConstraint(
            "key_hash = lower(key_hash) AND " + _sha256_hex_check("key_hash"),
            name="ck_scan_ingest_keys_hash_hex",
        ),
        sa.CheckConstraint(
            "length(request_digest) = 64",
            name="ck_scan_ingest_keys_request_digest_length",
        ),
        sa.CheckConstraint(
            "request_digest = lower(request_digest) AND "
            + _sha256_hex_check("request_digest"),
            name="ck_scan_ingest_keys_request_digest_hex",
        ),
    )
    op.create_index("ix_scan_ingest_keys_scan_id", "scan_ingest_keys", ["scan_id"])

    op.create_table(
        "scan_processing_jobs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.String(length=36),
            sa.ForeignKey("organisations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("lease_token", sa.String(length=36)),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_published_at", sa.DateTime(timezone=True)),
        sa.Column("error_code", sa.String(length=80)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_scan_jobs_org_scan",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("organisation_id", "scan_id", name="uq_scan_jobs_org_scan"),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'completed', 'failed')",
            name="ck_scan_jobs_status",
        ),
        sa.CheckConstraint("attempts >= 0", name="ck_scan_jobs_attempts_nonnegative"),
        sa.CheckConstraint(
            "(lease_token IS NULL AND lease_expires_at IS NULL) OR "
            "(lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)",
            name="ck_scan_jobs_lease_pair",
        ),
    )
    op.create_index(
        "ix_scan_processing_jobs_claim",
        "scan_processing_jobs",
        ["status", "available_at", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_scan_processing_jobs_claim", table_name="scan_processing_jobs")
    op.drop_table("scan_processing_jobs")
    op.drop_index("ix_scan_ingest_keys_scan_id", table_name="scan_ingest_keys")
    op.drop_table("scan_ingest_keys")
    op.drop_index("ix_scans_org_source_target_scope", table_name="scans")
    op.drop_table("scans")
    with op.batch_alter_table("evidence_objects") as batch_op:
        batch_op.drop_constraint(
            "uq_evidence_objects_org_id",
            type_="unique",
        )
