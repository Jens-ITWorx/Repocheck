"""Persist normalized observations against their exact scan evidence.

Revision ID: 20261001_0004
Revises: 20261001_0003
"""

import sqlalchemy as sa
from alembic import op

revision = "20261001_0004"
down_revision = "20261001_0003"
branch_labels = None
depends_on = None


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def upgrade() -> None:
    # Add nullable columns directly so SQLite does not rebuild populated scans
    # tables referenced by scan_ingest_keys and scan_processing_jobs.
    op.add_column("scans", sa.Column("adapter_id", sa.String(length=80)))
    op.add_column("scans", sa.Column("normalization_metadata", sa.JSON()))
    op.create_index(
        "uq_scans_org_id_evidence",
        "scans",
        ["organisation_id", "id", "evidence_id"],
        unique=True,
    )

    op.create_table(
        "observations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("finding_type", sa.String(length=24), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("component_identity", sa.String(length=2048)),
        sa.Column("installed_version", sa.String(length=256)),
        sa.Column("subject_type", sa.String(length=40), nullable=False),
        sa.Column("subject_identity", sa.String(length=256), nullable=False),
        sa.Column("scanner_severity", sa.String(length=16), nullable=False),
        sa.Column("fingerprint_version", sa.String(length=40), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("adapter_id", sa.String(length=80), nullable=False),
        sa.Column("adapter_version", sa.String(length=80), nullable=False),
        sa.Column("evidence_locator", sa.String(length=2048), nullable=False),
        sa.Column("location", sa.JSON(), nullable=False),
        sa.Column("normalized_payload", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id", "evidence_id"],
            ["scans.organisation_id", "scans.id", "scans.evidence_id"],
            name="fk_observations_org_scan_evidence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_observations_org_evidence",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "scan_id",
            "fingerprint_version",
            "fingerprint",
            name="uq_observations_org_scan_fingerprint",
        ),
        sa.CheckConstraint(
            "finding_type IN ('vulnerability', 'secret', "
            "'misconfiguration', 'license')",
            name="ck_observations_finding_type",
        ),
        sa.CheckConstraint(
            "scanner_severity IN ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_observations_scanner_severity",
        ),
        sa.CheckConstraint(
            "length(id) = 36 AND length(organisation_id) = 36 "
            "AND length(scan_id) = 36 AND length(evidence_id) = 36",
            name="ck_observations_uuid_lengths",
        ),
        sa.CheckConstraint(
            "length(rule_id) > 0 AND length(rule_id) <= 128",
            name="ck_observations_rule_id_length",
        ),
        sa.CheckConstraint(
            "component_identity IS NULL OR "
            "(length(component_identity) > 0 AND length(component_identity) <= 2048)",
            name="ck_observations_component_identity_length",
        ),
        sa.CheckConstraint(
            "installed_version IS NULL OR "
            "(length(installed_version) > 0 AND length(installed_version) <= 256)",
            name="ck_observations_installed_version_length",
        ),
        sa.CheckConstraint(
            "length(subject_type) > 0 AND length(subject_type) <= 40",
            name="ck_observations_subject_type_length",
        ),
        sa.CheckConstraint(
            "length(subject_identity) > 0 AND length(subject_identity) <= 256",
            name="ck_observations_subject_identity_length",
        ),
        sa.CheckConstraint(
            "length(fingerprint_version) > 0 AND length(fingerprint_version) <= 40",
            name="ck_observations_fingerprint_version_length",
        ),
        sa.CheckConstraint(
            "length(fingerprint) = 64",
            name="ck_observations_fingerprint_length",
        ),
        sa.CheckConstraint(
            "fingerprint = lower(fingerprint) AND " + _sha256_hex_check("fingerprint"),
            name="ck_observations_fingerprint_hex",
        ),
        sa.CheckConstraint(
            "length(adapter_id) > 0 AND length(adapter_id) <= 80",
            name="ck_observations_adapter_id_length",
        ),
        sa.CheckConstraint(
            "length(adapter_version) > 0 AND length(adapter_version) <= 80",
            name="ck_observations_adapter_version_length",
        ),
        sa.CheckConstraint(
            "length(evidence_locator) > 0 AND length(evidence_locator) <= 2048",
            name="ck_observations_evidence_locator_length",
        ),
    )
    op.create_index(
        "ix_observations_org_scan",
        "observations",
        ["organisation_id", "scan_id"],
    )
    op.create_index(
        "ix_observations_org_fingerprint",
        "observations",
        ["organisation_id", "fingerprint_version", "fingerprint"],
    )


def downgrade() -> None:
    op.drop_table("observations")
    op.drop_index("uq_scans_org_id_evidence", table_name="scans")
    op.drop_column("scans", "normalization_metadata")
    op.drop_column("scans", "adapter_id")
