"""Add tenant-bound canonical Findings, assessments, presences and events.

Revision ID: 20261001_0007
Revises: 20261001_0006
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261001_0007"
down_revision = "20261001_0006"
branch_labels = None
depends_on = None

_FINDING_TABLES = (
    "findings",
    "finding_scopes",
    "finding_scan_assessments",
    "finding_scope_type_cursors",
    "finding_presences",
    "finding_observations",
    "finding_events",
)
_ORDER_COUNTER_TABLE = "immutable_target_digest_run_counters"


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _create_finding_tables() -> None:
    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_type", sa.String(length=24), nullable=False),
        sa.Column("fingerprint_version", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("identity_snapshot", sa.JSON(), nullable=False),
        sa.Column("lineage_kind", sa.String(length=16), nullable=False),
        sa.Column("repository_id", sa.String(length=36)),
        sa.Column("subject_type", sa.String(length=40)),
        sa.Column("subject_identity", sa.String(length=256)),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("operational_state", sa.String(length=16), nullable=False),
        sa.Column("metadata_snapshot", sa.JSON(), nullable=False),
        sa.Column("metadata_digest", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column(
            "last_event_sequence",
            sa.BigInteger(),
            server_default="0",
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "finding_type IN ('vulnerability', 'misconfiguration', 'secret', 'license')",
            name="ck_findings_type",
        ),
        sa.CheckConstraint(
            "length(fingerprint_version) BETWEEN 1 AND 64",
            name="ck_findings_fingerprint_version_length",
        ),
        sa.CheckConstraint(
            "length(fingerprint) = 64 AND fingerprint = lower(fingerprint) AND "
            + _sha256_hex_check("fingerprint"),
            name="ck_findings_fingerprint",
        ),
        sa.CheckConstraint(
            "lineage_kind IN ('repository', 'immutable') AND "
            "((lineage_kind = 'repository' AND repository_id IS NOT NULL AND "
            "subject_type IS NULL AND subject_identity IS NULL) OR "
            "(lineage_kind = 'immutable' AND repository_id IS NULL AND "
            "subject_type IS NOT NULL AND subject_identity IS NOT NULL))",
            name="ck_findings_lineage_pair",
        ),
        sa.CheckConstraint(
            "state IN ('active', 'resolved', 'historical') AND "
            "operational_state IN ('active', 'resolved', 'untracked', 'historical')",
            name="ck_findings_state_values",
        ),
        sa.CheckConstraint(
            "(state = 'resolved' AND resolved_at IS NOT NULL) OR "
            "(state != 'resolved' AND resolved_at IS NULL)",
            name="ck_findings_resolution_pair",
        ),
        sa.CheckConstraint(
            "length(metadata_digest) = 64 AND metadata_digest = lower(metadata_digest) AND "
            + _sha256_hex_check("metadata_digest"),
            name="ck_findings_metadata_digest",
        ),
        sa.CheckConstraint(
            "last_event_sequence >= 0", name="ck_findings_event_sequence"
        ),
        sa.CheckConstraint(
            "first_seen_at <= last_seen_at", name="ck_findings_seen_order"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_findings_org_repository",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_findings_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_type",
            "fingerprint_version",
            "fingerprint",
            name="uq_findings_org_identity",
        ),
    )
    op.create_index(
        "ix_findings_org_state_seen",
        "findings",
        ["organisation_id", "state", "last_seen_at"],
    )

    op.create_table(
        "finding_scopes",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("fingerprint_version", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("lineage_kind", sa.String(length=16), nullable=False),
        sa.Column("repository_id", sa.String(length=36)),
        sa.Column("branch_id", sa.String(length=36)),
        sa.Column("subject_type", sa.String(length=40)),
        sa.Column("subject_identity", sa.String(length=256)),
        sa.Column("scan_profile_id", sa.String(length=36)),
        sa.Column("profile_digest", sa.String(length=64)),
        sa.Column("provenance_kind", sa.String(length=8), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "lineage_kind IN ('repository', 'immutable') AND "
            "provenance_kind IN ('v1', 'v2') AND "
            "((lineage_kind = 'repository' AND repository_id IS NOT NULL AND "
            "branch_id IS NOT NULL AND subject_type IS NULL AND "
            "subject_identity IS NULL AND scan_profile_id IS NOT NULL AND "
            "profile_digest IS NOT NULL AND provenance_kind = 'v2') OR "
            "(lineage_kind = 'immutable' AND repository_id IS NULL AND "
            "branch_id IS NULL AND subject_type IS NOT NULL AND "
            "subject_identity IS NOT NULL AND ((provenance_kind = 'v1' AND "
            "scan_profile_id IS NULL AND profile_digest IS NULL) OR "
            "(provenance_kind = 'v2' AND scan_profile_id IS NOT NULL AND "
            "profile_digest IS NOT NULL))))",
            name="ck_finding_scopes_lineage_profile_pair",
        ),
        sa.CheckConstraint(
            "length(fingerprint_version) BETWEEN 1 AND 64",
            name="ck_finding_scopes_fingerprint_version_length",
        ),
        sa.CheckConstraint(
            "length(fingerprint) = 64 AND fingerprint = lower(fingerprint) AND "
            + _sha256_hex_check("fingerprint"),
            name="ck_finding_scopes_fingerprint",
        ),
        sa.CheckConstraint(
            "profile_digest IS NULL OR (length(profile_digest) = 64 AND "
            "profile_digest = lower(profile_digest) AND "
            + _sha256_hex_check("profile_digest")
            + ")",
            name="ck_finding_scopes_profile_digest",
        ),
        sa.CheckConstraint(
            "subject_type IS NULL OR length(subject_type) BETWEEN 1 AND 40",
            name="ck_finding_scopes_subject_type_length",
        ),
        sa.CheckConstraint(
            "subject_identity IS NULL OR length(subject_identity) BETWEEN 1 AND 256",
            name="ck_finding_scopes_subject_identity_length",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id", "branch_id"],
            [
                "repository_branches.organisation_id",
                "repository_branches.repository_id",
                "repository_branches.id",
            ],
            name="fk_finding_scopes_org_repository_branch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id", "profile_digest"],
            [
                "scan_profiles.organisation_id",
                "scan_profiles.id",
                "scan_profiles.profile_digest",
            ],
            name="fk_finding_scopes_org_profile_digest",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_finding_scopes_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "fingerprint_version",
            "fingerprint",
            name="uq_finding_scopes_org_fingerprint",
        ),
    )

    op.create_table(
        "finding_scan_assessments",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("scope_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("issued_run_id", sa.String(length=36)),
        sa.Column("branch_generation", sa.BigInteger()),
        sa.Column("assessment_sequence", sa.BigInteger()),
        sa.Column("provenance_digest", sa.String(length=64)),
        sa.Column("proof_digest", sa.String(length=64)),
        sa.Column("coverage_snapshot", sa.JSON(), nullable=False),
        sa.Column(
            "current_head_matched",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "((issued_run_id IS NULL AND branch_generation IS NULL AND "
            "assessment_sequence IS NULL AND provenance_digest IS NULL AND "
            "proof_digest IS NULL AND current_head_matched = false) OR "
            "(issued_run_id IS NOT NULL AND assessment_sequence IS NOT NULL AND "
            "assessment_sequence > 0 AND "
            "provenance_digest IS NOT NULL AND proof_digest IS NOT NULL))",
            name="ck_finding_scan_assessments_run_proof_pair",
        ),
        sa.CheckConstraint(
            "branch_generation IS NULL OR branch_generation > 0",
            name="ck_finding_scan_assessments_generation_positive",
        ),
        sa.CheckConstraint(
            "assessment_sequence IS NULL OR assessment_sequence > 0",
            name="ck_finding_scan_assessments_sequence_positive",
        ),
        sa.CheckConstraint(
            "provenance_digest IS NULL OR (length(provenance_digest) = 64 AND "
            "provenance_digest = lower(provenance_digest) AND "
            + _sha256_hex_check("provenance_digest")
            + ")",
            name="ck_finding_scan_assessments_provenance_digest",
        ),
        sa.CheckConstraint(
            "proof_digest IS NULL OR (length(proof_digest) = 64 AND "
            "proof_digest = lower(proof_digest) AND "
            + _sha256_hex_check("proof_digest")
            + ")",
            name="ck_finding_scan_assessments_proof_digest",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scope_id"],
            ["finding_scopes.organisation_id", "finding_scopes.id"],
            name="fk_finding_scan_assessments_org_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_finding_scan_assessments_org_scan",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id", "issued_run_id"],
            ["scans.organisation_id", "scans.id", "scans.issued_run_id"],
            name="fk_finding_scan_assessments_exact_scan_run",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "issued_run_id"],
            ["issued_scan_runs.organisation_id", "issued_scan_runs.id"],
            name="fk_finding_scan_assessments_org_run",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_scan_assessments_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "scope_id",
            "id",
            name="uq_finding_scan_assessments_org_scope_id",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "scan_id",
            name="uq_finding_scan_assessments_org_scan",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "scan_id",
            "id",
            name="uq_finding_scan_assessments_org_scan_id",
        ),
    )
    op.create_index(
        "ix_finding_scan_assessments_scope_created",
        "finding_scan_assessments",
        ["organisation_id", "scope_id", "created_at"],
    )

    op.create_table(
        "finding_scope_type_cursors",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("scope_id", sa.String(length=36), nullable=False),
        sa.Column("finding_type", sa.String(length=24), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.CheckConstraint(
            "finding_type IN ('vulnerability', 'misconfiguration', 'secret', 'license')",
            name="ck_finding_scope_type_cursors_type",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scope_id"],
            ["finding_scopes.organisation_id", "finding_scopes.id"],
            name="fk_finding_scope_type_cursors_org_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scope_id", "assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_scope_type_cursors_exact_assessment",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_scope_type_cursors_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "scope_id",
            "finding_type",
            name="uq_finding_scope_type_cursors_scope_type",
        ),
    )

    op.create_table(
        "finding_presences",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("scope_id", sa.String(length=36), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("first_observed_assessment_id", sa.String(length=36), nullable=False),
        sa.Column("last_positive_assessment_id", sa.String(length=36), nullable=False),
        sa.Column("last_applied_assessment_id", sa.String(length=36)),
        sa.Column("metadata_snapshot", sa.JSON(), nullable=False),
        sa.Column("metadata_digest", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "state IN ('active', 'resolved', 'historical')",
            name="ck_finding_presences_state",
        ),
        sa.CheckConstraint(
            "(state = 'resolved' AND resolved_at IS NOT NULL AND "
            "last_applied_assessment_id IS NOT NULL) OR "
            "(state = 'active' AND resolved_at IS NULL AND "
            "last_applied_assessment_id IS NOT NULL) OR "
            "(state = 'historical' AND resolved_at IS NULL)",
            name="ck_finding_presences_resolution_pair",
        ),
        sa.CheckConstraint(
            "length(metadata_digest) = 64 AND metadata_digest = lower(metadata_digest) AND "
            + _sha256_hex_check("metadata_digest"),
            name="ck_finding_presences_metadata_digest",
        ),
        sa.CheckConstraint(
            "first_seen_at <= last_seen_at", name="ck_finding_presences_seen_order"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_presences_org_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scope_id"],
            ["finding_scopes.organisation_id", "finding_scopes.id"],
            name="fk_finding_presences_org_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scope_id", "first_observed_assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_presences_first_assessment",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scope_id", "last_positive_assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_presences_last_positive_assessment",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scope_id", "last_applied_assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scope_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_presences_last_applied_assessment",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_presences_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "scope_id",
            name="uq_finding_presences_org_finding_scope",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "id",
            name="uq_finding_presences_org_finding_id",
        ),
    )
    op.create_index(
        "ix_finding_presences_org_scope_state",
        "finding_presences",
        ["organisation_id", "scope_id", "state"],
    )

    op.create_table(
        "finding_observations",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("observation_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_observations_org_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id", "observation_id"],
            ["observations.organisation_id", "observations.scan_id", "observations.id"],
            name="fk_finding_observations_exact_scan_observation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id", "assessment_id"],
            [
                "finding_scan_assessments.organisation_id",
                "finding_scan_assessments.scan_id",
                "finding_scan_assessments.id",
            ],
            name="fk_finding_observations_exact_scan_assessment",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_finding_observations_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "observation_id",
            name="uq_finding_observations_org_observation",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "observation_id",
            name="uq_finding_observations_org_finding_observation",
        ),
    )

    op.create_table(
        "finding_events",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("presence_id", sa.String(length=36), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("event_kind", sa.String(length=16), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "event_kind IN ('new', 'unchanged', 'changed', 'resolved', 'regressed', 'historical')",
            name="ck_finding_events_kind",
        ),
        sa.CheckConstraint("sequence > 0", name="ck_finding_events_sequence_positive"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id"],
            ["findings.organisation_id", "findings.id"],
            name="fk_finding_events_org_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "finding_id", "presence_id"],
            [
                "finding_presences.organisation_id",
                "finding_presences.finding_id",
                "finding_presences.id",
            ],
            name="fk_finding_events_exact_presence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "assessment_id"],
            ["finding_scan_assessments.organisation_id", "finding_scan_assessments.id"],
            name="fk_finding_events_org_assessment",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_finding_events_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "sequence",
            name="uq_finding_events_org_finding_sequence",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "finding_id",
            "assessment_id",
            name="uq_finding_events_org_finding_assessment",
        ),
    )


def _create_immutable_target_digest_counter() -> None:
    op.create_table(
        _ORDER_COUNTER_TABLE,
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("scan_profile_id", sa.String(length=36), nullable=False),
        sa.Column("profile_digest", sa.String(length=64), nullable=False),
        sa.Column("subject_type", sa.String(length=24), nullable=False),
        sa.Column("subject_identity", sa.String(length=71), nullable=False),
        sa.Column(
            "last_sequence",
            sa.BigInteger(),
            server_default="0",
            nullable=False,
        ),
        sa.CheckConstraint(
            "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) AND "
            + _sha256_hex_check("profile_digest"),
            name="ck_immutable_target_digest_run_counters_profile_digest",
        ),
        sa.CheckConstraint(
            "subject_type IN ('artifact', 'image', 'sbom') AND "
            "length(subject_identity) = 71 AND "
            "substr(subject_identity, 1, 7) = 'sha256:' AND "
            + _sha256_hex_check("substr(subject_identity, 8)"),
            name="ck_immutable_target_digest_run_counters_target",
        ),
        sa.CheckConstraint(
            "last_sequence >= 0",
            name="ck_immutable_target_digest_run_counters_sequence",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id", "profile_digest"],
            [
                "scan_profiles.organisation_id",
                "scan_profiles.id",
                "scan_profiles.profile_digest",
            ],
            name="fk_immutable_target_digest_run_counters_profile",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            name="uq_immutable_target_digest_run_counters_org_id",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "profile_digest",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_digest_run_counters_scope",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "profile_digest",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_digest_run_counters_exact_scope",
        ),
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError(
            "canonical findings migration supports PostgreSQL and SQLite only"
        )
    _create_immutable_target_digest_counter()
    with op.batch_alter_table("issued_scan_runs") as batch_op:
        batch_op.add_column(
            sa.Column("immutable_target_digest_counter_id", sa.String(length=36))
        )
        batch_op.create_unique_constraint(
            "uq_issued_scan_runs_digest_counter_sequence",
            [
                "organisation_id",
                "immutable_target_digest_counter_id",
                "assessment_sequence",
            ],
        )
        batch_op.create_foreign_key(
            "fk_issued_scan_runs_immutable_target_digest_counter",
            _ORDER_COUNTER_TABLE,
            [
                "organisation_id",
                "immutable_target_digest_counter_id",
                "profile_digest",
                "subject_type",
                "subject_identity",
            ],
            [
                "organisation_id",
                "id",
                "profile_digest",
                "subject_type",
                "subject_identity",
            ],
            ondelete="RESTRICT",
        )
        batch_op.create_check_constraint(
            "ck_issued_scan_runs_digest_counter_source_pair",
            "repository_id IS NULL OR immutable_target_digest_counter_id IS NULL",
        )
    op.add_column(
        "repository_branches",
        sa.Column(
            "is_tracked",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
    )
    with op.batch_alter_table("scans") as batch_op:
        batch_op.create_unique_constraint(
            "uq_scans_org_id_issued_run",
            ["organisation_id", "id", "issued_run_id"],
        )
    with op.batch_alter_table("observations") as batch_op:
        batch_op.create_unique_constraint(
            "uq_observations_org_id", ["organisation_id", "id"]
        )
        batch_op.create_unique_constraint(
            "uq_observations_org_scan_id", ["organisation_id", "scan_id", "id"]
        )
    _create_finding_tables()


def _assert_no_slice5b_data(connection: sa.Connection) -> None:
    for table_name in _FINDING_TABLES:
        table = sa.table(table_name)
        if connection.execute(
            sa.select(sa.literal(1)).select_from(table).limit(1)
        ).first():
            raise RuntimeError("cannot downgrade while canonical finding records exist")
    if connection.execute(
        sa.select(sa.literal(1)).select_from(sa.table(_ORDER_COUNTER_TABLE)).limit(1)
    ).first():
        raise RuntimeError(
            "cannot downgrade while immutable digest-order records exist"
        )
    if connection.execute(
        sa.text(
            "SELECT 1 FROM issued_scan_runs "
            "WHERE immutable_target_digest_counter_id IS NOT NULL LIMIT 1"
        )
    ).first():
        raise RuntimeError("cannot downgrade while immutable digest-order runs exist")
    if connection.execute(
        sa.text("SELECT 1 FROM repository_branches WHERE is_tracked = true LIMIT 1")
    ).first():
        raise RuntimeError("cannot downgrade while tracked branches exist")


def downgrade() -> None:
    connection = op.get_bind()
    # Check all new records/configuration before the first schema mutation.
    _assert_no_slice5b_data(connection)
    for table_name in reversed(_FINDING_TABLES):
        if table_name == "finding_events":
            op.drop_table(table_name)
        elif table_name == "finding_observations":
            op.drop_table(table_name)
        elif table_name == "finding_presences":
            op.drop_index("ix_finding_presences_org_scope_state", table_name=table_name)
            op.drop_table(table_name)
        elif table_name == "finding_scope_type_cursors":
            op.drop_table(table_name)
        elif table_name == "finding_scan_assessments":
            op.drop_index(
                "ix_finding_scan_assessments_scope_created", table_name=table_name
            )
            op.drop_table(table_name)
        elif table_name == "finding_scopes":
            op.drop_table(table_name)
        elif table_name == "findings":
            op.drop_index("ix_findings_org_state_seen", table_name=table_name)
            op.drop_table(table_name)

    with op.batch_alter_table("observations") as batch_op:
        batch_op.drop_constraint("uq_observations_org_scan_id", type_="unique")
        batch_op.drop_constraint("uq_observations_org_id", type_="unique")
    with op.batch_alter_table("scans") as batch_op:
        batch_op.drop_constraint("uq_scans_org_id_issued_run", type_="unique")
    with op.batch_alter_table("issued_scan_runs") as batch_op:
        batch_op.drop_constraint(
            "ck_issued_scan_runs_digest_counter_source_pair", type_="check"
        )
        batch_op.drop_constraint(
            "uq_issued_scan_runs_digest_counter_sequence", type_="unique"
        )
        batch_op.drop_constraint(
            "fk_issued_scan_runs_immutable_target_digest_counter",
            type_="foreignkey",
        )
        batch_op.drop_column("immutable_target_digest_counter_id")
    op.drop_table(_ORDER_COUNTER_TABLE)
    with op.batch_alter_table("repository_branches") as batch_op:
        batch_op.drop_column("is_tracked")
