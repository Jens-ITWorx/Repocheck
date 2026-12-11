"""Add tenant-bound scan profiles, inventory lineage, runs, and receipts.

Revision ID: 20261001_0006
Revises: 20261001_0005
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261001_0006"
down_revision = "20261001_0005"
branch_labels = None
depends_on = None
_NEW_TABLES = (
    "projects",
    "repositories",
    "repository_revisions",
    "repository_branches",
    "repository_branch_head_events",
    "repository_branch_run_counters",
    "scan_profiles",
    "repository_inventory_verifiers",
    "scan_profile_trust",
    "immutable_target_run_counters",
    "issued_scan_runs",
    "scan_run_receipts",
)
_NEW_TABLE_PREFLIGHTS = (
    sa.text("SELECT 1 FROM projects LIMIT 1"),
    sa.text("SELECT 1 FROM repositories LIMIT 1"),
    sa.text("SELECT 1 FROM repository_revisions LIMIT 1"),
    sa.text("SELECT 1 FROM repository_branches LIMIT 1"),
    sa.text("SELECT 1 FROM repository_branch_head_events LIMIT 1"),
    sa.text("SELECT 1 FROM repository_branch_run_counters LIMIT 1"),
    sa.text("SELECT 1 FROM scan_profiles LIMIT 1"),
    sa.text("SELECT 1 FROM repository_inventory_verifiers LIMIT 1"),
    sa.text("SELECT 1 FROM scan_profile_trust LIMIT 1"),
    sa.text("SELECT 1 FROM immutable_target_run_counters LIMIT 1"),
    sa.text("SELECT 1 FROM issued_scan_runs LIMIT 1"),
    sa.text("SELECT 1 FROM scan_run_receipts LIMIT 1"),
)


def _sha256_hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _create_provenance_tables() -> None:
    op.create_table(
        "projects",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("created_by_actor_type", sa.String(length=30), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "length(slug) BETWEEN 1 AND 80", name="ck_projects_slug_length"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_projects_org_id"),
        sa.UniqueConstraint("organisation_id", "slug", name="uq_projects_org_slug"),
    )

    op.create_table(
        "repositories",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("canonical_key", sa.String(length=512), nullable=False),
        sa.Column("display_uri", sa.String(length=1024), nullable=True),
        sa.Column("created_by_actor_type", sa.String(length=30), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "display_uri IS NULL OR length(display_uri) <= 1024",
            name="ck_repositories_display_uri_length",
        ),
        sa.CheckConstraint(
            "length(canonical_key) BETWEEN 1 AND 512",
            name="ck_repositories_canonical_key_length",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="fk_repositories_org_project",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_repositories_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "project_id",
            "canonical_key",
            name="uq_repositories_org_project_key",
        ),
    )

    op.create_table(
        "repository_revisions",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=False),
        sa.Column("object_format", sa.String(length=8), nullable=False),
        sa.Column("revision", sa.String(length=64), nullable=False),
        sa.Column(
            "verified_by_service_identity_id", sa.String(length=36), nullable=False
        ),
        sa.Column("verification_source", sa.String(length=120), nullable=False),
        sa.Column("verification_ref", sa.String(length=256), nullable=True),
        sa.Column("verification_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "verified_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "(object_format = 'sha1' AND length(revision) = 40) OR (object_format = 'sha256' AND length(revision) = 64)",
            name="ck_repository_revisions_format_length",
        ),
        sa.CheckConstraint(
            "length(verification_digest) = 64 AND verification_digest = lower(verification_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(verification_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_repository_revisions_proof_digest",
        ),
        sa.CheckConstraint(
            "revision = lower(revision) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(revision, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_repository_revisions_hex",
        ),
        sa.CheckConstraint(
            "length(verification_source) BETWEEN 1 AND 120",
            name="ck_repository_revisions_source_length",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_revisions_org_repository",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "verified_by_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_repository_revisions_org_verifier",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_repository_revisions_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "repository_id",
            "id",
            name="uq_repository_revisions_org_repo_id",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "repository_id",
            "object_format",
            "revision",
            name="uq_repository_revisions_org_repo_hash",
        ),
    )

    op.create_table(
        "repository_branches",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=False),
        sa.Column("canonical_ref", sa.String(length=256), nullable=False),
        sa.Column(
            "head_generation", sa.BigInteger(), nullable=False, server_default="0"
        ),
        sa.Column("head_revision_id", sa.String(length=36), nullable=True),
        sa.Column("created_by_actor_type", sa.String(length=30), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "(head_generation = 0 AND head_revision_id IS NULL) OR (head_generation > 0 AND head_revision_id IS NOT NULL)",
            name="ck_repository_branches_head_pair",
        ),
        sa.CheckConstraint(
            "head_generation >= 0", name="ck_repository_branches_generation"
        ),
        sa.CheckConstraint(
            "length(canonical_ref) BETWEEN 1 AND 256",
            name="ck_repository_branches_ref_length",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id", "head_revision_id"],
            [
                "repository_revisions.organisation_id",
                "repository_revisions.repository_id",
                "repository_revisions.id",
            ],
            name="fk_repository_branches_org_repo_head_revision",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_branches_org_repository",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_repository_branches_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "repository_id",
            "canonical_ref",
            name="uq_repository_branches_org_repo_ref",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "repository_id",
            "id",
            name="uq_repository_branches_org_repo_id",
        ),
    )

    op.create_table(
        "repository_branch_head_events",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=False),
        sa.Column("branch_id", sa.String(length=36), nullable=False),
        sa.Column("revision_id", sa.String(length=36), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("expected_generation", sa.BigInteger(), nullable=False),
        sa.Column("verifier_service_identity_id", sa.String(length=36), nullable=False),
        sa.Column("verification_source", sa.String(length=120), nullable=False),
        sa.Column("source_event_ref", sa.String(length=256), nullable=True),
        sa.Column("proof_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "accepted_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "length(proof_digest) = 64 AND proof_digest = lower(proof_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(proof_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_repository_branch_head_events_proof_digest",
        ),
        sa.CheckConstraint(
            "generation > 0 AND expected_generation >= 0 AND generation = expected_generation + 1",
            name="ck_repository_branch_head_events_generation_cas",
        ),
        sa.CheckConstraint(
            "length(verification_source) BETWEEN 1 AND 120",
            name="ck_repository_branch_head_events_source_length",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id", "branch_id"],
            [
                "repository_branches.organisation_id",
                "repository_branches.repository_id",
                "repository_branches.id",
            ],
            name="fk_repository_branch_head_events_org_branch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id", "revision_id"],
            [
                "repository_revisions.organisation_id",
                "repository_revisions.repository_id",
                "repository_revisions.id",
            ],
            name="fk_repository_branch_head_events_org_revision",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "verifier_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_repository_branch_head_events_org_verifier",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "branch_id",
            "generation",
            name="uq_repository_branch_head_events_org_branch_generation",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_repository_branch_head_events_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "repository_id",
            "branch_id",
            "id",
            "generation",
            "revision_id",
            name="uq_repository_branch_head_events_exact_head",
        ),
    )

    op.create_table(
        "repository_branch_run_counters",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("branch_id", sa.String(length=36), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("last_sequence", sa.BigInteger(), nullable=False, server_default="0"),
        sa.CheckConstraint(
            "last_sequence >= 0", name="ck_repository_branch_run_counters_sequence"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "branch_id", "generation"],
            [
                "repository_branch_head_events.organisation_id",
                "repository_branch_head_events.branch_id",
                "repository_branch_head_events.generation",
            ],
            name="fk_repository_branch_run_counters_org_head",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "branch_id",
            "generation",
            name="uq_repository_branch_run_counters_org_branch_generation",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_repository_branch_run_counters_org_id"
        ),
    )

    op.create_table(
        "scan_profiles",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("profile_key", sa.String(length=120), nullable=False),
        sa.Column("profile_version", sa.Integer(), nullable=False),
        sa.Column("profile_digest", sa.String(length=64), nullable=False),
        sa.Column("profile_snapshot", sa.JSON(), nullable=False),
        sa.Column("created_by_actor_type", sa.String(length=30), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retired_by_actor_type", sa.String(length=30), nullable=True),
        sa.Column("retired_by_actor_id", sa.String(length=36), nullable=True),
        sa.CheckConstraint(
            "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(profile_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_scan_profiles_digest",
        ),
        sa.CheckConstraint(
            "(retired_at IS NULL AND retired_by_actor_type IS NULL AND retired_by_actor_id IS NULL) OR (retired_at IS NOT NULL AND retired_by_actor_type IS NOT NULL AND retired_by_actor_id IS NOT NULL)",
            name="ck_scan_profiles_retirement_pair",
        ),
        sa.CheckConstraint(
            "length(profile_key) BETWEEN 1 AND 120", name="ck_scan_profiles_key_length"
        ),
        sa.CheckConstraint(
            "profile_version > 0", name="ck_scan_profiles_version_positive"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "profile_digest",
            name="uq_scan_profiles_org_id_digest",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_scan_profiles_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "profile_key",
            "profile_version",
            name="uq_scan_profiles_org_key_version",
        ),
    )

    op.create_table(
        "repository_inventory_verifiers",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=False),
        sa.Column("service_identity_id", sa.String(length=36), nullable=False),
        sa.Column("granted_by_actor_type", sa.String(length=30), nullable=False),
        sa.Column("granted_by_actor_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_actor_type", sa.String(length=30), nullable=True),
        sa.Column("revoked_by_actor_id", sa.String(length=36), nullable=True),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoked_by_actor_type IS NULL AND revoked_by_actor_id IS NULL) OR (revoked_at IS NOT NULL AND revoked_by_actor_type IS NOT NULL AND revoked_by_actor_id IS NOT NULL)",
            name="ck_repository_inventory_verifiers_revocation_pair",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_repository_inventory_verifiers_org_repository",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_repository_inventory_verifiers_org_service",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_repository_inventory_verifiers_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "repository_id",
            "service_identity_id",
            name="uq_repository_inventory_verifiers_binding",
        ),
    )

    op.create_table(
        "scan_profile_trust",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=True),
        sa.Column("scan_profile_id", sa.String(length=36), nullable=False),
        sa.Column("scope_subject_type", sa.String(length=24), nullable=False),
        sa.Column("scope_subject_identity", sa.String(length=256), nullable=True),
        sa.Column("issuer_service_identity_id", sa.String(length=36), nullable=False),
        sa.Column(
            "report_uploader_service_identity_id", sa.String(length=36), nullable=False
        ),
        sa.Column(
            "receipt_producer_service_identity_id", sa.String(length=36), nullable=False
        ),
        sa.Column("granted_by_actor_type", sa.String(length=30), nullable=False),
        sa.Column("granted_by_actor_id", sa.String(length=36), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_actor_type", sa.String(length=30), nullable=True),
        sa.Column("revoked_by_actor_id", sa.String(length=36), nullable=True),
        sa.CheckConstraint(
            "(repository_id IS NOT NULL AND scope_subject_type IN ('repository', 'filesystem') AND scope_subject_identity IS NULL) OR (repository_id IS NULL AND scope_subject_type IN ('artifact', 'image', 'sbom') AND length(scope_subject_identity) = 71 AND substr(scope_subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(scope_subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') )",
            name="ck_scan_profile_trust_exact_scope",
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoked_by_actor_type IS NULL AND revoked_by_actor_id IS NULL) OR (revoked_at IS NOT NULL AND revoked_by_actor_type IS NOT NULL AND revoked_by_actor_id IS NOT NULL)",
            name="ck_scan_profile_trust_revocation_pair",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "issuer_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_scan_profile_trust_org_issuer_service_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "receipt_producer_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_scan_profile_trust_org_receipt_producer_service_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "report_uploader_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_scan_profile_trust_org_report_uploader_service_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_id"],
            ["repositories.organisation_id", "repositories.id"],
            name="fk_scan_profile_trust_org_repository",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            name="fk_scan_profile_trust_org_profile",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "repository_id",
            "scan_profile_id",
            "scope_subject_type",
            "scope_subject_identity",
            "issuer_service_identity_id",
            "report_uploader_service_identity_id",
            "receipt_producer_service_identity_id",
            name="uq_scan_profile_trust_exact_binding",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "repository_id",
            "scope_subject_type",
            name="uq_scan_profile_trust_repository_scope",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "scan_profile_id",
            "issuer_service_identity_id",
            "report_uploader_service_identity_id",
            "receipt_producer_service_identity_id",
            name="uq_scan_profile_trust_actor_binding",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "scope_subject_type",
            "scope_subject_identity",
            name="uq_scan_profile_trust_immutable_scope",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_scan_profile_trust_org_id"
        ),
    )

    op.create_table(
        "immutable_target_run_counters",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("scan_profile_id", sa.String(length=36), nullable=False),
        sa.Column("subject_type", sa.String(length=24), nullable=False),
        sa.Column("subject_identity", sa.String(length=71), nullable=False),
        sa.Column("last_sequence", sa.BigInteger(), nullable=False, server_default="0"),
        sa.CheckConstraint(
            "subject_type IN ('artifact', 'image', 'sbom') AND length(subject_identity) = 71 AND substr(subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_immutable_target_run_counters_digest_target",
        ),
        sa.CheckConstraint(
            "last_sequence >= 0", name="ck_immutable_target_run_counters_sequence"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            name="fk_immutable_target_run_counters_org_profile",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "scan_profile_id",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_run_counters_exact_scope",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_immutable_target_run_counters_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "scan_profile_id",
            "subject_type",
            "subject_identity",
            name="uq_immutable_target_run_counters_scope",
        ),
    )

    op.create_table(
        "issued_scan_runs",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("scan_profile_id", sa.String(length=36), nullable=False),
        sa.Column("profile_digest", sa.String(length=64), nullable=False),
        sa.Column("profile_snapshot", sa.JSON(), nullable=False),
        sa.Column("trust_id", sa.String(length=36), nullable=False),
        sa.Column("trust_subject_type", sa.String(length=24), nullable=False),
        sa.Column("trust_subject_identity", sa.String(length=256), nullable=True),
        sa.Column("immutable_target_counter_id", sa.String(length=36), nullable=True),
        sa.Column("issuer_service_identity_id", sa.String(length=36), nullable=False),
        sa.Column(
            "report_uploader_service_identity_id", sa.String(length=36), nullable=False
        ),
        sa.Column(
            "receipt_producer_service_identity_id", sa.String(length=36), nullable=False
        ),
        sa.Column("subject_type", sa.String(length=24), nullable=False),
        sa.Column("subject_identity", sa.String(length=256), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=True),
        sa.Column("repository_revision_id", sa.String(length=36), nullable=True),
        sa.Column("branch_id", sa.String(length=36), nullable=True),
        sa.Column("branch_head_event_id", sa.String(length=36), nullable=True),
        sa.Column("branch_generation", sa.BigInteger(), nullable=True),
        sa.Column("assessment_sequence", sa.BigInteger(), nullable=False),
        sa.Column("run_digest", sa.String(length=64), nullable=False),
        sa.Column("run_snapshot", sa.JSON(), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_by_actor_type", sa.String(length=30), nullable=True),
        sa.Column("cancelled_by_actor_id", sa.String(length=36), nullable=True),
        sa.CheckConstraint(
            "(subject_type IN ('repository', 'filesystem') AND repository_id IS NOT NULL AND repository_revision_id IS NOT NULL AND branch_id IS NOT NULL AND branch_head_event_id IS NOT NULL AND branch_generation IS NOT NULL AND trust_subject_identity IS NULL AND immutable_target_counter_id IS NULL) OR (subject_type IN ('artifact', 'image', 'sbom') AND repository_id IS NULL AND repository_revision_id IS NULL AND branch_id IS NULL AND branch_head_event_id IS NULL AND branch_generation IS NULL AND trust_subject_identity = subject_identity AND immutable_target_counter_id IS NOT NULL)",
            name="ck_issued_scan_runs_target_lineage_pair",
        ),
        sa.CheckConstraint(
            "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(profile_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_issued_scan_runs_profile_digest",
        ),
        sa.CheckConstraint(
            "length(run_digest) = 64 AND run_digest = lower(run_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(run_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_issued_scan_runs_run_digest",
        ),
        sa.CheckConstraint(
            "subject_type IN ('repository', 'filesystem', 'artifact', 'image', 'sbom') AND length(subject_identity) BETWEEN 1 AND 256",
            name="ck_issued_scan_runs_subject_shape",
        ),
        sa.CheckConstraint(
            "(cancelled_at IS NULL AND cancelled_by_actor_type IS NULL AND cancelled_by_actor_id IS NULL) OR (cancelled_at IS NOT NULL AND cancelled_by_actor_type IS NOT NULL AND cancelled_by_actor_id IS NOT NULL)",
            name="ck_issued_scan_runs_cancellation_pair",
        ),
        sa.CheckConstraint(
            "assessment_sequence > 0", name="ck_issued_scan_runs_sequence_positive"
        ),
        sa.CheckConstraint(
            "expires_at > issued_at", name="ck_issued_scan_runs_expiry_order"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "branch_id", "branch_generation"],
            [
                "repository_branch_run_counters.organisation_id",
                "repository_branch_run_counters.branch_id",
                "repository_branch_run_counters.generation",
            ],
            name="fk_issued_scan_runs_branch_counter",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "organisation_id",
                "immutable_target_counter_id",
                "scan_profile_id",
                "subject_type",
                "subject_identity",
            ],
            [
                "immutable_target_run_counters.organisation_id",
                "immutable_target_run_counters.id",
                "immutable_target_run_counters.scan_profile_id",
                "immutable_target_run_counters.subject_type",
                "immutable_target_run_counters.subject_identity",
            ],
            name="fk_issued_scan_runs_immutable_target_counter",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "issuer_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_issued_scan_runs_org_issuer_service_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "receipt_producer_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_issued_scan_runs_org_receipt_producer_service_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "report_uploader_service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_issued_scan_runs_org_report_uploader_service_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "organisation_id",
                "repository_id",
                "branch_id",
                "branch_head_event_id",
                "branch_generation",
                "repository_revision_id",
            ],
            [
                "repository_branch_head_events.organisation_id",
                "repository_branch_head_events.repository_id",
                "repository_branch_head_events.branch_id",
                "repository_branch_head_events.id",
                "repository_branch_head_events.generation",
                "repository_branch_head_events.revision_id",
            ],
            name="fk_issued_scan_runs_exact_branch_head",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id", "profile_digest"],
            [
                "scan_profiles.organisation_id",
                "scan_profiles.id",
                "scan_profiles.profile_digest",
            ],
            name="fk_issued_scan_runs_org_profile_digest",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "trust_id", "repository_id", "trust_subject_type"],
            [
                "scan_profile_trust.organisation_id",
                "scan_profile_trust.id",
                "scan_profile_trust.repository_id",
                "scan_profile_trust.scope_subject_type",
            ],
            name="fk_issued_scan_runs_trust_repository_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "organisation_id",
                "trust_id",
                "scan_profile_id",
                "issuer_service_identity_id",
                "report_uploader_service_identity_id",
                "receipt_producer_service_identity_id",
            ],
            [
                "scan_profile_trust.organisation_id",
                "scan_profile_trust.id",
                "scan_profile_trust.scan_profile_id",
                "scan_profile_trust.issuer_service_identity_id",
                "scan_profile_trust.report_uploader_service_identity_id",
                "scan_profile_trust.receipt_producer_service_identity_id",
            ],
            name="fk_issued_scan_runs_trust_actors",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "organisation_id",
                "trust_id",
                "trust_subject_type",
                "trust_subject_identity",
            ],
            [
                "scan_profile_trust.organisation_id",
                "scan_profile_trust.id",
                "scan_profile_trust.scope_subject_type",
                "scan_profile_trust.scope_subject_identity",
            ],
            name="fk_issued_scan_runs_trust_immutable_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "branch_id",
            "branch_generation",
            "assessment_sequence",
            name="uq_issued_scan_runs_branch_sequence",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "profile_digest",
            "subject_type",
            "subject_identity",
            "receipt_producer_service_identity_id",
            name="uq_issued_scan_runs_receipt_binding",
        ),
        sa.UniqueConstraint("organisation_id", "id", name="uq_issued_scan_runs_org_id"),
    )

    op.create_table(
        "scan_run_receipts",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("organisation_id", sa.String(length=36), nullable=False),
        sa.Column("issued_scan_run_id", sa.String(length=36), nullable=False),
        sa.Column(
            "receipt_producer_service_identity_id", sa.String(length=36), nullable=False
        ),
        sa.Column("profile_digest", sa.String(length=64), nullable=False),
        sa.Column("subject_type", sa.String(length=24), nullable=False),
        sa.Column("subject_identity", sa.String(length=256), nullable=False),
        sa.Column("report_digest", sa.String(length=71), nullable=False),
        sa.Column("report_size_bytes", sa.Integer(), nullable=False),
        sa.Column("source_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("analyzer_outcomes", sa.JSON(), nullable=False),
        sa.Column("receipt_digest", sa.String(length=64), nullable=False),
        sa.Column("receipt_snapshot", sa.JSON(), nullable=False),
        sa.Column(
            "accepted_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "length(receipt_digest) = 64 AND receipt_digest = lower(receipt_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(receipt_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_scan_run_receipts_digest",
        ),
        sa.CheckConstraint(
            "length(report_digest) = 71 AND substr(report_digest, 1, 7) = 'sha256:' AND report_digest = lower(report_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(report_digest, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_scan_run_receipts_report_digest",
        ),
        sa.CheckConstraint(
            "outcome IN ('succeeded', 'partial', 'failed')",
            name="ck_scan_run_receipts_outcome",
        ),
        sa.CheckConstraint(
            "report_size_bytes BETWEEN 1 AND 104857600",
            name="ck_scan_run_receipts_report_size",
        ),
        sa.CheckConstraint(
            "source_completed_at >= source_started_at",
            name="ck_scan_run_receipts_source_time_order",
        ),
        sa.ForeignKeyConstraint(
            [
                "organisation_id",
                "issued_scan_run_id",
                "profile_digest",
                "subject_type",
                "subject_identity",
                "receipt_producer_service_identity_id",
            ],
            [
                "issued_scan_runs.organisation_id",
                "issued_scan_runs.id",
                "issued_scan_runs.profile_digest",
                "issued_scan_runs.subject_type",
                "issued_scan_runs.subject_identity",
                "issued_scan_runs.receipt_producer_service_identity_id",
            ],
            name="fk_scan_run_receipts_exact_run_producer_profile_target",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "id",
            "issued_scan_run_id",
            "report_digest",
            "report_size_bytes",
            name="uq_scan_run_receipts_exact_report_binding",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_scan_run_receipts_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id", "issued_scan_run_id", name="uq_scan_run_receipts_org_run"
        ),
    )
    op.create_index(
        "uq_issued_scan_runs_immutable_target_sequence",
        "issued_scan_runs",
        [
            "organisation_id",
            "scan_profile_id",
            "subject_type",
            "subject_identity",
            "assessment_sequence",
        ],
        unique=True,
        postgresql_where=sa.text("repository_id IS NULL"),
        sqlite_where=sa.text("repository_id IS NULL"),
    )


def _add_scan_bindings() -> None:
    with op.batch_alter_table("scans") as batch_op:
        batch_op.add_column(sa.Column("issued_run_id", sa.String(length=36)))
        batch_op.add_column(sa.Column("receipt_id", sa.String(length=36)))
        batch_op.add_column(sa.Column("provenance_snapshot", sa.JSON()))
        batch_op.add_column(sa.Column("provenance_digest", sa.String(length=64)))
        batch_op.add_column(
            sa.Column("coverage_equivalence_fingerprint", sa.String(length=64))
        )
        batch_op.add_column(
            sa.Column("coverage_equivalence_version", sa.String(length=40))
        )
        batch_op.create_unique_constraint(
            "uq_scans_org_issued_run", ["organisation_id", "issued_run_id"]
        )
        batch_op.create_foreign_key(
            "fk_scans_org_issued_run",
            "issued_scan_runs",
            ["organisation_id", "issued_run_id"],
            ["organisation_id", "id"],
            ondelete="RESTRICT",
        )
        batch_op.create_foreign_key(
            "fk_scans_org_receipt_run_report",
            "scan_run_receipts",
            [
                "organisation_id",
                "receipt_id",
                "issued_run_id",
                "report_digest",
                "report_size_bytes",
            ],
            [
                "organisation_id",
                "id",
                "issued_scan_run_id",
                "report_digest",
                "report_size_bytes",
            ],
            ondelete="RESTRICT",
        )
        batch_op.create_check_constraint(
            "ck_scans_provenance_pair",
            "(issued_run_id IS NULL AND receipt_id IS NULL AND provenance_snapshot IS NULL AND provenance_digest IS NULL) OR (issued_run_id IS NOT NULL AND receipt_id IS NOT NULL AND provenance_snapshot IS NOT NULL AND provenance_digest IS NOT NULL)",
        )
        batch_op.create_check_constraint(
            "ck_scans_provenance_digest",
            "provenance_digest IS NULL OR (length(provenance_digest) = 64 AND provenance_digest = lower(provenance_digest) AND "
            + _sha256_hex_check("provenance_digest")
            + ")",
        )
        batch_op.create_check_constraint(
            "ck_scans_coverage_equivalence_pair",
            "(coverage_equivalence_fingerprint IS NULL AND coverage_equivalence_version IS NULL) OR (coverage_equivalence_fingerprint IS NOT NULL AND length(coverage_equivalence_fingerprint) = 64 AND coverage_equivalence_fingerprint = lower(coverage_equivalence_fingerprint) AND "
            + _sha256_hex_check("coverage_equivalence_fingerprint")
            + " AND coverage_equivalence_version IS NOT NULL)",
        )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError(
            "scan provenance migration supports PostgreSQL and SQLite only"
        )
    with op.batch_alter_table("service_identities") as batch_op:
        batch_op.create_unique_constraint(
            "uq_service_identities_org_id", ["organisation_id", "id"]
        )
    _create_provenance_tables()
    _add_scan_bindings()


def _assert_no_new_provenance_data(connection: sa.Connection) -> None:
    for statement in _NEW_TABLE_PREFLIGHTS:
        if connection.execute(statement).first():
            raise RuntimeError(
                "cannot downgrade scan provenance while provenance records exist"
            )
    if connection.execute(
        sa.text(
            "SELECT 1 FROM scans WHERE issued_run_id IS NOT NULL OR receipt_id IS NOT NULL OR provenance_snapshot IS NOT NULL OR provenance_digest IS NOT NULL OR coverage_equivalence_fingerprint IS NOT NULL OR coverage_equivalence_version IS NOT NULL LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "cannot downgrade scan provenance while scan provenance bindings exist"
        )


def downgrade() -> None:
    connection = op.get_bind()
    # Preflight every new durable record before the first schema mutation.
    _assert_no_new_provenance_data(connection)
    with op.batch_alter_table("scans") as batch_op:
        batch_op.drop_constraint("ck_scans_coverage_equivalence_pair", type_="check")
        batch_op.drop_constraint("ck_scans_provenance_digest", type_="check")
        batch_op.drop_constraint("ck_scans_provenance_pair", type_="check")
        batch_op.drop_constraint("fk_scans_org_receipt_run_report", type_="foreignkey")
        batch_op.drop_constraint("fk_scans_org_issued_run", type_="foreignkey")
        batch_op.drop_constraint("uq_scans_org_issued_run", type_="unique")
        for column in (
            "coverage_equivalence_version",
            "coverage_equivalence_fingerprint",
            "provenance_digest",
            "provenance_snapshot",
            "receipt_id",
            "issued_run_id",
        ):
            batch_op.drop_column(column)
    op.drop_index(
        "uq_issued_scan_runs_immutable_target_sequence", table_name="issued_scan_runs"
    )
    for table_name in reversed(_NEW_TABLES):
        op.drop_table(table_name)
    with op.batch_alter_table("service_identities") as batch_op:
        batch_op.drop_constraint("uq_service_identities_org_id", type_="unique")
