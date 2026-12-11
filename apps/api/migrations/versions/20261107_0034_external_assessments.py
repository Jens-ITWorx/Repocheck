"""Qualified external assessment source lineage, profiles and fenced jobs.
Revision ID: 20261107_0034
Revises: 20261107_0033
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0034"
down_revision = "20261107_0033"
branch_labels = None
depends_on = None

_CHECKS = {
    "scan_profile_trust": {
        "ck_scan_profile_trust_revocation_pair": "(revoked_at IS NULL AND revoked_by_actor_type IS NULL AND revoked_by_actor_id IS NULL) OR (revoked_at IS NOT NULL AND revoked_by_actor_type IS NOT NULL AND revoked_by_actor_id IS NOT NULL)",
        "ck_scan_profile_trust_exact_scope": "(repository_id IS NOT NULL AND scope_subject_type IN ('repository', 'filesystem') AND scope_subject_identity IS NULL) OR (repository_id IS NULL AND scope_subject_type IN ('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND length(scope_subject_identity) = 71 AND substr(scope_subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(scope_subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') )",
    },
    "immutable_target_run_counters": {
        "ck_immutable_target_run_counters_sequence": "last_sequence >= 0",
        "ck_immutable_target_run_counters_digest_target": "subject_type IN ('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND length(subject_identity) = 71 AND substr(subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
    },
    "immutable_target_digest_run_counters": {
        "ck_immutable_target_digest_run_counters_sequence": "last_sequence >= 0",
        "ck_immutable_target_digest_run_counters_target": "subject_type IN ('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND length(subject_identity) = 71 AND substr(subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_immutable_target_digest_run_counters_profile_digest": "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(profile_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
    },
    "issued_scan_runs": {
        "ck_issued_scan_runs_profile_digest": "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(profile_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_issued_scan_runs_run_digest": "length(run_digest) = 64 AND run_digest = lower(run_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(run_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_issued_scan_runs_sequence_positive": "assessment_sequence > 0",
        "ck_issued_scan_runs_expiry_order": "expires_at > issued_at",
        "ck_issued_scan_runs_cancellation_pair": "(cancelled_at IS NULL AND cancelled_by_actor_type IS NULL AND cancelled_by_actor_id IS NULL) OR (cancelled_at IS NOT NULL AND cancelled_by_actor_type IS NOT NULL AND cancelled_by_actor_id IS NOT NULL)",
        "ck_issued_scan_runs_target_lineage_pair": "(subject_type IN ('repository', 'filesystem') AND repository_id IS NOT NULL AND repository_revision_id IS NOT NULL AND branch_id IS NOT NULL AND branch_head_event_id IS NOT NULL AND branch_generation IS NOT NULL AND trust_subject_identity IS NULL AND immutable_target_counter_id IS NULL AND immutable_target_digest_counter_id IS NULL) OR (subject_type IN ('artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND repository_id IS NULL AND repository_revision_id IS NULL AND branch_id IS NULL AND branch_head_event_id IS NULL AND branch_generation IS NULL AND trust_subject_identity = subject_identity AND immutable_target_counter_id IS NOT NULL)",
        "ck_issued_scan_runs_subject_shape": "subject_type IN ('repository', 'filesystem', 'artifact', 'image', 'sbom', 'runtime_image', 'assessment_source') AND length(subject_identity) BETWEEN 1 AND 256",
        "ck_issued_scan_runs_digest_counter_source_pair": "repository_id IS NULL OR immutable_target_digest_counter_id IS NULL",
    },
}


def _subjects(upgrade: bool) -> None:
    for table, checks in _CHECKS.items():
        with op.batch_alter_table(table) as batch:
            for name, expression in checks.items():
                batch.drop_constraint(name, type_="check")
                batch.create_check_constraint(
                    name,
                    expression
                    if upgrade
                    else expression.replace(", 'assessment_source'", ""),
                )


def upgrade() -> None:
    _subjects(True)
    op.create_table(
        "assessment_profiles",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("scan_profile_id", sa.String(36), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("manifest_digest", sa.String(64), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint(*["id"]),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_assessment_profiles_hashes",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            name="fk_assessment_profiles_core",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "manifest_digest"],
            name="uq_assessment_profiles_manifest",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_assessment_profiles_org_id"
        ),
    )
    op.create_table(
        "assessment_qualifications",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("profile_id", sa.String(36), nullable=False),
        sa.Column("producer_id", sa.String(36), nullable=False),
        sa.Column("issuer_id", sa.String(36), nullable=False),
        sa.Column("envelope", sa.JSON(), nullable=False),
        sa.Column("envelope_digest", sa.String(64), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint(*["id"]),
        sa.CheckConstraint(
            "length(envelope_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(envelope_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(token_hash) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(token_hash, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_assessment_qualifications_hashes",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "issuer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_assessment_qualifications_issuer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "producer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_assessment_qualifications_producer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["assessment_profiles.organisation_id", "assessment_profiles.id"],
            name="fk_assessment_qualifications_profile",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_assessment_qualifications_org_id"
        ),
        sa.UniqueConstraint(*["token_hash"], name="uq_assessment_qualifications_token"),
    )
    op.create_table(
        "assessment_qualification_evidence_pins",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("qualification_id", sa.String(36), nullable=False),
        sa.Column("evidence_id", sa.String(36), nullable=False),
        sa.PrimaryKeyConstraint(
            *["organisation_id", "qualification_id", "evidence_id"]
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_assessment_qualification_pins_evidence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "assessment_qualifications.organisation_id",
                "assessment_qualifications.id",
            ],
            name="fk_assessment_qualification_pins_qualification",
            ondelete="RESTRICT",
        ),
    )
    op.create_table(
        "external_assessment_jobs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("profile_id", sa.String(36), nullable=False),
        sa.Column("request_key", sa.String(64), nullable=False),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.Column("repository_url", sa.String(512), nullable=False),
        sa.Column("requested_ref", sa.String(256), nullable=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.String(36), nullable=True),
        sa.Column("error_code", sa.String(80), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint(*["id"]),
        sa.CheckConstraint(
            "length(request_key) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(request_key, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(request_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(request_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_external_assessments_hashes",
        ),
        sa.CheckConstraint(
            "status IN ('queued','leased','processing','failed','cancelled','expired') AND attempts BETWEEN 0 AND 3",
            name="ck_external_assessments_state",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["assessment_profiles.organisation_id", "assessment_profiles.id"],
            name="fk_external_assessments_profile",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_external_assessments_scan",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_external_assessments_org_id"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "request_key"],
            name="uq_external_assessments_request_key",
        ),
    )
    op.create_index(
        "ix_external_assessments_claim",
        "external_assessment_jobs",
        ["organisation_id", "profile_id", "status", "created_at"],
    )
    op.create_table(
        "external_assessment_attempts",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("job_id", sa.String(36), nullable=False),
        sa.Column("qualification_id", sa.String(36), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("lease_hash", sa.String(64), nullable=False),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("run_id", sa.String(36), nullable=True),
        sa.Column("receipt_id", sa.String(36), nullable=True),
        sa.Column("fetch_evidence_id", sa.String(36), nullable=True),
        sa.Column("tree_evidence_id", sa.String(36), nullable=True),
        sa.Column("source", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("binding", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("execution", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint(*["id"]),
        sa.CheckConstraint(
            "length(lease_hash) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(lease_hash, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_external_assessment_attempts_hashes",
        ),
        sa.CheckConstraint(
            "number BETWEEN 1 AND 3 AND (accepted_at IS NULL OR (execution IS NOT NULL AND closed_at IS NOT NULL AND run_id IS NOT NULL))",
            name="ck_external_assessment_attempts_state",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "fetch_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_external_assessment_attempts_fetch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "job_id"],
            ["external_assessment_jobs.organisation_id", "external_assessment_jobs.id"],
            name="fk_external_assessment_attempts_job",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "assessment_qualifications.organisation_id",
                "assessment_qualifications.id",
            ],
            name="fk_external_assessment_attempts_qualification",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "run_id"],
            ["issued_scan_runs.organisation_id", "issued_scan_runs.id"],
            name="fk_external_assessment_attempts_run",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "tree_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_external_assessment_attempts_tree",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "job_id", "number"],
            name="uq_external_assessment_attempts_number",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_external_assessment_attempts_org_id"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "run_id"], name="uq_external_assessment_attempts_run"
        ),
    )


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("assessment_profiles"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError(
            "External assessment history must be retained; downgrade refused"
        )
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("assessment_qualifications"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError(
            "External assessment history must be retained; downgrade refused"
        )
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("assessment_qualification_evidence_pins"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError(
            "External assessment history must be retained; downgrade refused"
        )
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("external_assessment_jobs"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError(
            "External assessment history must be retained; downgrade refused"
        )
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("external_assessment_attempts"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError(
            "External assessment history must be retained; downgrade refused"
        )
    rows = (
        op.get_bind()
        .execute(
            sa.select(sa.column("profile_snapshot")).select_from(
                sa.table("scan_profiles")
            )
        )
        .scalars()
    )
    import json

    for value in rows:
        document = json.loads(value) if isinstance(value, str) else value
        if document.get("subjectType") == "assessment_source":
            raise RuntimeError(
                "Assessment source history must be retained; downgrade refused"
            )
    op.drop_table("external_assessment_attempts")
    op.drop_index(
        "ix_external_assessments_claim", table_name="external_assessment_jobs"
    )
    op.drop_table("external_assessment_jobs")
    op.drop_table("assessment_qualification_evidence_pins")
    op.drop_table("assessment_qualifications")
    op.drop_table("assessment_profiles")
    _subjects(False)
