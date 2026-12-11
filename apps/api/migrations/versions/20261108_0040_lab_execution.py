"""Dedicated qualified provided-candidate Lab execution and retained evidence."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261108_0040"
down_revision = "20261108_0039"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "lab_execution_profiles",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("manifest", sa.JSON(), nullable=False, primary_key=False),
        sa.Column(
            "manifest_digest", sa.String(length=64), nullable=False, primary_key=False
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
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_lab_execution_profiles_digest",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "manifest_digest"],
            name="uq_lab_execution_profiles_manifest",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_lab_execution_profiles_org_id"
        ),
    )
    op.create_table(
        "lab_execution_qualifications",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "profile_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("envelope", sa.JSON(), nullable=False, primary_key=False),
        sa.Column(
            "envelope_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "trusted_public_key",
            sa.String(length=43),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "service_identity_id",
            sa.String(length=36),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "credential_hash", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "imported_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "imported_by_user_id",
            sa.String(length=36),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "expires_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "revoked_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.CheckConstraint(
            "length(envelope_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(envelope_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_lab_execution_qualifications_digest",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "service_identity_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_lab_execution_qualifications_producer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["lab_execution_profiles.organisation_id", "lab_execution_profiles.id"],
            name="fk_lab_execution_qualifications_profile",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["credential_hash"], name="uq_lab_execution_qualifications_credential"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_lab_execution_qualifications_org_id"
        ),
    )
    op.create_index(
        "ix_lab_execution_qualifications_profile",
        "lab_execution_qualifications",
        ["organisation_id", "profile_id", "expires_at", "id"],
    )
    op.create_table(
        "lab_execution_qualification_pins",
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=True
        ),
        sa.Column(
            "qualification_id", sa.String(length=36), nullable=False, primary_key=True
        ),
        sa.Column(
            "evidence_id", sa.String(length=36), nullable=False, primary_key=True
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_lab_execution_pins_evidence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "lab_execution_qualifications.organisation_id",
                "lab_execution_qualifications.id",
            ],
            name="fk_lab_execution_pins_qualification",
            ondelete="RESTRICT",
        ),
    )
    op.create_table(
        "lab_execution_runs",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "request_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "request_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "challenge_version_id",
            sa.String(length=36),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "challenge_manifest_digest",
            sa.String(length=64),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "profile_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "manifest_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "candidate_evidence_id",
            sa.String(length=36),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "candidate_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "candidate_sha256", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column("candidate_bytes", sa.Integer(), nullable=False, primary_key=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "created_by_user_id",
            sa.String(length=36),
            nullable=False,
            primary_key=False,
        ),
        sa.Column("status", sa.String(length=16), nullable=False, primary_key=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, primary_key=False),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.Column(
            "finished_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.Column("error_code", sa.String(length=64), nullable=True, primary_key=False),
        sa.CheckConstraint(
            "candidate_bytes BETWEEN 1 AND 262144",
            name="ck_lab_execution_runs_candidate_size",
        ),
        sa.CheckConstraint(
            "length(request_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(request_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(manifest_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(challenge_manifest_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(challenge_manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(candidate_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(candidate_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(candidate_sha256) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(candidate_sha256, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_lab_execution_runs_digests",
        ),
        sa.CheckConstraint(
            "(status IN ('queued','leased') AND finished_at IS NULL) OR (status IN ('completed','failed','cancelled') AND finished_at IS NOT NULL)",
            name="ck_lab_execution_runs_finished",
        ),
        sa.CheckConstraint(
            "status IN ('queued','leased','completed','failed','cancelled') AND attempt_count BETWEEN 0 AND 3",
            name="ck_lab_execution_runs_state",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "candidate_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_lab_execution_runs_candidate",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "challenge_version_id"],
            ["lab_challenge_versions.organisation_id", "lab_challenge_versions.id"],
            name="fk_lab_execution_runs_challenge",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["lab_execution_profiles.organisation_id", "lab_execution_profiles.id"],
            name="fk_lab_execution_runs_profile",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_lab_execution_runs_org_id"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "request_id"], name="uq_lab_execution_runs_request"
        ),
    )
    op.create_index(
        "ix_lab_execution_runs_queue",
        "lab_execution_runs",
        ["organisation_id", "profile_id", "status", "created_at", "id"],
    )
    op.create_table(
        "lab_execution_attempts",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("run_id", sa.String(length=36), nullable=False, primary_key=False),
        sa.Column(
            "qualification_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("number", sa.Integer(), nullable=False, primary_key=False),
        sa.Column("nonce", sa.String(length=36), nullable=False, primary_key=False),
        sa.Column(
            "lease_hash", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "claim_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "lease_until", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "run_expires_at",
            sa.DateTime(timezone=True),
            nullable=False,
            primary_key=False,
        ),
        sa.Column("status", sa.String(length=16), nullable=False, primary_key=False),
        sa.Column(
            "closed_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.CheckConstraint(
            "length(lease_hash) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(lease_hash, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(claim_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(claim_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_lab_execution_attempts_digests",
        ),
        sa.CheckConstraint(
            "number BETWEEN 1 AND 3 AND lease_until > started_at AND run_expires_at > started_at AND ((status = 'leased' AND closed_at IS NULL) OR (status IN ('accepted','expired','failed','cancelled') AND closed_at IS NOT NULL))",
            name="ck_lab_execution_attempts_state",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "lab_execution_qualifications.organisation_id",
                "lab_execution_qualifications.id",
            ],
            name="fk_lab_execution_attempts_qualification",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "run_id"],
            ["lab_execution_runs.organisation_id", "lab_execution_runs.id"],
            name="fk_lab_execution_attempts_run",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "run_id", "id"],
            name="uq_lab_execution_attempts_exact_run",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "run_id", "number"],
            name="uq_lab_execution_attempts_number",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_lab_execution_attempts_org_id"
        ),
    )
    op.create_index(
        "ix_lab_execution_attempts_expiry",
        "lab_execution_attempts",
        ["organisation_id", "qualification_id", "status", "lease_until"],
    )
    op.create_table(
        "lab_execution_results",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("run_id", sa.String(length=36), nullable=False, primary_key=False),
        sa.Column(
            "attempt_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "qualification_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "evidence_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("receipt", sa.JSON(), nullable=False, primary_key=False),
        sa.Column(
            "receipt_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column("scores", sa.JSON(), nullable=False, primary_key=False),
        sa.Column(
            "result_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "accepted_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.CheckConstraint(
            "length(receipt_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(receipt_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') AND length(result_digest) = 64 AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(result_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
            name="ck_lab_execution_results_digests",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "run_id", "attempt_id"],
            [
                "lab_execution_attempts.organisation_id",
                "lab_execution_attempts.run_id",
                "lab_execution_attempts.id",
            ],
            name="fk_lab_execution_results_attempt",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_lab_execution_results_evidence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "qualification_id"],
            [
                "lab_execution_qualifications.organisation_id",
                "lab_execution_qualifications.id",
            ],
            name="fk_lab_execution_results_qualification",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_lab_execution_results_org_id"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "run_id"], name="uq_lab_execution_results_run"
        ),
    )


def downgrade() -> None:
    for table in (
        "lab_execution_profiles",
        "lab_execution_qualifications",
        "lab_execution_qualification_pins",
        "lab_execution_runs",
        "lab_execution_attempts",
        "lab_execution_results",
    ):
        if (
            op.get_bind().execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first()  # noqa: S608 - fixed table names
            is not None
        ):
            raise RuntimeError(
                "Lab execution history must be retained; downgrade refused"
            )
    op.drop_table("lab_execution_results")
    op.drop_table("lab_execution_attempts")
    op.drop_table("lab_execution_runs")
    op.drop_table("lab_execution_qualification_pins")
    op.drop_table("lab_execution_qualifications")
    op.drop_table("lab_execution_profiles")
