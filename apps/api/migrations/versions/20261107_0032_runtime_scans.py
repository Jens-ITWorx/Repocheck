"""Typed runtime-image subjects, approved local profiles and fenced scan leases.

Revision ID: 20261107_0032
Revises: 20261107_0031
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0032"
down_revision = "20261107_0031"
branch_labels = None
depends_on = None

_SCOPES = {
    "scan_profile_trust": {
        "ck_scan_profile_trust_revocation_pair": "(revoked_at IS NULL AND revoked_by_actor_type IS NULL AND revoked_by_actor_id IS NULL) OR (revoked_at IS NOT NULL AND revoked_by_actor_type IS NOT NULL AND revoked_by_actor_id IS NOT NULL)",
        "ck_scan_profile_trust_exact_scope": "(repository_id IS NOT NULL AND scope_subject_type IN ('repository', 'filesystem') AND scope_subject_identity IS NULL) OR (repository_id IS NULL AND scope_subject_type IN ('artifact', 'image', 'sbom', 'runtime_image') AND length(scope_subject_identity) = 71 AND substr(scope_subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(scope_subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '') )",
    },
    "immutable_target_run_counters": {
        "ck_immutable_target_run_counters_digest_target": "subject_type IN ('artifact', 'image', 'sbom', 'runtime_image') AND length(subject_identity) = 71 AND substr(subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_immutable_target_run_counters_sequence": "last_sequence >= 0",
    },
    "immutable_target_digest_run_counters": {
        "ck_immutable_target_digest_run_counters_sequence": "last_sequence >= 0",
        "ck_immutable_target_digest_run_counters_target": "subject_type IN ('artifact', 'image', 'sbom', 'runtime_image') AND length(subject_identity) = 71 AND substr(subject_identity, 1, 7) = 'sha256:' AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(subject_identity, 8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_immutable_target_digest_run_counters_profile_digest": "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(profile_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
    },
    "issued_scan_runs": {
        "ck_issued_scan_runs_profile_digest": "length(profile_digest) = 64 AND profile_digest = lower(profile_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(profile_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_issued_scan_runs_run_digest": "length(run_digest) = 64 AND run_digest = lower(run_digest) AND (replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(run_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = '')",
        "ck_issued_scan_runs_sequence_positive": "assessment_sequence > 0",
        "ck_issued_scan_runs_expiry_order": "expires_at > issued_at",
        "ck_issued_scan_runs_cancellation_pair": "(cancelled_at IS NULL AND cancelled_by_actor_type IS NULL AND cancelled_by_actor_id IS NULL) OR (cancelled_at IS NOT NULL AND cancelled_by_actor_type IS NOT NULL AND cancelled_by_actor_id IS NOT NULL)",
        "ck_issued_scan_runs_target_lineage_pair": "(subject_type IN ('repository', 'filesystem') AND repository_id IS NOT NULL AND repository_revision_id IS NOT NULL AND branch_id IS NOT NULL AND branch_head_event_id IS NOT NULL AND branch_generation IS NOT NULL AND trust_subject_identity IS NULL AND immutable_target_counter_id IS NULL AND immutable_target_digest_counter_id IS NULL) OR (subject_type IN ('artifact', 'image', 'sbom', 'runtime_image') AND repository_id IS NULL AND repository_revision_id IS NULL AND branch_id IS NULL AND branch_head_event_id IS NULL AND branch_generation IS NULL AND trust_subject_identity = subject_identity AND immutable_target_counter_id IS NOT NULL)",
        "ck_issued_scan_runs_subject_shape": "subject_type IN ('repository', 'filesystem', 'artifact', 'image', 'sbom', 'runtime_image') AND length(subject_identity) BETWEEN 1 AND 256",
    },
}


def _prior(name: str, expression: str) -> str:
    """Return the constraint text as it stood before this revision.

    Besides adding the runtime_image scope, the upgrade also made the source
    branch of the lineage check require a NULL digest counter. That clause did
    not exist before, and leaving it behind makes the 0007 downgrade fail when
    it drops the column the clause names.
    """
    prior = expression.replace(", 'runtime_image'", "")
    if name == "ck_issued_scan_runs_target_lineage_pair":
        prior = prior.replace(" AND immutable_target_digest_counter_id IS NULL", "")
    return prior


def _scope(upgrade: bool) -> None:
    for table, entries in _SCOPES.items():
        with op.batch_alter_table(table) as batch:
            for name, expression in entries.items():
                batch.drop_constraint(name, type_="check")
                batch.create_check_constraint(
                    name, expression if upgrade else _prior(name, expression)
                )


def upgrade() -> None:
    _scope(True)
    op.create_table(
        "runtime_scan_profiles",
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_runtime_scan_profiles_digest",
        ),
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("scan_profile_id", sa.String(36), nullable=False),
        sa.Column("manifest", sa.JSON(none_as_null=False), nullable=False),
        sa.Column("manifest_digest", sa.String(64), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id"], ["organisations.id"], name=None, ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_profile_id"],
            ["scan_profiles.organisation_id", "scan_profiles.id"],
            name="fk_runtime_scan_profiles_core",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "manifest_digest",
            name="uq_runtime_scan_profiles_manifest",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_runtime_scan_profiles_org_id"
        ),
    )
    op.create_table(
        "runtime_scan_grants",
        sa.CheckConstraint(
            "length(token_hash) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(token_hash, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_runtime_scan_grants_hash",
        ),
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("collector_id", sa.String(36), nullable=False),
        sa.Column("credential_generation", sa.String(36), nullable=False),
        sa.Column("profile_id", sa.String(36), nullable=False),
        sa.Column("producer_id", sa.String(36), nullable=False),
        sa.Column("issuer_id", sa.String(36), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_runtime_scan_grants_collector",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "credential_generation"],
            ["collector_credentials.organisation_id", "collector_credentials.id"],
            name="fk_runtime_scan_grants_generation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "issuer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_runtime_scan_grants_issuer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "producer_id"],
            ["service_identities.organisation_id", "service_identities.id"],
            name="fk_runtime_scan_grants_producer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "profile_id"],
            ["runtime_scan_profiles.organisation_id", "runtime_scan_profiles.id"],
            name="fk_runtime_scan_grants_profile",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_runtime_scan_grants_org_id"
        ),
        sa.UniqueConstraint("token_hash", name="uq_runtime_scan_grants_token"),
    )
    op.create_table(
        "runtime_scan_jobs",
        sa.CheckConstraint(
            "length(config_digest) = 71 AND substr(config_digest,1,7) = 'sha256:' AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(substr(config_digest,8), '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_runtime_scan_jobs_digest",
        ),
        sa.CheckConstraint(
            "status IN ('queued','leased','processing','completed','failed','cancelled','expired') AND attempts BETWEEN 0 AND 3 AND selection IN ('running','selected')",
            name="ck_runtime_scan_jobs_state",
        ),
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("collector_id", sa.String(36), nullable=False),
        sa.Column("host_id", sa.String(36), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.Column("grant_id", sa.String(36), nullable=False),
        sa.Column("config_digest", sa.String(71), nullable=False),
        sa.Column("selection", sa.String(20), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("source_job_id", sa.String(36), nullable=True),
        sa.Column("scan_id", sa.String(36), nullable=True),
        sa.Column("error_code", sa.String(80), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_runtime_scan_jobs_collector",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "grant_id"],
            ["runtime_scan_grants.organisation_id", "runtime_scan_grants.id"],
            name="fk_runtime_scan_jobs_grant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "host_id"],
            ["runtime_hosts.organisation_id", "runtime_hosts.id"],
            name="fk_runtime_scan_jobs_host",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_runtime_scan_jobs_inventory",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_runtime_scan_jobs_scan",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "source_job_id"],
            ["runtime_scan_jobs.organisation_id", "runtime_scan_jobs.id"],
            name="fk_runtime_scan_jobs_source",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_runtime_scan_jobs_org_id"
        ),
    )
    op.create_index(
        "ix_runtime_scan_jobs_claim",
        "runtime_scan_jobs",
        ["organisation_id", "collector_id", "status", "created_at"],
    )
    op.create_table(
        "runtime_scan_attempts",
        sa.CheckConstraint(
            "accepted_at IS NULL OR (execution IS NOT NULL AND closed_at IS NOT NULL)",
            name="ck_runtime_scan_attempts_accepted",
        ),
        sa.CheckConstraint(
            "number BETWEEN 1 AND 3 AND length(lease_hash) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(lease_hash, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_runtime_scan_attempts_lease",
        ),
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("job_id", sa.String(36), nullable=False),
        sa.Column("run_id", sa.String(36), nullable=False),
        sa.Column("receipt_id", sa.String(36), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("lease_hash", sa.String(64), nullable=False),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("binding", sa.JSON(none_as_null=False), nullable=False),
        sa.Column("execution", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "job_id"],
            ["runtime_scan_jobs.organisation_id", "runtime_scan_jobs.id"],
            name="fk_runtime_scan_attempts_job",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "run_id"],
            ["issued_scan_runs.organisation_id", "issued_scan_runs.id"],
            name="fk_runtime_scan_attempts_run",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organisation_id", "run_id", name="uq_runtime_scan_attempts_run"
        ),
    )


def downgrade() -> None:
    profiles = sa.table("scan_profiles", sa.column("profile_snapshot", sa.JSON()))
    if (
        op.get_bind()
        .execute(
            sa.select(profiles.c.profile_snapshot)
            .where(
                profiles.c.profile_snapshot["subjectType"].as_string()
                == "runtime_image"
            )
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError(
            "Runtime profile history must be retained; downgrade refused"
        )
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("runtime_scan_profiles"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime scan history must be retained; downgrade refused")
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("runtime_scan_grants"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime scan history must be retained; downgrade refused")
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1)).select_from(sa.table("runtime_scan_jobs")).limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime scan history must be retained; downgrade refused")
    if (
        op.get_bind()
        .execute(
            sa.select(sa.literal(1))
            .select_from(sa.table("runtime_scan_attempts"))
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime scan history must be retained; downgrade refused")
    subject = sa.table("scan_profile_trust", sa.column("scope_subject_type"))
    if (
        op.get_bind()
        .execute(
            sa.select(subject.c.scope_subject_type)
            .where(subject.c.scope_subject_type == "runtime_image")
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime image history must be retained; downgrade refused")
    subject = sa.table("immutable_target_run_counters", sa.column("subject_type"))
    if (
        op.get_bind()
        .execute(
            sa.select(subject.c.subject_type)
            .where(subject.c.subject_type == "runtime_image")
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime image history must be retained; downgrade refused")
    subject = sa.table(
        "immutable_target_digest_run_counters", sa.column("subject_type")
    )
    if (
        op.get_bind()
        .execute(
            sa.select(subject.c.subject_type)
            .where(subject.c.subject_type == "runtime_image")
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime image history must be retained; downgrade refused")
    subject = sa.table("issued_scan_runs", sa.column("subject_type"))
    if (
        op.get_bind()
        .execute(
            sa.select(subject.c.subject_type)
            .where(subject.c.subject_type == "runtime_image")
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime image history must be retained; downgrade refused")
    subject = sa.table("scans", sa.column("target_type"))
    if (
        op.get_bind()
        .execute(
            sa.select(subject.c.target_type)
            .where(subject.c.target_type == "runtime_image")
            .limit(1)
        )
        .first()
    ):
        raise RuntimeError("Runtime image history must be retained; downgrade refused")
    op.drop_table("runtime_scan_attempts")
    op.drop_index("ix_runtime_scan_jobs_claim", table_name="runtime_scan_jobs")
    op.drop_table("runtime_scan_jobs")
    op.drop_table("runtime_scan_grants")
    op.drop_table("runtime_scan_profiles")
    _scope(False)
