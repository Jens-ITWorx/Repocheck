"""Immutable estate scheduler jobs and authentic system evaluation lineage."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261108_0037"
down_revision = "20261107_0036"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "estate_schedules",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "collector_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("revision", sa.Integer(), nullable=False, primary_key=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, primary_key=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False, primary_key=False),
        sa.Column(
            "next_due_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "updated_by_user_id",
            sa.String(length=36),
            nullable=False,
            primary_key=False,
        ),
        sa.CheckConstraint(
            "revision >= 0 AND interval_seconds BETWEEN 3600 AND 604800 AND ((enabled AND next_due_at IS NOT NULL) OR (NOT enabled AND next_due_at IS NULL))",
            name="ck_estate_schedules_state",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_estate_schedules_collector",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "collector_id"], name="uq_estate_schedules_collector"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_estate_schedules_org_id"
        ),
    )
    op.create_index(
        "ix_estate_schedules_due", "estate_schedules", ["enabled", "next_due_at", "id"]
    )
    op.create_table(
        "estate_jobs",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "collector_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "schedule_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("schedule_revision", sa.Integer(), nullable=False, primary_key=False),
        sa.Column(
            "scheduled_for",
            sa.DateTime(timezone=True),
            nullable=False,
            primary_key=False,
        ),
        sa.Column(
            "enqueued_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "policy_version_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column(
            "definition_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column(
            "activation_id", sa.String(length=36), nullable=True, primary_key=False
        ),
        sa.Column(
            "activation_sequence", sa.Integer(), nullable=False, primary_key=False
        ),
        sa.Column("request", sa.JSON(), nullable=False, primary_key=False),
        sa.Column(
            "request_digest", sa.String(length=64), nullable=False, primary_key=False
        ),
        sa.Column("status", sa.String(length=16), nullable=False, primary_key=False),
        sa.Column("active_slot", sa.Integer(), nullable=True, primary_key=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, primary_key=False),
        sa.Column(
            "evaluation_id", sa.String(length=36), nullable=True, primary_key=False
        ),
        sa.Column("worker_id", sa.String(length=36), nullable=True, primary_key=False),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.Column(
            "finished_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.Column("error_code", sa.String(length=64), nullable=True, primary_key=False),
        sa.CheckConstraint(
            "length(request_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(request_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_estate_jobs_digest",
        ),
        sa.CheckConstraint(
            "error_code IS NULL OR error_code IN ('ESTATE_JOB_RETRY_EXHAUSTED','ESTATE_JOB_INTEGRITY_ERROR','ESTATE_JOB_INPUT_UNAVAILABLE','ESTATE_JOB_CANCELLED')",
            name="ck_estate_jobs_error",
        ),
        sa.CheckConstraint(
            "attempt_count BETWEEN 0 AND 3 AND schedule_revision >= 1 AND ((status IN ('queued','leased') AND active_slot IS NOT NULL AND active_slot = 1) OR (status IN ('completed','failed','cancelled') AND active_slot IS NULL))",
            name="ck_estate_jobs_slot",
        ),
        sa.CheckConstraint(
            "(status = 'queued' AND worker_id IS NULL AND started_at IS NULL AND finished_at IS NULL AND evaluation_id IS NULL AND error_code IS NULL) OR (status = 'leased' AND worker_id IS NOT NULL AND started_at IS NOT NULL AND finished_at IS NULL AND evaluation_id IS NULL AND error_code IS NULL) OR (status = 'completed' AND worker_id IS NOT NULL AND started_at IS NOT NULL AND finished_at IS NOT NULL AND evaluation_id IS NOT NULL AND error_code IS NULL) OR (status IN ('failed','cancelled') AND finished_at IS NOT NULL AND evaluation_id IS NULL AND error_code IS NOT NULL)",
            name="ck_estate_jobs_status",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "activation_id"],
            ["policy_activations.organisation_id", "policy_activations.id"],
            name="fk_estate_jobs_activation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "collector_id"],
            ["collectors.organisation_id", "collectors.id"],
            name="fk_estate_jobs_collector",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["policy_version_id", "definition_digest"],
            ["policy_versions.id", "policy_versions.definition_digest"],
            name="fk_estate_jobs_policy",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "schedule_id"],
            ["estate_schedules.organisation_id", "estate_schedules.id"],
            name="fk_estate_jobs_schedule",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(*["organisation_id", "id"], name="uq_estate_jobs_org_id"),
        sa.UniqueConstraint(
            *["organisation_id", "schedule_id", "active_slot"],
            name="uq_estate_jobs_pending_slot",
        ),
    )
    op.create_index(
        "ix_estate_jobs_pending", "estate_jobs", ["status", "enqueued_at", "id"]
    )
    op.create_table(
        "estate_job_attempts",
        sa.Column("id", sa.String(length=36), nullable=False, primary_key=True),
        sa.Column(
            "organisation_id", sa.String(length=36), nullable=False, primary_key=False
        ),
        sa.Column("job_id", sa.String(length=36), nullable=False, primary_key=False),
        sa.Column("number", sa.Integer(), nullable=False, primary_key=False),
        sa.Column("worker_id", sa.String(length=36), nullable=False, primary_key=False),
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
        sa.Column("status", sa.String(length=16), nullable=False, primary_key=False),
        sa.Column(
            "closed_at", sa.DateTime(timezone=True), nullable=True, primary_key=False
        ),
        sa.CheckConstraint(
            "length(claim_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(claim_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_estate_attempts_claim_digest",
        ),
        sa.CheckConstraint(
            "length(lease_hash) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(lease_hash, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_estate_attempts_lease_hash",
        ),
        sa.CheckConstraint(
            "number BETWEEN 1 AND 3 AND lease_until > started_at AND (closed_at IS NULL OR closed_at >= started_at) AND ((status = 'leased' AND closed_at IS NULL) OR (status IN ('completed','expired','cancelled','failed') AND closed_at IS NOT NULL))",
            name="ck_estate_attempts_state",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "job_id"],
            ["estate_jobs.organisation_id", "estate_jobs.id"],
            name="fk_estate_attempts_job",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "job_id", "id"], name="uq_estate_attempts_exact_job"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "job_id", "number"], name="uq_estate_attempts_number"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_estate_attempts_org_id"
        ),
    )
    op.create_index(
        "ix_estate_attempts_recovery",
        "estate_job_attempts",
        ["status", "lease_until", "id"],
    )
    with op.batch_alter_table("estate_evaluations") as batch:
        batch.add_column(sa.Column("scheduled_job_id", sa.String(36), nullable=True))
        batch.add_column(
            sa.Column("scheduled_attempt_id", sa.String(36), nullable=True)
        )
        batch.drop_constraint("ck_estate_evaluations_actor", type_="check")
        batch.create_check_constraint(
            "ck_estate_evaluations_actor",
            "(actor_type = 'user' AND scheduled_job_id IS NULL AND scheduled_attempt_id IS NULL) OR (actor_type = 'system' AND scheduled_job_id IS NOT NULL AND scheduled_attempt_id IS NOT NULL AND actor_id = scheduled_job_id)",
        )
        batch.create_unique_constraint(
            "uq_estate_evaluations_job", ["organisation_id", "scheduled_job_id"]
        )
        batch.create_unique_constraint(
            "uq_estate_evaluations_exact_job",
            ["organisation_id", "scheduled_job_id", "id"],
        )
        batch.create_foreign_key(
            "fk_estate_evaluations_job",
            "estate_jobs",
            ["organisation_id", "scheduled_job_id"],
            ["organisation_id", "id"],
            ondelete="RESTRICT",
        )
        batch.create_foreign_key(
            "fk_estate_evaluations_attempt",
            "estate_job_attempts",
            ["organisation_id", "scheduled_job_id", "scheduled_attempt_id"],
            ["organisation_id", "job_id", "id"],
            ondelete="RESTRICT",
        )
    with op.batch_alter_table("estate_jobs") as batch:
        batch.create_foreign_key(
            "fk_estate_jobs_evaluation",
            "estate_evaluations",
            ["organisation_id", "id", "evaluation_id"],
            ["organisation_id", "scheduled_job_id", "id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    bind = op.get_bind()
    for table in ("estate_job_attempts", "estate_jobs", "estate_schedules"):
        if bind.execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first() is not None:  # noqa: S608 - fixed table names
            raise RuntimeError(
                "Estate scheduler history must be retained; downgrade refused"
            )
    if (
        bind.execute(
            sa.text(
                "SELECT 1 FROM estate_evaluations WHERE scheduled_job_id IS NOT NULL OR scheduled_attempt_id IS NOT NULL OR actor_type != 'user' LIMIT 1"
            )
        ).first()
        is not None
    ):
        raise RuntimeError(
            "Estate scheduler history must be retained; downgrade refused"
        )
    with op.batch_alter_table("estate_jobs") as batch:
        batch.drop_constraint("fk_estate_jobs_evaluation", type_="foreignkey")
    with op.batch_alter_table("estate_evaluations") as batch:
        batch.drop_constraint("fk_estate_evaluations_attempt", type_="foreignkey")
        batch.drop_constraint("fk_estate_evaluations_job", type_="foreignkey")
        batch.drop_constraint("uq_estate_evaluations_job", type_="unique")
        batch.drop_constraint("uq_estate_evaluations_exact_job", type_="unique")
        batch.drop_constraint("ck_estate_evaluations_actor", type_="check")
        batch.drop_column("scheduled_attempt_id")
        batch.drop_column("scheduled_job_id")
        batch.create_check_constraint(
            "ck_estate_evaluations_actor", "actor_type = 'user'"
        )
    op.drop_table("estate_job_attempts")
    op.drop_table("estate_jobs")
    op.drop_table("estate_schedules")
