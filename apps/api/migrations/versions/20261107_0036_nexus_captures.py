"""Server-owned immutable Nexus capture history and bounded retention pins.
Revision ID: 20261107_0036
Revises: 20261107_0035
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261107_0036"
down_revision = "20261107_0035"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("finding_remediation_verifications") as batch:
        batch.create_unique_constraint(
            "uq_finding_remediation_verifications_org_id", ["organisation_id", "id"]
        )
    op.create_table(
        "nexus_captures",
        sa.Column("id", sa.String(36), nullable=False, primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False, primary_key=False),
        sa.Column("request_id", sa.String(36), nullable=False, primary_key=False),
        sa.Column("request_digest", sa.String(64), nullable=False, primary_key=False),
        sa.Column("scene_type", sa.String(32), nullable=False, primary_key=False),
        sa.Column("selector", sa.JSON(), nullable=False, primary_key=False),
        sa.Column("scope_digest", sa.String(64), nullable=False, primary_key=False),
        sa.Column("manifest", sa.JSON(), nullable=False, primary_key=False),
        sa.Column("manifest_digest", sa.String(64), nullable=False, primary_key=False),
        sa.Column(
            "payload_evidence_id", sa.String(36), nullable=False, primary_key=False
        ),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "captured_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "expires_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "captured_by_user_id", sa.String(36), nullable=False, primary_key=False
        ),
        sa.CheckConstraint(
            "length(manifest_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(manifest_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_nexus_captures_manifest",
        ),
        sa.CheckConstraint(
            "length(request_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(request_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_nexus_captures_request",
        ),
        sa.CheckConstraint(
            "scene_type IN ('security_universe','runtime_constellation','blast_radius','remediation_flow','learning_convergence')",
            name="ck_nexus_captures_scene",
        ),
        sa.CheckConstraint(
            "length(scope_digest) = 64 AND replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(scope_digest, '0', ''), '1', ''), '2', ''), '3', ''), '4', ''), '5', ''), '6', ''), '7', ''), '8', ''), '9', ''), 'a', ''), 'b', ''), 'c', ''), 'd', ''), 'e', ''), 'f', '') = ''",
            name="ck_nexus_captures_scope",
        ),
        sa.CheckConstraint(
            "captured_at >= started_at AND expires_at > captured_at",
            name="ck_nexus_captures_times",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name="fk_nexus_captures_org",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "payload_evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_nexus_captures_payload",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "id"], name="uq_nexus_captures_org_id"
        ),
        sa.UniqueConstraint(
            *["organisation_id", "request_id"], name="uq_nexus_captures_request"
        ),
    )
    op.create_index(
        "ix_nexus_captures_scope_time",
        "nexus_captures",
        ["organisation_id", "scene_type", "scope_digest", "captured_at", "id"],
    )
    op.create_table(
        "nexus_capture_source_pins",
        sa.Column("id", sa.String(36), nullable=False, primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False, primary_key=False),
        sa.Column("capture_id", sa.String(36), nullable=False, primary_key=False),
        sa.Column("source_kind", sa.String(32), nullable=False, primary_key=False),
        sa.Column("source_id", sa.String(36), nullable=False, primary_key=False),
        sa.Column("source_digest", sa.String(71), nullable=True, primary_key=False),
        sa.Column(
            "pin_until", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column(
            "inventory_snapshot_id", sa.String(36), nullable=True, primary_key=False
        ),
        sa.Column("scan_id", sa.String(36), nullable=True, primary_key=False),
        sa.Column(
            "risk_evaluation_id", sa.String(36), nullable=True, primary_key=False
        ),
        sa.Column("lesson_version_id", sa.String(36), nullable=True, primary_key=False),
        sa.Column(
            "remediation_verification_id",
            sa.String(36),
            nullable=True,
            primary_key=False,
        ),
        sa.Column("sbom_id", sa.String(36), nullable=True, primary_key=False),
        sa.Column("evidence_id", sa.String(36), nullable=True, primary_key=False),
        sa.Column("agent_outcome_id", sa.String(36), nullable=True, primary_key=False),
        sa.CheckConstraint(
            "(source_kind = 'inventory_snapshot' AND source_id = inventory_snapshot_id AND inventory_snapshot_id IS NOT NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'scan' AND source_id = scan_id AND scan_id IS NOT NULL AND inventory_snapshot_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'risk_evaluation' AND source_id = risk_evaluation_id AND risk_evaluation_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'lesson_version' AND source_id = lesson_version_id AND lesson_version_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'remediation_verification' AND source_id = remediation_verification_id AND remediation_verification_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'sbom' AND source_id = sbom_id AND sbom_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND evidence_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'evidence' AND source_id = evidence_id AND evidence_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND agent_outcome_id IS NULL) OR (source_kind = 'agent_outcome' AND source_id = agent_outcome_id AND agent_outcome_id IS NOT NULL AND inventory_snapshot_id IS NULL AND scan_id IS NULL AND risk_evaluation_id IS NULL AND lesson_version_id IS NULL AND remediation_verification_id IS NULL AND sbom_id IS NULL AND evidence_id IS NULL)",
            name="ck_nexus_capture_pins_exact_source",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "agent_outcome_id"],
            ["agent_task_outcomes.organisation_id", "agent_task_outcomes.id"],
            name="fk_nexus_capture_pins_agent_outcome",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "capture_id"],
            ["nexus_captures.organisation_id", "nexus_captures.id"],
            name="fk_nexus_capture_pins_capture",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_nexus_capture_pins_evidence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "inventory_snapshot_id"],
            [
                "runtime_inventory_snapshots.organisation_id",
                "runtime_inventory_snapshots.id",
            ],
            name="fk_nexus_capture_pins_inventory_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "lesson_version_id"],
            ["lesson_versions.organisation_id", "lesson_versions.id"],
            name="fk_nexus_capture_pins_lesson_version",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "remediation_verification_id"],
            [
                "finding_remediation_verifications.organisation_id",
                "finding_remediation_verifications.id",
            ],
            name="fk_nexus_capture_pins_remediation_verification",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "risk_evaluation_id"],
            ["risk_evaluations.organisation_id", "risk_evaluations.id"],
            name="fk_nexus_capture_pins_risk_evaluation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "sbom_id"],
            ["sboms.organisation_id", "sboms.id"],
            name="fk_nexus_capture_pins_sbom",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "scan_id"],
            ["scans.organisation_id", "scans.id"],
            name="fk_nexus_capture_pins_scan",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            *["organisation_id", "capture_id", "source_kind", "source_id"],
            name="uq_nexus_capture_pins_source",
        ),
    )
    op.create_index(
        "ix_nexus_capture_pins_expiry",
        "nexus_capture_source_pins",
        ["organisation_id", "pin_until", "id"],
    )
    op.create_table(
        "nexus_capture_prune_events",
        sa.Column("id", sa.String(36), nullable=False, primary_key=True),
        sa.Column("organisation_id", sa.String(36), nullable=False, primary_key=False),
        sa.Column("capture_id", sa.String(36), nullable=False, primary_key=False),
        sa.Column("kind", sa.String(24), nullable=False, primary_key=False),
        sa.Column(
            "occurred_at", sa.DateTime(timezone=True), nullable=False, primary_key=False
        ),
        sa.Column("payload", sa.JSON(), nullable=False, primary_key=False),
        sa.CheckConstraint(
            "kind IN ('pins_released','history_eligible')",
            name="ck_nexus_capture_prune_kind",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "capture_id"],
            ["nexus_captures.organisation_id", "nexus_captures.id"],
            name="fk_nexus_capture_prune_capture",
            ondelete="RESTRICT",
        ),
    )


def downgrade() -> None:
    if (
        op.get_bind().execute(sa.text("SELECT 1 FROM nexus_captures LIMIT 1")).first()
        is not None
    ):
        raise RuntimeError("Nexus capture history must be retained; downgrade refused")
    op.drop_table("nexus_capture_prune_events")
    op.drop_table("nexus_capture_source_pins")
    op.drop_table("nexus_captures")
    with op.batch_alter_table("finding_remediation_verifications") as batch:
        batch.drop_constraint(
            "uq_finding_remediation_verifications_org_id", type_="unique"
        )
