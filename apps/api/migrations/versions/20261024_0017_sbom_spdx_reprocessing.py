"""Allow SPDX projections and adapter-versioned reprocessing of SBOMs.

Revision ID: 20261024_0017
Revises: 20261024_0016
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0017"
down_revision = "20261024_0016"
branch_labels = None
depends_on = None

_FORMAT_V1 = "format = 'cyclonedx-json' AND spec_version IN ('1.4', '1.5', '1.6')"
_FORMAT_V2 = (
    "(format = 'cyclonedx-json' AND spec_version IN ('1.4', '1.5', '1.6')"
    " AND adapter_version IN ('cyclonedx-json-v1', 'cyclonedx-json-v2')) OR "
    "(format = 'spdx-json' AND spec_version IN ('SPDX-2.2', 'SPDX-2.3')"
    " AND adapter_version = 'spdx-json-v1')"
)
_COUNTS_V1 = (
    "component_count >= 0 AND dependency_count >= 0 AND "
    "skipped_count >= 0 AND cycle_count >= 0"
)
_COUNTS_V2 = _COUNTS_V1 + " AND ignored_count >= 0"


def _recreate() -> str:
    # SQLite needs a table rebuild to change constraints. PostgreSQL alters in
    # place: a rebuild would drop uq_sboms_org_id, which the 0016 component
    # foreign keys depend on, and fail.
    return "always" if op.get_bind().dialect.name == "sqlite" else "auto"


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("SBOM migration requires PostgreSQL or SQLite")
    with op.batch_alter_table("sboms", recreate=_recreate()) as batch:
        batch.add_column(
            sa.Column("ignored_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch.add_column(sa.Column("supersedes_sbom_id", sa.String(36)))
        batch.drop_constraint("ck_sboms_format", type_="check")
        batch.drop_constraint("ck_sboms_counts", type_="check")
        batch.drop_constraint("uq_sboms_evidence_subject", type_="unique")
        batch.create_check_constraint("ck_sboms_format", _FORMAT_V2)
        batch.create_check_constraint("ck_sboms_counts", _COUNTS_V2)
        batch.create_unique_constraint(
            "uq_sboms_evidence_subject_adapter",
            ["organisation_id", "evidence_id", "subject_identity", "adapter_version"],
        )
        batch.create_unique_constraint(
            "uq_sboms_supersedes", ["organisation_id", "supersedes_sbom_id"]
        )
        batch.create_foreign_key(
            "fk_sboms_supersedes",
            "sboms",
            ["organisation_id", "supersedes_sbom_id"],
            ["organisation_id", "id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    bind = op.get_bind()
    # Refuse rather than silently drop SPDX or reprocessed history.
    if bind.execute(
        sa.text(
            "SELECT 1 FROM sboms WHERE format != 'cyclonedx-json' "
            "OR adapter_version != 'cyclonedx-json-v1' OR supersedes_sbom_id IS NOT NULL "
            "LIMIT 1"
        )
    ).first():
        raise RuntimeError("Downgrade would discard SPDX or reprocessed SBOM history")
    with op.batch_alter_table("sboms", recreate=_recreate()) as batch:
        batch.drop_constraint("fk_sboms_supersedes", type_="foreignkey")
        batch.drop_constraint("uq_sboms_supersedes", type_="unique")
        batch.drop_constraint("uq_sboms_evidence_subject_adapter", type_="unique")
        batch.drop_constraint("ck_sboms_counts", type_="check")
        batch.drop_constraint("ck_sboms_format", type_="check")
        batch.create_unique_constraint(
            "uq_sboms_evidence_subject",
            ["organisation_id", "evidence_id", "subject_identity"],
        )
        batch.create_check_constraint("ck_sboms_counts", _COUNTS_V1)
        batch.create_check_constraint("ck_sboms_format", _FORMAT_V1)
        batch.drop_column("supersedes_sbom_id")
        batch.drop_column("ignored_count")
