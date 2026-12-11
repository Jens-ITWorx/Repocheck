"""Add CycloneDX SBOMs, tenant components, occurrences and dependency edges.

Revision ID: 20261024_0016
Revises: 20261024_0015
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261024_0016"
down_revision = "20261024_0015"
branch_labels = None
depends_on = None


def _hex_check(column: str) -> str:
    expression = column
    for character in "0123456789abcdef":
        expression = f"replace({expression}, '{character}', '')"
    return f"{expression} = ''"


def _org_fk() -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["organisation_id"], ["organisations.id"], ondelete="RESTRICT"
    )


def upgrade() -> None:
    if op.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        raise RuntimeError("SBOM migration requires PostgreSQL or SQLite")
    op.create_table(
        "sboms",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("evidence_id", sa.String(36), nullable=False),
        sa.Column("subject_kind", sa.String(24), nullable=False),
        sa.Column("subject_identity", sa.String(256), nullable=False),
        sa.Column("repository_id", sa.String(36)),
        sa.Column("repository_revision_id", sa.String(36)),
        sa.Column("format", sa.String(32), nullable=False),
        sa.Column("spec_version", sa.String(8), nullable=False),
        sa.Column("adapter_version", sa.String(32), nullable=False),
        sa.Column("serial_number", sa.String(256)),
        sa.Column("component_count", sa.Integer(), nullable=False),
        sa.Column("dependency_count", sa.Integer(), nullable=False),
        sa.Column("skipped_count", sa.Integer(), nullable=False),
        sa.Column("cycle_count", sa.Integer(), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("registered_by_actor_type", sa.String(30), nullable=False),
        sa.Column("registered_by_actor_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org_fk(),
        sa.UniqueConstraint("organisation_id", "id", name="uq_sboms_org_id"),
        sa.UniqueConstraint(
            "organisation_id",
            "evidence_id",
            "subject_identity",
            name="uq_sboms_evidence_subject",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "evidence_id"],
            ["evidence_objects.organisation_id", "evidence_objects.id"],
            name="fk_sboms_evidence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "repository_revision_id"],
            ["repository_revisions.organisation_id", "repository_revisions.id"],
            name="fk_sboms_repository_revision",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "subject_kind IN ('artifact', 'repository_revision')"
            " AND ((subject_kind = 'artifact' AND repository_revision_id IS NULL "
            "AND repository_id IS NULL AND length(subject_identity) = 71) OR "
            "(subject_kind = 'repository_revision' AND repository_revision_id IS NOT NULL "
            "AND repository_id IS NOT NULL))",
            name="ck_sboms_subject",
        ),
        sa.CheckConstraint(
            "format = 'cyclonedx-json' AND spec_version IN ('1.4', '1.5', '1.6')",
            name="ck_sboms_format",
        ),
        sa.CheckConstraint(
            "component_count >= 0 AND dependency_count >= 0 AND "
            "skipped_count >= 0 AND cycle_count >= 0",
            name="ck_sboms_counts",
        ),
    )
    op.create_index("ix_sboms_org_created", "sboms", ["organisation_id", "created_at"])
    op.create_table(
        "components",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("identity_key", sa.String(64), nullable=False),
        sa.Column("purl", sa.String(1024)),
        sa.Column("ecosystem", sa.String(64), nullable=False),
        sa.Column("group", sa.String(256)),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("version", sa.String(256)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org_fk(),
        sa.UniqueConstraint("organisation_id", "id", name="uq_components_org_id"),
        sa.UniqueConstraint(
            "organisation_id", "identity_key", name="uq_components_identity"
        ),
        sa.CheckConstraint(
            "length(identity_key) = 64 AND " + _hex_check("identity_key"),
            name="ck_components_identity_key",
        ),
        sa.CheckConstraint(
            "length(name) BETWEEN 1 AND 256 AND length(ecosystem) BETWEEN 1 AND 64 AND "
            "(purl IS NULL OR (length(purl) BETWEEN 5 AND 1024 AND substr(purl, 1, 4) = 'pkg:'))",
            name="ck_components_fields",
        ),
    )
    op.create_index("ix_components_org_purl", "components", ["organisation_id", "purl"])
    op.create_table(
        "component_occurrences",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("sbom_id", sa.String(36), nullable=False),
        sa.Column("component_id", sa.String(36), nullable=False),
        sa.Column("bom_ref", sa.String(512), nullable=False),
        sa.Column("is_root", sa.Boolean(), nullable=False),
        sa.Column("direct", sa.Boolean()),
        sa.Column("scope", sa.String(16)),
        sa.Column("licenses", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        _org_fk(),
        sa.UniqueConstraint(
            "organisation_id", "id", name="uq_component_occurrences_org_id"
        ),
        sa.UniqueConstraint(
            "organisation_id",
            "sbom_id",
            "bom_ref",
            name="uq_component_occurrences_ref",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "sbom_id"],
            ["sboms.organisation_id", "sboms.id"],
            name="fk_component_occurrences_sbom",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "component_id"],
            ["components.organisation_id", "components.id"],
            name="fk_component_occurrences_component",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "length(bom_ref) BETWEEN 1 AND 512 AND "
            "(scope IS NULL OR scope IN ('required', 'optional', 'excluded'))",
            name="ck_component_occurrences_fields",
        ),
    )
    op.create_index(
        "ix_component_occurrences_component",
        "component_occurrences",
        ["organisation_id", "component_id"],
    )
    op.create_table(
        "component_dependencies",
        sa.Column("organisation_id", sa.String(36), nullable=False),
        sa.Column("sbom_id", sa.String(36), nullable=False),
        sa.Column("from_occurrence_id", sa.String(36), nullable=False),
        sa.Column("to_occurrence_id", sa.String(36), nullable=False),
        sa.PrimaryKeyConstraint(
            "organisation_id", "from_occurrence_id", "to_occurrence_id"
        ),
        _org_fk(),
        sa.ForeignKeyConstraint(
            ["organisation_id", "sbom_id"],
            ["sboms.organisation_id", "sboms.id"],
            name="fk_component_dependencies_sbom",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "from_occurrence_id"],
            ["component_occurrences.organisation_id", "component_occurrences.id"],
            name="fk_component_dependencies_from",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "to_occurrence_id"],
            ["component_occurrences.organisation_id", "component_occurrences.id"],
            name="fk_component_dependencies_to",
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_component_dependencies_sbom",
        "component_dependencies",
        ["organisation_id", "sbom_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_component_dependencies_sbom", table_name="component_dependencies")
    op.drop_table("component_dependencies")
    op.drop_index(
        "ix_component_occurrences_component", table_name="component_occurrences"
    )
    op.drop_table("component_occurrences")
    op.drop_index("ix_components_org_purl", table_name="components")
    op.drop_table("components")
    op.drop_index("ix_sboms_org_created", table_name="sboms")
    op.drop_table("sboms")
