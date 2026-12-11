from __future__ import annotations

from typing import cast

from repocheck_api.db import Base
from repocheck_api.models import (
    ImmutableTargetRunCounter,
    IssuedScanRun,
    Project,
    Repository,
    RepositoryBranch,
    RepositoryBranchHeadEvent,
    RepositoryBranchRunCounter,
    RepositoryInventoryVerifier,
    RepositoryRevision,
    Scan,
    ScanProfile,
    ScanProfileTrust,
    ScanRunReceipt,
)
from sqlalchemy import ForeignKeyConstraint, Table, UniqueConstraint


def _table(model: type[Base]) -> Table:
    # DeclarativeBase types __table__ as FromClause; concrete mapped classes
    # expose SQLAlchemy Table instances with constraints in this metadata test.
    return cast(Table, model.__table__)


def test_scan_provenance_models_bind_tenant_lineage_and_exact_scan_proof() -> None:
    models = (
        Project,
        Repository,
        RepositoryRevision,
        RepositoryBranch,
        RepositoryBranchHeadEvent,
        RepositoryBranchRunCounter,
        ImmutableTargetRunCounter,
        ScanProfile,
        RepositoryInventoryVerifier,
        ScanProfileTrust,
        IssuedScanRun,
        ScanRunReceipt,
    )

    for model in models:
        assert ("organisation_id", "id") in {
            tuple(constraint.columns.keys())
            for constraint in _table(model).constraints
            if isinstance(constraint, UniqueConstraint)
        }

    assert {
        "issued_run_id",
        "receipt_id",
        "provenance_snapshot",
        "provenance_digest",
        "coverage_equivalence_fingerprint",
        "coverage_equivalence_version",
    } <= set(_table(Scan).columns.keys())

    run_lineage = {
        tuple(foreign_key.parent.name for foreign_key in constraint.elements): tuple(
            foreign_key.target_fullname.split(".")[-1]
            for foreign_key in constraint.elements
        )
        for constraint in _table(IssuedScanRun).constraints
        if isinstance(constraint, ForeignKeyConstraint)
    }
    assert run_lineage.get(
        (
            "organisation_id",
            "repository_id",
            "branch_id",
            "branch_head_event_id",
            "branch_generation",
            "repository_revision_id",
        )
    ) == (
        "organisation_id",
        "repository_id",
        "branch_id",
        "id",
        "generation",
        "revision_id",
    )

    scan_receipt_binding = {
        tuple(foreign_key.parent.name for foreign_key in constraint.elements): tuple(
            foreign_key.target_fullname.split(".")[-1]
            for foreign_key in constraint.elements
        )
        for constraint in _table(Scan).constraints
        if isinstance(constraint, ForeignKeyConstraint)
    }
    assert scan_receipt_binding.get(
        (
            "organisation_id",
            "receipt_id",
            "issued_run_id",
            "report_digest",
            "report_size_bytes",
        )
    ) == (
        "organisation_id",
        "id",
        "issued_scan_run_id",
        "report_digest",
        "report_size_bytes",
    )
