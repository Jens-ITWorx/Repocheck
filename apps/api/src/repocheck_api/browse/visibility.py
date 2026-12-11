"""Active portfolio visibility. Archived records remain valid historical references."""

from sqlalchemy import select
from sqlalchemy.sql import ColumnElement

from repocheck_api.models import Project, ProjectArchive, Repository


def project_is_visible() -> ColumnElement[bool]:
    return ~(
        select(ProjectArchive.project_id)
        .where(
            ProjectArchive.organisation_id == Project.organisation_id,
            ProjectArchive.project_id == Project.id,
        )
        .correlate(Project)
        .exists()
    )


def repository_is_visible() -> ColumnElement[bool]:
    """Apply after joining Repository, including for findings without repository lineage."""
    return ~(
        select(ProjectArchive.project_id)
        .where(
            ProjectArchive.organisation_id == Repository.organisation_id,
            ProjectArchive.project_id == Repository.project_id,
        )
        .correlate(Repository)
        .exists()
    )
