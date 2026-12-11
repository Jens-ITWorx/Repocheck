"""Plan or apply a bounded, reversible project visibility change on the release host."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.models import AuditEvent, Project, ProjectArchive
from repocheck_api.settings import Settings


class ArchiveError(ValueError):
    """A stable refusal code safe for operator logs."""


def _uuid(value: str) -> str:
    if str(UUID(value)) != value:
        raise ValueError("A canonical UUID is required.")
    return value


def _targets(path: Path) -> dict[str, str]:
    with path.open("rb") as file:
        content = file.read(32769)
    if len(content) > 32768:
        raise ArchiveError("PROJECT_ARCHIVE_TARGET_FILE_TOO_LARGE")
    rows = json.loads(content)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 100:
        raise ArchiveError("PROJECT_ARCHIVE_TARGETS_INVALID")
    targets: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "name"}:
            raise ArchiveError("PROJECT_ARCHIVE_TARGETS_INVALID")
        project_id, name = row["id"], row["name"]
        if (
            not isinstance(project_id, str)
            or not isinstance(name, str)
            or not 1 <= len(name) <= 200
            or _uuid(project_id) in targets
        ):
            raise ArchiveError("PROJECT_ARCHIVE_TARGETS_INVALID")
        targets[project_id] = name
    return targets


def change_project_visibility(
    session: Session,
    *,
    organisation_id: str,
    targets: dict[str, str],
    archive: bool,
    apply_plan_sha256: str | None,
) -> dict[str, object]:
    statement = (
        select(Project)
        .where(Project.organisation_id == organisation_id, Project.id.in_(targets))
        .order_by(Project.id)
    )
    if apply_plan_sha256 is not None:
        statement = statement.with_for_update()
    projects = session.scalars(statement).all()
    if {project.id: project.name for project in projects} != targets:
        raise ArchiveError("PROJECT_ARCHIVE_TARGETS_CHANGED")
    archived = {
        row.project_id: row
        for row in session.scalars(
            select(ProjectArchive).where(
                ProjectArchive.organisation_id == organisation_id,
                ProjectArchive.project_id.in_(targets),
            )
        )
    }
    rows = [
        {
            "id": project.id,
            "name": project.name,
            "archivedAt": (
                archived[project.id].archived_at.isoformat()
                if project.id in archived
                else None
            ),
        }
        for project in projects
    ]
    plan = {"organisationId": organisation_id, "archive": archive, "projects": rows}
    digest = hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    changed = [project for project in projects if (project.id in archived) != archive]
    if apply_plan_sha256 is not None:
        if apply_plan_sha256 != digest:
            raise ArchiveError("PROJECT_ARCHIVE_PLAN_CHANGED")
        now = datetime.now(UTC)
        for project in changed:
            if archive:
                session.add(
                    ProjectArchive(
                        organisation_id=organisation_id,
                        project_id=project.id,
                        archived_at=now,
                    )
                )
            else:
                session.delete(archived[project.id])
            session.add(
                AuditEvent(
                    organisation_id=organisation_id,
                    actor_type="system",
                    actor_id=None,
                    action="project.archived" if archive else "project.restored",
                    target_type="project",
                    target_id=project.id,
                    payload={"planSha256": digest},
                    occurred_at=now,
                )
            )
        session.flush()
    return {
        "status": "applied" if apply_plan_sha256 is not None else "planned",
        "planSha256": digest,
        "targetCount": len(projects),
        "changeCount": len(changed),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("archive", "restore"))
    parser.add_argument("--organisation-id", required=True, type=_uuid)
    parser.add_argument("--targets", required=True, type=Path)
    parser.add_argument("--apply-plan-sha256")
    args = parser.parse_args(argv)
    try:
        settings = Settings.from_env()
        if (
            settings.environment != "production"
            or make_url(settings.database_url).drivername != "postgresql+psycopg"
        ):
            raise ArchiveError("PROJECT_ARCHIVE_REQUIRES_PRODUCTION_POSTGRESQL")
        targets = _targets(args.targets)
        engine = build_engine(settings.database_url)
        try:
            sessions = build_session_factory(engine)
            with sessions() as session, session.begin():
                session.execute(text("SET LOCAL statement_timeout = '30s'"))
                session.execute(text("SET LOCAL lock_timeout = '5s'"))
                result = change_project_visibility(
                    session,
                    organisation_id=args.organisation_id,
                    targets=targets,
                    archive=args.action == "archive",
                    apply_plan_sha256=args.apply_plan_sha256,
                )
        finally:
            engine.dispose()
    except ArchiveError as error:
        print(json.dumps({"status": "error", "code": str(error)}), file=sys.stderr)
        return 2
    except Exception:
        print(
            json.dumps({"status": "error", "code": "PROJECT_ARCHIVE_UNAVAILABLE"}),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
