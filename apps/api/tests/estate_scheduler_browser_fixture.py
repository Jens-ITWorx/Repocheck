"""Advance one owned SQLite schedule for the local browser flow only.

This helper is not shipped as a product endpoint. It avoids waiting an hour in
the browser while executing the production scheduler against actual API state.
It is not PostgreSQL concurrency or deployment qualification.
"""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.governance.estate_jobs import run_estate_jobs
from repocheck_api.models import EstateJob, EstateSchedule
from repocheck_api.settings import Settings
from sqlalchemy import select


def main() -> None:
    if len(sys.argv) != 4:
        raise ValueError("An owned fixture and exact schedule scope are required")
    directory = Path(sys.argv[1]).resolve(strict=True)
    if (
        directory.parent != Path(tempfile.gettempdir()).resolve()
        or not directory.name.startswith("vulnweave-workflow-")
        or not directory.is_dir()
    ):
        raise ValueError("Only the owned browser fixture is supported")
    collector_id, schedule_id = (str(UUID(value)) for value in sys.argv[2:])
    database = directory / "workflow.db"
    if not database.is_file() or database.is_symlink():
        raise ValueError("The owned API fixture database is required")
    database_url = f"sqlite+pysqlite:///{database.as_posix()}"
    engine = build_engine(database_url)
    sessions = build_session_factory(engine)
    try:
        with sessions() as session, session.begin():
            schedule = session.scalar(
                select(EstateSchedule).where(
                    EstateSchedule.id == schedule_id,
                    EstateSchedule.collector_id == collector_id,
                )
            )
            if schedule is None or not schedule.enabled:
                raise ValueError("The exact enabled fixture schedule is required")
            # Change only this fixture's due instant; input assessment still
            # occurs at the production worker's actual execution time.
            schedule.next_due_at = datetime.now(UTC)
        run_estate_jobs(
            sessions,
            Settings(database_url=database_url),
            worker_id=str(uuid4()),
        )
        with sessions() as session:
            job = session.scalar(
                select(EstateJob)
                .where(EstateJob.schedule_id == schedule_id)
                .order_by(EstateJob.enqueued_at.desc(), EstateJob.id.desc())
                .limit(1)
            )
            if job is None or job.status != "completed" or job.evaluation_id is None:
                raise RuntimeError("The fixture scheduled evaluation did not complete")
            print(json.dumps({"jobId": job.id, "evaluationId": job.evaluation_id}))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
