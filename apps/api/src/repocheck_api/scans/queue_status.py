"""Read bounded, identifier-free ingestion backlog metrics from PostgreSQL."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import TypedDict

from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import InstrumentedAttribute, Session

from repocheck_api.db import postgres_monitor_session
from repocheck_api.models import Scan, ScanProcessingJob
from repocheck_api.scans.jobs import pending_job_is_due

COUNT_LIMIT = 1_000


class BacklogLane(TypedDict):
    count: int
    capped: bool
    oldestAgeSeconds: int | None


def _lane(
    session: Session,
    now: datetime,
    status: str,
    eligible_at: InstrumentedAttribute[datetime]
    | InstrumentedAttribute[datetime | None],
    is_due: ColumnElement[bool],
) -> BacklogLane:
    job = ScanProcessingJob
    candidates = (
        select(eligible_at.label("eligible_at"))
        .select_from(job)
        .join(
            Scan,
            and_(Scan.id == job.scan_id, Scan.organisation_id == job.organisation_id),
        )
        .where(
            job.status == status,
            is_due,
            Scan.status.in_(("accepted", "processing")),
        )
        .order_by(eligible_at)
        .limit(COUNT_LIMIT + 1)
        .subquery()
    )
    count, oldest = session.execute(
        select(func.count(), func.min(candidates.c.eligible_at)).select_from(candidates)
    ).one()
    if oldest is not None and oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=UTC)
    return {
        "count": min(count, COUNT_LIMIT),
        "capped": count > COUNT_LIMIT,
        "oldestAgeSeconds": max(0, int((now - oldest).total_seconds()))
        if oldest is not None
        else None,
    }


def scan_backlog(session: Session, now: datetime) -> dict[str, BacklogLane]:
    return {
        "due": _lane(
            session,
            now,
            "pending",
            ScanProcessingJob.available_at,
            pending_job_is_due(now),
        ),
        "expiredLeases": _lane(
            session,
            now,
            "processing",
            ScanProcessingJob.lease_expires_at,
            ScanProcessingJob.lease_expires_at <= now,
        ),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-age-seconds", required=True, type=int)
    args = parser.parse_args(argv)
    if not 1 <= args.max_age_seconds <= 86_400:
        parser.error("--max-age-seconds must be between 1 and 86400")

    try:
        url = make_url(os.environ.get("REPOCHECK_DATABASE_URL", ""))
        if url.drivername != "postgresql+psycopg":
            print(
                json.dumps(
                    {"status": "error", "code": "QUEUE_STATUS_REQUIRES_POSTGRESQL"}
                )
            )
            return 2
        with postgres_monitor_session(url) as (session, now):
            backlog = scan_backlog(session, now)
    except Exception:
        print(json.dumps({"status": "error", "code": "QUEUE_STATUS_UNAVAILABLE"}))
        return 2

    delayed = any(
        (lane["oldestAgeSeconds"] or 0) >= args.max_age_seconds
        for lane in backlog.values()
    )
    print(
        json.dumps(
            {
                "schemaVersion": "scan-queue-status-v1",
                "status": "delayed" if delayed else "ok",
                "checkedAt": now.isoformat(),
                "maxAgeSeconds": args.max_age_seconds,
                **backlog,
            }
        )
    )
    return 1 if delayed else 0


if __name__ == "__main__":
    raise SystemExit(main())
