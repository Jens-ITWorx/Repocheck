"""Report bounded, identifier-free Collector contact health to private monitoring."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Sequence
from datetime import datetime
from typing import TypedDict

from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from repocheck_api.db import postgres_monitor_session
from repocheck_api.models import Collector

from .service import collector_contact_status

COLLECTOR_LIMIT = 1_000


class ContactCounts(TypedDict):
    healthy: int
    stale: int
    offline: int
    incompatible: int


def collector_status(session: Session, now: datetime) -> tuple[ContactCounts, bool]:
    rows = session.execute(
        select(
            Collector.last_seen_at, Collector.protocol_version, Collector.capabilities
        )
        .where(Collector.revoked_at.is_(None))
        .order_by(Collector.last_seen_at.asc().nulls_first(), Collector.id)
        .limit(COLLECTOR_LIMIT + 1)
    ).all()
    counts: ContactCounts = {"healthy": 0, "stale": 0, "offline": 0, "incompatible": 0}
    for last_seen_at, protocol_version, capabilities in rows[:COLLECTOR_LIMIT]:
        status = collector_contact_status(
            now, last_seen_at, protocol_version, capabilities
        )
        counts[status] += 1
    return counts, len(rows) > COLLECTOR_LIMIT


def main(argv: Sequence[str] | None = None) -> int:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        url = make_url(os.environ.get("REPOCHECK_DATABASE_URL", ""))
        if url.drivername != "postgresql+psycopg":
            print(
                json.dumps(
                    {"status": "error", "code": "COLLECTOR_STATUS_REQUIRES_POSTGRESQL"}
                )
            )
            return 2
        with postgres_monitor_session(url) as (session, now):
            counts, capped = collector_status(session, now)
    except Exception:
        print(json.dumps({"status": "error", "code": "COLLECTOR_STATUS_UNAVAILABLE"}))
        return 2

    if counts["stale"] or counts["offline"] or counts["incompatible"]:
        status, exit_code = "attention", 1
    elif capped:
        status, exit_code = "incomplete", 2
    else:
        status, exit_code = "ok", 0
    print(
        json.dumps(
            {
                "schemaVersion": "collector-contact-status-v1",
                "status": status,
                "checkedAt": now.isoformat(),
                "assessedCount": sum(counts.values()),
                "capped": capped,
                "counts": counts,
            }
        )
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
