from datetime import UTC, datetime, timedelta

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.scans.queue_status import scan_backlog
from sqlalchemy import text


def test_backlog_uses_due_time_and_expired_leases():
    engine = build_engine("sqlite+pysqlite:///:memory:")
    now = datetime(2026, 11, 18, 20, 0, tzinfo=UTC)
    with build_session_factory(engine)() as session, session.begin():
        session.execute(
            text("CREATE TABLE scans (id text, organisation_id text, status text)")
        )
        session.execute(
            text(
                "CREATE TABLE scan_processing_jobs (scan_id text, organisation_id text, "
                "status text, available_at datetime, lease_expires_at datetime, "
                "created_at datetime, attempts integer)"
            )
        )
        session.execute(
            text(
                "INSERT INTO scans VALUES ('pending', 'a', 'accepted'), "
                "('backoff', 'a', 'accepted'), ('expired', 'a', 'processing'), "
                "('active', 'a', 'processing'), ('finished', 'a', 'completed'), "
                "('wrong-tenant', 'b', 'accepted')"
            )
        )
        session.execute(
            text(
                "INSERT INTO scan_processing_jobs VALUES "
                "('pending', 'a', 'pending', :old, NULL, :old, 0), "
                "('backoff', 'a', 'pending', :future, NULL, :old, 1), "
                "('expired', 'a', 'processing', :old, :recent, :old, 1), "
                "('active', 'a', 'processing', :old, :future, :old, 1), "
                "('finished', 'a', 'pending', :old, NULL, :old, 0), "
                "('wrong-tenant', 'a', 'pending', :old, NULL, :old, 0)"
            ),
            {
                "old": (now - timedelta(minutes=5)).replace(tzinfo=None),
                "recent": (now - timedelta(seconds=30)).replace(tzinfo=None),
                "future": (now + timedelta(seconds=60)).replace(tzinfo=None),
            },
        )
        assert scan_backlog(session, now) == {
            "due": {"count": 1, "capped": False, "oldestAgeSeconds": 300},
            "expiredLeases": {"count": 1, "capped": False, "oldestAgeSeconds": 30},
        }
    engine.dispose()
