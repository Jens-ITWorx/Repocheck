import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.runtime import collector_status as probe
from sqlalchemy import text

NOW = datetime(2026, 11, 20, 8, 0, tzinfo=UTC)


def test_contact_counts_match_registry_boundary_and_exclude_revoked(monkeypatch):
    engine = build_engine("sqlite+pysqlite:///:memory:")
    try:
        with build_session_factory(engine)() as session, session.begin():
            session.execute(
                text(
                    "CREATE TABLE collectors (id text, last_seen_at datetime, "
                    "protocol_version integer, capabilities json, revoked_at datetime)"
                )
            )
            session.execute(
                text(
                    "INSERT INTO collectors VALUES "
                    "('healthy', :healthy, 1, :capabilities, NULL), "
                    "('stale', :stale, 1, :capabilities, NULL), "
                    "('offline', :offline, 1, :capabilities, NULL), "
                    "('unseen', NULL, 1, :capabilities, NULL), "
                    "('incompatible', NULL, 2, :capabilities, NULL), "
                    "('revoked', NULL, 1, :capabilities, :now)"
                ),
                {
                    "now": NOW,
                    "healthy": NOW - timedelta(seconds=179, microseconds=999_999),
                    "stale": NOW - timedelta(seconds=180),
                    "offline": NOW - timedelta(seconds=900),
                    "capabilities": json.dumps(["heartbeat"]),
                },
            )
            assert probe.collector_status(session, NOW) == (
                {"healthy": 1, "stale": 1, "offline": 2, "incompatible": 1},
                False,
            )
            monkeypatch.setattr(probe, "COLLECTOR_LIMIT", 2)
            assert probe.collector_status(session, NOW) == (
                {"healthy": 0, "stale": 0, "offline": 1, "incompatible": 1},
                True,
            )
    finally:
        engine.dispose()


def test_contact_cli_reports_monitoring_failure_for_incomplete_healthy_sample(
    monkeypatch, capsys
):
    @contextmanager
    def monitor(_url):
        yield None, NOW

    monkeypatch.setenv("REPOCHECK_DATABASE_URL", "postgresql+psycopg://ignored")
    monkeypatch.setattr(probe, "postgres_monitor_session", monitor)
    counts = {"healthy": 1_000, "stale": 0, "offline": 0, "incompatible": 0}
    monkeypatch.setattr(probe, "collector_status", lambda *_: (counts, True))
    assert probe.main([]) == 2
    assert json.loads(capsys.readouterr().out) == {
        "schemaVersion": "collector-contact-status-v1",
        "status": "incomplete",
        "checkedAt": NOW.isoformat(),
        "assessedCount": 1_000,
        "capped": True,
        "counts": counts,
    }
