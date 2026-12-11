from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from repocheck_api.models import (
    EvidenceObject,
    NexusCapturePruneEvent,
    NexusCaptureSourcePin,
    OrganisationMembership,
    User,
)
from repocheck_api.nexus import captures, retention
from repocheck_api.nexus.history_core import CaptureError, instant
from sqlalchemy import func, select
from test_nexus_captures import BASE, completed_runtime
from test_runtime_collectors import admin as admin


def test_30_day_raw_pins_release_but_one_year_normalized_capture_stays_exact(
    client, admin, monkeypatch
):
    runtime, history = completed_runtime(client, admin, monkeypatch)
    with history.sessions.begin() as session:
        session.add(
            User(
                id=admin.actor_id,
                external_subject="retention-admin",
                display_name="Retention admin",
            )
        )
        session.flush()
        session.add(
            OrganisationMembership(
                organisation_id=admin.organisation_id,
                user_id=admin.actor_id,
                role="administrator",
            )
        )
    created = history.create({"kind": "runtime", "collectorIds": [runtime.collector]})
    at = instant(created["capturedAt"])
    raw = [
        r
        for r in created["manifest"]["sourceReferences"]
        if r["kind"] == "inventory_snapshot"
    ]
    assert raw and all(instant(r["pinUntil"]) < at + timedelta(days=31) for r in raw)
    evidence_refs = [
        r for r in created["manifest"]["sourceReferences"] if r["kind"] == "evidence"
    ]
    assert evidence_refs
    with history.sessions() as session:
        for ref in evidence_refs:
            evidence = session.get(EvidenceObject, ref["id"])
            assert evidence.evidence_class == "raw_scan_report"
            assert instant(ref["pinUntil"]) <= instant(evidence.created_at) + timedelta(
                days=90
            )
    byte_count = len(history.store.objects)
    later = at + timedelta(days=31)
    monkeypatch.setattr(captures, "now", lambda: later)
    with history.sessions() as session:
        with pytest.raises(CaptureError, match="NEXUS_CAPTURE_ACCESS_DENIED"):
            retention.preview_due_pins(
                session,
                replace(admin, actor_id="00000000-0000-4000-8000-000000000001"),
                at=later,
            )
        assert retention.preview_due_pins(session, admin, at=later, limit=1) == {
            "duePinCount": 1,
            "morePins": len(raw) > 1,
            "historyDueCount": 0,
            "moreHistory": False,
            "physicalBytesDeleted": False,
        }
        assert (
            session.scalar(select(func.count()).select_from(NexusCapturePruneEvent))
            == 0
        )
    with history.sessions() as session, session.begin():
        result = retention.release_due_pins(session, admin, "retention", at=later)
        assert (
            result["releasedPinCount"] == len(raw)
            and not result["physicalBytesDeleted"]
        )
    assert len(history.store.objects) == byte_count
    assert history.client.get(BASE + "/" + created["captureId"]).json() == created
    with history.sessions() as session, session.begin():
        assert (
            retention.release_due_pins(session, admin, "retry", at=later)[
                "releasedPinCount"
            ]
            == 0
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(NexusCaptureSourcePin)
                .where(NexusCaptureSourcePin.source_kind == "inventory_snapshot")
            )
            == 0
        )
        assert (
            session.scalar(select(func.count()).select_from(NexusCapturePruneEvent))
            == 1
        )
    expired = at + timedelta(days=365)
    with history.sessions() as session, session.begin():
        result = retention.release_due_pins(session, admin, "eligible", at=expired)
        assert (
            result["historyEligibleCount"] == 1 and not result["physicalBytesDeleted"]
        )
    with history.sessions() as session, session.begin():
        assert (
            retention.release_due_pins(session, admin, "eligible-retry", at=expired)[
                "historyEligibleCount"
            ]
            == 0
        )


def test_existing_shorter_evidence_retention_is_never_extended():
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from repocheck_api.nexus.capture_sources import pin_deadline

    start = datetime.now(UTC)
    row = SimpleNamespace(
        evidence_class="raw_scan_report",
        created_at=start,
        retention_until=start + timedelta(days=5),
    )
    assert pin_deadline(
        "evidence", row, start + timedelta(days=365)
    ) == start + timedelta(days=5)
