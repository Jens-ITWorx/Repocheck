from __future__ import annotations

from datetime import UTC, datetime, timedelta

from repocheck_api.governance.policy_core import instant_text
from repocheck_api.nexus import captures
from test_nexus_captures import BASE
from test_nexus_captures import history as history
from test_runtime_collectors import admin as admin


def test_selects_only_at_or_before_and_never_reconstructs_missing_time(
    history, monkeypatch
):
    clock = [datetime.now(UTC)]
    monkeypatch.setattr(captures, "now", lambda: clock[0])
    first = history.create()
    clock[0] += timedelta(hours=1)
    second = history.create()
    params = {"sceneType": first["sceneType"], "scopeDigest": first["scopeDigest"]}
    response = history.client.get(
        BASE + "/select",
        params={**params, "at": instant_text(clock[0] - timedelta(minutes=30))},
    )
    assert response.status_code == 200, response.text
    assert response.json()["capture"]["captureId"] == first["captureId"]
    assert response.json()["historicalReconstruction"] is False
    exact = history.client.get(
        BASE + "/select", params={**params, "at": second["capturedAt"]}
    ).json()
    assert exact["capture"]["captureId"] == second["captureId"]
    missing = history.client.get(
        BASE + "/select",
        params={**params, "at": instant_text(clock[0] - timedelta(hours=2))},
    ).json()
    assert missing["availability"] == "no_capture" and missing["capture"] is None


def test_expired_selection_has_no_live_fallback(history, monkeypatch):
    start = datetime.now(UTC)
    monkeypatch.setattr(captures, "now", lambda: start)
    created = history.create()
    monkeypatch.setattr(captures, "now", lambda: start + timedelta(days=365))
    assert history.client.get(BASE + "/" + created["captureId"]).status_code == 410
    assert (
        history.client.get(BASE + "/" + created["captureId"] + "/export").status_code
        == 410
    )
    assert history.client.get(BASE).json()["items"] == []
    response = history.client.get(
        BASE + "/select",
        params={
            "sceneType": created["sceneType"],
            "scopeDigest": created["scopeDigest"],
            "at": instant_text(start + timedelta(days=1)),
        },
    )
    assert (
        response.json()["availability"] == "expired"
        and response.json()["capture"] is None
    )


def test_invalid_time_and_duplicate_scope_are_rejected(history):
    created = history.create()
    params = {"sceneType": created["sceneType"], "scopeDigest": created["scopeDigest"]}
    for when in ("bad", "2026-11-01", "2026-11-01T00:00:00", "9999-99-99T00:00:00Z"):
        assert (
            history.client.get(
                BASE + "/select", params={**params, "at": when}
            ).status_code
            == 400
        )
    assert (
        history.client.get(
            BASE + "/select",
            params=list(params.items())
            + [("at", created["capturedAt"]), ("at", created["capturedAt"])],
        ).status_code
        == 400
    )
