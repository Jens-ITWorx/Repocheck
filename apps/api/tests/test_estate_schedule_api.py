from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

import pytest
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.models import EstateSchedule, Organisation
from sqlalchemy import func, select
from test_estate_api import admin as admin
from test_estate_api import runtime as runtime
from test_estate_scheduler_jobs import configure, enqueue


def body(**changes):
    return {
        "schemaVersion": "estate-schedule-request-v1",
        "expectedRevision": 0,
        "enabled": True,
        "intervalSeconds": 3600,
        **changes,
    }


def test_default_disabled_read_does_not_create_and_admin_cas(runtime):
    response = runtime.client.get(runtime.url + "/estate-schedule")
    assert response.status_code == 200, response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {
        "schemaVersion": "estate-schedule-v1",
        "collectorId": runtime.collector,
        "scheduleId": None,
        "revision": 0,
        "enabled": False,
        "intervalSeconds": 3600,
        "nextDueAt": None,
        "updatedAt": None,
        "updatedBy": None,
    }
    with runtime.sessions() as session:
        assert session.scalar(select(func.count()).select_from(EstateSchedule)) == 0
    first = configure(runtime)
    assert first["revision"] == 1 and first["enabled"] and first["nextDueAt"]
    assert first["updatedBy"] == {
        "actorType": "user",
        "actorId": runtime.admin.actor_id,
    }
    stale = runtime.client.post(
        runtime.url + "/estate-schedule", json=body(enabled=False)
    )
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "ESTATE_SCHEDULE_REVISION_CONFLICT"
    second = configure(runtime, revision=1)
    assert second["revision"] == 2 and second["scheduleId"] == first["scheduleId"]
    stopped = configure(runtime, enabled=False, revision=2)
    assert (
        stopped["revision"] == 3
        and not stopped["enabled"]
        and stopped["nextDueAt"] is None
    )


@pytest.mark.parametrize("role", ["security_analyst", "project_owner"])
def test_human_read_roles_cannot_mutate(runtime, role):
    runtime.client.app.dependency_overrides[policy_actor] = lambda: replace(
        runtime.admin, role=role
    )
    assert runtime.client.get(runtime.url + "/estate-schedule").status_code == 200
    assert runtime.client.get(runtime.url + "/estate-jobs").status_code == 200
    assert (
        runtime.client.post(runtime.url + "/estate-schedule", json=body()).status_code
        == 403
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"expectedRevision": -1},
        {"expectedRevision": True},
        {"expectedRevision": "0"},
        {"enabled": "true"},
        {"enabled": 1},
        {"intervalSeconds": 3599},
        {"intervalSeconds": 604801},
        {"intervalSeconds": True},
        {"intervalSeconds": "3600"},
        {"now": "2026-11-08T00:00:00Z"},
        {"force": True},
        {"schemaVersion": "estate-schedule-request-v2"},
    ],
)
def test_strict_request_bounds_no_clock_or_force_authority(runtime, changes):
    response = runtime.client.post(
        runtime.url + "/estate-schedule", json=body(**changes)
    )
    assert response.status_code in {400, 422}, response.text
    assert runtime.client.get(runtime.url + "/estate-schedule").json()["revision"] == 0


def test_interval_upper_boundary_and_history_pagination_scope(runtime):
    response = runtime.client.post(
        runtime.url + "/estate-schedule", json=body(intervalSeconds=604800)
    )
    assert response.status_code == 200, response.text
    empty = runtime.client.get(runtime.url + "/estate-jobs?limit=1&offset=0")
    assert empty.status_code == 200
    assert empty.json() == {
        "schemaVersion": "estate-job-list-v1",
        "collectorId": runtime.collector,
        "items": [],
        "nextOffset": None,
    }
    for query in (
        "limit=0",
        "limit=101",
        "offset=-1",
        "offset=100001",
        "limit=true",
        "force=1",
    ):
        response = runtime.client.get(runtime.url + "/estate-jobs?" + query)
        assert response.status_code in {400, 422}, response.text


def test_raw_machine_credentials_and_service_actor_never_get_schedule_authority(
    runtime,
):
    override = runtime.client.app.dependency_overrides.pop(policy_actor)
    try:
        for suffix in ("estate-schedule", "estate-jobs"):
            response = runtime.client.get(
                runtime.url + "/" + suffix, headers=runtime.headers
            )
            assert response.status_code in {401, 403}
        response = runtime.client.post(
            runtime.url + "/estate-schedule", json=body(), headers=runtime.headers
        )
        assert response.status_code in {401, 403}
    finally:
        runtime.client.app.dependency_overrides[policy_actor] = override
    runtime.client.app.dependency_overrides[policy_actor] = lambda: Actor(
        actor_type="service",
        actor_id=str(uuid4()),
        organisation_id=runtime.admin.organisation_id,
        scopes=("policy:read", "policy:evaluate"),
    )
    assert runtime.client.get(runtime.url + "/estate-jobs").status_code == 403
    assert runtime.client.get(runtime.url + "/estate-schedule").status_code == 403
    assert (
        runtime.client.post(runtime.url + "/estate-schedule", json=body()).status_code
        == 403
    )


def test_other_tenant_cannot_read_or_mutate_host_schedule_and_history(runtime):
    job_id = enqueue(runtime)
    foreign = str(uuid4())
    with runtime.sessions() as session, session.begin():
        session.add(
            Organisation(
                id=foreign, slug="scheduler-other-" + uuid4().hex, name="Other tenant"
            )
        )
    runtime.client.app.dependency_overrides[policy_actor] = lambda: replace(
        runtime.admin, organisation_id=foreign
    )
    assert runtime.client.get(runtime.url + "/estate-schedule").status_code == 404
    assert runtime.client.get(runtime.url + "/estate-jobs").status_code == 404
    assert runtime.client.get(runtime.url + f"/estate-jobs/{job_id}").status_code == 404
    assert (
        runtime.client.post(runtime.url + "/estate-schedule", json=body()).status_code
        == 404
    )
