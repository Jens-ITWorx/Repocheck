"""Collector and executor routes keep database work off the event loop."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import threading
import time
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
import repocheck_api

_DIGEST = "sha256:" + "a" * 64
_TOKEN = "_" * 43
_SLOW_SECONDS = 1.0

# Every module that serves the collector, runtime-scan, external-assessment or
# lab-executor protocols.
_MACHINE_ROUTERS = (
    "runtime/router.py",
    "runtime/scan_router.py",
    "runtime/inventory_router.py",
    "runtime/inventory_history_router.py",
    "runtime/artifact_links_router.py",
    "external_assessment/router.py",
    "external_assessment/watch_router.py",
    "agent_lab/execution_router.py",
)

_ROUTES = {
    "runtime scan claim": (
        f"/api/v1/collectors/{uuid4()}/scan-jobs/claim",
        {"Authorization": "Bearer vwcs_" + _TOKEN},
        {"schemaVersion": "runtime-scan-claim-v1", "manifestDigest": _DIGEST},
    ),
    "runtime scan connect": (
        f"/api/v1/collectors/{uuid4()}/scan-connect",
        {"Authorization": "Bearer vwcs_" + _TOKEN},
        {
            "schemaVersion": "runtime-scan-connect-v1",
            "hostIdentity": "host-a",
            "credentialGeneration": str(uuid4()),
            "manifestDigest": _DIGEST,
        },
    ),
    "assessment executor connect": (
        "/api/v1/external-assessment-executor/connect",
        {"Authorization": "Bearer vwae_" + _TOKEN},
        {"schemaVersion": "assessment-executor-connect-v1", "manifestDigest": _DIGEST},
    ),
    "assessment executor claim": (
        "/api/v1/external-assessment-executor/claim",
        {"Authorization": "Bearer vwae_" + _TOKEN},
        {"schemaVersion": "assessment-claim-v1", "manifestDigest": _DIGEST},
    ),
    "lab executor connect": (
        "/api/v1/lab/executor/connect",
        {"Authorization": "Bearer vwlx_" + _TOKEN},
        {
            "schemaVersion": "lab-executor-connect-v1",
            "profileId": str(uuid4()),
            "manifestDigest": _DIGEST,
        },
    ),
}


@pytest.mark.parametrize("route", sorted(_ROUTES))
def test_slow_database_call_does_not_block_a_concurrent_health_probe(
    client, route: str
) -> None:
    path, headers, body = _ROUTES[route]
    app = client.app
    real_factory = app.state.session_factory
    entered = threading.Event()
    timeline: dict[str, float] = {}

    def slow_factory():
        # Stands in for a request queued behind the organisation lock.
        timeline["slow_started"] = time.perf_counter()
        entered.set()
        time.sleep(_SLOW_SECONDS)
        timeline["slow_finished"] = time.perf_counter()
        return real_factory()

    app.state.session_factory = slow_factory
    app.state.evidence_store = object()

    async def scenario() -> int:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as http:
            slow = asyncio.create_task(
                http.post(
                    path,
                    content=json.dumps(body),
                    headers={**headers, "Content-Type": "application/json"},
                )
            )
            if not await asyncio.to_thread(entered.wait, 5):
                rejected = await slow
                pytest.fail(f"route never reached the database: {rejected.text}")
            health = await http.get("/healthz")
            timeline["health_served"] = time.perf_counter()
            response = await slow
            assert health.status_code == 200
            return response.status_code

    try:
        status = asyncio.run(scenario())
    finally:
        app.state.session_factory = real_factory

    # On a blocked event loop the probe could only be served after the slow
    # database call returned; here it is served while that call still waits.
    assert timeline["health_served"] < timeline["slow_finished"]
    assert timeline["health_served"] - timeline["slow_started"] < _SLOW_SECONDS / 2
    # The unknown credential is still rejected once the slow call returns.
    assert status in {401, 403, 404, 503}


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
def test_tenant_mutex_excludes_writers_but_not_key_share_and_times_out(
    monkeypatch,
) -> None:
    from repocheck_api.models import Organisation, new_id
    from repocheck_api.runtime import service
    from repocheck_api.runtime.service import CollectorError, _lock_org
    from scan_test_support import isolated_scan_services
    from sqlalchemy import select, text

    monkeypatch.setattr(service, "ORG_LOCK_TIMEOUT", "300ms")
    with isolated_scan_services() as services:
        org = new_id()
        with services.sessions() as session, session.begin():
            session.add(
                Organisation(id=org, slug=f"mutex-{uuid4().hex}", name="M", mode="real")
            )
        with services.sessions() as holder, holder.begin():
            holder.execute(text("SET LOCAL lock_timeout = '7s'"))
            _lock_org(holder, org)
            # The caller's own lock timeout is restored after acquisition.
            assert holder.scalar(text("SELECT current_setting('lock_timeout')")) == "7s"

            # A foreign-key style KEY SHARE lock is not blocked by the mutex.
            with services.sessions() as other, other.begin():
                other.execute(text("SET LOCAL lock_timeout = '300ms'"))
                assert (
                    other.scalar(
                        select(Organisation.id)
                        .where(Organisation.id == org)
                        .with_for_update(read=True, key_share=True)
                    )
                    == org
                )

            # A second mutex holder waits only for the bounded time.
            with services.sessions() as other:
                started = time.perf_counter()
                with pytest.raises(CollectorError) as raised, other.begin():
                    _lock_org(other, org)
                assert raised.value.status_code == 503
                assert raised.value.code == "COLLECTOR_BUSY"
                assert time.perf_counter() - started < 3


def _direct_database_calls(function: ast.AsyncFunctionDef) -> list[int]:
    # Calls inside a lambda or nested ``def`` run where that callable is
    # invoked (run_in_threadpool); only the coroutine's own body is checked.
    deferred = {
        id(inner)
        for node in ast.walk(function)
        if isinstance(node, (ast.Lambda, ast.FunctionDef))
        for inner in ast.walk(node)
    }
    lines = []
    for node in ast.walk(function):
        if id(node) in deferred:
            continue
        if not isinstance(node, ast.Call):
            continue
        target = node.func
        name = (
            target.id
            if isinstance(target, ast.Name)
            else target.attr
            if isinstance(target, ast.Attribute)
            else None
        )
        if name in {"_run", "_machine", "session_factory"}:
            lines.append(node.lineno)
    return lines


@pytest.mark.parametrize("module", _MACHINE_ROUTERS)
def test_async_machine_routes_hand_database_work_to_the_threadpool(
    module: str,
) -> None:
    # A sync Session call inside ``async def`` runs on the event loop and
    # stalls every other request; pass the callable to run_in_threadpool.
    path = Path(repocheck_api.__file__).parent / module
    tree = ast.parse(path.read_text(encoding="utf-8"))
    offenders = {
        node.name: lines
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef)
        and (lines := _direct_database_calls(node))
    }
    assert offenders == {}
