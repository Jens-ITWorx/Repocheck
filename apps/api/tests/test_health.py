import asyncio
from threading import Event, Lock
from time import monotonic, sleep

import httpx
import pytest
from fastapi.testclient import TestClient
from repocheck_api.readiness import ReadinessProbe
from sqlalchemy.exc import OperationalError


def test_health(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "api"}


def test_readiness(client: TestClient) -> None:
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "service": "api"}


def test_readiness_fails_safely_when_database_is_lost(client, monkeypatch) -> None:
    def unavailable():
        raise OperationalError("SELECT 1", {}, Exception("private database detail"))

    monkeypatch.setattr(client.app.state.engine, "connect", unavailable)
    response = client.get("/readyz")
    assert response.status_code == 503
    assert "private database detail" not in response.text
    assert client.get("/healthz").json() == {"status": "ok", "service": "api"}


@pytest.mark.parametrize("stall_at", ["checkout", "query"])
def test_readiness_is_bounded_and_recovers_after_a_stalled_database_probe(
    client,
    monkeypatch,
    stall_at: str,
) -> None:
    entered = Event()
    release = Event()
    finished = Event()
    count_lock = Lock()
    connect_count = 0
    original_connect = client.app.state.engine.connect

    class ObservedConnection:
        def __init__(
            self, connection, *, stall_query: bool, track_completion: bool
        ) -> None:
            self._connection = connection
            self._stall_query = stall_query
            self._track_completion = track_completion

        def __enter__(self):
            return self

        def __exit__(self, *exc_info) -> None:
            self._connection.close()
            if self._track_completion:
                finished.set()

        def execute(self, statement):
            if self._stall_query:
                entered.set()
                release.wait(timeout=3)
            return self._connection.execute(statement)

    def stalled_connect():
        nonlocal connect_count
        with count_lock:
            connect_count += 1
            current_count = connect_count
        if current_count == 1 and stall_at == "checkout":
            entered.set()
            release.wait(timeout=3)
        connection = original_connect()
        return ObservedConnection(
            connection,
            stall_query=current_count == 1 and stall_at == "query",
            track_completion=current_count == 1,
        )

    monkeypatch.setattr(client.app.state.engine, "connect", stalled_connect)

    async def exercise() -> None:
        # Exercise the actual ASGI routes on one event loop. A synchronous
        # TestClient call in a newly started caller thread also times its portal
        # dispatch, which can consume the budget before the request reaches ASGI.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=client.app),
            base_url="http://testserver",
        ) as http:
            started_at = monotonic()
            first_probe = asyncio.create_task(http.get("/readyz"))
            try:
                assert await asyncio.to_thread(entered.wait, 1)
                health_started_at = monotonic()
                assert (await http.get("/healthz")).json() == {
                    "status": "ok",
                    "service": "api",
                }
                assert monotonic() - health_started_at < 0.3
                assert not first_probe.done()

                first_response = await asyncio.wait_for(first_probe, timeout=1.5)
                assert first_response.status_code == 503
                assert "Database unavailable" in first_response.text
                assert "private" not in first_response.text
                assert monotonic() - started_at < 1.8

                for _ in range(3):
                    repeated_started_at = monotonic()
                    repeated_response = await http.get("/readyz")
                    assert repeated_response.status_code == 503
                    assert monotonic() - repeated_started_at < 0.5
                with count_lock:
                    assert connect_count == 1
            finally:
                release.set()
                if not first_probe.done():
                    await asyncio.wait_for(first_probe, timeout=1.5)

    asyncio.run(exercise())

    assert finished.wait(timeout=1)
    deadline = monotonic() + 1
    while monotonic() < deadline:
        recovered = client.get("/readyz")
        if recovered.status_code == 200:
            break
        sleep(0.01)
    assert recovered.status_code == 200
    assert recovered.json() == {"status": "ready", "service": "api"}


@pytest.mark.parametrize("stall_at", ["checkout", "query"])
@pytest.mark.parametrize("stop_mode", ["timeout", "cancel"])
def test_late_database_errors_are_consumed_and_probe_slot_is_retained(
    client,
    monkeypatch,
    stall_at: str,
    stop_mode: str,
) -> None:
    entered = Event()
    release = Event()
    finished = Event()
    count_lock = Lock()
    connect_count = 0
    loop_errors = []
    engine = client.app.state.engine
    original_connect = engine.connect

    class FailingQueryConnection:
        def __init__(self, connection) -> None:
            self._connection = connection

        def __enter__(self):
            return self

        def __exit__(self, *exc_info) -> None:
            self._connection.close()
            if exc_info[0] is not None:
                finished.set()

        def execute(self, statement):
            entered.set()
            release.wait(timeout=3)
            raise RuntimeError("late private database marker")

    def failing_connect():
        nonlocal connect_count
        with count_lock:
            connect_count += 1
            current_count = connect_count
        if current_count > 1:
            return original_connect()
        if stall_at == "checkout":
            entered.set()
            release.wait(timeout=3)
            finished.set()
            raise RuntimeError("late private database marker")
        return FailingQueryConnection(original_connect())

    monkeypatch.setattr(engine, "connect", failing_connect)

    async def exercise() -> None:
        probe = ReadinessProbe(engine)
        asyncio.get_running_loop().set_exception_handler(
            lambda _loop, context: loop_errors.append(context)
        )
        try:
            if stop_mode == "timeout":
                assert not await probe.check(timeout_seconds=0.02)
            else:
                pending = asyncio.create_task(probe.check(timeout_seconds=5))
                assert await asyncio.to_thread(entered.wait, 1)
                pending.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await pending

            assert entered.is_set()
            assert not await probe.check(timeout_seconds=0.5)
            with count_lock:
                assert connect_count == 1

            release.set()
            assert await asyncio.to_thread(finished.wait, 1)
            deadline = monotonic() + 1
            recovered = False
            while monotonic() < deadline and not recovered:
                recovered = await probe.check(timeout_seconds=0.5)
                if not recovered:
                    await asyncio.sleep(0.01)
            assert recovered
            await asyncio.sleep(0.05)
            assert loop_errors == []
        finally:
            release.set()
            probe.close()

    asyncio.run(exercise())


def test_metadata(client: TestClient) -> None:
    response = client.get("/api/v1/meta")
    assert response.status_code == 200
    assert response.json()["name"] == "Repocheck"
    assert response.json()["phase"] == "v0.1-slice8"
