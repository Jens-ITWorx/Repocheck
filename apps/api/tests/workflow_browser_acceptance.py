"""Local production-web workflow proof with an isolated SQLite API fixture.

This supplements, and never substitutes for, managed FULL with real backing
services. It starts only owned loopback processes and cleans its temporary DB.
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlsplit

from fastapi import FastAPI

ROOT = Path(__file__).resolve().parents[3]


def fixture_app() -> FastAPI:
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from repocheck_api.db import Base, build_engine, build_session_factory
    from repocheck_api.main import create_app
    from repocheck_api.scans import jobs, processing
    from repocheck_api.settings import Settings
    from sqlalchemy import DateTime, literal
    from test_scan_v2_ingest import MemoryEvidenceStore

    directory = Path(os.environ["REPOCHECK_WORKFLOW_FIXTURE_DIR"]).resolve()
    if not directory.is_dir() or not directory.name.startswith("vulnweave-workflow-"):
        raise ValueError("An owned temporary fixture directory is required")
    database_url = f"sqlite+pysqlite:///{(directory / 'workflow.db').as_posix()}"
    engine = build_engine(database_url)
    Base.metadata.create_all(engine)
    sessions = build_session_factory(engine)
    store = MemoryEvidenceStore()
    scenario = os.environ.get("REPOCHECK_WORKFLOW_SCENARIO", "workflow")
    if scenario not in {"workflow", "demo"}:
        raise ValueError("A fixed owned browser scenario is required")

    def database_clock():
        return literal(datetime.now(UTC).replace(tzinfo=None), type_=DateTime())

    settings = Settings(database_url=database_url, local_org_name="Workflow fixture")
    if scenario == "demo":
        from pydantic import SecretStr
        from repocheck_api.demo.dataset import (
            DEMO_EVIDENCE_PROFILE,
            DEMO_ORGANISATION_NAME,
            DEMO_ORGANISATION_SLUG,
        )
        from repocheck_api.demo.seed import seed_demo

        seed_clocks = jobs.func, processing.func
        try:
            for module in (jobs, processing):
                setattr(module, "func", SimpleNamespace(clock_timestamp=database_clock))  # noqa: B010 - owned SQLite fixture only
            seed_demo(
                sessions,
                store,
                secret_hmac_key_hex=SecretStr("ab" * 32),
                secret_hmac_key_id="owned-browser-demo-key",
                story_profile=DEMO_EVIDENCE_PROFILE,
            )
        finally:
            jobs.func, processing.func = seed_clocks
        settings = Settings(
            database_url=database_url,
            local_org_name=DEMO_ORGANISATION_NAME,
            local_org_slug=DEMO_ORGANISATION_SLUG,
        )
    application = create_app(
        settings,
        engine=engine,
        session_factory=sessions,
        evidence_store=store,
    )
    original_lifespan = application.router.lifespan_context

    @asynccontextmanager
    async def fixture_lifespan(app: FastAPI):
        # The normal durable queue claim path is authoritative; Redis wakeups
        # are unnecessary in this isolated, single-worker SQLite fixture.
        # PostgreSQL clock expressions are substituted only for this lifespan.
        clocks = jobs.func, processing.func

        stopped = threading.Event()

        def worker() -> None:
            for _ in range(3000):
                if stopped.wait(0.1):
                    return
                try:
                    with sessions() as session, session.begin():
                        lease = jobs.claim_job(session)
                    if lease is not None:
                        processing.process_job(sessions, store, lease)
                except Exception:
                    # Fail the fixture without logging scanner payloads.
                    app.state.fixture_worker_failed = True
                    return
            app.state.fixture_worker_failed = True

        for module in (jobs, processing):
            setattr(module, "func", SimpleNamespace(clock_timestamp=database_clock))  # noqa: B010 - scoped fixture clock substitute
        thread = threading.Thread(
            target=worker, name="workflow-fixture-worker", daemon=True
        )
        app.state.fixture_worker = thread
        app.state.fixture_worker_failed = False
        try:
            async with original_lifespan(app):
                if scenario == "workflow":
                    # Pre-provisioned local membership for the management UI;
                    # no identity-provisioning product endpoint is introduced.
                    from repocheck_api.identity.auth import Actor
                    from repocheck_api.models import (
                        Organisation,
                        OrganisationMembership,
                        User,
                    )
                    from repocheck_api.scan_provenance.service import create_project
                    from sqlalchemy import select

                    with sessions.begin() as session:
                        org = session.scalar(
                            select(Organisation).where(
                                Organisation.slug == settings.local_org_slug
                            )
                        )
                        admin = session.scalar(
                            select(User).where(
                                User.external_subject == settings.local_admin_subject
                            )
                        )
                        if org is None or admin is None:
                            raise RuntimeError(
                                "Owned workflow identity was not bootstrapped"
                            )
                        member = User(
                            external_subject="workflow-access-target",
                            display_name="Workflow access member",
                        )
                        session.add(member)
                        session.flush()
                        session.add(
                            OrganisationMembership(
                                organisation_id=org.id, user_id=member.id, role="viewer"
                            )
                        )
                        session.flush()
                        create_project(
                            session,
                            Actor("user", admin.id, org.id, "administrator"),
                            slug="workflow-access",
                            name="Workflow access project",
                        )
                thread.start()
                try:
                    yield
                finally:
                    stopped.set()
                    thread.join(timeout=5)
                    if thread.is_alive():
                        raise RuntimeError("Owned fixture worker did not stop")
                    if app.state.fixture_worker_failed:
                        raise RuntimeError("Owned fixture worker processing failed")
        finally:
            jobs.func, processing.func = clocks
            engine.dispose()

    application.router.lifespan_context = fixture_lifespan
    return application


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def wait_ready(url: str, process: subprocess.Popen[bytes]) -> None:
    parsed = urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise ValueError("Fixture probes require a loopback HTTP origin")
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("The owned fixture process exited before readiness")
        try:
            with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310 - loopback HTTP checked above
                if response.status == 200:
                    return
        except urllib.error.URLError, TimeoutError:
            pass
        time.sleep(0.1)
    raise RuntimeError("The owned fixture process did not become ready")


@contextmanager
def owned_fixture_directory() -> Iterator[str]:
    directory = tempfile.TemporaryDirectory(prefix="vulnweave-workflow-")
    target = Path(directory.name).resolve()
    if target.parent != Path(
        tempfile.gettempdir()
    ).resolve() or not target.name.startswith("vulnweave-workflow-"):
        raise RuntimeError("Unexpected workflow fixture directory")
    try:
        yield str(target)
    finally:
        # Windows may briefly retain a closed child log handle after taskkill.
        # Retry only deletion of this exact, freshly created owned fixture.
        for attempt in range(30):
            try:
                directory.cleanup()
                break
            except PermissionError:
                if attempt == 29:
                    raise
                time.sleep(0.1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", default=shutil.which("node"))
    parser.add_argument("--scenario", choices=("workflow", "demo"), default="workflow")
    arguments = parser.parse_args()
    if not arguments.node or not (ROOT / "apps/web/.next/BUILD_ID").is_file():
        raise SystemExit("Node and a completed production web build are required")
    # No deployment, Git, registry or production credentials enter child servers.
    allowed = {
        "PATH",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "PROGRAMDATA",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "COMSPEC",
        "PATHEXT",
        "NODE_PATH",
        "PLAYWRIGHT_BROWSERS_PATH",
    }
    environment = {
        key: value for key, value in os.environ.items() if key.upper() in allowed
    }
    api_port, web_port = free_port(), free_port()
    while api_port == web_port:
        web_port = free_port()
    api_origin = f"http://127.0.0.1:{api_port}"
    web_origin = f"http://127.0.0.1:{web_port}"
    processes: list[subprocess.Popen[bytes]] = []
    with owned_fixture_directory() as temporary:
        directory = Path(temporary)
        environment.update(
            PYTHONPATH=str(ROOT / "apps/api/src"),
            REPOCHECK_WORKFLOW_FIXTURE_DIR=str(directory),
            REPOCHECK_API_BASE_URL=api_origin,
            REPOCHECK_WEB_ALLOW_DEV_AUTH="true",
            REPOCHECK_WEB_AUTH_MODE="token",
            REPOCHECK_WORKFLOW_BASE_URL=web_origin,
            REPOCHECK_WORKFLOW_PYTHON=sys.executable,
            REPOCHECK_WORKFLOW_SCENARIO=arguments.scenario,
            NEXT_TELEMETRY_DISABLED="1",
        )
        with (
            (directory / "api.log").open("wb") as api_log,
            (directory / "web.log").open("wb") as web_log,
        ):
            try:
                commands: list[tuple[list[str], Path, BinaryIO, str]] = [
                    (
                        [
                            sys.executable,
                            "-m",
                            "uvicorn",
                            "workflow_browser_acceptance:fixture_app",
                            "--factory",
                            "--app-dir",
                            str(Path(__file__).parent),
                            "--host",
                            "127.0.0.1",
                            "--port",
                            str(api_port),
                        ],
                        ROOT,
                        api_log,
                        f"{api_origin}/healthz",
                    ),
                    (
                        [
                            arguments.node,
                            str(ROOT / "node_modules/next/dist/bin/next"),
                            "start",
                            "--hostname",
                            "127.0.0.1",
                            "--port",
                            str(web_port),
                        ],
                        ROOT / "apps/web",
                        web_log,
                        f"{web_origin}/healthz",
                    ),
                ]
                for command, working, log, health in commands:
                    process = subprocess.Popen(  # noqa: S603 - fixed argv, owned loopback fixture, shell=False
                        command,
                        cwd=working,
                        env=environment,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    processes.append(process)
                    wait_ready(health, process)
                subprocess.run(  # noqa: S603 - fixed browser script, shell=False
                    [
                        arguments.node,
                        str(
                            ROOT
                            / "apps/web/tests"
                            / (
                                "demo-browser.mjs"
                                if arguments.scenario == "demo"
                                else "workflow-browser.mjs"
                            )
                        ),
                    ],
                    cwd=ROOT,
                    env=environment,
                    check=True,
                    timeout=240,
                )
            finally:
                for process in reversed(processes):
                    if process.poll() is None:
                        if os.name == "nt":
                            # The Windows venv launcher may own a Python child.
                            # Terminate only this exact owned process tree.
                            subprocess.run(  # noqa: S603 - fixed system tool, exact owned PID
                                [
                                    str(
                                        Path(os.environ["SYSTEMROOT"])
                                        / "System32/taskkill.exe"
                                    ),
                                    "/PID",
                                    str(process.pid),
                                    "/T",
                                    "/F",
                                ],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                check=False,
                                timeout=10,
                            )
                        else:
                            process.terminate()
                        try:
                            process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=10)
                print(
                    "Owned workflow fixture processes stopped; removing the temporary database.",
                    flush=True,
                )
                if sys.exc_info()[0] is not None:
                    print("Owned API fixture failure log:", flush=True)
                    print(
                        (directory / "api.log").read_text(errors="replace")[-18000:],
                        flush=True,
                    )


if __name__ == "__main__":
    main()
