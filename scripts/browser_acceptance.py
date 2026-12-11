from __future__ import annotations

import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import pytest
from qualification_browser_checks import (
    native_browser_environment,
    native_step,
    read_native_browser_checks,
    read_native_canvas_failure,
)
from qualification_context import (
    QualificationContextError,
    native_requested,
    require_native_context,
)
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[1]
API_TESTS = ROOT / "apps" / "api" / "tests"
if str(API_TESTS) not in sys.path:
    sys.path.insert(0, str(API_TESTS))

import test_findings_processing as processing  # noqa: E402
from repocheck_api.identity.auth import hash_service_token  # noqa: E402
from repocheck_api.models import (  # noqa: E402
    ApiToken,
    Finding,
    Organisation,
    Project,
    Scan,
)
from scan_test_support import ScanServiceContext, isolated_scan_services  # noqa: E402
from test_scan_v2_ingest import build_v2_ingest_fixture  # noqa: E402

READ_SCOPES = ["findings:read", "scans:read", "evidence:read"]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _tail(path: Path, *, lines: int = 120) -> str:
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "<log unavailable>"
    return "\n".join(content[-lines:])


@contextmanager
def _process(
    command: list[str],
    *,
    env: dict[str, str],
    name: str,
) -> Iterator[tuple[subprocess.Popen[bytes], Path]]:
    handle = tempfile.NamedTemporaryFile(
        prefix=f"vulnweave-{name}-", suffix=".log", delete=False
    )
    log_path = Path(handle.name)
    try:
        process = subprocess.Popen(  # noqa: S603 - caller supplies fixed test argv, no shell
            command,
            cwd=ROOT,
            env=env,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    finally:
        handle.close()

    try:
        yield process, log_path
    finally:
        if process.poll() is None:
            if sys.platform == "win32":
                # npm.cmd and the Windows Python launcher keep descendants alive
                # when only their wrapper is terminated (including SWC DLL locks).
                subprocess.run(  # noqa: S603 - fixed system tool and owned child PID
                    [
                        str(
                            Path(os.environ.get("SystemRoot", r"C:\Windows"))
                            / "System32"
                            / "taskkill.exe"
                        ),
                        "/PID",
                        str(process.pid),
                        "/T",
                        "/F",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            else:
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if sys.platform == "win32":
                    process.kill()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)


def _wait_http(
    url: str,
    process: subprocess.Popen[bytes],
    log_path: Path,
    *,
    timeout: float = 60.0,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"process exited before {url} became ready\n{_tail(log_path)}"
            )
        try:
            with urlopen(url, timeout=2) as response:  # noqa: S310 - owned loopback HTTP fixture
                if 200 <= response.status < 500:
                    return
        except OSError, URLError:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {url}\n{_tail(log_path)}")


def _seed(
    services: ScanServiceContext,
    *,
    suffix: str,
) -> dict[str, str]:
    patcher = pytest.MonkeyPatch()
    try:
        fixture = build_v2_ingest_fixture(
            services.sessions,
            report=processing._all_types_report(),
        )
        token = secrets.token_urlsafe(32)
        organisation_name = f"Browser Acceptance {suffix}"
        project_name = f"Browser Project {suffix}"

        with services.sessions() as session, session.begin():
            organisation = session.get(Organisation, fixture.organisation_id)
            project = session.get(Project, fixture.project_id)
            if organisation is None or project is None:
                raise RuntimeError("Browser acceptance inventory seed is missing.")
            organisation.name = organisation_name
            organisation.mode = "real"
            project.name = project_name
            session.add(
                ApiToken(
                    service_identity_id=fixture.uploader_id,
                    token_hash=hash_service_token(token),
                    scopes=READ_SCOPES,
                )
            )

        processing._set_tracking(services.sessions, fixture, tracked=True)
        scan_id = processing._process_fixture(
            services.sessions,
            fixture,
            services.store,
            patcher,
            queue=services.queue,
        )

        with services.sessions() as session:
            finding = session.scalar(
                select(Finding)
                .where(Finding.organisation_id == fixture.organisation_id)
                .order_by(Finding.finding_type, Finding.id)
            )
            scan = session.get(Scan, scan_id)
            if finding is None or scan is None:
                raise RuntimeError("Browser acceptance scan evidence is missing.")

        return {
            "token": token,
            "organisation_name": organisation_name,
            "project_name": project_name,
            "project_id": fixture.project_id,
            "scan_id": scan_id,
            "finding_id": finding.id,
            "evidence_id": scan.evidence_id,
        }
    finally:
        patcher.undo()


def _run_browser(
    base_url: str, primary: dict[str, str], foreign: dict[str, str]
) -> None:
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("node was not found on PATH")

    env = os.environ.copy()
    env.update(
        {
            "REPOCHECK_BROWSER_BASE_URL": base_url,
            "REPOCHECK_BROWSER_TOKEN_A": primary["token"],
            "REPOCHECK_BROWSER_TOKEN_B": foreign["token"],
            "REPOCHECK_BROWSER_ORG_A": primary["organisation_name"],
            "REPOCHECK_BROWSER_ORG_B": foreign["organisation_name"],
            "REPOCHECK_BROWSER_PROJECT_NAME_A": primary["project_name"],
            "REPOCHECK_BROWSER_PROJECT_NAME_B": foreign["project_name"],
            "REPOCHECK_BROWSER_PROJECT_A": primary["project_id"],
            "REPOCHECK_BROWSER_PROJECT_B": foreign["project_id"],
            "REPOCHECK_BROWSER_SCAN_A": primary["scan_id"],
            "REPOCHECK_BROWSER_FINDING_A": primary["finding_id"],
            "REPOCHECK_BROWSER_EVIDENCE_A": primary["evidence_id"],
        }
    )
    try:
        subprocess.run(  # noqa: S603 - fixed browser test entrypoint, no shell
            [node, "apps/web/tests/browser-acceptance.mjs"],
            cwd=ROOT,
            env=native_browser_environment(env),
            check=True,
        )
    except subprocess.CalledProcessError:
        read_native_canvas_failure()
        raise
    read_native_browser_checks("browser")


def _require_context(*, require_actions: bool = False) -> None:
    if native_requested():
        try:
            require_native_context()
        except QualificationContextError:
            raise SystemExit("Native qualification context is invalid.") from None
        return
    if os.environ.get("REPOCHECK_TEST_SERVICES") != "1" or (
        require_actions and os.environ.get("GITEA_ACTIONS") != "true"
    ):
        raise SystemExit(
            "browser acceptance requires REPOCHECK_TEST_SERVICES=1 and the isolated "
            "PostgreSQL/MinIO/Redis validation services"
        )


def _browser_main() -> None:
    _require_context()

    npm = shutil.which("npm")
    if npm is None:
        raise SystemExit("npm was not found on PATH")

    with isolated_scan_services() as services:
        primary = _seed(services, suffix="A")
        foreign = _seed(services, suffix="B")

        api_port = _free_port()
        web_port = _free_port()
        api_url = f"http://127.0.0.1:{api_port}"
        web_url = f"http://127.0.0.1:{web_port}"

        api_env = os.environ.copy()
        api_env.update(
            {
                "PYTHONUNBUFFERED": "1",
                "REPOCHECK_ENV": "production",
            }
        )
        web_env = os.environ.copy()
        web_env.update(
            {
                "REPOCHECK_API_BASE_URL": api_url,
                "REPOCHECK_WEB_ALLOW_DEV_AUTH": "false",
            }
        )

        with _process(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "repocheck_api.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(api_port),
            ],
            env=api_env,
            name="api",
        ) as (api_process, api_log):
            _wait_http(f"{api_url}/readyz", api_process, api_log)

            with _process(
                [
                    npm,
                    "run",
                    "start",
                    "-w",
                    "@repocheck/web",
                    "--",
                    "--hostname",
                    "127.0.0.1",
                    "--port",
                    str(web_port),
                ],
                env=web_env,
                name="web",
            ) as (web_process, web_log):
                _wait_http(web_url, web_process, web_log)
                try:
                    _run_browser(web_url, primary, foreign)
                except Exception:
                    print("--- API log tail ---", file=sys.stderr)
                    print(_tail(api_log), file=sys.stderr)
                    print("--- Web log tail ---", file=sys.stderr)
                    print(_tail(web_log), file=sys.stderr)
                    raise

    if native_requested():
        _require_context()
    print("Slice 8 browser acceptance passed.", flush=True)


def main() -> None:
    _require_context()
    with native_step("browser"):
        _browser_main()


if __name__ == "__main__":
    main()
