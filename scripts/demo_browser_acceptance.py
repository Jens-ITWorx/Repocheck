"""Isolated browser acceptance for the canonical offline demo dataset.

This entry point deliberately validates the workflow boundary and all three
service aliases before importing the helper that creates a disposable database.
It is not a local preview or a public demo reset mechanism.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import unquote, urlsplit

from qualification_browser_checks import (
    native_browser_environment,
    native_step,
    observed_check,
    read_native_browser_checks,
    retain_native_binary_evidence,
)
from qualification_step_receipts import StepReceiptError, record_counts

ROOT = Path(__file__).resolve().parents[1]
API_TESTS = ROOT / "apps" / "api" / "tests"
READ_SCOPES = ["findings:read", "scans:read", "evidence:read"]
_RUN_ATTEMPT = re.compile(r"vwevidence-[0-9]+-[0-9]+\Z")
_DATABASE_NAME = re.compile(r"[a-zA-Z0-9_]{1,56}_test\Z")
_SUCCESS_OUTPUT = (
    "Managed demo browser acceptance passed; Overview screenshot captured in "
    ".git/evidence/demo-overview.png.\n"
)


class ManagedBoundaryError(RuntimeError):
    """Fixed safe refusal used when the managed runner boundary is absent."""


class AcceptanceError(RuntimeError):
    """Fixed safe failure used by the isolated acceptance harness."""


def _static_boundary_valid(environ: Mapping[str, str], *, platform: str) -> bool:
    try:
        database = urlsplit(environ.get("REPOCHECK_TEST_DATABASE_URL", ""))
        database_name = unquote(database.path.removeprefix("/"))
        storage = urlsplit(environ.get("REPOCHECK_TEST_S3_ENDPOINT", ""))
        queue = urlsplit(environ.get("REPOCHECK_TEST_REDIS_URL", ""))
        valid = (
            platform == "linux"
            and environ.get("GITEA_ACTIONS") == "true"
            and environ.get("REQUESTED_PROFILE") == "full"
            and environ.get("REPOCHECK_TEST_SERVICES") == "1"
            and _RUN_ATTEMPT.fullmatch(
                environ.get("REPOCHECK_TEST_COMPOSE_PROJECT", "")
            )
            is not None
            and database.scheme == "postgresql+psycopg"
            and database.hostname == "postgres"
            and database.port == 5432
            and database.username is not None
            and database.password is not None
            and database.path.startswith("/")
            and "/" not in database_name
            and _DATABASE_NAME.fullmatch(database_name) is not None
            and not database.query
            and not database.fragment
            and storage.scheme == "http"
            and storage.hostname == "minio"
            and storage.port == 9000
            and storage.path in {"", "/"}
            and not storage.username
            and not storage.password
            and not storage.query
            and not storage.fragment
            and queue.scheme == "redis"
            and queue.hostname == "redis"
            and queue.port == 6379
            and queue.path == "/0"
            and not queue.username
            and not queue.password
            and not queue.query
            and not queue.fragment
            and bool(environ.get("REPOCHECK_TEST_S3_ACCESS_KEY"))
            and bool(environ.get("REPOCHECK_TEST_S3_SECRET_KEY"))
        )
    except UnicodeError, TypeError, ValueError:
        return False
    return valid


def require_managed_demo_boundary(
    environ: Mapping[str, str],
    *,
    platform: str,
    service_probe: Callable[[Mapping[str, str]], None],
) -> None:
    """Verify the managed, native, or standalone validation boundary."""
    native = (
        "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ
        or "REPOCHECK_QUALIFICATION_PROVIDER" in environ
    )
    if native:
        from qualification_context import require_native_context

        try:
            if platform != "linux":
                raise ManagedBoundaryError()
            context = require_native_context(environ=environ)
            if context.schema_version != "itworx.native-source-qualification/v2":
                raise ManagedBoundaryError()
        except Exception:
            raise ManagedBoundaryError(
                "Native demo acceptance boundary is required."
            ) from None
    elif (
        "REPOCHECK_STANDALONE_DEMO_PROJECT" in os.environ
        or "REPOCHECK_STANDALONE_DEMO_PROJECT" in environ
    ):
        if str(API_TESTS) not in sys.path:
            sys.path.insert(0, str(API_TESTS))
        from demo_test_support import guard_managed_demo

        try:
            guard_managed_demo(environ, platform=platform)
        except RuntimeError:
            raise ManagedBoundaryError(
                "Standalone demo requires verified Compose services."
            ) from None
    elif not _static_boundary_valid(environ, platform=platform):
        raise ManagedBoundaryError("Managed demo acceptance boundary is required.")
    try:
        service_probe(environ)
    except Exception:
        raise ManagedBoundaryError(
            "Managed demo acceptance services are unavailable."
        ) from None


def _probe_managed_services(environ: Mapping[str, str]) -> None:
    """Read-only reachability checks against the already-attested service aliases."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    database_url = make_url(environ["REPOCHECK_TEST_DATABASE_URL"])
    engine = create_engine(
        database_url,
        pool_pre_ping=False,
        connect_args={"connect_timeout": 3},
    )
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            actual_database: object = connection.execute(
                text("SELECT current_database()")
            ).scalar_one()
            if actual_database != database_url.database:
                raise AcceptanceError("Managed PostgreSQL identity check failed.")
            observed_check("demo.postgres.identity")
    finally:
        engine.dispose()

    endpoint = urlsplit(environ["REPOCHECK_TEST_S3_ENDPOINT"])
    storage = HTTPConnection(endpoint.hostname or "", endpoint.port, timeout=3)
    try:
        storage.request("GET", "/minio/health/ready", headers={"Connection": "close"})
        response = storage.getresponse()
        response.read(4096)
        if response.status != 200:
            raise AcceptanceError("Managed object storage readiness check failed.")
        observed_check("demo.minio.ready")
    finally:
        storage.close()

    import redis

    client = redis.Redis.from_url(
        environ["REPOCHECK_TEST_REDIS_URL"],
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    try:
        if client.ping() is not True:
            raise AcceptanceError("Managed queue readiness check failed.")
        observed_check("demo.redis.ready")
    finally:
        client.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _signal_process_group(process: subprocess.Popen[bytes], signum: int) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signum)
            return
        except ProcessLookupError:
            return
    if process.poll() is None:
        process.terminate() if signum == signal.SIGTERM else process.kill()


@contextmanager
def _owned_process(
    command: list[str], *, environment: dict[str, str]
) -> Iterator[subprocess.Popen[bytes]]:
    process = subprocess.Popen(  # noqa: S603 — command is fixed by internal callers.
        command,
        cwd=ROOT,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        yield process
    finally:
        if process.poll() is None:
            _signal_process_group(process, signal.SIGTERM)
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                _signal_process_group(process, signal.SIGKILL)
                process.wait(timeout=8)


def _wait_http(
    port: int,
    path: str,
    process: subprocess.Popen[bytes],
    *,
    readiness: Callable[[int], bool],
    timeout_seconds: float = 60,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AcceptanceError("An isolated acceptance service exited early.")
        connection = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request("GET", path, headers={"Connection": "close"})
            response = connection.getresponse()
            response.read(1024)
            if readiness(response.status):
                return
        except OSError:
            pass
        finally:
            connection.close()
        time.sleep(0.25)
    raise AcceptanceError("An isolated acceptance service did not become ready.")


def _safe_runtime_environment() -> dict[str, str]:
    environment = os.environ.copy()
    for name in tuple(environment):
        if name.startswith("REPOCHECK_"):
            environment.pop(name, None)
    return environment


def _issue_read_token(session, *, organisation_id: str, name: str) -> str:
    import secrets

    from repocheck_api.identity.auth import hash_service_token
    from repocheck_api.models import ApiToken, ServiceIdentity

    token = secrets.token_urlsafe(32)
    identity = ServiceIdentity(
        organisation_id=organisation_id,
        name=name,
        kind="integration",
    )
    session.add(identity)
    session.flush()
    session.add(
        ApiToken(
            service_identity_id=identity.id,
            token_hash=hash_service_token(token),
            scopes=list(READ_SCOPES),
        )
    )
    return token


def _prepare_browser_identity(context) -> dict[str, str]:
    from repocheck_api.demo.dataset import (
        DEMO_DUMMY_SECRET,
        DEMO_ORGANISATION_ID,
        DEMO_ORGANISATION_NAME,
    )
    from repocheck_api.models import (
        Finding,
        FindingEvent,
        FindingScanAssessment,
        Organisation,
        Project,
        Repository,
        RiskEvaluation,
        Scan,
        new_id,
    )
    from sqlalchemy import select

    expected_projects = {
        "atlas-api": "Atlas API",
        "horizon-web": "Horizon Web",
        "beacon-gateway": "Beacon Gateway",
        "forge-worker": "Forge Worker",
    }
    with context.sessions() as session, session.begin():
        organisation = session.get(Organisation, DEMO_ORGANISATION_ID)
        projects = list(
            session.scalars(
                select(Project)
                .where(Project.organisation_id == DEMO_ORGANISATION_ID)
                .order_by(Project.slug)
            )
        )
        if (
            organisation is None
            or organisation.name != DEMO_ORGANISATION_NAME
            or organisation.mode != "demo"
            or {project.slug: project.name for project in projects} != expected_projects
        ):
            raise AcceptanceError(
                "Canonical demo organisation or project seed is invalid."
            )

        rows = list(
            session.execute(
                select(Finding, Project.slug)
                .join(Repository, Repository.id == Finding.repository_id)
                .join(Project, Project.id == Repository.project_id)
                .where(
                    Finding.organisation_id == DEMO_ORGANISATION_ID,
                    Repository.organisation_id == DEMO_ORGANISATION_ID,
                    Project.organisation_id == DEMO_ORGANISATION_ID,
                )
            )
        )
        atlas_candidates = [
            finding
            for finding, slug in rows
            if slug == "atlas-api" and finding.finding_type == "vulnerability"
        ]
        horizon_candidates = [
            finding
            for finding, slug in rows
            if slug == "horizon-web" and finding.finding_type == "secret"
        ]
        if len(atlas_candidates) != 1 or len(horizon_candidates) != 1:
            raise AcceptanceError("Canonical demo finding seed is invalid.")
        atlas = atlas_candidates[0]
        horizon_secret = horizon_candidates[0]
        events = list(
            session.scalars(
                select(FindingEvent)
                .where(
                    FindingEvent.organisation_id == DEMO_ORGANISATION_ID,
                    FindingEvent.finding_id == atlas.id,
                )
                .order_by(FindingEvent.sequence)
            )
        )
        if atlas.state != "active" or [event.event_kind for event in events] != [
            "new",
            "resolved",
            "regressed",
        ]:
            raise AcceptanceError("Canonical Atlas lifecycle history is invalid.")

        regressed = events[-1]
        assessment = session.get(FindingScanAssessment, regressed.assessment_id)
        scan = session.get(Scan, assessment.scan_id) if assessment is not None else None
        if scan is None or scan.status != "completed" or not scan.evidence_id:
            raise AcceptanceError("Canonical Atlas scan evidence is unavailable.")

        risk = session.scalar(
            select(RiskEvaluation)
            .where(
                RiskEvaluation.organisation_id == DEMO_ORGANISATION_ID,
                RiskEvaluation.finding_id == atlas.id,
            )
            .order_by(RiskEvaluation.evaluated_at.desc(), RiskEvaluation.id.desc())
            .limit(1)
        )
        snapshot = risk.input_snapshot if risk is not None else None
        context_snapshot = (
            snapshot.get("context") if isinstance(snapshot, dict) else None
        )
        contributions = risk.contributions if risk is not None else []
        if (
            not isinstance(context_snapshot, dict)
            or context_snapshot.get("dataMode") != "synthetic"
            or not any(
                item.get("source") == "synthetic_fixture"
                and item.get("status") == "synthetic"
                for item in contributions
                if isinstance(item, dict)
            )
        ):
            raise AcceptanceError(
                "Canonical Atlas synthetic risk evidence is unavailable."
            )

        # These are ephemeral, least-privilege browser identities in the owned
        # disposable database; only hashes are retained in its API token table.
        demo_token = _issue_read_token(
            session,
            organisation_id=DEMO_ORGANISATION_ID,
            name="managed-demo-browser-reader",
        )
        foreign_id = new_id()
        foreign_org = Organisation(
            id=foreign_id,
            slug=f"browser-boundary-{foreign_id.replace('-', '')[:20]}",
            name="Boundary Tenant",
            mode="real",
        )
        session.add(foreign_org)
        session.flush()
        foreign_token = _issue_read_token(
            session,
            organisation_id=foreign_id,
            name="managed-demo-boundary-reader",
        )

        return {
            "organisation_id": DEMO_ORGANISATION_ID,
            "atlas_project_id": next(
                project.id for project in projects if project.slug == "atlas-api"
            ),
            "horizon_project_id": next(
                project.id for project in projects if project.slug == "horizon-web"
            ),
            "atlas_finding_id": atlas.id,
            "atlas_scan_id": scan.id,
            "atlas_evidence_id": scan.evidence_id,
            "horizon_secret_finding_id": horizon_secret.id,
            "canary": DEMO_DUMMY_SECRET,
            "demo_token": demo_token,
            "foreign_token": foreign_token,
            "foreign_organisation_name": foreign_org.name,
        }


def _start_api(port: int, context) -> tuple[list[str], dict[str, str]]:
    environment = _safe_runtime_environment()
    environment.update(
        {
            "PYTHONUNBUFFERED": "1",
            "REPOCHECK_ENV": "production",
            "REPOCHECK_OIDC_ENABLED": "false",
            "REPOCHECK_DATABASE_URL": context.data_url.render_as_string(
                hide_password=False
            ),
            "REPOCHECK_S3_ENDPOINT": context.environment[
                "REPOCHECK_DEMO_S3_ENDPOINT_URL"
            ],
            "REPOCHECK_S3_ACCESS_KEY": context.environment[
                "REPOCHECK_DEMO_S3_ACCESS_KEY"
            ],
            "REPOCHECK_S3_SECRET_KEY": context.environment[
                "REPOCHECK_DEMO_S3_SECRET_KEY"
            ],
            "REPOCHECK_S3_BUCKET": context.bucket,
            "REPOCHECK_S3_REGION": context.environment["REPOCHECK_DEMO_S3_REGION"],
            "REPOCHECK_REDIS_URL": context.environment["REPOCHECK_DEMO_REDIS_URL"],
            "REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX": context.environment[
                "REPOCHECK_DEMO_HMAC_KEY_HEX"
            ],
            "REPOCHECK_SCAN_SECRET_HMAC_KEY_ID": "demo-v1-browser-test-key",
        }
    )
    return (
        [
            sys.executable,
            "-m",
            "uvicorn",
            "repocheck_api.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        environment,
    )


def _start_web(port: int, api_port: int) -> tuple[list[str], dict[str, str]]:
    npm = shutil.which("npm")
    if npm is None:
        raise AcceptanceError("The managed web runtime is unavailable.")
    environment = _safe_runtime_environment()
    environment.update(
        {
            "NEXT_TELEMETRY_DISABLED": "1",
            "REPOCHECK_WEB_AUTH_MODE": "token",
            "REPOCHECK_WEB_ALLOW_DEV_AUTH": "false",
            "REPOCHECK_API_BASE_URL": f"http://127.0.0.1:{api_port}",
        }
    )
    return (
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
            str(port),
        ],
        environment,
    )


def _run_browser(port: int, identity: Mapping[str, str]) -> None:
    node = shutil.which("node")
    if node is None:
        raise AcceptanceError("The managed browser runtime is unavailable.")
    if (
        os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
        == "itworx.native-source-qualification/v2"
    ):
        # Keep the browser's existing safe screenshot suffix without writing to
        # the actual immutable Git metadata. All bytes live in this owned scope.
        with tempfile.TemporaryDirectory(
            prefix="vulnweave-demo-screenshot-", dir="/tmp"
        ) as temporary:
            private = Path(temporary)
            private.chmod(0o700)
            directory = private / ".git" / "evidence"
            directory.mkdir(parents=True, mode=0o700)
            _run_browser_with_screenshot(
                node, port, identity, directory / "demo-overview.png"
            )
        return
    git_metadata = ROOT / ".git"
    if not git_metadata.is_dir() or git_metadata.is_symlink():
        raise AcceptanceError("Managed screenshot evidence storage is unavailable.")
    evidence_directory = git_metadata / "evidence"
    if evidence_directory.is_symlink():
        raise AcceptanceError("Managed screenshot evidence storage is unavailable.")
    evidence_directory.mkdir(exist_ok=True)
    if not evidence_directory.resolve().is_relative_to(git_metadata.resolve()):
        raise AcceptanceError("Managed screenshot evidence storage is unavailable.")
    screenshot = evidence_directory / "demo-overview.png"
    if screenshot.is_symlink() or (screenshot.exists() and not screenshot.is_file()):
        raise AcceptanceError("Managed screenshot evidence storage is unavailable.")
    _run_browser_with_screenshot(node, port, identity, screenshot)


def _run_browser_with_screenshot(
    node: str, port: int, identity: Mapping[str, str], screenshot: Path
) -> None:
    environment = _safe_runtime_environment()
    environment.update(
        {
            "REPOCHECK_DEMO_BROWSER_BASE_URL": f"http://127.0.0.1:{port}",
            "REPOCHECK_DEMO_BROWSER_SCREENSHOT": str(screenshot.resolve()),
            "REPOCHECK_DEMO_BROWSER_TOKEN_A": identity["demo_token"],
            "REPOCHECK_DEMO_BROWSER_TOKEN_B": identity["foreign_token"],
            "REPOCHECK_DEMO_BROWSER_ORG_NAME": "Northstar Labs",
            "REPOCHECK_DEMO_BROWSER_FOREIGN_ORG_NAME": identity[
                "foreign_organisation_name"
            ],
            "REPOCHECK_DEMO_BROWSER_ATLAS_PROJECT": identity["atlas_project_id"],
            "REPOCHECK_DEMO_BROWSER_HORIZON_PROJECT": identity["horizon_project_id"],
            "REPOCHECK_DEMO_BROWSER_ATLAS_FINDING": identity["atlas_finding_id"],
            "REPOCHECK_DEMO_BROWSER_ATLAS_SCAN": identity["atlas_scan_id"],
            "REPOCHECK_DEMO_BROWSER_ATLAS_EVIDENCE": identity["atlas_evidence_id"],
            "REPOCHECK_DEMO_BROWSER_HORIZON_SECRET_FINDING": identity[
                "horizon_secret_finding_id"
            ],
            "REPOCHECK_DEMO_BROWSER_CANARY": identity["canary"],
        }
    )
    try:
        process = subprocess.Popen(  # noqa: S603 — fixed Node entry point, no shell.
            [node, "scripts/demo_browser_acceptance.mjs"],
            cwd=ROOT,
            env=native_browser_environment(environment),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            output, _ = process.communicate(timeout=240)
        except subprocess.TimeoutExpired:
            _signal_process_group(process, signal.SIGTERM)
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                _signal_process_group(process, signal.SIGKILL)
                process.wait(timeout=8)
            raise AcceptanceError("The managed browser acceptance timed out.") from None
    except OSError:
        raise AcceptanceError("The managed browser runtime could not start.") from None
    if (
        process.returncode != 0
        or output.decode("utf-8", errors="replace") != _SUCCESS_OUTPUT
    ):
        diagnostic = output.decode("ascii", errors="replace")
        # Forward only the fixed browser phase and category, never browser errors.
        if re.fullmatch(
            r"Demo browser check failed during (?:browser launch|demo sign-in and accessibility|"
            r"runtime placeholder metadata|safe Overview screenshot|mobile keyboard navigation|"
            r"Atlas project navigation|Atlas lifecycle and risk|Atlas scan and retained evidence|Horizon secret redaction|"
            r"foreign organisation isolation) \((?:assertion|timeout|ambiguous locator|unexpected error)\)\.\n",
            diagnostic,
        ):
            print(diagnostic, end="", file=sys.stderr)
        raise AcceptanceError("The managed demo browser assertions failed.")
    read_native_browser_checks("demo")
    if (
        not screenshot.is_file()
        or screenshot.stat().st_size < 8
        or screenshot.stat().st_size > 15_000_000
    ):
        raise AcceptanceError("The managed Overview screenshot is unavailable.")
    with screenshot.open("rb") as image:
        if image.read(8) != b"\x89PNG\r\n\x1a\n":
            raise AcceptanceError("The managed Overview screenshot is invalid.")
    retain_native_binary_evidence(
        screenshot,
        "demo.overview.png",
        maximum=15_000_000,
        required_magic=b"\x89PNG\r\n\x1a\n",
    )
    observed_check("demo.screenshot.png")


def _demo_main() -> int:
    try:
        require_managed_demo_boundary(
            os.environ,
            platform=sys.platform,
            service_probe=_probe_managed_services,
        )
    except ManagedBoundaryError:
        print(
            "Managed demo browser acceptance refused: managed preflight.",
            file=sys.stderr,
        )
        return 2

    phase = "canonical demo seed"
    try:
        if str(API_TESTS) not in sys.path:
            sys.path.insert(0, str(API_TESTS))
        from demo_test_support import managed_demo_database

        with managed_demo_database() as context:
            observed_check("demo.canonical.seed")
            identity = _prepare_browser_identity(context)
            api_port = _free_port()
            web_port = _free_port()
            api_command, api_environment = _start_api(api_port, context)
            phase = "isolated API startup"
            with _owned_process(
                api_command, environment=api_environment
            ) as api_process:
                _wait_http(
                    api_port,
                    "/readyz",
                    api_process,
                    readiness=lambda status: status == 200,
                )
                web_command, web_environment = _start_web(web_port, api_port)
                phase = "isolated web startup"
                with _owned_process(
                    web_command, environment=web_environment
                ) as web_process:
                    _wait_http(
                        web_port,
                        "/",
                        web_process,
                        readiness=lambda status: 200 <= status < 400,
                    )
                    phase = "browser acceptance"
                    _run_browser(web_port, identity)
    except Exception:
        print(
            f"Managed demo browser acceptance failed during {phase}.",
            file=sys.stderr,
        )
        return 1

    print(_SUCCESS_OUTPUT, end="", flush=True)
    return 0


def main() -> int:
    if (
        os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
        != "itworx.native-source-qualification/v2"
    ):
        return _demo_main()
    try:
        with native_step("demo"):
            result = _demo_main()
            if result:
                record_counts(0, 1, 0)
            return result
    except StepReceiptError:
        print("Native demo receipt verification failed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
