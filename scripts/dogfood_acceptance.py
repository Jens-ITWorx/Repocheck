"""Real public-ingest dogfooding, executable only by isolated managed FULL CI.

Importing this module performs no scanner, network, service or browser work.
Environment guards prevent accidental use; the workflow establishes ownership
of the disposable backing services. They are not an authentication mechanism.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, cast
from urllib.parse import urlsplit

from pydantic import SecretStr
from qualification_browser_checks import (
    NATIVE_BROWSER_CACHE,
    native_browser_environment,
    native_step,
    observed_check,
    read_native_browser_checks,
)
from qualification_step_receipts import StepReceiptError, record_counts, write_evidence

if TYPE_CHECKING:
    from dogfood_scanner import PreparedDogfoodScan
    from scan_test_support import ScanServiceContext

ROOT = Path(__file__).resolve().parents[1]
API_TESTS = ROOT / "apps" / "api" / "tests"
WORKER_QUEUE = "vulnweave:scan-jobs:v1"
ORG_NAME = "Repocheck dogfood"
FOREIGN_ORG_NAME = "Dogfood isolated boundary"
READ_SCOPES = ("scans:read", "findings:read", "evidence:read")
# Provisioning and running are separate identities: a service never grants
# trust to itself.
PROVISIONER_SCOPES = ("inventory:write", "scan-profiles:write")
WRITE_SCOPES = (
    "inventory:write",
    "scan-runs:write",
    "scan-receipts:write",
    "scans:ingest",
)
MAX_REPORT_BYTES = 104_857_600
SAFE_ERROR_CODES = frozenset(
    {
        "MANAGED_CONTEXT_REQUIRED",
        "INVALID_INPUT",
        "INVALID_CONFIGURATION",
        "DOWNLOAD_FAILED",
        "ARCHIVE_INVALID",
        "PROCESS_FAILED",
        "DATABASE_INVALID",
        "REPORT_INVALID",
        "CLEANUP_FAILED",
        "BOUNDARY_REQUIRED",
        "INVALID_ORIGIN",
        "IDENTITY_DENIED",
        "PUBLIC_API_REJECTED",
        "PUBLIC_API_UNAVAILABLE",
        "PUBLIC_API_RESPONSE_INVALID",
        "RUN_WINDOW_INVALID",
    }
)


def _managed_context_allowed() -> bool:
    """Require the exact managed FULL aliases, never local service addresses."""
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        from qualification_context import require_native_context

        try:
            context = require_native_context(environ=os.environ)
            return context.schema_version == "itworx.native-source-qualification/v2"
        except ValueError:
            return False
    try:
        database = urlsplit(os.environ.get("REPOCHECK_TEST_DATABASE_URL", ""))
        storage = urlsplit(os.environ.get("REPOCHECK_TEST_S3_ENDPOINT", ""))
        redis = urlsplit(os.environ.get("REPOCHECK_TEST_REDIS_URL", ""))
        aliases = (
            database.scheme == "postgresql+psycopg"
            and database.hostname == "postgres"
            and database.port in {None, 5432}
            and database.path.endswith("_test")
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
            and redis.scheme == "redis"
            and redis.hostname == "redis"
            and redis.port in {None, 6379}
            and redis.path in {"", "/0"}
            and not redis.query
            and not redis.fragment
        )
    except ValueError:
        return False
    return (
        sys.platform == "linux"
        and os.environ.get("GITEA_ACTIONS") == "true"
        and os.environ.get("REQUESTED_PROFILE") == "full"
        and os.environ.get("REPOCHECK_TEST_SERVICES") == "1"
        and re.fullmatch(
            r"vwevidence-[0-9]+-[0-9]+",
            os.environ.get("REPOCHECK_TEST_COMPOSE_PROJECT", ""),
        )
        is not None
        and aliases
    )


@dataclass(frozen=True, slots=True)
class _Identity:
    organisation_id: str
    service_id: str
    token: SecretStr = field(repr=False)


@dataclass(slots=True)
class _Phase:
    name: str = "preflight"


def _provision_identity(
    services: Any,
    *,
    name: str,
    scopes: tuple[str, ...],
    organisation_id: str | None = None,
) -> _Identity:
    """Bootstrap identity only; inventory and scans must use public HTTP."""
    from repocheck_api.identity.auth import hash_service_token
    from repocheck_api.models import ApiToken, Organisation, ServiceIdentity, new_id

    token = secrets.token_urlsafe(40)
    with services.sessions() as session, session.begin():
        if organisation_id is None:
            organisation_id = new_id()
            session.add(
                Organisation(
                    id=organisation_id,
                    name=name,
                    slug=f"dogfood-{secrets.token_hex(12)}",
                    mode="real",
                )
            )
            session.flush()
        service_id = new_id()
        session.add(
            ServiceIdentity(
                id=service_id,
                organisation_id=organisation_id,
                name=f"managed-dogfood-{secrets.token_hex(8)}",
                kind="ci",
            )
        )
        session.flush()
        session.add(
            ApiToken(
                service_identity_id=service_id,
                token_hash=hash_service_token(token),
                scopes=list(scopes),
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
    return _Identity(organisation_id, service_id, SecretStr(token))


def _process_environment(home: Path) -> dict[str, str]:
    """Do not inherit provider, registry, Git, CI or shell credentials."""
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "NEXT_TELEMETRY_DISABLED": "1",
        "REPOCHECK_ENV": "production",
        "REPOCHECK_OIDC_ENABLED": "false",
    }
    for key in (
        "REPOCHECK_DATABASE_URL",
        "REPOCHECK_S3_ENDPOINT",
        "REPOCHECK_S3_ACCESS_KEY",
        "REPOCHECK_S3_SECRET_KEY",
        "REPOCHECK_S3_BUCKET",
        "REPOCHECK_S3_REGION",
        "REPOCHECK_EVIDENCE_MAX_BYTES",
        "REPOCHECK_REDIS_URL",
    ):
        if key in os.environ:
            environment[key] = os.environ[key]
    return environment


def _web_environment(home: Path, api_origin: str) -> dict[str, str]:
    """The web runtime receives no database, storage, queue or scanner secrets."""
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "NODE_ENV": "production",
        "NEXT_TELEMETRY_DISABLED": "1",
        "REPOCHECK_API_BASE_URL": api_origin,
        "REPOCHECK_WEB_ALLOW_DEV_AUTH": "false",
        "REPOCHECK_WEB_AUTH_MODE": "token",
    }


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


@contextmanager
def _owned_worker_queue(services: Any) -> Iterator[None]:
    if services.redis_client.exists(WORKER_QUEUE) != 0:
        raise RuntimeError
    try:
        yield
    finally:
        # This also runs when a public ingest request fails after its SQL commit.
        # Verify ownership before touching the fixed production worker wakeup key.
        _clear_owned_queue(services)


@contextmanager
def _managed_process(
    command: list[str], environment: dict[str, str]
) -> Iterator[_ManagedChild]:
    from worker_runtime_acceptance import _BoundedLog

    # Calls are fixed, reviewed commands below; no shell or operator arguments.
    process = subprocess.Popen(  # noqa: S603
        command,
        cwd=ROOT,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    child = _ManagedChild(process)
    log = None
    try:
        if process.stdout is None:
            raise RuntimeError
        log = _BoundedLog(cast(BinaryIO, process.stdout))
        yield child
    finally:
        try:
            # The leader stays unreaped until the private group has received
            # both signals. Its PID cannot be recycled into another group.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
            timed_out = False
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                timed_out = True
            finally:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
            if timed_out:
                raise RuntimeError
        finally:
            try:
                if log is not None:
                    log.close()
            finally:
                if process.stdout is not None:
                    with suppress(OSError):
                        process.stdout.close()


@dataclass
class _ManagedChild:
    """Observe Linux child exit without reaping its private group leader."""

    _process: subprocess.Popen[bytes] = field(repr=False)

    def poll(self) -> int | None:
        result = os.waitid(
            os.P_PID,
            self._process.pid,
            os.WEXITED | os.WNOHANG | os.WNOWAIT,
        )
        if result is None:
            return None
        if result.si_code == os.CLD_EXITED:
            return int(result.si_status)
        if result.si_code in {os.CLD_KILLED, os.CLD_DUMPED}:
            return -int(result.si_status)
        raise RuntimeError

    def wait(self, *, timeout: float) -> int:
        deadline = time.monotonic() + timeout
        while True:
            code = self.poll()
            if code is not None:
                return code
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("managed child", timeout)
            time.sleep(0.02)


def _wait_http(url: str, process: _ManagedChild) -> None:
    import httpx

    deadline = time.monotonic() + 90
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=2) as client:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError
            try:
                response = client.get(url)
                if response.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
    raise RuntimeError


def _snapshot(services: Any, organisation_id: str, scan_id: str) -> dict[str, Any]:
    from repocheck_api.models import (
        EvidenceObject,
        Finding,
        IssuedScanRun,
        Observation,
        Project,
        Repository,
        Scan,
        ScanProcessingJob,
    )
    from sqlalchemy import func, select

    with services.sessions() as session:
        scan = session.scalar(
            select(Scan).where(
                Scan.organisation_id == organisation_id, Scan.id == scan_id
            )
        )
        if scan is None:
            raise RuntimeError
        evidence = session.get(EvidenceObject, scan.evidence_id)
        job = session.scalar(
            select(ScanProcessingJob).where(ScanProcessingJob.scan_id == scan_id)
        )
        issued = session.get(IssuedScanRun, scan.issued_run_id)
        repository = (
            session.get(Repository, issued.repository_id)
            if issued is not None
            else None
        )
        project = (
            session.get(Project, repository.project_id)
            if repository is not None
            else None
        )
        if (
            evidence is None
            or job is None
            or project is None
            or issued is None
            or repository is None
            or issued.organisation_id != organisation_id
            or repository.organisation_id != organisation_id
            or project.organisation_id != organisation_id
        ):
            raise RuntimeError
        finding_ids = list(
            session.scalars(
                select(Finding.id)
                .where(Finding.organisation_id == organisation_id)
                .order_by(Finding.id)
                .limit(1000)
            )
        )
        finding_count = int(
            session.scalar(
                select(func.count())
                .select_from(Finding)
                .where(Finding.organisation_id == organisation_id)
            )
            or 0
        )
        count = int(
            session.scalar(
                select(func.count())
                .select_from(Observation)
                .where(Observation.scan_id == scan_id)
            )
            or 0
        )
        return {
            "scanId": scan.id,
            "status": scan.status,
            "projectId": project.id,
            "projectName": project.name,
            "organisationId": scan.organisation_id,
            "evidenceId": evidence.id,
            "evidenceOrganisationId": evidence.organisation_id,
            "evidenceImmutable": evidence.immutable,
            "evidenceSha256": evidence.sha256,
            "evidenceSize": evidence.size_bytes,
            "evidenceObjectKey": evidence.object_key,
            "originalReportDigest": scan.report_digest,
            "retainedReportDigest": scan.retained_report_digest,
            "jobStatus": job.status,
            "jobId": job.id,
            "jobAttempts": job.attempts,
            "published": job.last_published_at is not None,
            "observationCount": count,
            "findingIds": finding_ids,
            "findingCount": finding_count,
        }


def _wait_completed(
    services: Any,
    worker: subprocess.Popen[bytes],
    organisation_id: str,
    scan_id: str,
) -> dict[str, Any]:
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        if worker.poll() is not None:
            raise RuntimeError
        snapshot = _snapshot(services, organisation_id, scan_id)
        if snapshot["status"] == "failed" or snapshot["jobStatus"] == "failed":
            raise RuntimeError
        if snapshot["status"] == "completed" and snapshot["jobStatus"] == "completed":
            if (
                snapshot["jobAttempts"] < 1
                or snapshot["published"] is not True
                or services.redis_client.llen(WORKER_QUEUE) != 0
            ):
                raise RuntimeError
            return snapshot
        time.sleep(0.3)
    raise RuntimeError


def _verify_evidence(services: Any, snapshot: Mapping[str, Any]) -> None:
    sha = snapshot["evidenceSha256"]
    size = snapshot["evidenceSize"]
    org = snapshot["organisationId"]
    if (
        snapshot["evidenceImmutable"] is not True
        or snapshot["evidenceOrganisationId"] != org
        or not isinstance(sha, str)
        or re.fullmatch(r"[0-9a-f]{64}", sha) is None
        or type(size) is not int
        or not 0 < size <= MAX_REPORT_BYTES
        or snapshot["retainedReportDigest"] != f"sha256:{sha}"
        or snapshot["evidenceObjectKey"] != f"{org}/{sha[:2]}/{sha}"
    ):
        raise RuntimeError
    digest = hashlib.sha256()
    actual_size = 0
    with services.store.get_verified(
        snapshot["evidenceObjectKey"],
        sha256=sha,
        size_bytes=size,
        max_bytes=MAX_REPORT_BYTES,
    ) as retained:
        while chunk := retained.read(64 * 1024):
            digest.update(chunk)
            actual_size += len(chunk)
            if actual_size > size:
                raise RuntimeError
    if digest.hexdigest() != sha or actual_size != size:
        raise RuntimeError


def _save_manifest(manifest: Mapping[str, Any]) -> str:
    """Retain only bounded public provenance, never scanner reports or tokens."""
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    if not 0 < len(raw) <= 65_536:
        raise RuntimeError
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        from qualification_context import require_native_context

        context = require_native_context()
        if context.schema_version != "itworx.native-source-qualification/v2":
            raise RuntimeError
        # The native snapshot's Git metadata is Root-owned and readonly. Bind
        # the actual public bytes to this step's fixed private output instead.
        write_evidence("dogfood.public-provenance.json", dict(manifest))
        print(f"REPOCHECK_PUBLIC_PROVENANCE {raw.decode('ascii')}")
        return hashlib.sha256(raw).hexdigest()
    git_root = ROOT / ".git"
    if git_root.is_symlink() or not git_root.is_dir():
        raise RuntimeError
    directory = git_root / "evidence"
    if directory.is_symlink():
        raise RuntimeError
    directory.mkdir(mode=0o700, exist_ok=True)
    destination = directory / "dogfood-provenance.json"
    if destination.exists() or destination.is_symlink():
        raise RuntimeError
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
    # CI workspaces are disposable. Retain the same bounded, public-only
    # identities/counts in the job log so the digest can be checked afterwards.
    print(f"REPOCHECK_PUBLIC_PROVENANCE {raw.decode('ascii')}")
    return hashlib.sha256(raw).hexdigest()


def _dogfood_main(argv: Sequence[str] | None = None) -> int:
    if not _managed_context_allowed():
        print(
            "Dogfood acceptance requires isolated managed Linux FULL validation.",
            file=sys.stderr,
        )
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--release-gate",
        action="store_true",
        help="Also require the managed backup/restore and six-image artifact checks.",
    )
    arguments = parser.parse_args(argv)
    if (
        os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
        == "itworx.native-source-qualification/v2"
        and not arguments.release_gate
    ):
        print("Native dogfood qualification requires --release-gate.", file=sys.stderr)
        return 2
    phase = _Phase()
    try:
        _run_acceptance(phase, release_gate=arguments.release_gate)
    except KeyboardInterrupt:
        print("Dogfood acceptance interrupted.", file=sys.stderr)
        return 130
    except BaseException as error:
        code = getattr(error, "code", None)
        safe_code = (
            code if type(code) is str and code in SAFE_ERROR_CODES else "UNVERIFIED"
        )
        print(
            f"Dogfood acceptance failed during {phase.name} ({safe_code}); private diagnostics are redacted.",
            file=sys.stderr,
        )
        return 1
    print(
        "PASS: actual Trivy scan traversed public ingest, worker, retained evidence and browser."
    )
    if arguments.release_gate:
        print(
            "PASS: disposable backup/restore and candidate image/SBOM checks completed; security approval and production deployment remain separate."
        )
    return 0


def _run_acceptance(phase: _Phase, *, release_gate: bool = False) -> None:
    from dogfood_ingest import (
        cancel_public_run,
        complete_public_ingest,
        prepare_public_run,
    )
    from dogfood_scanner import prepare_dogfood_scan, run_dogfood_scan
    from worker_runtime_acceptance import (
        _assert_live_health_cli,
        _assert_marker_absent,
        _assert_unhealthy_health_cli,
        _read_live_marker,
        _stop_worker,
        _worker_process,
    )

    if str(API_TESTS) not in sys.path:
        sys.path.insert(0, str(API_TESTS))
    from repocheck_worker import health as worker_health
    from scan_test_support import isolated_scan_services

    phase.name = "source identity"
    revision, source_ref = _source_identity()
    node = shutil.which("node")
    if node is None:
        raise RuntimeError
    marker = worker_health.HEALTH_MARKER_PATH
    _assert_marker_absent(marker)
    browser_cache = (
        Path(NATIVE_BROWSER_CACHE)
        if os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
        == "itworx.native-source-qualification/v2"
        else Path.home() / ".cache" / "ms-playwright"
    )
    phase.name = "scanner and isolated service preparation"
    with (
        prepare_dogfood_scan(ROOT, revision, source_ref=source_ref) as preparation,
        tempfile.TemporaryDirectory(prefix="vulnweave-dogfood-runtime-") as temporary,
        isolated_scan_services() as services,
        _owned_worker_queue(services),
    ):
        phase.name = "offline identity bootstrap"
        writer = _provision_identity(services, name=ORG_NAME, scopes=WRITE_SCOPES)
        provisioner = _provision_identity(
            services,
            name=ORG_NAME,
            scopes=PROVISIONER_SCOPES,
            organisation_id=writer.organisation_id,
        )
        reader = _provision_identity(
            services,
            name=ORG_NAME,
            scopes=READ_SCOPES,
            organisation_id=writer.organisation_id,
        )
        foreign = _provision_identity(
            services, name=FOREIGN_ORG_NAME, scopes=READ_SCOPES
        )
        environment = _process_environment(Path(temporary))
        environment.update(
            {
                "REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX": secrets.token_hex(32),
                "REPOCHECK_SCAN_SECRET_HMAC_KEY_ID": "managed-dogfood-key-v1",
                "REPOCHECK_SCAN_JOB_LEASE_SECONDS": "300",
                "REPOCHECK_WORKER_POLL_SECONDS": "1",
            }
        )
        api_port = _free_port()
        api_origin = f"http://127.0.0.1:{api_port}"
        phase.name = "private API readiness"
        with _managed_process(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "repocheck_api.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(api_port),
                "--no-access-log",
            ],
            environment,
        ) as api:
            _wait_http(f"{api_origin}/readyz", api)
            phase.name = "public inventory and issued scan run"
            prepared = prepare_public_run(
                api_origin,
                writer.token,
                organisation_id=writer.organisation_id,
                service_identity_id=writer.service_id,
                provisioner_credential=provisioner.token,
                provisioner_identity_id=provisioner.service_id,
                scan_preparation=preparation,
                source_ref=source_ref,
            )
            try:
                phase.name = "actual Trivy execution"
                actual = run_dogfood_scan(preparation)
                observed_check("dogfood.scanner.executed_and_bound")
                phase.name = "public receipt and multipart ingest"
                ingested = complete_public_ingest(
                    api_origin,
                    writer.token,
                    reader.token,
                    prepared=prepared,
                    scan_result=actual,
                )
            except BaseException:
                with suppress(Exception):
                    cancel_public_run(api_origin, writer.token, prepared=prepared)
                raise
            try:
                phase.name = "actual worker execution"
                with _worker_process(
                    environment, marker_path=marker, health_module=worker_health
                ) as (worker, start_ticks):
                    snapshot = _wait_completed(
                        services, worker, writer.organisation_id, ingested.scan_id
                    )
                    if (
                        snapshot["projectId"] != ingested.project_id
                        or snapshot["evidenceId"] != ingested.evidence_id
                        or snapshot["originalReportDigest"]
                        != f"sha256:{actual.report_sha256}"
                    ):
                        raise RuntimeError
                    phase.name = "retained evidence verification"
                    _verify_evidence(services, snapshot)
                    observed_check("dogfood.retained_evidence_verified")
                    _read_live_marker(
                        worker,
                        process_start_ticks=start_ticks,
                        marker_path=marker,
                        health_module=worker_health,
                    )
                    _assert_live_health_cli(environment)
                    if _stop_worker(worker) != 0:
                        raise RuntimeError
                    _assert_marker_absent(marker)
                    _assert_unhealthy_health_cli(environment)
                phase.name = "production web readiness"
                web_port = _free_port()
                while web_port == api_port:
                    web_port = _free_port()
                web_origin = f"http://127.0.0.1:{web_port}"
                web_environment = _web_environment(Path(temporary), api_origin)
                with _managed_process(
                    [
                        node,
                        "node_modules/next/dist/bin/next",
                        "start",
                        "apps/web",
                        "--hostname",
                        "127.0.0.1",
                        "--port",
                        str(web_port),
                    ],
                    web_environment,
                ) as web:
                    _wait_http(f"{web_origin}/healthz", web)
                    browser_environment = {
                        "PATH": environment["PATH"],
                        "HOME": environment["HOME"],
                        "LANG": environment["LANG"],
                        "PLAYWRIGHT_BROWSERS_PATH": str(browser_cache),
                        "REQUESTED_PROFILE": "full",
                        "REPOCHECK_TEST_SERVICES": "1",
                        "REPOCHECK_TEST_COMPOSE_PROJECT": os.environ[
                            "REPOCHECK_TEST_COMPOSE_PROJECT"
                        ],
                        "REPOCHECK_DOGFOOD_BROWSER_BASE_URL": web_origin,
                        "REPOCHECK_DOGFOOD_BROWSER_TOKEN": reader.token.get_secret_value(),
                        "REPOCHECK_DOGFOOD_BROWSER_ORG_NAME": ORG_NAME,
                        "REPOCHECK_DOGFOOD_BROWSER_ORG_ID": writer.organisation_id,
                        "REPOCHECK_DOGFOOD_BROWSER_PROJECT_NAME": snapshot[
                            "projectName"
                        ],
                        "REPOCHECK_DOGFOOD_BROWSER_PROJECT_ID": snapshot["projectId"],
                        "REPOCHECK_DOGFOOD_BROWSER_SCAN_ID": snapshot["scanId"],
                        "REPOCHECK_DOGFOOD_BROWSER_EVIDENCE_ID": snapshot["evidenceId"],
                        "REPOCHECK_DOGFOOD_BROWSER_OBSERVATION_COUNT": str(
                            snapshot["observationCount"]
                        ),
                        "REPOCHECK_DOGFOOD_BROWSER_FINDING_IDS": json.dumps(
                            snapshot["findingIds"]
                        ),
                        "REPOCHECK_DOGFOOD_BROWSER_SOURCE_REVISION": revision,
                        "REPOCHECK_DOGFOOD_BROWSER_REPORT_DIGEST": snapshot[
                            "originalReportDigest"
                        ],
                        "REPOCHECK_DOGFOOD_BROWSER_RETAINED_REPORT_SHA256": snapshot[
                            "evidenceSha256"
                        ],
                        "REPOCHECK_DOGFOOD_BROWSER_FOREIGN_TOKEN": foreign.token.get_secret_value(),
                        "REPOCHECK_DOGFOOD_BROWSER_FOREIGN_ORG_NAME": FOREIGN_ORG_NAME,
                        "REPOCHECK_DOGFOOD_BROWSER_FOREIGN_ORG_ID": foreign.organisation_id,
                    }
                    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
                        from qualification_context import (
                            require_native_context,
                            resource_environment,
                        )

                        require_native_context(environ=os.environ)
                        browser_environment.update(resource_environment(os.environ))
                        browser_environment["REPOCHECK_QUALIFICATION_PROVIDER"] = (
                            os.environ["REPOCHECK_QUALIFICATION_PROVIDER"]
                        )
                    else:
                        browser_environment["GITEA_ACTIONS"] = "true"
                    phase.name = "normal browser dogfood flow"
                    with _managed_process(
                        [node, "scripts/dogfood_browser_acceptance.mjs"],
                        native_browser_environment(browser_environment),
                    ) as browser:
                        try:
                            code = browser.wait(timeout=180)
                        except subprocess.TimeoutExpired:
                            raise RuntimeError from None
                        if (
                            code != 0
                            or api.poll() is not None
                            or web.poll() is not None
                        ):
                            raise RuntimeError
                    read_native_browser_checks("dogfood-release")
            finally:
                _clear_owned_queue(services)
                observed_check("dogfood.owned_queue_cleanup")
        # All source writers have exited. Keep the prepared scanner and the
        # isolated source services alive while checking the quiescent dataset.
        manifest: dict[str, Any] = {
            "schemaVersion": "vulnweave-dogfood-proof-v1",
            "scanner": actual.public_manifest,
            "sourceRef": source_ref,
            "scanId": snapshot["scanId"],
            "evidenceId": snapshot["evidenceId"],
            "originalReportDigest": snapshot["originalReportDigest"],
            "retainedReportDigest": snapshot["retainedReportDigest"],
            "observationCount": snapshot["observationCount"],
            "findingCount": snapshot["findingCount"],
            "publicIngest": True,
            "workerCli": True,
            "browserVerified": True,
            "scannerExecutionAttestation": (
                "native-context-observation-unsealed"
                if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ
                else "managed-ci"
            ),
            "serverIndependentlyExecutedScanner": False,
        }
        if release_gate:
            manifest["releaseEvidence"] = _collect_release_evidence(
                phase,
                services=services,
                preparation=preparation,
                organisation_id=writer.organisation_id,
                scan_id=snapshot["scanId"],
                source_revision=revision,
            )
            if (
                os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
                == "itworx.native-source-qualification/v2"
            ):
                from qualification_context import (
                    context_to_wire,
                    require_native_context,
                )
                from qualification_v2_wire import canonical_json

                context = require_native_context()
                write_evidence(
                    "dogfood.release-evidence.json",
                    {
                        "schemaVersion": "vulnweave.native-dogfood-release-evidence/v2",
                        "sourceRevision": revision,
                        "sourceTree": preparation.source_tree,
                        "contextSha256": hashlib.sha256(
                            canonical_json(context_to_wire(context))
                        ).hexdigest(),
                        "artifactBundleSha256": context.artifact_bundle_sha256,
                        "scanner": actual.public_manifest,
                        "releaseEvidence": manifest["releaseEvidence"],
                    },
                )
        phase.name = "public provenance retention"
        manifest_digest = _save_manifest(manifest)
        print(f"Dogfood provenance sha256:{manifest_digest}")


def _collect_release_evidence(
    phase: _Phase,
    *,
    services: ScanServiceContext,
    preparation: PreparedDogfoodScan,
    organisation_id: str,
    scan_id: str,
    source_revision: str,
) -> dict[str, Any]:
    if not _managed_context_allowed():
        raise RuntimeError
    from managed_backup_smoke import run_backup_restore_smoke
    from managed_release_artifacts import run_release_artifact_checks

    phase.name = "quiescent backup and restore"
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        from native_release_artifacts import load_native_bundle

        toolchain = load_native_bundle().native_postgres_toolchain()
        backup = run_backup_restore_smoke(
            services,
            organisation_id=organisation_id,
            scan_id=scan_id,
            source_revision=source_revision,
            native_toolchain=toolchain,
            environ=os.environ,
        )
    else:
        backup = run_backup_restore_smoke(
            services,
            organisation_id=organisation_id,
            scan_id=scan_id,
            source_revision=source_revision,
        )
    observed_check("dogfood.live_restore_verified")
    phase.name = "candidate image and SBOM validation"
    artifacts = run_release_artifact_checks(preparation)
    observed_check("dogfood.six_image_archive_report_sbom_verified")
    return {
        "backupRestore": backup.public_manifest,
        "artifacts": artifacts.public_manifest,
        "securityApproved": False,
        "registryPublished": False,
        "productionDeployed": False,
    }


def _source_identity() -> tuple[str, str]:
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        from native_dogfood_preparation import native_source_identity

        return native_source_identity()
    git = shutil.which("git")
    if git is None:
        raise RuntimeError
    result = subprocess.run(  # noqa: S603,S607 - fixed Git read, after guard
        [git, "rev-parse", "--verify", "HEAD"],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=10,
        check=True,
    )
    revision = result.stdout.decode("ascii").strip()
    expected = os.environ.get("DOGFOOD_SOURCE_REVISION", "")
    if re.fullmatch(r"[0-9a-f]{40}", revision) is None or expected != revision:
        raise RuntimeError
    source_ref = os.environ.get("DOGFOOD_SOURCE_REF", "")
    if not source_ref.startswith("refs/"):
        source_ref = f"refs/heads/{source_ref}"
    if not source_ref.startswith("refs/heads/") or not 12 <= len(source_ref) <= 256:
        raise RuntimeError
    checked = subprocess.run(  # noqa: S603,S607 - fixed command, no shell
        [git, "check-ref-format", source_ref],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
        check=False,
    )
    if checked.returncode != 0:
        raise RuntimeError
    return revision, source_ref


def _clear_owned_queue(services: Any) -> None:
    from repocheck_api.models import ScanProcessingJob
    from sqlalchemy import select

    with services.sessions() as session:
        owned = set(session.scalars(select(ScanProcessingJob.id)))
    values = services.redis_client.lrange(WORKER_QUEUE, 0, 1024)
    if len(values) > 1024 or any(value not in owned for value in values):
        raise RuntimeError
    services.redis_client.delete(WORKER_QUEUE)


def main(argv: Sequence[str] | None = None) -> int:
    if (
        os.environ.get("REPOCHECK_QUALIFICATION_PROVIDER")
        != "itworx.native-source-qualification/v2"
    ):
        return _dogfood_main(argv)
    if not _managed_context_allowed():
        return _dogfood_main(argv)
    try:
        with native_step("dogfood-release"):
            result = _dogfood_main(argv)
            if result:
                record_counts(0, 1, 0)
            return result
    except StepReceiptError:
        print("Native dogfood receipt verification failed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
