from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from types import SimpleNamespace
from unittest.mock import Mock

import demo_test_support
import pytest
from demo_test_support import _cleanup_owned_services, guard_managed_demo


@pytest.fixture(autouse=True)
def isolated_guard_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unit cases supply their own managed/native envelope. The physical FULL
    # executor's provider must not turn a managed-only case into a native case.
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    monkeypatch.delenv(demo_test_support.STANDALONE_PROJECT, raising=False)


def test_native_process_cannot_fall_back_to_supplied_managed_mapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", "unknown")
    with pytest.raises(ValueError, match="Native qualification context is invalid"):
        guard_managed_demo(_environment(), platform="linux")


def test_historical_native_v1_does_not_authorize_demo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import qualification_context

    environment = _environment()
    environment["REPOCHECK_QUALIFICATION_PROVIDER"] = (
        "itworx.native-source-qualification/v1"
    )
    monkeypatch.setattr(
        qualification_context,
        "require_native_context",
        lambda **kwargs: SimpleNamespace(
            schema_version="itworx.native-source-qualification/v1"
        ),
    )
    with pytest.raises(RuntimeError, match="requires the v2 qualification"):
        guard_managed_demo(environment, platform="linux")


def test_native_demo_validates_actual_mapping_before_derived_resources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import qualification_context

    environment = _environment()
    environment.pop("GITEA_ACTIONS")
    environment["REPOCHECK_QUALIFICATION_PROVIDER"] = (
        "itworx.native-source-qualification/v2"
    )
    rejected = RuntimeError("changed resource map")
    received: list[Mapping[str, str]] = []

    def verify(*, environ: Mapping[str, str]) -> None:
        received.append(environ)
        raise rejected

    monkeypatch.setattr(qualification_context, "require_native_context", verify)
    with pytest.raises(RuntimeError) as failure:
        guard_managed_demo(environment, platform="linux")
    assert failure.value is rejected
    assert received == [environment]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("REPOCHECK_DEMO_DATABASE_URL", "postgresql+psycopg://other@production/db"),
        ("REPOCHECK_DEMO_S3_ENDPOINT_URL", "https://production.invalid"),
        ("REPOCHECK_DEMO_REDIS_URL", "redis://production.invalid/0"),
        ("REPOCHECK_DEMO_S3_SECRET_KEY", "different-secret"),
    ],
)
def test_native_demo_rejects_changed_derived_targets(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    import qualification_context

    environment = _environment()
    environment.pop("GITEA_ACTIONS")
    environment.update(
        REPOCHECK_QUALIFICATION_PROVIDER="itworx.native-source-qualification/v2",
        REPOCHECK_ENV="development",
        REPOCHECK_DEMO_OFFLINE="1",
        REPOCHECK_DEMO_DATABASE_URL=(
            "postgresql+psycopg://test:disposable@postgres:5432/"
            "vw_00000000000000000000000000000000_demo"
        ),
        REPOCHECK_DEMO_HMAC_KEY_HEX="a" * 64,
    )
    for demo_key, test_key in (
        ("S3_ENDPOINT_URL", "S3_ENDPOINT"),
        ("S3_ACCESS_KEY", "S3_ACCESS_KEY"),
        ("S3_SECRET_KEY", "S3_SECRET_KEY"),
        ("S3_REGION", "S3_REGION"),
        ("REDIS_URL", "REDIS_URL"),
    ):
        environment.setdefault("REPOCHECK_TEST_" + test_key, "disposable-test")
        environment["REPOCHECK_DEMO_" + demo_key] = environment.get(
            "REPOCHECK_TEST_" + test_key, "us-east-1"
        )
    monkeypatch.setattr(
        qualification_context,
        "require_native_context",
        lambda **kwargs: SimpleNamespace(
            schema_version="itworx.native-source-qualification/v2"
        ),
    )
    guard_managed_demo(environment, platform="linux")
    environment[name] = value
    with pytest.raises(RuntimeError, match="derived resource boundary"):
        guard_managed_demo(environment, platform="linux")


def _environment() -> dict[str, str]:
    return {
        "GITEA_ACTIONS": "true",
        "REPOCHECK_TEST_SERVICES": "1",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_COMPOSE_PROJECT": "vwevidence-123-1",
        "REPOCHECK_TEST_DATABASE_URL": "postgresql+psycopg://test:disposable@postgres:5432/vw_test",
        "REPOCHECK_TEST_S3_ENDPOINT": "http://minio:9000",
        "REPOCHECK_TEST_REDIS_URL": "redis://redis:6379/0",
    }


def test_managed_demo_guard_accepts_exact_isolated_workflow_aliases() -> None:
    guard_managed_demo(_environment(), platform="linux")


@pytest.fixture
def standalone_demo(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, str], Mock]:
    project = "vulnweave-qa-" + "0" * 24
    ids = ["a" * 64, "b" * 64, "c" * 64]
    password = "d" * 48
    environ = {
        demo_test_support.STANDALONE_PROJECT: project,
        "REPOCHECK_STANDALONE_DEMO_SOCKET": "unix:///var/run/docker.sock",
        "REPOCHECK_STANDALONE_DEMO_CONTAINERS": " ".join(ids),
        "REPOCHECK_TEST_SERVICES": "1",
        "REPOCHECK_TEST_DATABASE_URL": (
            f"postgresql+psycopg://vulnweave_test:{password}"
            "@127.0.0.1:31001/vulnweave_standalone_test"
        ),
        "REPOCHECK_TEST_S3_ENDPOINT": "http://127.0.0.1:31002",
        "REPOCHECK_TEST_S3_ACCESS_KEY": "vulnweave_test",
        "REPOCHECK_TEST_S3_SECRET_KEY": password,
        "REPOCHECK_TEST_S3_REGION": "us-east-1",
        "REPOCHECK_TEST_S3_BUCKET": "vulnweave-evidence-test",
        "REPOCHECK_TEST_REDIS_URL": "redis://127.0.0.1:31003/0",
    }
    rows = []
    for identity, service, path, ports in (
        (ids[0], "postgres", "/var/lib/postgresql", {5432: 31001}),
        (ids[1], "minio", "/data", {9000: 31002, 9001: 31004}),
        (ids[2], "redis", "/data", {6379: 31003}),
    ):
        published = {
            f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(host)}]
            for port, host in ports.items()
        }
        rows.append(
            f"{identity}|{project}|{service}|running|{project}_default;|"
            f"volume:{project}_{service}-data:{path};|{json.dumps(published)}"
        )
    inspect = Mock(return_value=SimpleNamespace(stdout="\n".join(rows)))
    monkeypatch.setattr(demo_test_support.shutil, "which", lambda name: sys.executable)
    monkeypatch.setattr(demo_test_support.Path, "is_socket", lambda path: True)
    monkeypatch.setattr(demo_test_support.subprocess, "run", inspect)
    return environ, inspect


def test_standalone_probes_live_containers_before_seed_and_each_cli_call(
    standalone_demo: tuple[dict[str, str], Mock],
) -> None:
    environ, inspect = standalone_demo
    guard_managed_demo(environ, platform="linux")
    assert inspect.call_args.args[0][:5] == [
        sys.executable,
        "--host",
        "unix:///var/run/docker.sock",
        "container",
        "inspect",
    ]
    assert (
        inspect.call_args.args[0][-3:]
        == environ["REPOCHECK_STANDALONE_DEMO_CONTAINERS"].split()
    )
    environ["REPOCHECK_DEMO_DATABASE_URL"] = (
        environ["REPOCHECK_TEST_DATABASE_URL"].rsplit("/", 1)[0] + "/production"
    )
    with pytest.raises(RuntimeError, match="derived resource boundary"):
        guard_managed_demo(environ, platform="linux")
    assert inspect.call_count == 2


@pytest.mark.parametrize(
    "before,after",
    [
        ("a" * 64, "e" * 64),
        ("|postgres|", "|redis|"),
        ("|vulnweave-qa-", "|foreign-"),
        ("|running|", "|exited|"),
        ("_default;", "_shared;"),
        ("_postgres-data:", "_production-data:"),
        ("volume:", "bind:"),
        ("127.0.0.1", "0.0.0.0"),  # noqa: S104 - fixture must reject a public binding.
        ("31001", "31501"),
        ("31002", "31502"),
        ("31003", "31503"),
    ],
)
def test_standalone_refuses_changed_live_fixture(
    standalone_demo: tuple[dict[str, str], Mock], before: str, after: str
) -> None:
    environ, inspect = standalone_demo
    inspect.return_value.stdout = inspect.return_value.stdout.replace(before, after)
    with pytest.raises(RuntimeError, match="own live loopback Compose services"):
        guard_managed_demo(environ, platform="linux")


@pytest.mark.parametrize(
    "name,value",
    [
        ("REPOCHECK_STANDALONE_DEMO_SOCKET", "tcp://localhost:2375"),
        ("REPOCHECK_STANDALONE_DEMO_CONTAINERS", "a" * 64),
        ("REPOCHECK_STANDALONE_DEMO_PROJECT", "vulnweave"),
        ("GITEA_ACTIONS", "true"),
    ],
)
def test_standalone_refuses_unbound_context_without_docker(
    standalone_demo: tuple[dict[str, str], Mock], name: str, value: str
) -> None:
    environ, inspect = standalone_demo
    environ[name] = value
    with pytest.raises(RuntimeError, match="own live loopback Compose services"):
        guard_managed_demo(environ, platform="linux")
    inspect.assert_not_called()


@pytest.mark.parametrize(
    "key,value",
    [
        ("GITEA_ACTIONS", "false"),
        ("REQUESTED_PROFILE", "build"),
        ("REPOCHECK_TEST_SERVICES", "0"),
        ("REPOCHECK_TEST_COMPOSE_PROJECT", "production"),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://test:disposable@localhost:5432/vw_test",
        ),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://test:disposable@postgres:5432/production",
        ),
        ("REPOCHECK_TEST_S3_ENDPOINT", "http://localhost:9000"),
        ("REPOCHECK_TEST_REDIS_URL", "redis://localhost:6379/0"),
        ("REPOCHECK_TEST_REDIS_URL", "redis://redis:6379/0?socket_timeout=999"),
    ],
)
def test_managed_demo_guard_rejects_other_surfaces(key: str, value: str) -> None:
    environ = _environment()
    environ[key] = value
    with pytest.raises(RuntimeError, match="Managed demo service boundary is required"):
        guard_managed_demo(environ, platform="linux")


def test_managed_demo_guard_rejects_local_platform() -> None:
    with pytest.raises(RuntimeError, match="Managed demo service boundary is required"):
        guard_managed_demo(_environment(), platform="win32")


def test_owned_queue_cleanup_runs_after_storage_failure_and_preserves_first_error() -> (
    None
):
    storage_error = RuntimeError("owned storage cleanup failed")
    s3 = Mock()
    s3.list_objects_v2.side_effect = storage_error
    queue = Mock()
    queue.delete.side_effect = RuntimeError("owned queue cleanup failed")
    with pytest.raises(RuntimeError) as captured:
        _cleanup_owned_services(s3, "owned-bucket", queue, "owned-queue")
    assert captured.value is storage_error
    queue.delete.assert_called_once_with("owned-queue")


@pytest.mark.parametrize(
    "code,accepted",
    [
        ("DEMO_OWNERSHIP_MARKER_INVALID", True),
        ("DEMO_DATABASE_HAS_OTHER_CONNECTIONS", False),
        ("untrusted diagnostic", False),
    ],
)
def test_cli_negative_proof_requires_exact_refusal_reason(
    monkeypatch: pytest.MonkeyPatch, code: str, accepted: bool
) -> None:
    monkeypatch.setattr(
        demo_test_support, "guard_managed_demo", lambda environment: None
    )
    runner = Mock(return_value=Mock(returncode=1, stderr=code.encode(), stdout=b""))
    monkeypatch.setattr(demo_test_support.subprocess, "run", runner)
    if accepted:
        assert (
            demo_test_support.run_demo_cli(
                {},
                "reset",
                expect_success=False,
                expected_error_code="DEMO_OWNERSHIP_MARKER_INVALID",
            )["refused"]
            == "true"
        )
    else:
        with pytest.raises(AssertionError, match="expected boundary"):
            demo_test_support.run_demo_cli(
                {},
                "reset",
                expect_success=False,
                expected_error_code="DEMO_OWNERSHIP_MARKER_INVALID",
            )
    runner.assert_called_once()
