from __future__ import annotations

import hashlib
import logging
import os
import sys
from types import ModuleType
from typing import Any

import pytest
from repocheck_api.demo import dataset, reset
from sqlalchemy.engine import make_url

_DATABASE_URL = (
    "postgresql+psycopg://demo_user:demo%2Dpassword@localhost/northstar_demo"
)
_HMAC_KEY = "ab" * 32


def _config_environment() -> dict[str, str]:
    return {
        reset.DATABASE_ENVIRONMENT_VARIABLE: _DATABASE_URL,
        reset.S3_ENDPOINT_ENVIRONMENT_VARIABLE: "http://localhost:9000",
        reset.S3_ACCESS_KEY_ENVIRONMENT_VARIABLE: "demo-access-key",
        reset.S3_SECRET_KEY_ENVIRONMENT_VARIABLE: "demo-secret-key",
        reset.S3_REGION_ENVIRONMENT_VARIABLE: "us-east-1",
        reset.REDIS_ENVIRONMENT_VARIABLE: "redis://localhost:6379/15",
        reset.HMAC_ENVIRONMENT_VARIABLE: _HMAC_KEY,
    }


@pytest.mark.parametrize(
    "url",
    (
        "sqlite:///northstar_demo",
        "postgresql+psycopg://u:p@localhost/northstar",
        "postgresql+psycopg://u:p@localhost/northstar_demo?options=-csearch_path%3Dpublic",
        "postgresql+psycopg://u:p@example.invalid/northstar_demo",
        "postgresql+psycopg://u:p@localhost/northstar_demo?connect_timeout=1&connect_timeout=2",
        "postgresql+psycopg://u:p@postgres:5432/vulnweave_test?connect_timeout=5",
        "postgresql+psycopg://u:p@example.invalid/northstar_demo?connect_timeout=5",
        "postgresql+psycopg://u:p@localhost/northstar_demo?connect_timeout=5&options=-csearch_path%3Dpublic",
    ),
)
def test_database_url_rejects_non_dedicated_or_unbounded_targets(url: str) -> None:
    with pytest.raises(reset.DemoResetError) as error:
        reset._parse_database_url(url)

    assert error.value.code == "DEMO_DATABASE_URL_INVALID"
    assert "demo%2Dpassword" not in str(error.value)


def test_database_url_requires_tls_for_nonlocal_postgres() -> None:
    url = reset._parse_database_url(
        "postgresql+psycopg://u:p@db.example.invalid/northstar_demo?sslmode=verify-full"
    )

    assert url.database == "northstar_demo"
    assert url.query["sslmode"] == "verify-full"


def test_database_url_preserves_native_derived_demo_and_fixed_connection_timeout() -> (
    None
):
    value = (
        "postgresql+psycopg://vulnweave:disposable@postgres:5432/"
        "vw_00000000000000000000000000000000_demo?connect_timeout=5"
    )
    url = reset._parse_database_url(value)

    assert url == make_url(value)
    assert url.query == {"connect_timeout": "5"}


@pytest.mark.parametrize(
    "query",
    [
        "connect_timeout=",
        "connect_timeout=0",
        "connect_timeout=1",
        "connect_timeout=4",
        "connect_timeout=6",
        "connect_timeout=60",
        "connect_timeout=-1",
        "connect_timeout=05",
        "connect_timeout=5%20",
        "connect_timeout=5\r",
        "connect_timeout=5\t",
        "connect_timeout=5\n",
        "connect_timeout=5&connect_timeout=5",
        "connect_timeout=5&options=-csearch_path%3Dpublic",
        "connect_timeout",
        "connect_timeout=5&options=",
        "connect_timeout=5&unknown=",
    ],
)
def test_database_url_rejects_changed_duplicate_or_injected_connection_timeout(
    query: str,
) -> None:
    value = f"postgresql+psycopg://u:p@postgres:5432/owned_demo?{query}"
    with pytest.raises(reset.DemoResetError) as error:
        reset._parse_database_url(value)
    assert error.value.code == "DEMO_DATABASE_URL_INVALID"


def test_config_uses_only_dedicated_demo_values_and_redacts_credentials() -> None:
    environment = _config_environment()
    environment["REPOCHECK_DATABASE_URL"] = (
        "postgresql+psycopg://app:production-secret@db/prod"
    )
    config = reset._load_config(environment)
    rendered = repr(config)

    assert config.database_name == "northstar_demo"
    assert config.database_url.database == "northstar_demo"
    assert "production-secret" not in rendered
    assert "demo%2Dpassword" not in rendered
    assert "demo-secret-key" not in rendered
    assert _HMAC_KEY not in rendered
    assert config.hmac_key_hex.get_secret_value() == _HMAC_KEY


def test_config_accepts_exact_native_derived_resource_shapes_without_retargeting() -> (
    None
):
    environment = _config_environment()
    environment.update(
        REPOCHECK_ENV="development",
        REPOCHECK_DEMO_OFFLINE="1",
        REPOCHECK_DEMO_DATABASE_URL=(
            "postgresql+psycopg://vulnweave:"
            + "a" * 48
            + "@postgres:5432/vw_00000000000000000000000000000000_demo?connect_timeout=5"
        ),
        REPOCHECK_DEMO_S3_ENDPOINT_URL="http://minio:9000",
        REPOCHECK_DEMO_S3_ACCESS_KEY="b" * 48,
        REPOCHECK_DEMO_S3_SECRET_KEY="c" * 48,
        REPOCHECK_DEMO_REDIS_URL="redis://:" + "d" * 48 + "@redis:6379/0",
    )
    config = reset._load_config(environment)

    assert config.database_url == make_url(
        environment[reset.DATABASE_ENVIRONMENT_VARIABLE]
    )
    assert config.s3_endpoint_url == environment[reset.S3_ENDPOINT_ENVIRONMENT_VARIABLE]
    assert config.s3_access_key == environment[reset.S3_ACCESS_KEY_ENVIRONMENT_VARIABLE]
    assert config.s3_secret_key == environment[reset.S3_SECRET_KEY_ENVIRONMENT_VARIABLE]
    assert config.redis_url == environment[reset.REDIS_ENVIRONMENT_VARIABLE]
    assert config.hmac_key_hex.get_secret_value() == _HMAC_KEY
    assert all(
        value not in repr(config)
        for value in ("a" * 48, "b" * 48, "c" * 48, "d" * 48, _HMAC_KEY)
    )


def test_config_refuses_operator_selected_bucket_name() -> None:
    environment = _config_environment()
    environment["REPOCHECK_DEMO_S3_BUCKET"] = "existing-bucket"

    with pytest.raises(reset.DemoResetError) as error:
        reset._load_config(environment)

    assert error.value.code == "DEMO_CONFIGURATION_INVALID"


@pytest.mark.parametrize(
    ("offline_flag", "environment_value", "confirmed_version", "expected_code"),
    (
        (False, "1", "demo-v1", "DEMO_OFFLINE_GATE_REQUIRED"),
        (True, "0", "demo-v1", "DEMO_OFFLINE_GATE_REQUIRED"),
        (True, "1", "demo-v2", "DEMO_VERSION_CONFIRMATION_REQUIRED"),
    ),
)
def test_offline_gate_refuses_before_any_operation(
    monkeypatch: pytest.MonkeyPatch,
    offline_flag: bool,
    environment_value: str,
    confirmed_version: str,
    expected_code: str,
) -> None:
    monkeypatch.setenv(reset.OFFLINE_ENVIRONMENT_VARIABLE, environment_value)
    monkeypatch.delenv("REPOCHECK_ENV", raising=False)

    with pytest.raises(reset.DemoResetError) as error:
        reset._authorize_operation(
            offline_requested=offline_flag,
            confirmed_version=confirmed_version,
        )

    assert error.value.code == expected_code


def test_production_mode_refuses_offline_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(reset.OFFLINE_ENVIRONMENT_VARIABLE, "1")
    monkeypatch.setenv("REPOCHECK_ENV", "production")

    with pytest.raises(reset.DemoResetError) as error:
        reset._authorize_operation(
            offline_requested=True,
            confirmed_version="demo-v1",
        )

    assert error.value.code == "DEMO_OFFLINE_GATE_REQUIRED"


def test_cli_failure_does_not_print_untrusted_exception_text(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(reset.OFFLINE_ENVIRONMENT_VARIABLE, "1")
    monkeypatch.delenv("REPOCHECK_ENV", raising=False)
    prior_logging_disable = logging.root.manager.disable

    def fail_operation(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        logging.getLogger("botocore").error("credential-canary")
        raise RuntimeError("postgresql://user:credential-canary@host/db")

    monkeypatch.setattr(reset, "_execute_operation", fail_operation)
    result = reset.main(["initialize", "--offline", "--confirm", "demo-v1"])
    captured = capsys.readouterr()

    assert result == 1
    assert "credential-canary" not in captured.out + captured.err
    assert "sensitive diagnostics were redacted" in captured.err
    assert logging.root.manager.disable == prior_logging_disable


def test_marker_is_bound_to_database_bucket_queue_and_dataset() -> None:
    suffix = "1a" * 16
    marker, payload, digest = reset._build_owner_marker(
        dataset=dataset,
        database_name="northstar_demo",
        bucket=reset._bucket_name_from_suffix(suffix),
        queue_name=reset._queue_name_from_suffix(suffix),
    )

    assert len(payload) <= reset.MAX_MARKER_BYTES
    assert hashlib.sha256(payload).hexdigest() == digest
    assert (
        reset._validate_owner_marker(
            marker,
            marker_digest=digest,
            dataset=dataset,
            database_name="northstar_demo",
        )
        == marker
    )
    assert not {"url", "endpoint", "access_key", "secret_key", "hmac"}.intersection(
        marker
    )

    altered = dict(marker)
    altered["database_name"] = "another_demo"
    altered_digest = hashlib.sha256(reset._canonical_json(altered)).hexdigest()
    with pytest.raises(reset.DemoResetError) as error:
        reset._validate_owner_marker(
            altered,
            marker_digest=altered_digest,
            dataset=dataset,
            database_name="northstar_demo",
        )
    assert error.value.code == "DEMO_OWNERSHIP_MARKER_INVALID"


def test_marker_rejects_mismatched_bucket_and_queue_suffix() -> None:
    suffix = "2b" * 16
    marker, _payload, digest = reset._build_owner_marker(
        dataset=dataset,
        database_name="northstar_demo",
        bucket=reset._bucket_name_from_suffix(suffix),
        queue_name=reset._queue_name_from_suffix("3c" * 16),
    )

    with pytest.raises(reset.DemoResetError) as error:
        reset._validate_owner_marker(
            marker,
            marker_digest=digest,
            dataset=dataset,
            database_name="northstar_demo",
        )
    assert error.value.code == "DEMO_OWNERSHIP_MARKER_INVALID"


class _QueueBoundaryClient:
    def __init__(self, key_type: str = "none", length: int = 0) -> None:
        self.key_type = key_type
        self.length = length
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def type(self, *args: Any) -> str:
        self.calls.append(("type", args))
        return self.key_type

    def llen(self, *args: Any) -> int:
        self.calls.append(("llen", args))
        return self.length


@pytest.mark.parametrize(
    ("key_type", "length", "expected_code"),
    (
        ("none", 0, None),
        ("list", 0, None),
        ("list", 1, "DEMO_QUEUE_NOT_EMPTY"),
        ("string", 0, "DEMO_QUEUE_BOUNDARY_INVALID"),
    ),
)
def test_queue_boundary_only_inspects_exact_owned_key(
    key_type: str, length: int, expected_code: str | None
) -> None:
    client = _QueueBoundaryClient(key_type, length)
    queue_name = reset._queue_name_from_suffix("4d" * 16)

    if expected_code is None:
        reset._validate_queue_boundary(client, queue_name)
    else:
        with pytest.raises(reset.DemoResetError) as error:
            reset._validate_queue_boundary(client, queue_name)
        assert error.value.code == expected_code

    assert all(args == (queue_name,) for _method, args in client.calls)
    assert [method for method, _args in client.calls] == (
        ["type"] if key_type == "none" or key_type == "string" else ["type", "llen"]
    )
    assert all(
        method not in {"delete", "flushdb", "flushall"} for method, _ in client.calls
    )


def test_bucket_boundary_accepts_only_owner_marker_and_canonical_evidence_keys() -> (
    None
):
    organisation_id = dataset.DEMO_ORGANISATION_ID
    digest = "a1" + "b2" * 31
    valid_evidence_key = f"{organisation_id}/{digest[:2]}/{digest}"

    reset._validate_bucket_keys(
        [reset.OWNER_MARKER_KEY, valid_evidence_key],
        organisation_id=organisation_id,
        allow_marker=True,
    )
    for invalid_key in (
        "another-tenant/aa/" + "a" * 64,
        f"{organisation_id}/ff/{digest}",
        f"{organisation_id}/aa/{'A' * 64}",
        reset.OWNER_MARKER_KEY,
    ):
        with pytest.raises(reset.DemoResetError) as error:
            reset._validate_bucket_keys(
                [invalid_key],
                organisation_id=organisation_id,
                allow_marker=False,
            )
        assert error.value.code == "DEMO_STORAGE_BOUNDARY_INVALID"


class _PagedBucketClient:
    def __init__(self, responses: list[dict[str, object]]) -> None:
        self.responses = iter(responses)
        self.calls: list[dict[str, object]] = []

    def list_objects_v2(self, **request: object) -> dict[str, object]:
        self.calls.append(request)
        return next(self.responses)


def test_bucket_listing_rejects_repeated_continuation_token() -> None:
    client = _PagedBucketClient(
        [
            {"Contents": [], "IsTruncated": True, "NextContinuationToken": "next"},
            {"Contents": [], "IsTruncated": True, "NextContinuationToken": "next"},
        ]
    )

    with pytest.raises(reset.DemoResetError) as error:
        reset._list_bucket_keys(client, "owned-bucket")

    assert error.value.code == "DEMO_STORAGE_BOUNDARY_INVALID"
    assert len(client.calls) == 2


def test_bucket_listing_has_a_hard_page_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reset, "MAX_BUCKET_PAGES", 2)
    client = _PagedBucketClient(
        [
            {"Contents": [], "IsTruncated": True, "NextContinuationToken": "one"},
            {"Contents": [], "IsTruncated": True, "NextContinuationToken": "two"},
        ]
    )

    with pytest.raises(reset.DemoResetError) as error:
        reset._list_bucket_keys(client, "owned-bucket")

    assert error.value.code == "DEMO_STORAGE_BOUNDARY_INVALID"
    assert len(client.calls) == 2


def test_schema_snapshot_accepts_only_exact_empty_or_owned_shapes() -> None:
    expected_tables = {"alembic_version", "organisations"}
    reset._validate_schema_snapshot(
        operation="initialize",
        user_schemas={"public"},
        public_relations=set(),
        data_tables=set(),
        control_tables=set(),
        unsafe_relations=set(),
        expected_data_tables=expected_tables,
    )
    reset._validate_schema_snapshot(
        operation="reset",
        user_schemas={"public", reset.DATA_SCHEMA, reset.CONTROL_SCHEMA},
        public_relations=set(),
        data_tables=expected_tables,
        control_tables={reset.CONTROL_TABLE},
        unsafe_relations=set(),
        expected_data_tables=expected_tables,
    )


def test_schema_snapshot_rejects_foreign_schema_table_and_unsafe_object() -> None:
    safe: dict[str, Any] = {
        "operation": "initialize",
        "user_schemas": {"public", "customer_data"},
        "public_relations": set(),
        "data_tables": set(),
        "control_tables": set(),
        "unsafe_relations": set(),
        "expected_data_tables": {"alembic_version"},
    }
    with pytest.raises(reset.DemoResetError):
        reset._validate_schema_snapshot(**safe)

    safe["user_schemas"] = {"public"}
    safe["public_relations"] = {"customers"}
    with pytest.raises(reset.DemoResetError):
        reset._validate_schema_snapshot(**safe)

    safe["public_relations"] = set()
    safe["unsafe_relations"] = {"extra_function_or_type"}
    with pytest.raises(reset.DemoResetError):
        reset._validate_schema_snapshot(**safe)


def test_schema_scoped_url_cannot_inherit_an_application_search_path() -> None:
    url = make_url(_DATABASE_URL).update_query_dict(
        {"target_session_attrs": "read-write"}
    )

    scoped = reset._schema_scoped_url(url)

    assert scoped.query["options"] == f"-csearch_path={reset.DATA_SCHEMA}"
    assert scoped.query["target_session_attrs"] == "read-write"


def test_migrations_temporarily_set_and_restore_dedicated_database_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prior = "postgresql+psycopg://application:private@db/application"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", prior)
    observed: dict[str, Any] = {}

    class _Config:
        config_file_name = None

        def set_main_option(self, key: str, value: str) -> None:
            observed[key] = value

    def upgrade(config: _Config, revision: str) -> None:
        observed["config"] = config
        observed["revision"] = revision
        observed["environment_url"] = os.environ["REPOCHECK_DATABASE_URL"]

    fake_alembic: Any = ModuleType("alembic")
    fake_alembic.command = ModuleType("alembic.command")
    fake_alembic.command.upgrade = upgrade
    fake_alembic.config = ModuleType("alembic.config")
    fake_alembic.config.Config = _Config
    monkeypatch.setitem(sys.modules, "alembic", fake_alembic)
    monkeypatch.setitem(sys.modules, "alembic.command", fake_alembic.command)
    monkeypatch.setitem(sys.modules, "alembic.config", fake_alembic.config)
    dedicated_url = reset._schema_scoped_url(make_url(_DATABASE_URL))

    reset._run_migrations(dedicated_url)

    assert observed["revision"] == "head"
    assert "northstar_demo" in observed["environment_url"]
    assert "application" not in observed["environment_url"]
    assert sys.modules["alembic.command"] is fake_alembic.command
    assert os.environ["REPOCHECK_DATABASE_URL"] == prior


def _migration_assets(directory):
    directory.mkdir(parents=True)
    (directory / "env.py").write_text("# migration environment\n", encoding="utf-8")
    versions = directory / "versions"
    versions.mkdir()
    (versions / "0001_initial.py").write_text(
        "revision='initial'\ndown_revision=None\n", encoding="utf-8"
    )
    return directory


def _demo_module(tmp_path, *, installed):
    root = tmp_path / ("site-packages" if installed else "api/src")
    module = root / "repocheck_api/demo/reset.py"
    module.parent.mkdir(parents=True)
    module.write_text("# actual module location\n", encoding="utf-8")
    return module


def test_packaged_migration_locator_uses_assets_relative_to_installed_module(
    monkeypatch, tmp_path
):
    module = _demo_module(tmp_path, installed=True)
    expected = _migration_assets(module.parents[1] / "_migrations")
    monkeypatch.setattr(reset, "__file__", str(module))
    assert reset._migration_directory() == expected


def test_source_migration_locator_uses_only_exact_src_layout(monkeypatch, tmp_path):
    module = _demo_module(tmp_path, installed=False)
    expected = _migration_assets(module.parents[3] / "migrations")
    monkeypatch.setattr(reset, "__file__", str(module))
    assert reset._migration_directory() == expected


@pytest.mark.parametrize(
    "invalid", ["missing-env", "env-directory", "missing-versions", "empty-versions"]
)
def test_invalid_packaged_migrations_never_fall_back_to_valid_source_assets(
    monkeypatch, tmp_path, invalid
):
    module = _demo_module(tmp_path, installed=False)
    _migration_assets(module.parents[3] / "migrations")
    packaged = _migration_assets(module.parents[1] / "_migrations")
    if invalid == "missing-env":
        (packaged / "env.py").unlink()
    elif invalid == "env-directory":
        (packaged / "env.py").unlink()
        (packaged / "env.py").mkdir()
    elif invalid == "missing-versions":
        (packaged / "versions/0001_initial.py").unlink()
        (packaged / "versions").rmdir()
    else:
        (packaged / "versions/0001_initial.py").unlink()
    monkeypatch.setattr(reset, "__file__", str(module))
    with pytest.raises(reset.DemoResetError, match="DEMO_MIGRATION_FAILED"):
        reset._migration_directory()


def test_migration_locator_ignores_working_directory_and_path_environment(
    monkeypatch, tmp_path
):
    module = _demo_module(tmp_path / "real-package", installed=True)
    expected = _migration_assets(module.parents[1] / "_migrations")
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    _migration_assets(unrelated / "migrations")
    monkeypatch.chdir(unrelated)
    monkeypatch.setenv("ALEMBIC_CONFIG", str(unrelated / "alembic.ini"))
    monkeypatch.setenv("REPOCHECK_MIGRATIONS_PATH", str(unrelated / "migrations"))
    monkeypatch.setattr(reset, "__file__", str(module))
    assert reset._migration_directory() == expected


def test_missing_package_assets_do_not_search_nearby_migration_directory(
    monkeypatch, tmp_path
):
    module = _demo_module(tmp_path, installed=True)
    _migration_assets(module.parents[3] / "migrations")
    monkeypatch.setattr(reset, "__file__", str(module))
    with pytest.raises(reset.DemoResetError, match="DEMO_MIGRATION_FAILED"):
        reset._migration_directory()


def test_run_migrations_uses_packaged_asset_location_and_restores_environment(
    monkeypatch, tmp_path
):
    from alembic import command

    module = _demo_module(tmp_path, installed=True)
    expected = _migration_assets(module.parents[1] / "_migrations")
    monkeypatch.setattr(reset, "__file__", str(module))
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", "original-environment-value")
    observed: dict[str, str] = {}

    def upgrade(config, revision):
        observed["location"] = config.get_main_option("script_location")
        observed["revision"] = revision
        observed["environment"] = os.environ["REPOCHECK_DATABASE_URL"]

    monkeypatch.setattr(command, "upgrade", upgrade)
    reset._run_migrations(make_url(_DATABASE_URL))
    assert observed["location"] == str(expected)
    assert observed["revision"] == "head"
    assert observed["environment"] == make_url(_DATABASE_URL).render_as_string(
        hide_password=False
    )
    assert os.environ["REPOCHECK_DATABASE_URL"] == "original-environment-value"


def test_missing_migration_assets_fail_safely_and_restore_absent_environment(
    monkeypatch, tmp_path
):
    module = _demo_module(tmp_path, installed=True)
    monkeypatch.setattr(reset, "__file__", str(module))
    monkeypatch.delenv("REPOCHECK_DATABASE_URL", raising=False)
    with pytest.raises(reset.DemoResetError) as failure:
        reset._run_migrations(make_url(_DATABASE_URL))
    assert failure.value.code == "DEMO_MIGRATION_FAILED"
    assert str(tmp_path) not in str(failure.value)
    assert failure.value.__cause__ is None
    assert "REPOCHECK_DATABASE_URL" not in os.environ


class _ActivityConnection:
    """Answers the identity probe and records the session-count statement."""

    def __init__(self, other_sessions: int) -> None:
        self.other_sessions = other_sessions
        self.statements: list[str] = []

    def execute(self, statement: Any) -> _ActivityConnection:
        self.statements.append(str(statement))
        return self

    def scalar_one(self) -> object:
        if "pg_stat_activity" in self.statements[-1]:
            return self.other_sessions
        return "vw_demo"


def test_database_identity_refuses_any_other_counted_session() -> None:
    connection = _ActivityConnection(other_sessions=1)
    with pytest.raises(reset.DemoResetError) as error:
        reset._assert_database_identity(connection, "vw_demo")  # type: ignore[arg-type]
    assert error.value.code == "DEMO_DATABASE_HAS_OTHER_CONNECTIONS"


def test_database_identity_ignores_only_the_server_autovacuum_worker() -> None:
    # PostgreSQL starts autovacuum workers in a freshly seeded database on its
    # own schedule. They are server maintenance, not a second operator, and
    # counting them made reset refuse at random.
    connection = _ActivityConnection(other_sessions=0)
    reset._assert_database_identity(connection, "vw_demo")  # type: ignore[arg-type]
    (activity,) = [row for row in connection.statements if "pg_stat_activity" in row]
    assert "datname = current_database()" in activity
    assert "pid <> pg_backend_pid()" in activity
    assert activity.count("backend_type") == 1
    assert "backend_type <> 'autovacuum worker'" in activity
