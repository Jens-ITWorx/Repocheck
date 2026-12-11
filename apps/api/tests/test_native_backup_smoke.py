"""Native restore must use libpq credentials only in the bounded child environment."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from sqlalchemy.engine import make_url


@pytest.fixture
def native_backup(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    path = Path(__file__).resolve().parents[3] / "scripts/managed_backup_smoke.py"
    spec = importlib.util.spec_from_file_location("native_backup_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def transport(module: ModuleType):
    return module.NativeBackupTransport(
        "a" * 64,
        module.NativePostgresToolchain(
            "sha256:" + "b" * 64,
            "c" * 64,
            "d" * 64,
            "pg_dump (PostgreSQL) 18.4",
            "pg_restore (PostgreSQL) 18.4",
        ),
        make_url(
            "postgresql+psycopg://native_user:private-password@postgres:5432/source_test"
        ),
    )


@pytest.mark.parametrize("timeout", ["2", "3", "4", "5"])
def test_native_source_schema_accepts_attested_bounded_connection_timeout(
    native_backup: ModuleType, timeout: str
) -> None:
    evidence = transport(native_backup)
    schema = "vw_scan_it_" + "c" * 32
    url = evidence.database_url.set(
        query={"options": "-csearch_path=" + schema, "connect_timeout": timeout}
    )
    assert (
        native_backup._source_schema_identity(
            url,
            current_database="source_test",
            current_schema=schema,
            native_transport=evidence,
        )
        == schema
    )


@pytest.mark.parametrize(
    "query",
    [
        {"connect_timeout": "0"},
        {"connect_timeout": "6"},
        {"connect_timeout": "05"},
        {"connect_timeout": ""},
        {"connect_timeout": ("2", "5")},
        {"connect_timeout": "5", "sslmode": "disable"},
        {"service": "external"},
    ],
)
def test_native_source_schema_refuses_unattested_connection_options(
    native_backup: ModuleType, query: dict[str, Any]
) -> None:
    evidence = transport(native_backup)
    schema = "vw_scan_it_" + "c" * 32
    url = evidence.database_url.set(
        query={"options": "-csearch_path=" + schema, **query}
    )
    with pytest.raises(native_backup.BackupSmokeError):
        native_backup._source_schema_identity(
            url,
            current_database="source_test",
            current_schema=schema,
            native_transport=evidence,
        )


def test_managed_source_schema_still_refuses_connection_timeout(
    native_backup: ModuleType,
) -> None:
    schema = "vw_scan_it_" + "c" * 32
    url = transport(native_backup).database_url.set(
        query={"options": "-csearch_path=" + schema, "connect_timeout": "5"}
    )
    with pytest.raises(native_backup.BackupSmokeError):
        native_backup._source_schema_identity(
            url, current_database="source_test", current_schema=schema
        )


@pytest.mark.parametrize("invalid", ["database", "schema", "search_path", "host"])
def test_native_timeout_does_not_relax_source_ownership(
    native_backup: ModuleType, invalid: str
) -> None:
    evidence = transport(native_backup)
    schema = "vw_scan_it_" + "c" * 32
    url = evidence.database_url.set(
        query={"options": "-csearch_path=" + schema, "connect_timeout": "5"}
    )
    database = "source_test"
    current_schema = schema
    if invalid == "database":
        database = "other_test"
    elif invalid == "schema":
        current_schema = "public"
    elif invalid == "search_path":
        url = url.update_query_dict({"options": "-csearch_path=public"})
    else:
        url = url.set(host="external")
    with pytest.raises(native_backup.BackupSmokeError):
        native_backup._source_schema_identity(
            url,
            current_database=database,
            current_schema=current_schema,
            native_transport=evidence,
        )


def test_source_state_passes_verified_native_transport_to_schema_guard(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    evidence = transport(native_backup)
    schema = "vw_scan_it_" + "c" * 32
    url = evidence.database_url.set(
        query={"options": "-csearch_path=" + schema, "connect_timeout": "5"}
    )
    results = iter(["source_test", schema])

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def execute(self, statement):
            return SimpleNamespace(scalar_one=lambda: next(results))

    source = SimpleNamespace(
        engine=SimpleNamespace(url=url, connect=Connection),
        queue_name="vulnweave:test:scans:" + "c" * 32,
        bucket="source-test-it-" + "c" * 32,
    )
    managed = SimpleNamespace(
        database_url=evidence.database_url,
        base_bucket="source-test",
        native_transport=evidence,
    )
    original = native_backup._source_schema_identity

    class IdentityVerified(Exception):
        pass

    def verify(*args, **kwargs):
        assert kwargs["native_transport"] is evidence
        assert original(*args, **kwargs) == schema
        raise IdentityVerified

    monkeypatch.setattr(native_backup, "_source_schema_identity", verify)
    with pytest.raises(IdentityVerified):
        native_backup._source_state(
            source, managed, organisation_id="unreached", scan_id="unreached"
        )


def test_native_libpq_environment_ignores_ambient_overrides(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PGSERVICE", "external")
    monkeypatch.setenv("PGHOSTADDR", "203.0.113.1")
    monkeypatch.setenv("LD_PRELOAD", "/untrusted.so")
    environment = native_backup._native_libpq_environment(
        transport(native_backup), database="restore_test"
    )
    assert environment["PGDATABASE"] == "restore_test"
    assert environment["PGHOST"] == "postgres"
    assert environment["PGPASSWORD"] == "private-password"
    assert not {"PGSERVICE", "PGHOSTADDR", "LD_PRELOAD", "PATH"} & environment.keys()
    assert environment["PGSERVICEFILE"] == "/dev/null"


@pytest.mark.parametrize(
    "database",
    [
        "postgres",
        "prod",
        "restore_test host=external",
        "postgresql://secret@external/prod",
    ],
)
def test_native_database_selector_refuses_non_disposable_names(
    native_backup: ModuleType, database: str
) -> None:
    with pytest.raises(native_backup.BackupSmokeError, match="connection is invalid"):
        native_backup._native_libpq_environment(
            transport(native_backup), database=database
        )


def test_restore_uses_verified_tool_without_docker_or_credentials_in_argv(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from types import SimpleNamespace

    captured: dict[str, Any] = {}

    def run(arguments, **kwargs):
        captured.update(arguments=arguments, **kwargs)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        native_backup,
        "_native_tool_path",
        lambda tool, evidence: Path("/opt/itworx/pg18/bin") / tool,
    )
    monkeypatch.setattr(
        native_backup,
        "_docker_executable",
        lambda: pytest.fail("Docker must not be consulted"),
    )
    monkeypatch.setattr(native_backup.subprocess, "run", run)
    archive = tmp_path / "schema.dump"
    archive.write_bytes(b"actual archive input")
    native_backup._restore_private_dump(
        "a" * 64,
        database="restore_test",
        username="native_user",
        archive_path=archive,
        native_transport=transport(native_backup),
    )
    assert Path(captured["arguments"][0]) == Path("/opt/itworx/pg18/bin/pg_restore")
    assert captured["arguments"][1:] == [
        "--no-password",
        "--exit-on-error",
        "--single-transaction",
        "--no-owner",
        "--no-privileges",
        "--dbname=restore_test",
    ]
    assert all(
        "private-password" not in argument and "postgresql" not in argument
        for argument in captured["arguments"]
    )
    assert captured["env"]["PGDATABASE"] == "restore_test"
    assert captured["stderr"] == native_backup.subprocess.DEVNULL


@pytest.mark.parametrize(
    "database",
    [
        "postgres",
        "prod",
        "restore_test host=external",
        "postgresql://secret@external/prod",
    ],
)
def test_native_restore_rejects_unsafe_target_before_tool_or_archive_access(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch, database: str
) -> None:
    monkeypatch.setattr(
        native_backup,
        "_native_tool_path",
        lambda *args: pytest.fail("invalid target must not resolve a tool"),
    )
    with pytest.raises(
        native_backup.BackupSmokeError, match="target database identity"
    ):
        native_backup._restore_private_dump(
            "a" * 64,
            database=database,
            username="native_user",
            archive_path=Path("unread-invalid-target.dump"),
            native_transport=transport(native_backup),
        )


def test_native_tool_evidence_required_before_reading_binary(
    native_backup: ModuleType,
) -> None:
    from dataclasses import replace

    evidence = transport(native_backup)
    evidence = replace(
        evidence, toolchain=replace(evidence.toolchain, pg_dump_sha256="not-a-digest")
    )
    with pytest.raises(native_backup.BackupSmokeError, match="evidence is invalid"):
        native_backup._native_tool_path("pg_dump", evidence)


@pytest.mark.parametrize(
    "version", [b"pg_dump (PostgreSQL) 17.9\n", b"pg_dump (PostgreSQL) invalid\n"]
)
def test_native_toolchain_rejects_wrong_or_malformed_version(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch, version: bytes
) -> None:
    from types import SimpleNamespace

    monkeypatch.setattr(
        native_backup,
        "_native_tool_path",
        lambda tool, evidence: Path("/opt/itworx/pg18/bin") / tool,
    )
    monkeypatch.setattr(native_backup, "_server_major", lambda engine: 18)
    monkeypatch.setattr(
        native_backup.subprocess,
        "run",
        lambda arguments, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=version
            if arguments[0].endswith("pg_dump")
            else b"pg_restore (PostgreSQL) 18.4\n",
        ),
    )
    with pytest.raises(native_backup.BackupSmokeError):
        native_backup._verify_native_postgres_toolchain(
            transport(native_backup), object()
        )


def test_native_backup_requires_bundle_toolchain_before_service_access(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    context = SimpleNamespace(
        schema_version="itworx.native-source-qualification/v2",
        probe_image_id="sha256:" + "b" * 64,
        source_revision="e" * 40,
    )
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", context.schema_version)
    monkeypatch.setitem(
        sys.modules,
        "qualification_context",
        SimpleNamespace(require_native_context=lambda **kwargs: context),
    )
    monkeypatch.setattr(
        native_backup,
        "_run_backup_restore_smoke",
        lambda *args, **kwargs: pytest.fail(
            "Service access must follow toolchain verification"
        ),
    )
    with pytest.raises(
        native_backup.BackupSmokeError,
        match="verified native backup toolchain is required",
    ):
        native_backup.run_backup_restore_smoke(
            object(),
            organisation_id="unreached",
            scan_id="unreached",
            source_revision=context.source_revision,
        )


@pytest.mark.parametrize("suffix", ["", " (Debian 18.4-1.pgdg13+1)"])
def test_native_toolchain_accepts_exact_attested_pg18_version_with_distro_suffix(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    from dataclasses import replace
    from types import SimpleNamespace

    evidence = transport(native_backup)
    evidence = replace(
        evidence,
        toolchain=replace(
            evidence.toolchain,
            pg_dump_version="pg_dump (PostgreSQL) 18.4" + suffix,
            pg_restore_version="pg_restore (PostgreSQL) 18.4" + suffix,
        ),
    )
    monkeypatch.setattr(
        native_backup,
        "_native_tool_path",
        lambda tool, supplied: Path("/opt/itworx/pg18/bin") / tool,
    )
    monkeypatch.setattr(native_backup, "_server_major", lambda engine: 18)
    monkeypatch.setattr(
        native_backup.subprocess,
        "run",
        lambda arguments, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(
                Path(arguments[0]).name + " (PostgreSQL) 18.4" + suffix + "\n"
            ).encode(),
        ),
    )
    assert native_backup._verify_native_postgres_toolchain(evidence, object()) == 18


@pytest.mark.parametrize(
    "expected",
    [
        "pg_dump (PostgreSQL) 17.9",
        "pg_dump (PostgreSQL) 19.1",
        "pg_dump (PostgreSQL) 18.4\nextra",
        "pg_dump (PostgreSQL) 18.4\x1b[0m",
        "pg_dump (PostgreSQL) 18.4 (Debian expected)",
    ],
)
def test_native_toolchain_rejects_wrong_or_different_attested_version(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch, expected: str
) -> None:
    from dataclasses import replace
    from types import SimpleNamespace

    evidence = transport(native_backup)
    evidence = replace(
        evidence, toolchain=replace(evidence.toolchain, pg_dump_version=expected)
    )
    monkeypatch.setattr(
        native_backup,
        "_native_tool_path",
        lambda tool, supplied: Path("/opt/itworx/pg18/bin") / tool,
    )
    monkeypatch.setattr(native_backup, "_server_major", lambda engine: 18)
    monkeypatch.setattr(
        native_backup.subprocess,
        "run",
        lambda arguments, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(Path(arguments[0]).name + " (PostgreSQL) 18.4\n").encode(),
        ),
    )
    with pytest.raises(native_backup.BackupSmokeError):
        native_backup._verify_native_postgres_toolchain(evidence, object())


@pytest.mark.parametrize("server_major", [17, 19])
def test_native_toolchain_requires_source_server_pg18(
    native_backup: ModuleType, monkeypatch: pytest.MonkeyPatch, server_major: int
) -> None:
    from types import SimpleNamespace

    monkeypatch.setattr(
        native_backup,
        "_native_tool_path",
        lambda tool, supplied: Path("/opt/itworx/pg18/bin") / tool,
    )
    monkeypatch.setattr(native_backup, "_server_major", lambda engine: server_major)
    monkeypatch.setattr(
        native_backup.subprocess,
        "run",
        lambda arguments, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(Path(arguments[0]).name + " (PostgreSQL) 18.4\n").encode(),
        ),
    )
    with pytest.raises(
        native_backup.BackupSmokeError, match="server is not version 18"
    ):
        native_backup._verify_native_postgres_toolchain(
            transport(native_backup), object()
        )
