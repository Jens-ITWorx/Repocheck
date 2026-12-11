from __future__ import annotations

import importlib.util
import sys
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def backup_smoke(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    path = Path(__file__).resolve().parents[3] / "scripts/managed_backup_smoke.py"
    spec = importlib.util.spec_from_file_location("managed_backup_smoke_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def managed_env() -> dict[str, str]:
    return {
        "REPOCHECK_TEST_SERVICES": "1",
        "GITEA_ACTIONS": "true",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_COMPOSE_PROJECT": "vwevidence-123-2",
        "REPOCHECK_TEST_NETWORK_ID": "a" * 64,
        "REPOCHECK_TEST_JOB_CONTAINER_ID": "b" * 64,
        "REPOCHECK_TEST_DATABASE_URL": (
            "postgresql+psycopg://vulnweave_test:secret@postgres:5432/"
            "vulnweave_validation_test"
        ),
        "REPOCHECK_TEST_S3_ENDPOINT": "http://minio:9000",
        "REPOCHECK_TEST_S3_BUCKET": "vulnweave-validation-test",
        "REPOCHECK_TEST_REDIS_URL": "redis://redis:6379/0",
    }


def test_managed_guard_requires_exact_full_isolated_runner_aliases(
    backup_smoke, managed_env: dict[str, str]
) -> None:
    assert backup_smoke._managed_context_allowed(managed_env, platform="linux")

    for name, value in (
        ("GITEA_ACTIONS", "false"),
        ("REQUESTED_PROFILE", "test"),
        ("REPOCHECK_TEST_SERVICES", "0"),
        ("REPOCHECK_TEST_COMPOSE_PROJECT", "someone-elses-project"),
        (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://test:secret@localhost:5432/sample_test",
        ),
        ("REPOCHECK_TEST_S3_ENDPOINT", "http://127.0.0.1:9000"),
        ("REPOCHECK_TEST_REDIS_URL", "redis://127.0.0.1:6379/0"),
    ):
        candidate = dict(managed_env)
        candidate[name] = value
        assert not backup_smoke._managed_context_allowed(candidate, platform="linux")

    assert not backup_smoke._managed_context_allowed(managed_env, platform="win32")


def test_source_identity_requires_owned_test_database_and_exact_schema(
    backup_smoke, managed_env: dict[str, str]
) -> None:
    from sqlalchemy.engine import make_url

    url = make_url(managed_env["REPOCHECK_TEST_DATABASE_URL"])
    url = url.set(
        query={**url.query, "options": "-csearch_path=vw_scan_it_" + "c" * 32}
    )
    schema = "vw_scan_it_" + "c" * 32

    assert (
        backup_smoke._source_schema_identity(
            url, current_database="vulnweave_validation_test", current_schema=schema
        )
        == schema
    )

    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._source_schema_identity(
            url.set(database="production"),
            current_database="production",
            current_schema=schema,
        )
    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._source_schema_identity(
            url,
            current_database="vulnweave_validation_test",
            current_schema="public",
        )


def test_postgres_container_must_match_project_service_and_network(
    backup_smoke,
) -> None:
    identity = backup_smoke._DockerContainerIdentity(
        container_id="c" * 64,
        hostname="postgres-container",
        project="vwevidence-123-2",
        service="postgres",
        state="running",
        health="healthy",
        network_ids=("a" * 64,),
        network_aliases={"a" * 64: ("postgres",)},
    )

    backup_smoke._assert_postgres_container_owned(
        identity,
        container_id="c" * 64,
        compose_project="vwevidence-123-2",
        network_id="a" * 64,
    )
    backup_smoke._assert_service_container_owned(
        replace(
            identity,
            service="redis",
            network_aliases={"a" * 64: ("redis",)},
        ),
        container_id="c" * 64,
        compose_project="vwevidence-123-2",
        network_id="a" * 64,
        service="redis",
    )

    for invalid in (
        replace(identity, project="another-run"),
        replace(identity, service="redis"),
        replace(identity, network_ids=("d" * 64,)),
        replace(identity, health="starting"),
    ):
        with pytest.raises(backup_smoke.BackupSmokeError):
            backup_smoke._assert_postgres_container_owned(
                invalid,
                container_id="c" * 64,
                compose_project="vwevidence-123-2",
                network_id="a" * 64,
            )


def test_foreign_or_mutable_evidence_metadata_is_refused(backup_smoke) -> None:
    org_id = "3e9c7921-bb04-4be0-a5f7-858b7d110354"
    digest = sha256(b"retained scan report").hexdigest()
    record = {
        "id": "d4120a3e-e377-4900-98b8-b714a8042d38",
        "organisation_id": org_id,
        "sha256": digest,
        "object_key": f"{org_id}/{digest[:2]}/{digest}",
        "size_bytes": len(b"retained scan report"),
        "immutable": True,
        "content_type": "application/json",
    }

    validated = backup_smoke._validate_evidence_metadata(record, org_id)
    assert validated.object_key == record["object_key"]
    assert validated.size_bytes == len(b"retained scan report")

    for field, value in (
        ("organisation_id", "f4b7c98d-182a-4941-9978-2e7b3e0f8ed0"),
        ("object_key", f"{org_id}/foreign/{digest}"),
        ("immutable", False),
        ("sha256", digest.upper()),
    ):
        invalid = dict(record)
        invalid[field] = value
        with pytest.raises(backup_smoke.BackupSmokeError):
            backup_smoke._validate_evidence_metadata(invalid, org_id)


def test_verified_evidence_backup_detects_missing_and_tampered_bytes(
    backup_smoke, tmp_path: Path
) -> None:
    org_id = "3e9c7921-bb04-4be0-a5f7-858b7d110354"
    payload = b"verified retained bytes"
    digest = sha256(payload).hexdigest()
    record = backup_smoke._validate_evidence_metadata(
        {
            "id": "d4120a3e-e377-4900-98b8-b714a8042d38",
            "organisation_id": org_id,
            "sha256": digest,
            "object_key": f"{org_id}/{digest[:2]}/{digest}",
            "size_bytes": len(payload),
            "immutable": True,
            "content_type": "application/json",
        },
        org_id,
    )

    class Reader:
        def get_verified(self, key, *, sha256, size_bytes, max_bytes):
            assert key == record.object_key
            assert sha256 == record.sha256
            assert size_bytes == len(payload)
            assert max_bytes >= size_bytes
            return BytesIO(payload)

    path = tmp_path / "evidence.bin"
    assert (
        backup_smoke._write_verified_evidence_backup(Reader(), record, path) == digest
    )
    backup_smoke._verify_private_evidence_backup(path, record)
    assert path.read_bytes() == payload

    path.write_bytes(b"tampered retained bytes")
    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._verify_private_evidence_backup(path, record)
    path.unlink()
    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._verify_private_evidence_backup(path, record)


def test_failed_bucket_creation_cleans_the_created_database(
    backup_smoke,
) -> None:
    events: list[str] = []

    def create_database() -> None:
        events.append("create-database")

    def create_bucket() -> None:
        events.append("create-bucket")
        raise RuntimeError("private service detail")

    def drop_database() -> None:
        events.append("drop-database")

    def delete_bucket() -> None:
        events.append("delete-bucket")

    with pytest.raises(RuntimeError, match="private service detail"):
        with backup_smoke._owned_target_resources(
            create_database=create_database,
            create_bucket=create_bucket,
            mark_database=lambda: events.append("mark-database"),
            drop_database=drop_database,
            delete_bucket=delete_bucket,
        ):
            pytest.fail("bucket creation must fail before use")

    assert events == [
        "create-database",
        "mark-database",
        "create-bucket",
        "drop-database",
    ]


def test_cleanup_attempts_bucket_even_when_database_drop_fails(backup_smoke) -> None:
    events: list[str] = []

    def drop_database() -> None:
        events.append("database")
        raise OSError("database detail must not be returned")

    def delete_bucket() -> None:
        events.append("bucket")

    failures = backup_smoke._cleanup_created_resources(
        database_created=True,
        bucket_created=True,
        drop_database=drop_database,
        delete_bucket=delete_bucket,
    )

    assert events == ["database", "bucket"]
    assert failures == ("database",)


def test_admin_connection_bounds_database_operations_and_discards_source_search_path(
    backup_smoke, managed_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    managed = backup_smoke._managed_environment(managed_env, platform="linux")
    managed = replace(
        managed,
        database_url=managed.database_url.update_query_dict(
            {"options": "-csearch_path=source_schema"}
        ),
    )
    captured: dict[str, object] = {}
    sentinel = object()

    def engine(url, **kwargs):
        assert url.database == "postgres"
        assert "options" not in url.query
        captured.update(kwargs)
        return sentinel

    monkeypatch.setattr(backup_smoke, "create_engine", engine)
    assert backup_smoke._new_admin_engine(managed) is sentinel
    assert captured["connect_args"] == {
        "connect_timeout": 5,
        "options": "-cstatement_timeout=30000 -clock_timeout=5000",
    }


def test_docker_inspection_uses_streaming_bound_and_redacts_overflow(
    backup_smoke, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []

    def capture(command, **kwargs):
        assert command == ["/reviewed/docker", "network", "inspect"]
        assert kwargs["timeout_seconds"] == 15
        limit = kwargs["maximum_output_bytes"]
        calls.append(limit)
        assert limit == 16 * 1024
        raise RuntimeError("private-oversized-inspection-sentinel")

    def unbounded(*args, **kwargs):
        raise AssertionError(
            "must use the streaming capture before accumulating output"
        )

    monkeypatch.setattr(backup_smoke, "_docker_executable", lambda: "/reviewed/docker")
    monkeypatch.setattr(backup_smoke.subprocess, "run", unbounded)
    monkeypatch.setitem(
        sys.modules, "dogfood_scanner", SimpleNamespace(_capture_process=capture)
    )
    with pytest.raises(backup_smoke.BackupSmokeError) as failure:
        backup_smoke._docker_capture(["network", "inspect"])
    assert calls == [16 * 1024]
    assert "sentinel" not in str(failure.value)


def test_table_snapshot_digest_is_stable_and_covers_primary_keys(backup_smoke) -> None:
    rows = [
        {"id": "00000000-0000-0000-0000-000000000001", "status": "completed"},
        {"id": "00000000-0000-0000-0000-000000000002", "status": "failed"},
    ]

    first = backup_smoke._digest_table_rows(
        "scan_jobs", ("id", "status"), ("id",), rows
    )
    second = backup_smoke._digest_table_rows(
        "scan_jobs", ("id", "status"), ("id",), rows
    )

    assert first == second
    assert first.row_count == 2
    assert (
        first.row_digest
        == "cc717f07337783dbd0ec404cb0a0c694a22a2ba8ec410e12d4e7fedd4ec49338"
    )
    assert (
        first.primary_key_digest
        == "ad88bfd258992e82baa3df99d4b2fd69ee7a194a01bd828078726aeae1389601"
    )


def test_postgres_backup_tools_must_match_the_pinned_server_major(backup_smoke) -> None:
    assert backup_smoke._validate_postgres_majors(18, 18, 18) == 18

    for versions in ((17, 17, 17), (18, 17, 18), (18, 18, 17)):
        with pytest.raises(backup_smoke.BackupSmokeError):
            backup_smoke._validate_postgres_majors(*versions)


def test_private_database_archive_checks_bytes_and_missing_files(
    backup_smoke, tmp_path: Path
) -> None:
    payload = b"private custom-format archive"
    path = tmp_path / "schema.dump"
    path.write_bytes(payload)
    path.chmod(0o600)
    backup_smoke._verify_private_archive(
        path,
        expected_digest=sha256(payload).hexdigest(),
        expected_size=len(payload),
    )

    path.write_bytes(b"damaged archive bytes")
    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._verify_private_archive(
            path,
            expected_digest=sha256(payload).hexdigest(),
            expected_size=len(payload),
        )
    path.unlink()
    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._verify_private_archive(
            path,
            expected_digest=sha256(payload).hexdigest(),
            expected_size=len(payload),
        )


def test_empty_foreign_organisation_reconciles_truthfully(backup_smoke) -> None:
    empty_summary = SimpleNamespace(
        checked=0,
        verified=0,
        failed=0,
        status="empty",
    )
    backup_smoke._assert_reconciliation_matches(
        empty_summary,
        expected_count=0,
        require_nonempty=False,
    )
    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._assert_reconciliation_matches(
            empty_summary,
            expected_count=0,
            require_nonempty=True,
        )
    with pytest.raises(backup_smoke.BackupSmokeError):
        backup_smoke._assert_reconciliation_matches(
            empty_summary,
            expected_count=1,
            require_nonempty=False,
        )
