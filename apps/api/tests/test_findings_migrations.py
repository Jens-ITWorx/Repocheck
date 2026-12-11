from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from typing import TypedDict
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from repocheck_api.db import build_session_factory
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    Finding,
    FindingEvent,
    FindingObservation,
    FindingPresence,
    FindingScanAssessment,
    FindingScope,
    FindingScopeTypeCursor,
    ImmutableTargetDigestRunCounter,
    ImmutableTargetRunCounter,
    IssuedScanRun,
    Observation,
    Organisation,
    ServiceIdentity,
)
from repocheck_api.scan_provenance import service as provenance_service
from repocheck_api.scan_provenance.core import (
    IssuedScanRunV1,
    ScanProfileV1,
    TrustedRunReceiptV1,
    receipt_digest,
)
from repocheck_api.scan_provenance.service import (
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
)
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session


class _LegacyRunSeed(TypedDict):
    actor: Actor
    trust_id: str
    profile_id: str
    organisation_id: str
    subject_identity: str
    run_id: str
    run_snapshot: dict[str, object]
    run_digest: str
    receipt_id: str
    receipt_snapshot: dict[str, object]
    receipt_digest: str


def _config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[AlembicConfig, str]:
    repository_root = Path(__file__).resolve().parents[3]
    api_root = repository_root / "apps" / "api"
    database_url = f"sqlite+pysqlite:///{tmp_path / 'slice5b-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", database_url)
    config = AlembicConfig(str(api_root / "alembic.ini"))
    config.set_main_option("script_location", str(api_root / "migrations"))
    config.set_main_option("prepend_sys_path", str(api_root / "src"))
    config.set_main_option("sqlalchemy.url", database_url)
    return config, database_url


@contextmanager
def _postgres_migrated_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[Engine, AlembicConfig]]:
    value = os.environ.get("REPOCHECK_TEST_DATABASE_URL", "")
    if not value:
        pytest.fail(
            "REPOCHECK_TEST_SERVICES=1 but REPOCHECK_TEST_DATABASE_URL is missing",
            pytrace=False,
        )
    base_url = make_url(value)
    if (
        base_url.drivername != "postgresql+psycopg"
        or base_url.host
        not in {
            "127.0.0.1",
            "localhost",
            "::1",
            "postgres",
        }
        or not (base_url.database or "").lower().endswith("_test")
    ):
        pytest.fail(
            "REPOCHECK_TEST_DATABASE_URL must name a local disposable _test database",
            pytrace=False,
        )

    schema = f"vw_findings_migration_{uuid4().hex}"
    base_engine = create_engine(base_url, pool_pre_ping=True)
    schema_engine: Engine | None = None
    schema_created = False
    try:
        with base_engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        schema_created = True
        query = dict(base_url.query)
        query["options"] = f"-csearch_path={schema}"
        schema_url = base_url.set(query=query)
        monkeypatch.setenv(
            "REPOCHECK_DATABASE_URL",
            schema_url.render_as_string(hide_password=False),
        )
        api_root = Path(__file__).resolve().parents[1]
        config = AlembicConfig(str(api_root / "alembic.ini"))
        config.set_main_option("script_location", str(api_root / "migrations"))
        config.set_main_option("prepend_sys_path", str(api_root / "src"))
        config.set_main_option(
            "sqlalchemy.url",
            schema_url.render_as_string(hide_password=False).replace("%", "%%"),
        )
        command.upgrade(config, "20261001_0006")
        schema_engine = create_engine(schema_url, pool_pre_ping=True)
        yield schema_engine, config
    finally:
        if schema_engine is not None:
            schema_engine.dispose()
        if schema_created:
            with base_engine.begin() as connection:
                connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        base_engine.dispose()


def _seed_pg_scans(engine: Engine) -> dict[str, str]:
    ids = {
        name: str(uuid4())
        for name in ("org_a", "org_b", "scan_a1", "scan_a2", "scan_b1")
    }
    for name in ("evidence_a1", "evidence_a2", "evidence_b1"):
        ids[name] = str(uuid4())
    targets = {
        "scan_a1": ("org_a", "evidence_a1", f"sha256:{'1' * 64}"),
        "scan_a2": ("org_a", "evidence_a2", f"sha256:{'2' * 64}"),
        "scan_b1": ("org_b", "evidence_b1", f"sha256:{'3' * 64}"),
    }
    with engine.begin() as connection:
        for suffix in ("a", "b"):
            org_id = ids[f"org_{suffix}"]
            connection.execute(
                text(
                    "INSERT INTO organisations (id, slug, name, mode) VALUES (:id, :slug, 'findings', 'real')"
                ),
                {"id": org_id, "slug": f"findings-{suffix}-{uuid4().hex}"},
            )
        for scan_id, (org_key, evidence_key, report_digest) in targets.items():
            org_id = ids[org_key]
            evidence_id = ids[evidence_key]
            digest = report_digest.removeprefix("sha256:")
            connection.execute(
                text(
                    "INSERT INTO evidence_objects (id, organisation_id, sha256, object_key, content_type, size_bytes, evidence_class, source_identity) VALUES (:id, :org, :digest, :object_key, 'application/json', 1, 'raw_scan_report', 'service:legacy')"
                ),
                {
                    "id": evidence_id,
                    "org": org_id,
                    "digest": digest,
                    "object_key": f"{org_id}/{digest}",
                },
            )
            connection.execute(
                text(
                    "INSERT INTO scans (id, organisation_id, evidence_id, source_identity, source_kind, scanner_version, adapter_hint, report_format, report_digest, report_size_bytes, retained_report_digest, retained_report_size_bytes, evidence_transform_version, secret_manifest, target_type, target_identity, scope_fingerprint, scope_fingerprint_version, request_digest, request_digest_version, status) "
                    "VALUES (:id, :org, :evidence, 'service:legacy', 'trivy', '0.57.1', 'trivy-json', 'trivy-json', :digest, 1, :digest, 1, NULL, NULL, 'image', :target, :scope, 'scan-scope-v1', :request, 'scan-request-v1', 'accepted')"
                ),
                {
                    "id": ids[scan_id],
                    "org": org_id,
                    "evidence": evidence_id,
                    "digest": report_digest,
                    "target": f"sha256:{digest}",
                    "scope": hashlib.sha256(scan_id.encode()).hexdigest(),
                    "request": evidence_id.replace("-", "")[:64].ljust(64, "0"),
                },
            )
    return ids


def _seed_pg_legacy_immutable_run(
    engine: Engine, organisation_id: str
) -> _LegacyRunSeed:
    factory = build_session_factory(engine)
    with factory() as session:
        identity = ServiceIdentity(
            id=str(uuid4()),
            organisation_id=organisation_id,
            name="legacy-image-runner",
            kind="integration",
        )
        session.add(identity)
        session.flush()
        actor = Actor(
            actor_type="service",
            actor_id=identity.id,
            organisation_id=organisation_id,
            scopes=("scan-profiles:write", "scan-runs:write"),
        )
        profile = _immutable_image_profile()
        profile_row = create_scan_profile(
            session,
            actor,
            profile_key="legacy-image-profile",
            profile_version=1,
            profile=profile,
        )
        target = f"sha256:{'d' * 64}"
        trust = create_scan_profile_trust(
            session,
            # A runner cannot trust itself; an administrator grants the binding.
            Actor(
                actor_type="user",
                actor_id=str(uuid4()),
                organisation_id=actor.organisation_id,
                role="administrator",
            ),
            scan_profile_id=profile_row.id,
            repository_id=None,
            scope_subject_type="image",
            scope_subject_identity=target,
            issuer_service_identity_id=identity.id,
            report_uploader_service_identity_id=identity.id,
            receipt_producer_service_identity_id=identity.id,
        )
        counter = ImmutableTargetRunCounter(
            id=str(uuid4()),
            organisation_id=organisation_id,
            scan_profile_id=profile_row.id,
            subject_type="image",
            subject_identity=target,
            last_sequence=7,
        )
        session.add(counter)
        session.flush()

        run_id = str(uuid4())
        issued_at = datetime.now(UTC)
        expires_at = issued_at + timedelta(hours=1)
        run = IssuedScanRunV1.model_validate(
            {
                "schemaVersion": "issued-scan-run-v1",
                "organizationId": organisation_id,
                "runId": run_id,
                "profile": profile.model_dump(
                    mode="json", by_alias=True, exclude_none=False
                ),
                "profileDigest": profile_row.profile_digest,
                "receiptProducerId": identity.id,
                "repositoryId": None,
                "revisionId": None,
                "branchId": None,
                "branchGeneration": None,
                "assessmentSequence": 7,
                "subjectType": "image",
                "subjectIdentity": target,
                "issuedAt": issued_at,
                "expiresAt": expires_at,
            }
        )
        run_snapshot = run.model_dump(mode="json", by_alias=True, exclude_none=False)
        run_digest = hashlib.sha256(
            json.dumps(
                run_snapshot,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
        ).hexdigest()
        session.connection().execute(
            text(
                "INSERT INTO issued_scan_runs ("
                "id, organisation_id, scan_profile_id, profile_digest, profile_snapshot, "
                "trust_id, trust_subject_type, trust_subject_identity, "
                "immutable_target_counter_id, issuer_service_identity_id, "
                "report_uploader_service_identity_id, receipt_producer_service_identity_id, "
                "subject_type, subject_identity, repository_id, repository_revision_id, "
                "branch_id, branch_head_event_id, branch_generation, assessment_sequence, "
                "run_digest, run_snapshot, issued_at, expires_at, cancelled_at, "
                "cancelled_by_actor_type, cancelled_by_actor_id) "
                "VALUES (:id, :org, :profile_id, :profile_digest, "
                "CAST(:profile_snapshot AS JSON), :trust_id, 'image', :target, "
                ":counter_id, :identity, :identity, :identity, 'image', :target, "
                "NULL, NULL, NULL, NULL, NULL, 7, :run_digest, "
                "CAST(:run_snapshot AS JSON), :issued_at, :expires_at, NULL, NULL, NULL)"
            ),
            {
                "id": run_id,
                "org": organisation_id,
                "profile_id": profile_row.id,
                "profile_digest": profile_row.profile_digest,
                "profile_snapshot": json.dumps(
                    profile_row.profile_snapshot, separators=(",", ":")
                ),
                "trust_id": trust.id,
                "target": target,
                "counter_id": counter.id,
                "identity": identity.id,
                "run_digest": run_digest,
                "run_snapshot": json.dumps(
                    run_snapshot,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ),
                "issued_at": issued_at,
                "expires_at": expires_at,
            },
        )
        receipt_time = issued_at + timedelta(seconds=1)
        receipt = TrustedRunReceiptV1.model_validate(
            {
                "schemaVersion": "trusted-run-receipt-v1",
                "receiptId": str(uuid4()),
                "organizationId": organisation_id,
                "runId": run_id,
                "producerId": identity.id,
                "profileDigest": profile_row.profile_digest,
                "subjectType": "image",
                "subjectIdentity": target,
                "reportSha256": "b" * 64,
                "reportSizeBytes": 1,
                "startedAt": receipt_time,
                "completedAt": receipt_time,
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": "vulnerability_os", "outcome": "complete"}
                ],
            }
        )
        receipt_snapshot = receipt.model_dump(
            mode="json", by_alias=True, exclude_none=False
        )
        persisted_receipt_digest = receipt_digest(receipt)
        session.connection().execute(
            text(
                "INSERT INTO scan_run_receipts ("
                "id, organisation_id, issued_scan_run_id, "
                "receipt_producer_service_identity_id, profile_digest, subject_type, "
                "subject_identity, report_digest, report_size_bytes, source_started_at, "
                "source_completed_at, outcome, analyzer_outcomes, receipt_digest, "
                "receipt_snapshot) VALUES (:id, :org, :run_id, :producer, :profile_digest, "
                "'image', :target, :report_digest, 1, :started_at, :completed_at, "
                "'succeeded', CAST(:analyzers AS JSON), :receipt_digest, "
                "CAST(:receipt_snapshot AS JSON))"
            ),
            {
                "id": receipt.receipt_id,
                "org": organisation_id,
                "run_id": run_id,
                "producer": identity.id,
                "profile_digest": profile_row.profile_digest,
                "target": target,
                "report_digest": f"sha256:{receipt.report_sha256}",
                "started_at": receipt_time,
                "completed_at": receipt_time,
                "analyzers": json.dumps(
                    receipt_snapshot["analyzerOutcomes"], separators=(",", ":")
                ),
                "receipt_digest": persisted_receipt_digest,
                "receipt_snapshot": json.dumps(
                    receipt_snapshot,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ),
            },
        )
        session.commit()
        return _LegacyRunSeed(
            actor=actor,
            trust_id=trust.id,
            profile_id=profile_row.id,
            organisation_id=organisation_id,
            subject_identity=target,
            run_id=run_id,
            run_snapshot=run_snapshot,
            run_digest=run_digest,
            receipt_id=receipt.receipt_id,
            receipt_snapshot=receipt_snapshot,
            receipt_digest=persisted_receipt_digest,
        )


def _reject_integrity_error(session: Session, value: object) -> None:
    with pytest.raises(IntegrityError):
        with session.begin_nested():
            session.add(value)
            session.flush()


def _immutable_image_profile() -> ScanProfileV1:
    return ScanProfileV1.model_validate(
        {
            "schemaVersion": "trivy-scan-profile-v1",
            "scannerKind": "trivy",
            "scannerVersion": "0.57.1",
            "scannerArtifactDigest": f"sha256:{'a' * 64}",
            "adapterId": "trivy-json",
            "adapterVersion": "1",
            "normalizerVersion": "scan-normalization-v1",
            "reportFormat": "trivy-json",
            "reportSchema": 2,
            "subjectType": "image",
            "scopeMode": "whole_subject",
            "enabledAnalyzers": ["vulnerability_os"],
            "filters": {},
            "externalConfigDigest": None,
            "externalConfigMode": "default_full",
        }
    )


def test_0007_preserves_five_a_data_and_preflights_findings_and_tracked_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, database_url = _config(tmp_path, monkeypatch)
    command.upgrade(config, "20261001_0006")
    engine = create_engine(database_url)
    ids = {
        name: str(uuid4())
        for name in ("org", "project", "repo", "branch", "evidence", "scan")
    }
    report_digest = "sha256:" + "a" * 64
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organisations (id, slug, name, mode) VALUES (:id, :slug, 'legacy', 'real')"
            ),
            {"id": ids["org"], "slug": f"legacy-{uuid4().hex}"},
        )
        connection.execute(
            text(
                "INSERT INTO projects (id, organisation_id, slug, name, created_by_actor_type, created_by_actor_id) VALUES (:id, :org, 'p', 'p', 'service', :actor)"
            ),
            {"id": ids["project"], "org": ids["org"], "actor": str(uuid4())},
        )
        connection.execute(
            text(
                "INSERT INTO repositories (id, organisation_id, project_id, canonical_key, created_by_actor_type, created_by_actor_id) VALUES (:id, :org, :project, 'legacy/repo', 'service', :actor)"
            ),
            {
                "id": ids["repo"],
                "org": ids["org"],
                "project": ids["project"],
                "actor": str(uuid4()),
            },
        )
        connection.execute(
            text(
                "INSERT INTO repository_branches (id, organisation_id, repository_id, canonical_ref, head_generation, head_revision_id, created_by_actor_type, created_by_actor_id) VALUES (:id, :org, :repo, 'refs/heads/main', 0, NULL, 'service', :actor)"
            ),
            {
                "id": ids["branch"],
                "org": ids["org"],
                "repo": ids["repo"],
                "actor": str(uuid4()),
            },
        )
        connection.execute(
            text(
                "INSERT INTO evidence_objects (id, organisation_id, sha256, object_key, content_type, size_bytes, evidence_class, source_identity) VALUES (:id, :org, :digest, :object_key, 'application/json', 1, 'raw_scan_report', 'service:legacy')"
            ),
            {
                "id": ids["evidence"],
                "org": ids["org"],
                "digest": "a" * 64,
                "object_key": f"{ids['org']}/legacy",
            },
        )
        connection.execute(
            text(
                "INSERT INTO scans (id, organisation_id, evidence_id, source_identity, source_kind, scanner_version, adapter_hint, report_format, report_digest, report_size_bytes, retained_report_digest, retained_report_size_bytes, evidence_transform_version, secret_manifest, target_type, target_identity, scope_fingerprint, scope_fingerprint_version, request_digest, request_digest_version, status) "
                "VALUES (:id, :org, :evidence, 'service:legacy', 'trivy', '0.57.1', 'trivy-json', 'trivy-json', :digest, 1, :digest, 1, NULL, NULL, 'repository', 'git:sha1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', :scope, 'scan-scope-v1', :request, 'scan-request-v1', 'accepted')"
            ),
            {
                "id": ids["scan"],
                "org": ids["org"],
                "evidence": ids["evidence"],
                "digest": report_digest,
                "scope": "b" * 64,
                "request": "c" * 64,
            },
        )
        before_scan = connection.execute(
            text(
                "SELECT id, organisation_id, evidence_id, report_digest, report_size_bytes, retained_report_digest, retained_report_size_bytes, target_identity, status FROM scans WHERE id=:id"
            ),
            {"id": ids["scan"]},
        ).one()
        before_branch = connection.execute(
            text(
                "SELECT id, organisation_id, repository_id, canonical_ref, head_generation, head_revision_id FROM repository_branches WHERE id=:id"
            ),
            {"id": ids["branch"]},
        ).one()

    command.upgrade(config, "head")
    inspector = inspect(engine)
    expected_tables = {
        "findings",
        "finding_scopes",
        "finding_scan_assessments",
        "finding_scope_type_cursors",
        "finding_presences",
        "finding_observations",
        "finding_events",
    }
    assert expected_tables <= set(inspector.get_table_names())
    with engine.connect() as connection:
        assert (
            connection.execute(
                text(
                    "SELECT id, organisation_id, evidence_id, report_digest, report_size_bytes, retained_report_digest, retained_report_size_bytes, target_identity, status FROM scans WHERE id=:id"
                ),
                {"id": ids["scan"]},
            ).one()
            == before_scan
        )
        assert (
            connection.execute(
                text(
                    "SELECT id, organisation_id, repository_id, canonical_ref, head_generation, head_revision_id FROM repository_branches WHERE id=:id"
                ),
                {"id": ids["branch"]},
            ).one()
            == before_branch
        )
        assert connection.execute(
            text("SELECT is_tracked FROM repository_branches WHERE id=:id"),
            {"id": ids["branch"]},
        ).scalar_one() in (0, False)

    with engine.begin() as connection:
        connection.execute(
            text("UPDATE repository_branches SET is_tracked=true WHERE id=:id"),
            {"id": ids["branch"]},
        )
    with pytest.raises(RuntimeError, match="tracked branches"):
        command.downgrade(config, "20261001_0006")
    assert expected_tables <= set(inspect(engine).get_table_names())

    with engine.begin() as connection:
        connection.execute(
            text("UPDATE repository_branches SET is_tracked=false WHERE id=:id"),
            {"id": ids["branch"]},
        )
        connection.execute(
            text(
                "INSERT INTO findings (id, organisation_id, finding_type, fingerprint_version, fingerprint, identity_snapshot, lineage_kind, repository_id, subject_type, subject_identity, state, operational_state, metadata_snapshot, metadata_digest, first_seen_at, last_seen_at, resolved_at, last_event_sequence) "
                "VALUES (:id, :org, 'vulnerability', 'canonical-vulnerability-v1', :fingerprint, :identity, 'repository', :repo, NULL, NULL, 'historical', 'historical', :metadata, :metadata_digest, '2026-10-01T00:00:00+00:00', '2026-10-01T00:00:00+00:00', NULL, 0)"
            ),
            {
                "id": str(uuid4()),
                "org": ids["org"],
                "fingerprint": "d" * 64,
                "identity": json.dumps({"schemaVersion": "finding-identity-v1"}),
                "repo": ids["repo"],
                "metadata": json.dumps({"schemaVersion": "finding-metadata-v1"}),
                "metadata_digest": "e" * 64,
            },
        )
    with pytest.raises(RuntimeError, match="canonical finding records"):
        command.downgrade(config, "20261001_0006")
    assert expected_tables <= set(inspect(engine).get_table_names())

    with engine.begin() as connection:
        connection.execute(
            text("DELETE FROM findings WHERE organisation_id=:org"), {"org": ids["org"]}
        )
    command.downgrade(config, "20261001_0006")
    inspector = inspect(engine)
    assert not expected_tables & set(inspector.get_table_names())
    assert "is_tracked" not in {
        column["name"] for column in inspector.get_columns("repository_branches")
    }
    with engine.connect() as connection:
        assert (
            connection.execute(
                text(
                    "SELECT id, organisation_id, evidence_id, report_digest, report_size_bytes, retained_report_digest, retained_report_size_bytes, target_identity, status FROM scans WHERE id=:id"
                ),
                {"id": ids["scan"]},
            ).one()
            == before_scan
        )
    engine.dispose()


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="requires the opt-in disposable PostgreSQL service",
)
def test_postgresql_finding_constraints_and_populated_downgrade_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _postgres_migrated_schema(monkeypatch) as (engine, config):
        ids = _seed_pg_scans(engine)
        legacy = _seed_pg_legacy_immutable_run(engine, ids["org_a"])
        with engine.connect() as connection:
            before_run = connection.execute(
                text(
                    "SELECT run_snapshot::text, run_digest, assessment_sequence "
                    "FROM issued_scan_runs WHERE id=:id"
                ),
                {"id": legacy["run_id"]},
            ).one()
            before_receipt = connection.execute(
                text(
                    "SELECT receipt_snapshot::text, receipt_digest "
                    "FROM scan_run_receipts WHERE id=:id"
                ),
                {"id": legacy["receipt_id"]},
            ).one()
            assert json.loads(before_run[0]) == legacy["run_snapshot"]
            assert before_run[1:] == (legacy["run_digest"], 7)
            assert json.loads(before_receipt[0]) == legacy["receipt_snapshot"]
            assert before_receipt[1] == legacy["receipt_digest"]

        command.upgrade(config, "head")
        factory = build_session_factory(engine)
        with factory() as session:
            migrated_run = session.scalar(
                select(IssuedScanRun).where(IssuedScanRun.id == legacy["run_id"])
            )
            assert migrated_run is not None
            assert migrated_run.assessment_sequence == 7
            assert migrated_run.immutable_target_digest_counter_id is None
            assert migrated_run.run_snapshot == legacy["run_snapshot"]
            assert migrated_run.run_digest == legacy["run_digest"]
            current_run = issue_scan_run(
                session,
                legacy["actor"],
                trust_id=legacy["trust_id"],
                subject_type="image",
                subject_identity=legacy["subject_identity"],
            )
            assert current_run.assessment_sequence == 8
            assert current_run.immutable_target_digest_counter_id is not None
            new_run_id = current_run.id
            new_digest_counter_id = current_run.immutable_target_digest_counter_id
            session.commit()

        with engine.connect() as connection:
            after_run = connection.execute(
                text(
                    "SELECT run_snapshot::text, run_digest, assessment_sequence, "
                    "immutable_target_digest_counter_id FROM issued_scan_runs WHERE id=:id"
                ),
                {"id": legacy["run_id"]},
            ).one()
            after_receipt = connection.execute(
                text(
                    "SELECT receipt_snapshot::text, receipt_digest "
                    "FROM scan_run_receipts WHERE id=:id"
                ),
                {"id": legacy["receipt_id"]},
            ).one()
            assert json.loads(after_run[0]) == legacy["run_snapshot"]
            assert after_run[1:] == (legacy["run_digest"], 7, None)
            assert json.loads(after_receipt[0]) == legacy["receipt_snapshot"]
            assert after_receipt[1] == legacy["receipt_digest"]

        with pytest.raises(RuntimeError, match="immutable digest-order records"):
            command.downgrade(config, "20261001_0006")

        now = datetime.now(UTC)
        target_by_scan = {
            "scan_a1": f"sha256:{'1' * 64}",
            "scan_a2": f"sha256:{'2' * 64}",
            "scan_b1": f"sha256:{'3' * 64}",
        }

        with Session(engine) as session:
            scope_by_scan: dict[str, FindingScope] = {}
            for index, scan_key in enumerate(("scan_a1", "scan_a2", "scan_b1")):
                scope = FindingScope(
                    id=str(uuid4()),
                    organisation_id=ids["org_a" if scan_key != "scan_b1" else "org_b"],
                    fingerprint_version="finding-scope-v1",
                    fingerprint=f"{index + 1:x}" * 64,
                    lineage_kind="immutable",
                    repository_id=None,
                    branch_id=None,
                    subject_type="image",
                    subject_identity=target_by_scan[scan_key],
                    scan_profile_id=None,
                    profile_digest=None,
                    provenance_kind="v1",
                )
                session.add(scope)
                session.flush()
                scope_by_scan[scan_key] = scope

            assessment_by_scan: dict[str, FindingScanAssessment] = {}
            for scan_key in ("scan_a1", "scan_a2", "scan_b1"):
                org_key = "org_a" if scan_key != "scan_b1" else "org_b"
                assessment = FindingScanAssessment(
                    id=str(uuid4()),
                    organisation_id=ids[org_key],
                    scope_id=scope_by_scan[scan_key].id,
                    scan_id=ids[scan_key],
                    issued_run_id=None,
                    branch_generation=None,
                    assessment_sequence=None,
                    provenance_digest=None,
                    proof_digest=None,
                    coverage_snapshot={},
                    current_head_matched=False,
                    observed_at=now,
                )
                session.add(assessment)
                session.flush()
                assessment_by_scan[scan_key] = assessment

            finding_by_scan: dict[str, Finding] = {}
            for index, scan_key in enumerate(("scan_a1", "scan_a2", "scan_b1")):
                org_key = "org_a" if scan_key != "scan_b1" else "org_b"
                finding = Finding(
                    id=str(uuid4()),
                    organisation_id=ids[org_key],
                    finding_type="vulnerability",
                    fingerprint_version="canonical-vulnerability-v1",
                    fingerprint=f"{index + 4:x}" * 64,
                    identity_snapshot={"schemaVersion": "finding-identity-v1"},
                    lineage_kind="immutable",
                    repository_id=None,
                    subject_type="image",
                    subject_identity=target_by_scan[scan_key],
                    state="active",
                    operational_state="historical",
                    metadata_snapshot={"schemaVersion": "finding-metadata-v1"},
                    metadata_digest=f"{index + 7:x}" * 64,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                session.add(finding)
                session.flush()
                finding_by_scan[scan_key] = finding

            observation_by_scan: dict[str, Observation] = {}
            for index, scan_key in enumerate(("scan_a1", "scan_a2", "scan_b1")):
                org_key = "org_a" if scan_key != "scan_b1" else "org_b"
                observation = Observation(
                    id=ids[
                        f"evidence_{'a1' if scan_key == 'scan_a1' else 'a2' if scan_key == 'scan_a2' else 'b1'}"
                    ],
                    organisation_id=ids[org_key],
                    scan_id=ids[scan_key],
                    evidence_id=ids[
                        f"evidence_{'a1' if scan_key == 'scan_a1' else 'a2' if scan_key == 'scan_a2' else 'b1'}"
                    ],
                    finding_type="vulnerability",
                    rule_id=f"CVE-2026-{1000 + index}",
                    component_identity=None,
                    installed_version=None,
                    subject_type="image",
                    subject_identity=target_by_scan[scan_key],
                    scanner_severity="HIGH",
                    fingerprint_version="observation-v1",
                    fingerprint=f"{index + 10:x}" * 64,
                    adapter_id="trivy-json",
                    adapter_version="1",
                    evidence_locator=f"results[{index}]",
                    secret_key_id=None,
                    location={},
                    normalized_payload={"ruleId": f"CVE-2026-{1000 + index}"},
                )
                session.add(observation)
                session.flush()
                observation_by_scan[scan_key] = observation

            for scan_key in ("scan_a1", "scan_a2", "scan_b1"):
                session.add(
                    FindingObservation(
                        id=str(uuid4()),
                        organisation_id=ids[
                            "org_a" if scan_key != "scan_b1" else "org_b"
                        ],
                        finding_id=finding_by_scan[scan_key].id,
                        observation_id=observation_by_scan[scan_key].id,
                        scan_id=ids[scan_key],
                        assessment_id=assessment_by_scan[scan_key].id,
                    )
                )
            session.flush()

            presence_by_scan: dict[str, FindingPresence] = {}
            for scan_key in ("scan_a1", "scan_a2", "scan_b1"):
                org_key = "org_a" if scan_key != "scan_b1" else "org_b"
                presence = FindingPresence(
                    id=str(uuid4()),
                    organisation_id=ids[org_key],
                    finding_id=finding_by_scan[scan_key].id,
                    scope_id=scope_by_scan[scan_key].id,
                    state="active",
                    first_observed_assessment_id=assessment_by_scan[scan_key].id,
                    last_positive_assessment_id=assessment_by_scan[scan_key].id,
                    last_applied_assessment_id=assessment_by_scan[scan_key].id,
                    metadata_snapshot={"schemaVersion": "finding-metadata-v1"},
                    metadata_digest=f"{len(presence_by_scan) + 13:x}" * 64,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                session.add(presence)
                session.flush()
                presence_by_scan[scan_key] = presence

            session.add(
                FindingEvent(
                    id=str(uuid4()),
                    organisation_id=ids["org_a"],
                    finding_id=finding_by_scan["scan_a1"].id,
                    presence_id=presence_by_scan["scan_a1"].id,
                    assessment_id=assessment_by_scan["scan_a1"].id,
                    sequence=1,
                    event_kind="new",
                    payload={"state": "active"},
                )
            )
            session.flush()

            _reject_integrity_error(
                session,
                FindingObservation(
                    id=str(uuid4()),
                    organisation_id=ids["org_b"],
                    finding_id=finding_by_scan["scan_a1"].id,
                    observation_id=observation_by_scan["scan_b1"].id,
                    scan_id=ids["scan_b1"],
                    assessment_id=assessment_by_scan["scan_b1"].id,
                ),
            )
            _reject_integrity_error(
                session,
                FindingObservation(
                    id=str(uuid4()),
                    organisation_id=ids["org_a"],
                    finding_id=finding_by_scan["scan_a1"].id,
                    observation_id=observation_by_scan["scan_a2"].id,
                    scan_id=ids["scan_a1"],
                    assessment_id=assessment_by_scan["scan_a1"].id,
                ),
            )
            _reject_integrity_error(
                session,
                FindingScopeTypeCursor(
                    id=str(uuid4()),
                    organisation_id=ids["org_a"],
                    scope_id=scope_by_scan["scan_a1"].id,
                    finding_type="vulnerability",
                    assessment_id=assessment_by_scan["scan_a2"].id,
                ),
            )
            _reject_integrity_error(
                session,
                FindingEvent(
                    id=str(uuid4()),
                    organisation_id=ids["org_a"],
                    finding_id=finding_by_scan["scan_a1"].id,
                    presence_id=presence_by_scan["scan_a2"].id,
                    assessment_id=assessment_by_scan["scan_a1"].id,
                    sequence=2,
                    event_kind="changed",
                    payload={},
                ),
            )
            session.commit()

        with pytest.raises(RuntimeError, match="canonical finding records"):
            command.downgrade(config, "20261001_0006")
        assert {
            "findings",
            "finding_scopes",
            "finding_scan_assessments",
            "finding_scope_type_cursors",
            "finding_presences",
            "finding_observations",
            "finding_events",
        } <= set(inspect(engine).get_table_names())

        with Session(engine) as session:
            session.query(FindingEvent).delete()
            session.query(FindingObservation).delete()
            session.query(FindingPresence).delete()
            session.query(FindingScopeTypeCursor).delete()
            session.query(FindingScanAssessment).delete()
            session.query(Finding).delete()
            session.query(FindingScope).delete()
            session.commit()
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM issued_scan_runs WHERE id=:id"),
                {"id": new_run_id},
            )
            connection.execute(
                text("DELETE FROM immutable_target_digest_run_counters WHERE id=:id"),
                {"id": new_digest_counter_id},
            )
        command.downgrade(config, "20261001_0006")
        inspector = inspect(engine)
        assert "finding_events" not in inspector.get_table_names()
        assert "is_tracked" not in {
            column["name"] for column in inspector.get_columns("repository_branches")
        }
        with engine.connect() as connection:
            assert (
                connection.execute(text("SELECT count(*) FROM scans")).scalar_one() == 3
            )
            preserved_run = connection.execute(
                text(
                    "SELECT run_snapshot::text, run_digest, assessment_sequence "
                    "FROM issued_scan_runs WHERE id=:id"
                ),
                {"id": legacy["run_id"]},
            ).one()
            preserved_receipt = connection.execute(
                text(
                    "SELECT receipt_snapshot::text, receipt_digest "
                    "FROM scan_run_receipts WHERE id=:id"
                ),
                {"id": legacy["receipt_id"]},
            ).one()
            assert json.loads(preserved_run[0]) == legacy["run_snapshot"]
            assert preserved_run[1:] == (legacy["run_digest"], 7)
            assert json.loads(preserved_receipt[0]) == legacy["receipt_snapshot"]
            assert preserved_receipt[1] == legacy["receipt_digest"]


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="requires the opt-in disposable PostgreSQL service",
)
def test_postgresql_first_digest_counter_race_across_equivalent_profiles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _postgres_migrated_schema(monkeypatch) as (engine, config):
        command.upgrade(config, "head")
        factory = build_session_factory(engine)
        with factory() as session:
            organisation = Organisation(
                id=str(uuid4()),
                slug=f"digest-race-{uuid4().hex}",
                name="digest-race",
                mode="real",
            )
            identity_a = ServiceIdentity(
                id=str(uuid4()),
                organisation_id=organisation.id,
                name="digest-race-runner-a",
                kind="integration",
            )
            identity_b = ServiceIdentity(
                id=str(uuid4()),
                organisation_id=organisation.id,
                name="digest-race-runner-b",
                kind="integration",
            )
            session.add_all((organisation, identity_a, identity_b))
            session.flush()
            actor_a = Actor(
                actor_type="service",
                actor_id=identity_a.id,
                organisation_id=organisation.id,
                scopes=("scan-profiles:write", "scan-runs:write"),
            )
            actor_b = Actor(
                actor_type="service",
                actor_id=identity_b.id,
                organisation_id=organisation.id,
                scopes=("scan-profiles:write", "scan-runs:write"),
            )
            profile = _immutable_image_profile()
            profile_a = create_scan_profile(
                session,
                actor_a,
                profile_key="same-digest-a",
                profile_version=1,
                profile=profile,
            )
            profile_b = create_scan_profile(
                session,
                actor_b,
                profile_key="same-digest-b",
                profile_version=1,
                profile=profile,
            )
            assert profile_a.id != profile_b.id
            assert profile_a.profile_digest == profile_b.profile_digest
            target = f"sha256:{'e' * 64}"
            trust_a = create_scan_profile_trust(
                session,
                # A runner cannot trust itself; an administrator grants the binding.
                Actor(
                    actor_type="user",
                    actor_id=str(uuid4()),
                    organisation_id=actor_a.organisation_id,
                    role="administrator",
                ),
                scan_profile_id=profile_a.id,
                repository_id=None,
                scope_subject_type="image",
                scope_subject_identity=target,
                issuer_service_identity_id=identity_a.id,
                report_uploader_service_identity_id=identity_a.id,
                receipt_producer_service_identity_id=identity_a.id,
            )
            trust_b = create_scan_profile_trust(
                session,
                # A runner cannot trust itself; an administrator grants the binding.
                Actor(
                    actor_type="user",
                    actor_id=str(uuid4()),
                    organisation_id=actor_b.organisation_id,
                    role="administrator",
                ),
                scan_profile_id=profile_b.id,
                repository_id=None,
                scope_subject_type="image",
                scope_subject_identity=target,
                issuer_service_identity_id=identity_b.id,
                report_uploader_service_identity_id=identity_b.id,
                receipt_producer_service_identity_id=identity_b.id,
            )
            organisation_id = organisation.id
            session.commit()

        counter_barrier = Barrier(2)
        original_counter = provenance_service._next_immutable_digest_counter

        def synchronized_counter(
            session: Session,
            *,
            organisation_id: str,
            scan_profile_id: str,
            profile_digest: str,
            subject_type: str,
            subject_identity: str,
        ) -> tuple[ImmutableTargetDigestRunCounter, int]:
            counter_barrier.wait(timeout=10)
            return original_counter(
                session,
                organisation_id=organisation_id,
                scan_profile_id=scan_profile_id,
                profile_digest=profile_digest,
                subject_type=subject_type,
                subject_identity=subject_identity,
            )

        monkeypatch.setattr(
            provenance_service,
            "_next_immutable_digest_counter",
            synchronized_counter,
        )

        def issue(trust_id: str, actor: Actor) -> tuple[int, str, str, str]:
            with factory() as session:
                session.execute(text("SET LOCAL lock_timeout = '5s'"))
                session.execute(text("SET LOCAL statement_timeout = '15s'"))
                run = issue_scan_run(
                    session,
                    actor,
                    trust_id=trust_id,
                    subject_type="image",
                    subject_identity=target,
                )
                value = (
                    run.assessment_sequence,
                    run.immutable_target_digest_counter_id or "",
                    run.immutable_target_counter_id or "",
                    run.id,
                )
                session.commit()
                return value

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = (
                pool.submit(issue, trust_a.id, actor_a),
                pool.submit(issue, trust_b.id, actor_b),
            )
            issued = [future.result(timeout=20) for future in futures]

        assert sorted(value[0] for value in issued) == [1, 2]
        digest_counter_ids = {value[1] for value in issued}
        local_counter_ids = {value[2] for value in issued}
        assert len(digest_counter_ids) == 1
        assert len(local_counter_ids) == 2
        with pytest.raises(RuntimeError, match="immutable digest-order records"):
            command.downgrade(config, "20261001_0006")
        with factory() as session:
            digest_counter = session.scalar(
                select(ImmutableTargetDigestRunCounter).where(
                    ImmutableTargetDigestRunCounter.organisation_id == organisation_id
                )
            )
            assert digest_counter is not None
            assert digest_counter.last_sequence == 2
            runs = session.scalars(
                select(IssuedScanRun).where(
                    IssuedScanRun.id.in_([value[3] for value in issued])
                )
            ).all()
            assert {run.assessment_sequence for run in runs} == {1, 2}
            assert {
                run.immutable_target_digest_counter_id for run in runs
            } == digest_counter_ids
            by_sequence = sorted(runs, key=lambda run: run.assessment_sequence)
            with pytest.raises(IntegrityError) as duplicate_sequence:
                with session.begin_nested():
                    by_sequence[1].assessment_sequence = by_sequence[
                        0
                    ].assessment_sequence
                    session.flush()
            assert (
                getattr(
                    getattr(duplicate_sequence.value.orig, "diag", None),
                    "constraint_name",
                    None,
                )
                == "uq_issued_scan_runs_digest_counter_sequence"
            )
            local_counters = session.scalars(
                select(ImmutableTargetRunCounter).where(
                    ImmutableTargetRunCounter.organisation_id == organisation_id
                )
            ).all()
            assert len(local_counters) == 2
            assert {counter.last_sequence for counter in local_counters} == {1}
