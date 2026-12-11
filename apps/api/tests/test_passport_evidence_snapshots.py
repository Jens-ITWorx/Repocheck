"""Actual retained Passport/API/reader fixtures; no external storage or native claims."""

from __future__ import annotations

import hashlib
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.main import create_app
from repocheck_api.models import (
    AuditEvent,
    ProvenanceStatement,
    SecurityPassportEvidenceSnapshot,
    SecurityPassportSnapshotEvidencePin,
)
from repocheck_api.passports import evidence_snapshots as snapshots
from repocheck_api.passports.service import PassportError
from repocheck_api.passports.verify_export import (
    verify_export,
    verify_export_with_parent,
)
from repocheck_api.settings import Settings
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    UniqueConstraint,
    event,
    func,
    inspect,
    select,
    text,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from test_evidence_api import ADMIN_HEADERS
from test_passports import actor, issue, read
from test_passports import artifact as artifact
from test_provenance_trust import add_root, sign
from test_release_readiness import Artifact
from test_release_trust import BUILDER, activate, verify
from test_sbom_components import upload


class CountingReader:
    def __init__(self, store):
        self.store = store
        self.calls = []

    def get_verified(self, key, **kwargs):
        self.calls.append(key)
        return self.store.get_verified(key, **kwargs)


def path(passport):
    return "/api/v1/passports/" + passport["passportId"] + "/evidence-snapshots"


def create(artifact, passport, request_id=None):
    return artifact.client.post(
        path(passport),
        json={
            "schemaVersion": "security-passport-evidence-snapshot-request-v1",
            "requestId": request_id or str(uuid4()),
        },
    )


def setup(artifact, *, scan=False):
    if scan:
        artifact.scan()
    passport = issue(artifact)
    reader = CountingReader(artifact.services.store)
    artifact.client.app.state.evidence_store = reader
    artifact.client.app.dependency_overrides[policy_actor] = lambda: actor(artifact)
    return passport, reader


def test_no_refs_snapshot_is_additive_and_explicitly_unknown(artifact):
    passport, reader = setup(artifact)
    original = canonical_json(passport)
    response = create(artifact, passport)
    assert response.status_code == 201, response.text
    value = response.json()
    manifest = value["manifest"]
    assert (
        value["organisationId"] == artifact.org
        and value["passportManifestDigest"] == passport["manifestDigest"]
    )
    assert manifest["rawEvidenceAvailability"] == {
        "state": "verified_at_issue",
        "verifiedAt": value["createdAt"],
    }
    assert (
        manifest["provenance"] is None
        and manifest["build"] == {"state": "unknown"}
        and manifest["materials"] == {"state": "unknown"}
    )
    assert {
        "section": "evidence",
        "reason": "no_retained_evidence_references",
    } in manifest["gaps"]
    assert {gap["section"] for gap in manifest["gaps"]} >= {
        "source",
        "tests",
        "build",
        "materials",
        "provenance",
    }
    assert not reader.calls
    assert canonical_json(read(artifact, passport)) == original
    assert (
        read(artifact, passport)["manifest"]["rawEvidenceAvailability"] == "not_checked"
    )


def test_all_pinned_raw_checked_once_nonce_replay_and_metadata_reads_no_object_io(
    artifact,
):
    passport, reader = setup(artifact, scan=True)
    nonce = str(uuid4())
    response = create(artifact, passport, nonce)
    assert response.status_code == 201, response.text
    snapshot = response.json()
    expected = passport["manifest"]["evidenceReferences"]
    assert len(reader.calls) == len(expected) == 1
    assert snapshot["manifest"]["evidenceReferences"] == expected
    assert (
        create(artifact, passport, nonce).json() == snapshot and len(reader.calls) == 1
    )

    class Unavailable:
        def get_verified(self, *args, **kwargs):
            raise AssertionError("metadata reads must never open objects")

    artifact.client.app.state.evidence_store = Unavailable()
    url = path(passport) + "/" + snapshot["snapshotId"]
    assert artifact.client.get(url).json() == snapshot
    listing = artifact.client.get(path(passport)).json()
    assert (
        listing["organisationId"] == artifact.org
        and listing["items"][0]["verifiedEvidenceCount"] == 1
    )
    assert listing["items"][0]["gapCount"] == len(snapshot["manifest"]["gaps"])
    exported = artifact.client.get(url + "/export")
    assert exported.status_code == 200 and exported.content == canonical_json(
        snapshot
    ).encode("utf-8")
    assert verify_export(exported.content, snapshot["manifestDigest"])
    parent_raw = canonical_json(passport).encode()
    assert verify_export_with_parent(
        exported.content,
        snapshot["manifestDigest"],
        parent_raw,
        passport["manifestDigest"],
    )
    assert not verify_export_with_parent(
        exported.content, snapshot["manifestDigest"], parent_raw, "sha256:" + "0" * 64
    )
    assert not verify_export_with_parent(
        exported.content,
        snapshot["manifestDigest"],
        exported.content,
        snapshot["manifestDigest"],
    )
    for field, replacement in (
        ("evidenceReferences", []),
        ("evidenceReferences", [{**expected[0], "digest": "sha256:" + "0" * 64}]),
        (
            "rawEvidenceAvailability",
            {"state": "verified_at_issue", "verifiedAt": "2026-01-01T00:00:00.000000Z"},
        ),
    ):
        changed = deepcopy(snapshot)
        changed["manifest"][field] = replacement
        changed["manifestDigest"] = (
            "sha256:"
            + hashlib.sha256(canonical_json(changed["manifest"]).encode()).hexdigest()
        )
        raw = canonical_json(changed).encode()
        assert verify_export(raw, changed["manifestDigest"])
        assert not verify_export_with_parent(
            raw, changed["manifestDigest"], parent_raw, passport["manifestDigest"]
        )
    wrong_parent = {**snapshot, "passportId": str(uuid4())}
    assert not verify_export(
        canonical_json(wrong_parent).encode(), snapshot["manifestDigest"]
    )
    assert (
        snapshot["manifestDigest"]
        == "sha256:"
        + hashlib.sha256(canonical_json(snapshot["manifest"]).encode()).hexdigest()
    )
    assert (
        exported.headers["content-disposition"]
        == f'attachment; filename="passport-evidence-{snapshot["snapshotId"]}.json"'
    )
    assert exported.headers["cache-control"] == "no-store"
    with artifact.sessions() as session:
        assert (
            session.scalar(
                select(func.count()).select_from(SecurityPassportEvidenceSnapshot)
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "passport.evidence_snapshot_created")
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count()).select_from(SecurityPassportSnapshotEvidencePin)
            )
            == 1
        )


@pytest.mark.parametrize("failure", ["missing", "tampered", "truncated"])
def test_unavailable_raw_never_creates_snapshot_or_audit(artifact, failure):
    passport, reader = setup(artifact, scan=True)
    key = next(iter(reader.store.objects))
    if failure == "missing":
        del reader.store.objects[key]
    elif failure == "tampered":
        reader.store.objects[key] = b"PRIVATE_RAW_CONTENT"
    else:
        reader.store.objects[key] = reader.store.objects[key][:-1]
    response = create(artifact, passport)
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "PASSPORT_SNAPSHOT_EVIDENCE_UNAVAILABLE"
    assert "PRIVATE_RAW_CONTENT" not in response.text
    with artifact.sessions() as session:
        assert (
            session.scalar(
                select(func.count()).select_from(SecurityPassportEvidenceSnapshot)
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "passport.evidence_snapshot_created")
            )
            == 0
        )


def provenance_passport(artifact):
    artifact.register_sbom()
    store = artifact.client.app.state.evidence_store
    artifact.scan()
    store.objects.update(artifact.services.store.objects)
    # Test-only signature: authentic crypto binding for this isolated fixture,
    # never an operator key or native execution/qualification claim.
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("06" * 32))
    added = add_root(artifact.client, key, builderIds=[BUILDER])
    assert added.status_code == 201, added.text
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "PRIVATE_SUBJECT_NAME", "digest": {"sha256": artifact.digest[7:]}}
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "private-build://credential-bearing-type",
                "resolvedDependencies": [
                    {
                        "uri": "https://user:SECRET_PASSWORD@source.invalid/repo",
                        "digest": {"sha256": "3" * 64},
                    },
                    {"uri": "PRIVATE_UNKNOWN_MATERIAL"},
                ],
            },
            "runDetails": {
                "builder": {"id": BUILDER},
                "metadata": {
                    "invocationId": "PRIVATE_INVOCATION_SECRET",
                    "startedOn": "2026-10-24T10:00:00.000000Z",
                    "finishedOn": "2026-10-24T10:01:00.000000Z",
                },
            },
        },
    }
    evidence = upload(
        artifact.client,
        sign(key, canonical_json(statement).encode()),
        evidence_class="attestation",
    )
    response = artifact.client.post(
        "/api/v1/provenance",
        json={
            "schemaVersion": "provenance-registration-v1",
            "evidenceId": evidence,
            "artifactDigest": artifact.digest,
        },
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 201, response.text
    identifier = response.json()["provenanceId"]
    verify(artifact, identifier)
    activate(artifact, "release-verified-v2", 0)
    passport = issue(artifact)
    artifact.client.app.dependency_overrides[policy_actor] = lambda: actor(artifact)
    reader = CountingReader(store)
    artifact.client.app.state.evidence_store = reader
    return passport, reader, identifier, statement


def test_reparsed_provenance_build_materials_and_historical_trust_are_hashed_claims(
    artifact,
):
    passport, reader, identifier, statement = provenance_passport(artifact)
    original = canonical_json(passport)
    response = create(artifact, passport)
    assert response.status_code == 201, response.text
    value = response.json()
    manifest = value["manifest"]
    assert (
        len(reader.calls) == 3 and manifest["provenance"]["provenanceId"] == identifier
    )
    assert manifest["build"]["authority"] == "provenance_claims"
    assert (
        manifest["build"]["builderIdDigest"]
        == "sha256:" + hashlib.sha256(BUILDER.encode()).hexdigest()
    )
    assert (
        manifest["provenance"]["trust"]["builderIdDigest"]
        == manifest["build"]["builderIdDigest"]
    )
    assert "builderId" not in manifest["provenance"]["trust"]
    assert manifest["build"]["startedAt"] == "2026-10-24T10:00:00.000000Z"
    assert manifest["materials"]["count"] == len(manifest["materials"]["items"]) == 2
    assert manifest["materials"]["items"][1]["sha256"] is None
    parent_raw = original.encode()
    assert verify_export_with_parent(
        canonical_json(value).encode(),
        value["manifestDigest"],
        parent_raw,
        passport["manifestDigest"],
    )
    for section, field, replacement in (
        ("provenance", "evidenceId", str(uuid4())),
        ("provenance", "statementDigest", "sha256:" + "0" * 64),
        (
            "provenance",
            "trust",
            {**manifest["provenance"]["trust"], "verificationResult": "untrusted"},
        ),
        ("build", "builderIdDigest", None),
    ):
        changed = deepcopy(value)
        changed["manifest"][section][field] = replacement
        changed["manifestDigest"] = (
            "sha256:"
            + hashlib.sha256(canonical_json(changed["manifest"]).encode()).hexdigest()
        )
        raw = canonical_json(changed).encode()
        assert verify_export(raw, changed["manifestDigest"])
        assert not verify_export_with_parent(
            raw, changed["manifestDigest"], parent_raw, passport["manifestDigest"]
        )
    for private in (
        BUILDER,
        "SECRET_PASSWORD",
        "PRIVATE_UNKNOWN_MATERIAL",
        "PRIVATE_INVOCATION_SECRET",
        "PRIVATE_SUBJECT_NAME",
        "private-build://",
    ):
        assert private not in canonical_json(value)
    assert canonical_json(read(artifact, passport)) == original
    # A later raw object failure cannot rewrite the issuance-time claim.
    reader.store.objects.clear()
    assert (
        artifact.client.get(path(passport) + "/" + value["snapshotId"]).json() == value
    )


@pytest.mark.parametrize(
    "field",
    [
        "envelope",
        "statement_type",
        "subject_binding",
        "parser_version",
        "builder_id",
        "build_type",
        "invocation_id",
        "build_started_at",
        "build_finished_at",
        "subjects",
        "subject_count",
        "materials",
        "material_count",
        "materials_truncated",
    ],
)
def test_every_retained_parsed_field_tamper_fails_before_persistence(artifact, field):
    passport, reader, identifier, _ = provenance_passport(artifact)
    with artifact.sessions() as session, session.begin():
        row = session.get(ProvenanceStatement, identifier)
        if field == "envelope":
            value = "statement"
        elif field == "statement_type":
            value = "https://in-toto.io/Statement/v0.1"
        elif field == "subject_binding":
            value = "uploader_declared"
        elif field == "parser_version":
            value = "unknown-parser"
        elif field in {"build_started_at", "build_finished_at"}:
            value = datetime(2020, 1, 1, tzinfo=UTC)  # type: ignore[assignment]
        elif field == "subjects":
            value = [{"name": "changed", "digest": artifact.digest}]  # type: ignore[assignment]
        elif field == "materials":
            value = [{"uri": "changed", "digest": None}]  # type: ignore[assignment]
        elif field in {"subject_count", "material_count"}:
            value = 9  # type: ignore[assignment]
        elif field == "materials_truncated":
            value = True  # type: ignore[assignment]
        else:
            value = "CHANGED_PRIVATE_METADATA"
        setattr(row, field, value)
    response = create(artifact, passport)
    assert response.status_code in {409, 503}, response.text
    assert "CHANGED_PRIVATE_METADATA" not in response.text
    with artifact.sessions() as session:
        assert (
            session.scalar(
                select(func.count()).select_from(SecurityPassportEvidenceSnapshot)
            )
            == 0
        )


@pytest.mark.parametrize(
    "role,kind,scopes,write,readable",
    [
        ("administrator", "user", (), True, True),
        ("security_analyst", "user", (), True, True),
        ("project_owner", "user", (), False, True),
        ("viewer", "user", (), False, True),
        (None, "service", ("policy:evaluate", "policy:read"), False, True),
        (None, "service", ("policy:evaluate",), False, False),
        (None, "agent", ("policy:evaluate", "policy:read"), False, False),
    ],
)
def test_roles_and_machine_policy_evaluate_never_escalate_snapshot_creation(
    artifact, role, kind, scopes, write, readable
):
    passport, reader = setup(artifact)
    artifact.client.app.dependency_overrides[policy_actor] = lambda: actor(
        artifact, role, kind, scopes
    )
    assert create(artifact, passport).status_code == (201 if write else 403)
    assert artifact.client.get(path(passport)).status_code == (200 if readable else 403)


def test_nonce_conflict_foreign_tenant_and_query_body_bounds(artifact):
    passport, reader = setup(artifact)
    nonce = str(uuid4())
    response = create(artifact, passport, nonce)
    snapshot = response.json()
    assert response.status_code == 201
    other = issue(artifact)
    assert create(artifact, other, nonce).status_code == 409
    for query in (
        "limit=0",
        "limit=101",
        "offset=100001",
        "offset=-1",
        "limit=1&limit=2",
        "other=x",
    ):
        assert artifact.client.get(path(passport) + "?" + query).status_code == 400
    for body in (
        {
            "schemaVersion": "security-passport-evidence-snapshot-request-v1",
            "requestId": nonce + "\n",
        },
        {
            "schemaVersion": "security-passport-evidence-snapshot-request-v1",
            "requestId": str(uuid4()),
            "raw": True,
        },
    ):
        assert artifact.client.post(path(passport), json=body).status_code == 400
    artifact.client.app.dependency_overrides[policy_actor] = lambda: actor(
        artifact
    ).__class__(
        organisation_id=str(uuid4()),
        actor_type="user",
        actor_id=artifact.analyst,
        role="administrator",
    )
    assert artifact.client.get(path(passport)).status_code == 404
    assert (
        artifact.client.get(path(passport) + "/" + snapshot["snapshotId"]).status_code
        == 404
    )
    assert create(artifact, passport).status_code == 404


def test_quota_replay_precedes_day_and_passport_budget(artifact):
    passport, reader = setup(artifact)
    nonce = str(uuid4())
    first = create(artifact, passport, nonce)
    assert first.status_code == 201
    for _ in range(31):
        assert create(artifact, passport).status_code == 201
    response = create(artifact, passport)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "PASSPORT_SNAPSHOT_QUOTA_EXCEEDED"
    assert create(artifact, passport, nonce).json() == first.json()


@pytest.mark.parametrize("target", ["manifest", "pin", "audit", "provenance_digest"])
def test_stored_snapshot_tamper_fails_closed_on_detail_and_export(artifact, target):
    passport, reader = setup(artifact, scan=True)
    response = create(artifact, passport)
    assert response.status_code == 201
    value = response.json()
    with artifact.sessions() as session, session.begin():
        row = session.get(SecurityPassportEvidenceSnapshot, value["snapshotId"])
        if target == "manifest":
            row.manifest_json = row.manifest_json.replace(
                "verified_at_issue", "raw_PRIVATE_TAMPER"
            )
        elif target == "pin":
            pin = session.scalars(
                select(SecurityPassportSnapshotEvidencePin).where(
                    SecurityPassportSnapshotEvidencePin.snapshot_id == row.id
                )
            ).one()
            session.delete(pin)
        elif target == "audit":
            audit = session.scalars(
                select(AuditEvent).where(
                    AuditEvent.target_id == row.id,
                    AuditEvent.action == "passport.evidence_snapshot_created",
                )
            ).one()
            audit.actor_id = str(uuid4())
        else:
            row.created_by_user_id = str(uuid4())
    for suffix in ("", "/export"):
        response = artifact.client.get(
            path(passport) + "/" + value["snapshotId"] + suffix
        )
        assert response.status_code == 503 and "raw_PRIVATE_TAMPER" not in response.text


def test_raw_total_budget_refuses_before_object_io():
    parent = {
        "manifest": {
            "evidenceReferences": [
                {
                    "evidenceId": str(uuid4()),
                    "digest": "sha256:" + "a" * 64,
                    "sizeBytes": 16 * 1048576 + 1,
                    "evidenceClass": "raw_scan_report",
                }
            ]
        }
    }
    with pytest.raises(PassportError) as error:
        snapshots._refs(parent)
    assert error.value.code == "PASSPORT_SNAPSHOT_TOO_LARGE"


def test_0041_populated_passport_upgrade_with_live_pins_foreign_keys_and_history_guard(
    tmp_path, monkeypatch
):
    # Build genuine retained v1 Passport+pin data on historical 0040, then run
    # 0041 with FK enforcement on the migration connection itself. This catches
    # destructive parent-table copies that an empty-schema migration misses.
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'snapshot-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261108_0040")
    # Lend the current ingest code its newer dependencies while seeding.
    # Remove them before exercising 0041 against the populated 0040 schema.
    ingest_tables = tuple(
        Base.metadata.tables[name]
        for name in ("evidence_disposals", "evidence_blob_retirements")
    )
    shim = build_engine(url)
    with shim.begin() as connection:
        connection.execute(
            text(
                "ALTER TABLE organisation_memberships "
                "ADD COLUMN revision INTEGER NOT NULL DEFAULT 1"
            )
        )
        for table in ingest_tables:
            table.create(connection)
    shim.dispose()

    def enable_foreign_keys(connection, record):
        if not hasattr(connection, "autocommit"):
            return
        previous = connection.autocommit
        connection.autocommit = True
        connection.execute("PRAGMA foreign_keys=ON")
        connection.autocommit = previous

    event.listen(Engine, "connect", enable_foreign_keys)
    engine = None
    try:
        engine = build_engine(url)
        application = create_app(
            Settings(database_url=url),
            engine=engine,
            session_factory=build_session_factory(engine),
        )
        with TestClient(application) as client:
            artifact = Artifact(client, monkeypatch)
            passport, reader = setup(artifact, scan=True)
            with engine.connect() as connection:
                assert connection.scalar(text("PRAGMA foreign_keys")) == 1
                before = dict(
                    connection.execute(
                        text("SELECT * FROM security_passports WHERE id=:id"),
                        {"id": passport["passportId"]},
                    )
                    .mappings()
                    .one()
                )
                pins = list(
                    connection.execute(
                        text("SELECT * FROM security_passport_evidence_pins")
                    ).mappings()
                )
                assert pins
            engine.dispose()
            with engine.begin() as connection:
                for table in reversed(ingest_tables):
                    assert connection.execute(select(table).limit(1)).first() is None
                    table.drop(connection)
                connection.execute(
                    text("ALTER TABLE organisation_memberships DROP COLUMN revision")
                )
            engine.dispose()
            command.upgrade(config, "20261108_0041")
            with engine.connect() as connection:
                assert connection.scalar(text("PRAGMA foreign_keys")) == 1
                assert (
                    dict(
                        connection.execute(
                            text("SELECT * FROM security_passports WHERE id=:id"),
                            {"id": passport["passportId"]},
                        )
                        .mappings()
                        .one()
                    )
                    == before
                )
                assert (
                    list(
                        connection.execute(
                            text("SELECT * FROM security_passport_evidence_pins")
                        ).mappings()
                    )
                    == pins
                )
                assert not connection.execute(text("PRAGMA foreign_key_check")).all()
            inspector = inspect(engine)
            unique = next(
                i
                for i in inspector.get_indexes("security_passports")
                if i["name"] == "uq_security_passports_exact_manifest"
            )
            assert unique["unique"] and unique["column_names"] == [
                "organisation_id",
                "id",
                "manifest_digest",
            ]
            for name in (
                "security_passport_evidence_snapshots",
                "security_passport_snapshot_evidence_pins",
            ):
                table = Base.metadata.tables[name]
                assert {
                    c["name"]: c["nullable"] for c in inspector.get_columns(name)
                } == {c.name: c.nullable for c in table.columns}
                assert {
                    c["name"]: c["sqltext"]
                    for c in inspector.get_check_constraints(name)
                } == {
                    c.name: str(c.sqltext)
                    for c in table.constraints
                    if isinstance(c, CheckConstraint)
                }
                assert {
                    (c["name"], tuple(c["column_names"]))
                    for c in inspector.get_unique_constraints(name)
                } == {
                    (c.name, tuple(x.name for x in c.columns))
                    for c in table.constraints
                    if isinstance(c, UniqueConstraint)
                }
                assert {
                    (
                        c["name"],
                        tuple(c["constrained_columns"]),
                        c["referred_table"],
                        tuple(c["referred_columns"]),
                        c["options"].get("ondelete"),
                    )
                    for c in inspector.get_foreign_keys(name)
                } == {
                    (
                        c.name,
                        tuple(x.name for x in c.columns),
                        c.referred_table.name,
                        tuple(e.column.name for e in c.elements),
                        c.ondelete,
                    )
                    for c in table.constraints
                    if isinstance(c, ForeignKeyConstraint)
                }
            engine.dispose()
            command.downgrade(config, "20261108_0040")
            assert (
                "security_passport_evidence_snapshots"
                not in inspect(engine).get_table_names()
            )
            with engine.connect() as connection:
                assert (
                    dict(
                        connection.execute(
                            text("SELECT * FROM security_passports WHERE id=:id"),
                            {"id": passport["passportId"]},
                        )
                        .mappings()
                        .one()
                    )
                    == before
                )
                assert (
                    list(
                        connection.execute(
                            text("SELECT * FROM security_passport_evidence_pins")
                        ).mappings()
                    )
                    == pins
                )
            engine.dispose()
            command.upgrade(config, "20261108_0041")
            # The current issuing route also checks raw availability. Expose
            # that empty ledger only while issuing through today's service.
            availability_table = Base.metadata.tables["evidence_blob_retirements"]
            with engine.begin() as connection:
                availability_table.create(connection)
            response = create(artifact, passport)
            assert response.status_code == 201, response.text
            identifier = response.json()["snapshotId"]
            with engine.begin() as connection:
                assert (
                    connection.execute(select(availability_table).limit(1)).first()
                    is None
                )
                availability_table.drop(connection)
            # Parent manifest and evidence pins are real restrictive FK targets.
            with engine.connect() as connection:
                with pytest.raises(IntegrityError):
                    connection.execute(
                        text("DELETE FROM security_passports WHERE id=:id"),
                        {"id": passport["passportId"]},
                    )
                connection.rollback()
                with pytest.raises(IntegrityError):
                    connection.execute(
                        text(
                            "UPDATE security_passports SET manifest_digest=:sha WHERE id=:id"
                        ),
                        {"id": passport["passportId"], "sha": "f" * 64},
                    )
                connection.rollback()
                evidence = passport["manifest"]["evidenceReferences"][0]["evidenceId"]
                with pytest.raises(IntegrityError):
                    connection.execute(
                        text("DELETE FROM evidence_objects WHERE id=:id"),
                        {"id": evidence},
                    )
                connection.rollback()
            engine.dispose()
            with pytest.raises(RuntimeError, match="snapshot history must be retained"):
                command.downgrade(config, "20261108_0040")
            assert client.get(path(passport) + "/" + identifier).status_code == 200
    finally:
        if engine is not None:
            engine.dispose()
        event.remove(Engine, "connect", enable_foreign_keys)


def test_0041_is_standalone_and_postgresql_constraint_names_unique():
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.schema import CreateTable

    for name in (
        "security_passport_evidence_snapshots",
        "security_passport_snapshot_evidence_pins",
        "security_passports",
    ):
        table = Base.metadata.tables[name]
        names = [c.name for c in table.constraints if c.name]
        assert len(names) == len(set(names))
        ddl = str(CreateTable(table).compile(dialect=postgresql.dialect()))
        for constraint in names:
            assert ddl.count(f"CONSTRAINT {constraint} ") == 1
    source = (
        Path(__file__).resolve().parents[1]
        / "migrations/versions/20261108_0041_passport_evidence_snapshots.py"
    ).read_text()
    assert "repocheck_api.models" not in source and "Base.metadata" not in source
    assert 'down_revision = "20261108_0040"' in source
