from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from repocheck_api.db import Base, build_engine
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.governance.policy_router import policy_actor
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    AuditEvent,
    EvidenceObject,
    ReleaseEvaluation,
    SecurityPassport,
    SecurityPassportEvidencePin,
)
from repocheck_api.passports.service import PassportError, get_passport, issue_passport
from repocheck_api.passports.verify_export import main as verify_export_main
from repocheck_api.passports.verify_export import verify_export
from sqlalchemy import (
    CheckConstraint,
    UniqueConstraint,
    delete,
    func,
    inspect,
    select,
    text,
)
from sqlalchemy.exc import IntegrityError
from test_release_readiness import Artifact


@pytest.fixture
def artifact(client, monkeypatch):
    return Artifact(client, monkeypatch)


def issue(artifact, evaluation=None):
    evaluation = evaluation or artifact.record()
    with artifact.sessions() as session, session.begin():
        return issue_passport(
            session,
            organisation_id=artifact.org,
            evaluation_id=evaluation["evaluationId"],
            actor_type="user",
            actor_id=artifact.analyst,
            request_id="passport-test",
        )


def read(artifact, passport):
    with artifact.sessions() as session:
        return get_passport(
            session, organisation_id=artifact.org, passport_id=passport["passportId"]
        )


def actor(artifact, role="security_analyst", actor_type="user", scopes=()):
    return Actor(
        organisation_id=artifact.org,
        actor_type=actor_type,
        actor_id=artifact.analyst,
        role=role,
        scopes=tuple(scopes),
    )


def test_immutable_idempotent_exact_input_and_safe_unknowns(artifact):
    evaluation = artifact.record()
    passport = issue(artifact, evaluation)
    assert issue(artifact, evaluation) == passport
    manifest = passport["manifest"]
    assert manifest["evaluation"] == evaluation
    assert manifest["rawEvidenceAvailability"] == "not_checked"
    assert manifest["sections"]["tests"] == {"state": "unknown"}
    assert manifest["sections"]["source"] == {"state": "unknown"}
    assert manifest["evidenceReferences"] == []
    expected = "sha256:" + hashlib.sha256(canonical_json(manifest).encode()).hexdigest()
    assert passport["manifestDigest"] == expected
    artifact.scan()
    artifact.record()
    assert read(artifact, passport) == passport
    with artifact.sessions() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "passport.created")
            )
            == 1
        )


def test_scan_evidence_pinned_and_no_raw_or_secret_fields(artifact):
    artifact.scan()
    passport = issue(artifact)
    manifest = passport["manifest"]
    refs = manifest["evidenceReferences"]
    assert len(refs) == 1
    assert set(refs[0]) == {"evidenceId", "digest", "sizeBytes", "evidenceClass"}
    assert "raw_evidence_availability_not_checked" in {
        gap["reason"] for gap in manifest["gaps"]
    }
    assert manifest["sections"]["scans"]["artifactDigest"] == artifact.digest
    encoded = canonical_json(passport)
    for unsafe in (
        "object_key",
        "secret_manifest",
        "secretManifest",
        "normalizedPayload",
        "maskedPreview",
    ):
        assert unsafe not in encoded
    with artifact.sessions() as session:
        assert (
            session.scalar(
                select(func.count()).select_from(SecurityPassportEvidencePin)
            )
            == 1
        )
    # The shared SQLite app fixture has FK checks disabled. Qualify the actual
    # RESTRICT constraints using a fresh connection with enforcement enabled.
    from sqlalchemy import create_engine

    with artifact.sessions() as session:
        url = session.get_bind().url
    enforced = create_engine(url, connect_args={"autocommit": True})
    try:
        with enforced.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            for model, identifier in (
                (EvidenceObject, refs[0]["evidenceId"]),
                (ReleaseEvaluation, passport["evaluationId"]),
            ):
                with pytest.raises(IntegrityError):
                    connection.execute(delete(model).where(model.id == identifier))
    finally:
        enforced.dispose()


def test_retained_artifact_target_is_supported(artifact):
    import test_findings_immutable_processing as immutable

    artifact.scope = immutable._immutable_profile_scope(
        artifact.sessions,
        artifact.base,
        target_type="artifact",
        subject_identity=artifact.digest,
        enabled_analyzers=("vulnerability_library",),
        profile_key="passport-artifact-target",
    )
    scan_id = artifact.scan()
    passport = issue(artifact)
    assert passport["manifest"]["sections"]["scans"]["scanId"] == scan_id
    assert read(artifact, passport) == passport


def test_v2_trust_and_sbom_are_bound_and_revocation_does_not_rewrite(artifact):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from test_evidence_api import ADMIN_HEADERS
    from test_provenance_trust import ROOTS, add_root
    from test_release_trust import BUILDER, activate, register_statement, verify

    artifact.register_sbom()
    key = ed25519.Ed25519PrivateKey.generate()
    root = add_root(artifact.client, key, builderIds=[BUILDER])
    assert root.status_code == 201
    statement, _ = register_statement(artifact, key)
    verification = verify(artifact, statement)
    activate(artifact, "release-verified-v2", 0)
    evaluation = artifact.record()
    passport = issue(artifact, evaluation)
    assert passport["manifest"]["sections"]["sbom"]["state"] == "retained"
    trust = passport["manifest"]["sections"]["trust"]["snapshot"]
    assert trust == evaluation["input"]["trust"]
    assert trust["verificationId"] == verification["verificationId"]
    assert len(passport["manifest"]["evidenceReferences"]) == 2
    response = artifact.client.post(
        f"{ROOTS}/{root.json()['trustRootId']}/revoke",
        json={"schemaVersion": "provenance-trust-root-revoke-v1"},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200
    register_statement(artifact, ed25519.Ed25519PrivateKey.generate())
    assert read(artifact, passport) == passport
    assert (
        read(artifact, passport)["manifest"]["sections"]["trust"]["snapshot"][
            "rootState"
        ]
        == "active"
    )


def test_referenced_sbom_missing_fails_closed(artifact):
    from repocheck_api.models import Sbom

    artifact.register_sbom()
    passport = issue(artifact)
    with artifact.sessions() as session, session.begin():
        session.execute(delete(Sbom))
    with pytest.raises(PassportError) as exc:
        read(artifact, passport)
    assert exc.value.code == "PASSPORT_METADATA_MISSING"


@pytest.mark.parametrize(
    "target",
    ["manifest", "digest", "actor", "timestamp", "input", "evidence", "pin", "scan"],
)
def test_tamper_fails_closed(artifact, target):
    artifact.scan()
    passport = issue(artifact)
    with artifact.sessions() as session, session.begin():
        row = session.get(SecurityPassport, passport["passportId"])
        if target == "manifest":
            row.manifest_json += " "
        elif target == "digest":
            row.manifest_digest = "0" * 64
        elif target == "actor":
            row.actor_id = str(uuid4())
        elif target == "timestamp":
            from datetime import timedelta

            row.created_at += timedelta(seconds=1)
        elif target == "input":
            evaluation = session.get(ReleaseEvaluation, passport["evaluationId"])
            modified = copy.deepcopy(evaluation.input)
            modified["scanId"] = None
            evaluation.input = modified
        elif target == "evidence":
            evidence = session.get(
                EvidenceObject,
                passport["manifest"]["evidenceReferences"][0]["evidenceId"],
            )
            evidence.size_bytes += 1
        elif target == "pin":
            session.execute(delete(SecurityPassportEvidencePin))
        else:
            from repocheck_api.models import Scan

            scan = session.get(Scan, passport["manifest"]["evaluation"]["scanId"])
            scan.target_identity = "sha256:" + "1" * 64
    with pytest.raises(PassportError) as exc:
        read(artifact, passport)
    assert exc.value.code == "PASSPORT_INTEGRITY_FAILED"


def test_api_export_exact_bytes_tenant_scope_and_validation(artifact, tmp_path, capsys):
    client = artifact.client
    client.app.dependency_overrides[policy_actor] = lambda: actor(artifact)
    evaluation = artifact.record()
    response = client.post(
        "/api/v1/passports",
        json={
            "schemaVersion": "security-passport-request-v1",
            "evaluationId": evaluation["evaluationId"],
        },
    )
    assert response.status_code == 201, response.text
    passport = response.json()
    url = "/api/v1/passports/" + passport["passportId"]
    exported = client.get(url + "/export")
    assert exported.status_code == 200
    assert exported.content == canonical_json(passport).encode("utf-8")
    digest = passport["manifestDigest"]
    assert verify_export(exported.content, digest)
    assert not verify_export(exported.content, "sha256:" + "0" * 64)
    assert not verify_export(exported.content + b"\n", digest)
    assert not verify_export(b'{"extra":null,' + exported.content[1:], digest)
    assert not verify_export(b'{"manifest":null,' + exported.content[1:], digest)
    wrong_issuer = {
        **passport,
        "createdBy": {**passport["createdBy"], "actorId": str(uuid4())},
    }
    assert not verify_export(canonical_json(wrong_issuer).encode(), digest)
    export_file = tmp_path / "passport.json"
    export_file.write_bytes(exported.content)
    args = ["--file", str(export_file), "--expected-manifest-digest", digest]
    assert verify_export_main(args) == 0
    export_file.write_bytes(b"private invalid document")
    assert verify_export_main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == "PASSPORT_EXPORT_DIGEST_MATCHED\n"
    assert captured.err == "PASSPORT_EXPORT_VERIFICATION_FAILED\n"
    assert exported.headers["cache-control"] == "no-store"
    assert exported.headers["content-type"] == "application/json"
    assert (
        exported.headers["content-disposition"]
        == f'attachment; filename="security-passport-{passport["passportId"]}.json"'
    )
    listed = client.get(
        "/api/v1/passports", params={"artifactDigest": artifact.digest}
    ).json()
    assert listed["schemaVersion"] == "security-passport-list-v1"
    assert listed["items"][0]["passportId"] == passport["passportId"]
    assert listed["items"][0]["decision"] == evaluation["decision"]
    assert "evaluationId" not in listed
    client.app.dependency_overrides[policy_actor] = lambda: actor(
        artifact, role="viewer"
    )
    exact = client.get(
        "/api/v1/passports",
        params={
            "evaluationId": evaluation["evaluationId"],
            "artifactDigest": artifact.digest,
        },
    )
    assert exact.status_code == 200
    assert exact.json() == {**listed, "evaluationId": evaluation["evaluationId"]}
    missing = str(uuid4())
    empty = client.get("/api/v1/passports", params={"evaluationId": missing})
    assert empty.json() == {
        "schemaVersion": "security-passport-list-v1",
        "evaluationId": missing,
        "items": [],
        "nextOffset": None,
    }
    client.app.dependency_overrides[policy_actor] = lambda: actor(artifact)
    for query in (
        "limit=0",
        "limit=101",
        "offset=100001",
        "offset=-1",
        "limit=1&limit=2",
        "unknown=x",
        "evaluationId=not-a-uuid",
        "artifactDigest=latest",
    ):
        assert client.get("/api/v1/passports?" + query).status_code == 400
    assert (
        client.post(
            "/api/v1/passports",
            content='{"schemaVersion":"security-passport-request-v1","evaluationId":"a","evaluationId":"b"}',
            headers={"Content-Type": "application/json"},
        ).status_code
        == 400
    )
    client.app.dependency_overrides[policy_actor] = lambda: Actor(
        organisation_id=str(uuid4()),
        actor_type="user",
        actor_id=artifact.analyst,
        role="administrator",
        scopes=(),
    )
    assert client.get(url).status_code == 404
    assert client.get(url + "/export").status_code == 404
    assert client.get("/api/v1/passports").json()["items"] == []
    assert (
        client.post(
            "/api/v1/passports",
            json={
                "schemaVersion": "security-passport-request-v1",
                "evaluationId": evaluation["evaluationId"],
            },
        ).status_code
        == 404
    )


@pytest.mark.parametrize(
    "role,kind,scopes,can_write,can_read",
    [
        ("viewer", "user", (), False, True),
        ("developer", "user", (), False, True),
        ("security_analyst", "user", (), True, True),
        ("administrator", "user", (), True, True),
        (None, "service", ("policy:read",), False, True),
        (None, "service", ("policy:evaluate",), True, False),
        (None, "service", ("findings:read",), False, False),
        (None, "agent", ("policy:evaluate", "policy:read"), False, False),
    ],
)
def test_api_permissions(artifact, role, kind, scopes, can_write, can_read):
    evaluation = artifact.record()
    artifact.client.app.dependency_overrides[policy_actor] = lambda: actor(
        artifact, role, kind, scopes
    )
    created = artifact.client.post(
        "/api/v1/passports",
        json={
            "schemaVersion": "security-passport-request-v1",
            "evaluationId": evaluation["evaluationId"],
        },
    )
    assert created.status_code == (201 if can_write else 403)
    assert artifact.client.get("/api/v1/passports").status_code == (
        200 if can_read else 403
    )


def test_oversized_payload_rolls_back_issuance(artifact, monkeypatch):
    from repocheck_api.passports import router

    evaluation = artifact.record()
    artifact.client.app.dependency_overrides[policy_actor] = lambda: actor(artifact)
    monkeypatch.setattr(router, "MAX_EXPORT_BYTES", 100)
    response = artifact.client.post(
        "/api/v1/passports",
        json={
            "schemaVersion": "security-passport-request-v1",
            "evaluationId": evaluation["evaluationId"],
        },
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "PASSPORT_TOO_LARGE"
    with artifact.sessions() as session:
        assert session.scalar(select(func.count()).select_from(SecurityPassport)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "passport.created")
            )
            == 0
        )


def test_0029_upgrade_parity_and_safe_downgrade(tmp_path, monkeypatch):
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'passport-migration.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261029_0028")
    command.upgrade(config, "head")
    engine = build_engine(url)
    inspector = inspect(engine)
    for name in ("security_passports", "security_passport_evidence_pins"):
        model = Base.metadata.tables[name]
        assert {c["name"] for c in inspector.get_columns(name)} == set(
            model.columns.keys()
        )
        assert {
            c["name"]: c["sqltext"] for c in inspector.get_check_constraints(name)
        } == {
            c.name: str(c.sqltext)
            for c in model.constraints
            if isinstance(c, CheckConstraint)
        }
        assert {
            tuple(c["constrained_columns"]): (
                c["referred_table"],
                tuple(c["referred_columns"]),
                c["options"].get("ondelete"),
            )
            for c in inspector.get_foreign_keys(name)
        } == {
            tuple(c.parent.name for c in fk.elements): (
                fk.referred_table.name,
                tuple(c.column.name for c in fk.elements),
                fk.ondelete,
            )
            for fk in model.foreign_key_constraints
        }
        # SQLite adds the exact-manifest FK target with a unique index so a
        # populated parent never needs a destructive batch table recreation.
        actual_unique = {
            tuple(c["column_names"]) for c in inspector.get_unique_constraints(name)
        } | {
            tuple(index["column_names"])
            for index in inspector.get_indexes(name)
            if index["unique"]
        }
        assert actual_unique == {
            tuple(c.name for c in constraint.columns)
            for constraint in model.constraints
            if isinstance(constraint, UniqueConstraint)
        }
    # The downgrade guard is checked before any schema destruction. This row is
    # deliberately injected without FK enforcement to isolate that guard.
    engine.dispose()
    from sqlalchemy import create_engine

    unguarded = create_engine(url)
    with unguarded.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO security_passports (id,organisation_id,evaluation_id,artifact_digest,manifest_json,manifest_digest,actor_type,actor_id,created_at) VALUES (:id,:org,:evaluation,:artifact,'{}',:digest,'user',:actor,CURRENT_TIMESTAMP)"
            ),
            {
                "id": str(uuid4()),
                "org": str(uuid4()),
                "evaluation": str(uuid4()),
                "artifact": "sha256:" + "0" * 64,
                "digest": "0" * 64,
                "actor": str(uuid4()),
            },
        )
    with pytest.raises(RuntimeError, match="history must be retained"):
        command.downgrade(config, "20261029_0028")
    assert "security_passport_evidence_pins" in inspect(unguarded).get_table_names()
    with unguarded.begin() as connection:
        connection.execute(text("DELETE FROM security_passports"))
    unguarded.dispose()
    command.downgrade(config, "20261029_0028")
    engine = build_engine(url)
    assert "security_passports" not in inspect(engine).get_table_names()
    engine.dispose()
