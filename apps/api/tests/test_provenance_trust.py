from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.models import ProvenanceStatement, ProvenanceVerification
from repocheck_api.supply_chain.provenance import ProvenanceServiceError
from repocheck_api.supply_chain.provenance_router import provenance_actor
from repocheck_api.supply_chain.verification import (
    latest_results,
    pae,
    verify_statement,
)
from sqlalchemy import CheckConstraint, event, inspect, text
from test_evidence_api import ADMIN_HEADERS
from test_provenance import FILES_V1, HELLO, register
from test_sbom_components import upload
from test_scan_v2_ingest import MemoryEvidenceStore

PAYLOAD_TYPE = "application/vnd.in-toto+json"
ROOTS = "/api/v1/provenance/trust-roots"


@pytest.fixture
def prov_client(client: TestClient):
    assert isinstance(client.app, FastAPI)
    client.app.state.evidence_store = MemoryEvidenceStore()
    yield client


def pem(private: Any) -> str:
    return (
        private.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )


def sign(private: Any, statement: bytes = FILES_V1) -> bytes:
    message = pae(PAYLOAD_TYPE, statement)
    if isinstance(private, ec.EllipticCurvePrivateKey):
        signature = private.sign(message, ec.ECDSA(hashes.SHA256()))
    else:
        signature = private.sign(message)
    return json.dumps(
        {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(statement).decode(),
            "signatures": [{"keyid": "", "sig": base64.b64encode(signature).decode()}],
        }
    ).encode()


def add_root(client: TestClient, private: Any, **changes: object):
    body: dict[str, object] = {
        "schemaVersion": "provenance-trust-root-v1",
        "name": "release-key",
        "publicKeyPem": pem(private),
        "builderIds": [],
        "validUntil": None,
    }
    body.update(changes)
    return client.post(ROOTS, json=body, headers=ADMIN_HEADERS)


def statement(client: TestClient, envelope: bytes) -> str:
    evidence = upload(client, envelope, evidence_class="attestation")
    response = register(client, evidence, HELLO)
    assert response.status_code == 201, response.text
    return cast(str, response.json()["provenanceId"])


def verify(client: TestClient, provenance: str) -> dict[str, Any]:
    response = client.post(
        f"/api/v1/provenance/{provenance}/verifications",
        json={"schemaVersion": "provenance-verify-v1"},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 201, response.text
    return cast(dict[str, Any], response.json())


def test_signature_from_a_trusted_key_is_trusted_and_revocation_is_not_retroactive(
    prov_client: TestClient,
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    root = add_root(prov_client, key)
    assert root.status_code == 201, root.text
    assert root.json()["algorithm"] == "ecdsa-p256-sha256"
    assert root.json()["state"] == "active"
    provenance = statement(prov_client, sign(key))

    first = verify(prov_client, provenance)
    assert (first["result"], first["reason"], first["signatureValid"]) == (
        "trusted",
        "trusted_key",
        True,
    )
    assert first["keyId"] == root.json()["keyId"]

    revoked = prov_client.post(
        f"{ROOTS}/{root.json()['trustRootId']}/revoke",
        json={"schemaVersion": "provenance-trust-root-revoke-v1"},
        headers=ADMIN_HEADERS,
    )
    assert revoked.json()["state"] == "key_revoked"
    second = verify(prov_client, provenance)
    # Still a valid signature, but no longer from a key we trust.
    assert (second["result"], second["reason"], second["signatureValid"]) == (
        "untrusted",
        "key_revoked",
        True,
    )
    detail = prov_client.get(
        f"/api/v1/provenance/{provenance}", headers=ADMIN_HEADERS
    ).json()
    assert [item["result"] for item in detail["verifications"]] == [
        "untrusted",
        "trusted",
    ]
    assert detail["latestVerification"]["sequence"] == 2
    listed = prov_client.get("/api/v1/provenance", headers=ADMIN_HEADERS).json()
    assert listed["items"][0]["latestVerification"]["reason"] == "key_revoked"
    endpoint = f"/api/v1/provenance/{provenance}"
    selected = prov_client.get(
        endpoint,
        params={"verificationId": first["verificationId"]},
        headers=ADMIN_HEADERS,
    )
    assert selected.status_code == 200
    assert selected.json()["selectedVerification"] == first
    assert "latestVerification" not in selected.json()
    assert (
        prov_client.get(
            endpoint,
            params=[("verificationId", first["verificationId"])] * 2,
            headers=ADMIN_HEADERS,
        ).status_code
        == 400
    )
    other_statement = statement(prov_client, FILES_V1)
    wrong = prov_client.get(
        f"/api/v1/provenance/{other_statement}",
        params={"verificationId": first["verificationId"]},
        headers=ADMIN_HEADERS,
    )
    assert wrong.status_code == 404
    assert isinstance(prov_client.app, FastAPI)
    with prov_client.app.state.session_factory() as session:
        retained = session.get(ProvenanceStatement, provenance)
        assert retained is not None
        loaded: list[str] = []

        @event.listens_for(session, "loaded_as_persistent")
        def record_verification(_session, instance) -> None:
            if isinstance(instance, ProvenanceVerification):
                loaded.append(instance.id)

        newest = latest_results(
            session, retained.organisation_id, [provenance, other_statement]
        )
        assert newest == {provenance: second}
        assert loaded == [second["verificationId"]]


def test_verification_history_keeps_older_pages_after_a_new_decision(
    prov_client: TestClient,
) -> None:
    provenance = statement(prov_client, FILES_V1)
    decisions = [verify(prov_client, provenance) for _ in range(21)]
    base = f"/api/v1/provenance/{provenance}"
    history = f"{base}/verifications"
    response = prov_client.get(history, headers=ADMIN_HEADERS)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    page = response.json()
    assert page["schemaVersion"] == "provenance-verification-history-v1"
    assert page["provenanceId"] == provenance
    assert page["beforeSequence"] is None
    assert page["items"] == decisions[:0:-1]
    assert page["nextBeforeSequence"] == 2
    verify(prov_client, provenance)
    older = prov_client.get(
        history, params={"beforeSequence": 2}, headers=ADMIN_HEADERS
    ).json()
    assert older == {
        **page,
        "beforeSequence": 2,
        "nextBeforeSequence": None,
        "items": decisions[:1],
    }
    detail = prov_client.get(
        base,
        params={"verificationId": decisions[0]["verificationId"]},
        headers=ADMIN_HEADERS,
    )
    assert detail.json()["selectedVerification"] == decisions[0]
    for params in (
        {"beforeSequence": 0},
        {"beforeSequence": 2_147_483_648},
        [("beforeSequence", 2)] * 2,
    ):
        assert (
            prov_client.get(history, params=params, headers=ADMIN_HEADERS).status_code
            == 400
        )

    assert isinstance(prov_client.app, FastAPI)
    actor_id = "00000000-0000-7000-8000-000000000001"
    foreign = "00000000-0000-7000-8000-0000000000ff"
    prov_client.app.dependency_overrides[provenance_actor] = lambda: Actor(
        "user", actor_id, foreign, "viewer"
    )
    try:
        assert prov_client.get(history).status_code == 404
    finally:
        del prov_client.app.dependency_overrides[provenance_actor]


def test_unknown_tampered_unsigned_and_wrong_builder_are_never_trusted(
    prov_client: TestClient,
) -> None:
    trusted = ed25519.Ed25519PrivateKey.generate()
    stranger = ec.generate_private_key(ec.SECP256R1())
    assert add_root(prov_client, trusted).json()["algorithm"] == "ed25519"

    unknown = verify(prov_client, statement(prov_client, sign(stranger)))
    assert (unknown["result"], unknown["reason"], unknown["signatureValid"]) == (
        "untrusted",
        "no_trusted_key",
        False,
    )
    envelope = json.loads(sign(trusted))
    signature = bytearray(base64.b64decode(envelope["signatures"][0]["sig"]))
    signature[0] ^= 1
    envelope["signatures"][0]["sig"] = base64.b64encode(bytes(signature)).decode()
    tampered = verify(
        prov_client, statement(prov_client, json.dumps(envelope).encode())
    )
    assert tampered["reason"] == "no_trusted_key"
    bare = verify(prov_client, statement(prov_client, FILES_V1))
    assert (bare["result"], bare["reason"]) == ("unverified", "not_signed")
    unsigned = json.loads(sign(trusted))
    unsigned["signatures"] = []
    empty = verify(prov_client, statement(prov_client, json.dumps(unsigned).encode()))
    assert (empty["result"], empty["reason"]) == ("unverified", "no_signatures")

    # A builder allowlist binds the key to builders; local BuildKit names none.
    pinned = ec.generate_private_key(ec.SECP256R1())
    assert (
        add_root(
            prov_client,
            pinned,
            name="ci-key",
            builderIds=["https://ci.example/builders/release"],
        ).status_code
        == 201
    )
    wrong = verify(prov_client, statement(prov_client, sign(pinned)))
    assert (wrong["result"], wrong["reason"], wrong["signatureValid"]) == (
        "untrusted",
        "builder_not_allowed",
        True,
    )


def test_key_validity_window_is_enforced_at_verification_time(
    prov_client: TestClient,
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    until = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert add_root(prov_client, key, validUntil=until).status_code == 201
    provenance = statement(prov_client, sign(key))
    assert verify(prov_client, provenance)["result"] == "trusted"
    app = prov_client.app
    assert isinstance(app, FastAPI)
    with app.state.session_factory() as session, session.begin():
        org = session.execute(
            text("SELECT organisation_id FROM provenance_statements")
        ).scalar_one()
        later = verify_statement(
            session,
            organisation_id=org,
            actor_type="user",
            actor_id="x" * 36,
            provenance_id=provenance,
            reader=app.state.evidence_store,
            now=datetime.now(UTC) + timedelta(days=2),
        )
    assert (later["result"], later["reason"]) == ("untrusted", "key_expired")


def test_trust_roots_accept_only_public_p256_or_ed25519_keys_from_administrators(
    prov_client: TestClient,
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    refused = add_root(prov_client, key, publicKeyPem=private_pem)
    assert refused.json()["error"]["code"] == "PROVENANCE_TRUST_KEY_INVALID"
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert (
        add_root(prov_client, rsa_key).json()["error"]["code"]
        == "PROVENANCE_TRUST_KEY_INVALID"
    )
    p384 = ec.generate_private_key(ec.SECP384R1())
    assert add_root(prov_client, p384).status_code == 400
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    assert add_root(prov_client, key, validUntil=past).status_code == 400
    assert add_root(prov_client, key).status_code == 201
    duplicate = add_root(prov_client, key, name="again")
    assert duplicate.json()["error"]["code"] == "PROVENANCE_TRUST_ROOT_EXISTS"
    listed = prov_client.get(ROOTS, headers=ADMIN_HEADERS).json()
    assert listed["supportedAlgorithms"] == ["ecdsa-p256-sha256", "ed25519"]
    assert [item["name"] for item in listed["items"]] == ["release-key"]

    app = prov_client.app
    assert isinstance(app, FastAPI)
    analyst = Actor("user", "u" * 36, "o" * 36, "security_analyst")
    app.dependency_overrides[provenance_actor] = lambda: analyst
    try:
        other = ec.generate_private_key(ec.SECP256R1())
        assert add_root(prov_client, other, name="x").status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_statement_changed_after_registration_is_untrusted(
    prov_client: TestClient,
) -> None:
    from repocheck_api.supply_chain.verification import _decide

    key = ec.generate_private_key(ec.SECP256R1())
    add_root(prov_client, key)
    provenance = statement(prov_client, sign(key))
    app = prov_client.app
    assert isinstance(app, FastAPI)
    from repocheck_api.models import ProvenanceStatement, ProvenanceTrustRoot
    from sqlalchemy import select

    with app.state.session_factory() as session:
        row = session.get(ProvenanceStatement, provenance)
        assert row is not None
        roots = list(session.scalars(select(ProvenanceTrustRoot)))
        other = json.dumps({**json.loads(FILES_V1), "predicate": {}}).encode()
        decided = _decide(row, (other, []), roots, datetime.now(UTC))
    assert decided[:2] == ("untrusted", "statement_changed")
    with pytest.raises(ProvenanceServiceError):
        from repocheck_api.supply_chain.verification import load_key

        load_key("-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----\n")


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0027_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'trust.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261029_0027")
    engine = build_engine(url)
    tables = ("provenance_trust_roots", "provenance_verifications")
    try:
        inspector = inspect(engine)
        for name in tables:
            table = Base.metadata.tables[name]
            assert {c["name"] for c in inspector.get_columns(name)} == set(
                table.columns.keys()
            )
            migrated = {
                c["name"]: _normalise(c["sqltext"])
                for c in inspector.get_check_constraints(name)
            }
            modelled = {
                cast(str, c.name): _normalise(str(c.sqltext))
                for c in table.constraints
                if isinstance(c, CheckConstraint)
            }
            assert migrated == modelled, name
        command.downgrade(config, "20261024_0026")
        assert not set(tables) & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
