from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.models import EvidenceObject, ProvenanceStatement
from repocheck_api.supply_chain.provenance_parser import (
    MAX_BYTES,
    ProvenanceError,
    parse_provenance,
)
from repocheck_api.supply_chain.provenance_router import provenance_actor
from sqlalchemy import CheckConstraint, inspect, select, update
from test_evidence_api import ADMIN_HEADERS
from test_sbom_components import upload
from test_scan_v2_ingest import MemoryEvidenceStore

FIXTURES = Path(__file__).parent / "fixtures" / "provenance"
FILES_V1 = (FIXTURES / "buildkit-files-slsa-v1.json").read_bytes()
FILES_V02 = (FIXTURES / "buildkit-files-slsa-v0.2.json").read_bytes()
IMAGE_V1 = (FIXTURES / "buildkit-image-slsa-v1.json").read_bytes()
HELLO = "sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
IMAGE = "sha256:7e878eb6be90d785bf847d1baabd2b7d053341d2121752f578199b7ba9d04ccd"


def dsse(statement: bytes, payload_type: str = "application/vnd.in-toto+json") -> bytes:
    return json.dumps(
        {
            "payloadType": payload_type,
            "payload": base64.b64encode(statement).decode(),
            "signatures": [{"keyid": "", "sig": "bm90LXZlcmlmaWVk"}],
        }
    ).encode()


def _code(data: bytes) -> str:
    with pytest.raises(ProvenanceError) as caught:
        parse_provenance(data)
    return caught.value.code


def test_real_buildkit_statements_parse_into_bounded_fields() -> None:
    v1 = parse_provenance(FILES_V1)
    assert (v1.envelope, v1.predicate_type, v1.subject_count) == (
        "statement",
        "https://slsa.dev/provenance/v1",
        1,
    )
    assert (
        v1.subjects[0].sha256 == HELLO.removeprefix("sha256:")
        and v1.subjects[0].name == "hello.txt"
    )
    assert v1.builder_id is None  # local BuildKit builds have no builder identity
    assert (
        v1.invocation_id
        and v1.started_on
        and v1.finished_on
        and v1.started_on <= v1.finished_on
    )
    assert v1.statement_sha256 == hashlib.sha256(FILES_V1).hexdigest()
    v02 = parse_provenance(FILES_V02)
    assert (
        v02.predicate_type == "https://slsa.dev/provenance/v0.2"
        and v02.build_type == "https://mobyproject.org/buildkit@v1"
    )
    image = parse_provenance(IMAGE_V1)
    assert image.subject_count == 0 and [m.uri for m in image.materials] == [
        "pkg:docker/alpine@3.22?platform=linux%2Famd64"
    ]
    wrapped = parse_provenance(dsse(FILES_V1))
    assert (
        wrapped.envelope == "dsse" and wrapped.statement_sha256 == v1.statement_sha256
    )


def test_malformed_unsupported_and_oversized_input_is_refused() -> None:
    statement = json.loads(FILES_V1)
    assert _code(b'{"_type": 1, "_type": 2}') == "PROVENANCE_INVALID"
    assert _code(b"not json") == "PROVENANCE_INVALID"
    assert (
        _code(
            json.dumps(
                {**statement, "predicateType": "https://spdx.dev/Document"}
            ).encode()
        )
        == "PROVENANCE_UNSUPPORTED"
    )
    assert (
        _code(
            json.dumps(
                {**statement, "_type": "https://in-toto.io/Statement/v9"}
            ).encode()
        )
        == "PROVENANCE_UNSUPPORTED"
    )
    assert _code(dsse(FILES_V1, "application/json")) == "PROVENANCE_UNSUPPORTED"
    assert (
        _code(
            b'{"payloadType": "application/vnd.in-toto+json", "payload": "***", "signatures": []}'
        )
        == "PROVENANCE_INVALID"
    )
    bad_subject = {**statement, "subject": [{"name": "x", "digest": {"sha256": "ABC"}}]}
    assert _code(json.dumps(bad_subject).encode()) == "PROVENANCE_INVALID"
    control = json.loads(FILES_V1)
    control["predicate"]["runDetails"]["builder"]["id"] = "evil\u0007builder"
    assert _code(json.dumps(control).encode()) == "PROVENANCE_INVALID"
    deep: Any = "x"
    for _ in range(80):
        deep = [deep]
    assert (
        _code(
            json.dumps(
                {**statement, "predicate": {**statement["predicate"], "x": deep}}
            ).encode()
        )
        == "PROVENANCE_LIMIT_EXCEEDED"
    )
    assert _code(b" " * (MAX_BYTES + 1)) == "PROVENANCE_LIMIT_EXCEEDED"
    assert parse_provenance(
        json.dumps({**statement, "_type": "https://in-toto.io/Statement/v0.1"}).encode()
    ).statement_type.endswith("v0.1")


@pytest.fixture
def prov_client(client: TestClient):
    assert isinstance(client.app, FastAPI)
    client.app.state.evidence_store = MemoryEvidenceStore()
    original = client.app.state.settings
    yield client
    client.app.state.settings = original


def register(client: TestClient, evidence: str, digest: str, headers=ADMIN_HEADERS):
    return client.post(
        "/api/v1/provenance",
        json={
            "schemaVersion": "provenance-registration-v1",
            "evidenceId": evidence,
            "artifactDigest": digest,
        },
        headers=headers,
    )


def test_catalogue_pages_exact_digest_with_timestamp_ties(
    prov_client: TestClient,
) -> None:
    for raw, digest in ((FILES_V1, HELLO), (FILES_V02, HELLO), (IMAGE_V1, IMAGE)):
        evidence_id = upload(prov_client, raw, evidence_class="provenance")
        assert register(prov_client, evidence_id, digest).status_code == 201
    assert isinstance(prov_client.app, FastAPI)
    with prov_client.app.state.session_factory() as session:
        session.execute(
            update(ProvenanceStatement).values(
                created_at=datetime(2026, 10, 24, tzinfo=UTC)
            )
        )
        session.commit()

    path = "/api/v1/provenance/catalogue"
    params = {"artifactDigest": HELLO, "limit": "1"}
    first = prov_client.get(path, params=params, headers=ADMIN_HEADERS)
    assert first.status_code == 200, first.text
    assert first.headers["cache-control"] == "no-store"
    page = first.json()
    assert page["schemaVersion"] == "provenance-catalogue-page-v1"
    assert page["artifactDigest"] == HELLO
    assert len(page["items"]) == 1
    cursor = page["nextCursor"]
    assert cursor
    second = prov_client.get(
        path, params={**params, "cursor": cursor}, headers=ADMIN_HEADERS
    )
    assert second.status_code == 200, second.text
    assert second.json()["nextCursor"] is None
    legacy = prov_client.get(
        "/api/v1/provenance", params={"artifactDigest": HELLO}, headers=ADMIN_HEADERS
    )
    assert page["items"] + second.json()["items"] == legacy.json()["items"]
    for bad in (
        {**params, "cursor": "invalid"},
        {**params, "cursor": cursor, "artifactDigest": IMAGE},
        {**params, "cursor": cursor, "limit": "2"},
        {**params, "cursor": ""},
        {**params, "limit": "101"},
    ):
        refused = prov_client.get(path, params=bad, headers=ADMIN_HEADERS)
        assert refused.status_code == 400
        assert refused.json()["error"]["code"] == "PROVENANCE_INVALID_REQUEST"

    foreign = "00000000-0000-7000-8000-0000000000ff"
    prov_client.app.dependency_overrides[provenance_actor] = lambda: Actor(
        "user", "00000000-0000-7000-8000-000000000001", foreign, "viewer"
    )
    try:
        empty = prov_client.get(path, params=params)
        assert empty.status_code == 200
        assert empty.json()["organisationId"] == foreign
        assert empty.json()["items"] == []
        refused = prov_client.get(path, params={**params, "cursor": cursor})
        assert refused.status_code == 400
        assert refused.json()["error"]["code"] == "PROVENANCE_INVALID_REQUEST"
    finally:
        del prov_client.app.dependency_overrides[provenance_actor]


def test_registration_binds_subjects_and_refuses_mismatches(
    prov_client: TestClient,
) -> None:
    files = upload(prov_client, FILES_V1, evidence_class="provenance")
    created = register(prov_client, files, HELLO)
    assert created.status_code == 201, created.text
    body = created.json()
    assert (
        body["subjectBinding"] == "statement_subject"
        and body["verification"] == "unverified"
    )
    assert body["subjects"] == [{"name": "hello.txt", "digest": HELLO}]
    assert (
        register(prov_client, files, HELLO).json()["error"]["code"]
        == "PROVENANCE_ALREADY_REGISTERED"
    )
    mismatch = register(prov_client, files, IMAGE)
    assert (
        mismatch.status_code == 409
        and mismatch.json()["error"]["code"] == "PROVENANCE_SUBJECT_MISMATCH"
    )

    image = upload(prov_client, IMAGE_V1, evidence_class="attestation")
    declared = register(prov_client, image, IMAGE).json()
    assert declared["subjectBinding"] == "uploader_declared" and declared["materials"][
        0
    ]["digest"].startswith("sha256:d406")

    wrapped = upload(prov_client, dsse(FILES_V02), evidence_class="attestation")
    assert register(prov_client, wrapped, HELLO).json()["envelope"] == "dsse"

    sbom_class = upload(
        prov_client, json.dumps({"x": 1}).encode(), evidence_class="sbom"
    )
    assert (
        register(prov_client, sbom_class, HELLO).json()["error"]["code"]
        == "PROVENANCE_EVIDENCE_INVALID"
    )
    unsupported = json.loads(FILES_V1)
    unsupported["predicateType"] = "https://spdx.dev/Document"
    other = upload(
        prov_client, json.dumps(unsupported).encode(), evidence_class="provenance"
    )
    refused = register(prov_client, other, HELLO)
    assert (
        refused.status_code == 422
        and refused.json()["error"]["code"] == "PROVENANCE_UNSUPPORTED"
    )
    assert isinstance(prov_client.app, FastAPI)
    with prov_client.app.state.session_factory() as session:
        assert (
            session.scalar(select(EvidenceObject.id).where(EvidenceObject.id == other))
            == other
        )  # evidence kept

    filtered = prov_client.get(
        f"/api/v1/provenance?artifactDigest={HELLO}", headers=ADMIN_HEADERS
    ).json()
    assert filtered["artifactDigest"] == HELLO
    listed = filtered["items"]
    assert len(listed) == 2
    assert all(
        item["artifactDigest"] == HELLO and "materials" not in item for item in listed
    )
    unknown_digest = "sha256:" + "0" * 64
    empty = prov_client.get(
        "/api/v1/provenance",
        params={"artifactDigest": unknown_digest},
        headers=ADMIN_HEADERS,
    )
    assert empty.json() == {
        "artifactDigest": unknown_digest,
        "items": [],
        "truncated": False,
    }
    unfiltered = prov_client.get("/api/v1/provenance", headers=ADMIN_HEADERS).json()
    assert "artifactDigest" not in unfiltered
    detail = prov_client.get(
        f"/api/v1/provenance/{body['provenanceId']}", headers=ADMIN_HEADERS
    ).json()
    assert (
        detail["invocationId"]
        and detail["statementSha256"]
        == "sha256:" + hashlib.sha256(FILES_V1).hexdigest()
    )
    readiness = prov_client.get(
        f"/api/v1/releases/readiness?artifactDigest={IMAGE}", headers=ADMIN_HEADERS
    ).json()
    assert (
        readiness["provenance"]["count"] == 1
        and readiness["provenance"]["verification"] == "unverified"
    )
    # The release rule itself stays unassessed until E02.
    rule = next(
        item
        for item in readiness["preview"]["result"]["rules"]
        if item["rule"] == "provenance"
    )
    assert rule["assessed"] is False and rule["outcome"] == "off"


def test_access_tenancy_and_kill_switch(prov_client: TestClient) -> None:
    assert isinstance(prov_client.app, FastAPI)
    evidence = upload(prov_client, FILES_V1, evidence_class="provenance")
    org = cast(
        str,
        prov_client.get("/api/v1/me", headers=ADMIN_HEADERS).json()["organisation_id"],
    )

    def as_actor(actor: Actor) -> None:
        assert isinstance(prov_client.app, FastAPI)
        prov_client.app.dependency_overrides[provenance_actor] = lambda: actor

    try:
        as_actor(Actor("user", "00000000-0000-7000-8000-000000000001", org, "viewer"))
        assert register(prov_client, evidence, HELLO, headers={}).status_code == 403
        assert prov_client.get("/api/v1/provenance").status_code == 200
        as_actor(
            Actor(
                "service",
                "00000000-0000-7000-8000-000000000002",
                org,
                None,
                scopes=("provenance:ingest",),
            )
        )
        assert register(prov_client, evidence, HELLO, headers={}).status_code == 201
        assert prov_client.get("/api/v1/provenance").status_code == 403
        assert prov_client.get("/api/v1/provenance/catalogue").status_code == 403
        as_actor(
            Actor(
                "user",
                "00000000-0000-7000-8000-000000000003",
                "00000000-0000-7000-8000-0000000000ff",
                "administrator",
            )
        )
        assert prov_client.get("/api/v1/provenance").json()["items"] == []
        assert (
            register(prov_client, evidence, HELLO, headers={}).json()["error"]["code"]
            == "PROVENANCE_NOT_FOUND"
        )
    finally:
        prov_client.app.dependency_overrides.clear()
    for bad in ({"artifactDigest": "app:latest"}, {"extra": 1}):
        body = {
            "schemaVersion": "provenance-registration-v1",
            "evidenceId": evidence,
            "artifactDigest": HELLO,
            **bad,
        }
        assert (
            prov_client.post(
                "/api/v1/provenance", json=body, headers=ADMIN_HEADERS
            ).status_code
            == 400
        )
    prov_client.app.state.settings = replace(
        prov_client.app.state.settings, provenance_ingest_enabled=False
    )
    assert (
        register(prov_client, evidence, HELLO).json()["error"]["code"]
        == "PROVENANCE_INGEST_PAUSED"
    )


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0024_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'provenance.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0024")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        table = Base.metadata.tables["provenance_statements"]
        assert {
            c["name"] for c in inspector.get_columns("provenance_statements")
        } == set(table.columns.keys())
        migrated = {
            c["name"]: _normalise(c["sqltext"])
            for c in inspector.get_check_constraints("provenance_statements")
        }
        modelled = {
            cast(str, c.name): _normalise(str(c.sqltext))
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert migrated == modelled
        command.downgrade(config, "20261024_0023")
        assert "provenance_statements" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
