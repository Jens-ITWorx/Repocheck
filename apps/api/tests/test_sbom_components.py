from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent, Component, Finding, Sbom
from repocheck_api.supply_chain import common
from repocheck_api.supply_chain.cyclonedx import SbomError, parse_cyclonedx
from repocheck_api.supply_chain.router import sbom_actor
from sqlalchemy import CheckConstraint, func, inspect, select
from test_evidence_api import ADMIN_HEADERS, create_service
from test_scan_v2_ingest import MemoryEvidenceStore, build_v2_ingest_fixture

FIXTURES = Path(__file__).parent / "fixtures" / "cyclonedx"
DIGEST = "sha256:" + "a" * 64


def fixture(version: str = "1.6") -> bytes:
    return (FIXTURES / f"python-requests-environment.cdx-{version}.json").read_bytes()


def document(version: str = "1.6") -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(fixture(version)))


def encode(value: dict[str, Any]) -> bytes:
    return json.dumps(value).encode()


def rejected(data: bytes) -> str:
    with pytest.raises(SbomError) as caught:
        parse_cyclonedx(data)
    return caught.value.code


# --- Parser -----------------------------------------------------------------


def test_real_fixtures_parse_identically_across_supported_versions() -> None:
    parsed = {
        version: parse_cyclonedx(fixture(version)) for version in ("1.4", "1.5", "1.6")
    }
    keys = {v: sorted(c.identity_key for c in p.components) for v, p in parsed.items()}
    assert keys["1.4"] == keys["1.5"] == keys["1.6"]
    sbom = parsed["1.6"]
    assert sbom.spec_version == "1.6"
    assert {c.name for c in sbom.components} == {
        "requests",
        "certifi",
        "charset-normalizer",
        "idna",
        "urllib3",
    }
    assert {c.ecosystem for c in sbom.components} == {"pypi"}
    requests_ref = next(c.bom_ref for c in sbom.components if c.name == "requests")
    assert {target for source, target in sbom.edges if source == requests_ref} == {
        c.bom_ref for c in sbom.components if c.name != "requests"
    }
    assert (sbom.cycles, sbom.skipped, sbom.warnings, sbom.direct_refs) == (
        0,
        0,
        [],
        None,
    )


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda d: d.update(specVersion="1.3"), "SBOM_UNSUPPORTED_VERSION"),
        (lambda d: d.update(specVersion="2.0"), "SBOM_UNSUPPORTED_VERSION"),
        (lambda d: d.pop("specVersion"), "SBOM_UNSUPPORTED_VERSION"),
        (lambda d: d.update(specVersion=1.6), "SBOM_UNSUPPORTED_VERSION"),
        (lambda d: d.update(bomFormat="SPDX"), "SBOM_NOT_CYCLONEDX"),
        (
            lambda d: d["components"].append(copy.deepcopy(d["components"][0])),
            "SBOM_DUPLICATE_REF",
        ),
        (
            lambda d: d["dependencies"].append(copy.deepcopy(d["dependencies"][0])),
            "SBOM_DUPLICATE_REF",
        ),
        (
            lambda d: d["components"][0].update(purl="pkg:/nope"),
            "SBOM_INVALID_COMPONENT",
        ),
        (
            lambda d: d["components"][0].update(name="evil\u0007bell"),
            "SBOM_LIMIT_EXCEEDED",
        ),
        (lambda d: d["components"][0].update(name="x" * 257), "SBOM_LIMIT_EXCEEDED"),
        (lambda d: d["components"][0].update(scope="maybe"), "SBOM_INVALID_COMPONENT"),
        (lambda d: d.update(components={"not": "a list"}), "SBOM_INVALID_DOCUMENT"),
        (
            lambda d: d["dependencies"].append({"dependsOn": []}),
            "SBOM_INVALID_DOCUMENT",
        ),
    ],
)
def test_unsafe_or_unknown_documents_are_rejected(mutate, code) -> None:
    value = document()
    mutate(value)
    assert rejected(encode(value)) == code


def test_raw_json_and_size_limits() -> None:
    assert (
        rejected(b'{"bomFormat":"CycloneDX","bomFormat":"CycloneDX"}')
        == "SBOM_DUPLICATE_KEY"
    )
    assert rejected(b'{"bomFormat":"CycloneDX","x":NaN}') == "SBOM_INVALID_JSON"
    assert rejected(b"\xff\xfe") == "SBOM_INVALID_JSON"
    assert rejected(b"") == "SBOM_LIMIT_EXCEEDED"
    assert rejected(b"[" * 70 + b"]" * 70) == "SBOM_INVALID_DOCUMENT"
    deep = document()
    node = deep["components"][0]
    for _ in range(common.MAX_COMPONENT_NESTING + 1):
        child = {"name": f"n{id(node)}", "bom-ref": str(uuid4())}
        node["components"] = [child]
        node = child
    assert rejected(encode(deep)) in {"SBOM_LIMIT_EXCEEDED", "SBOM_INVALID_DOCUMENT"}


def test_count_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(common, "MAX_COMPONENTS", 4)
    assert rejected(fixture()) == "SBOM_LIMIT_EXCEEDED"
    monkeypatch.setattr(common, "MAX_COMPONENTS", 10)
    monkeypatch.setattr(common, "MAX_DEPENDENCY_EDGES", 3)
    assert rejected(fixture()) == "SBOM_LIMIT_EXCEEDED"


def test_cycles_missing_identity_unknown_refs_and_root_direct_flags() -> None:
    value = document()
    refs = {c["name"]: c["bom-ref"] for c in value["components"]}
    for entry in value["dependencies"]:
        if entry["ref"] == refs["urllib3"]:
            entry["dependsOn"] = [refs["requests"], "not-a-component"]
    value["components"].append({"type": "library", "description": "no identity"})
    value["metadata"]["component"] = {
        "type": "application",
        "name": "my-service",
        "version": "1.0.0",
        "bom-ref": "root",
    }
    value["dependencies"].append({"ref": "root", "dependsOn": [refs["requests"]]})
    parsed = parse_cyclonedx(encode(value))
    assert parsed.cycles == 1
    assert parsed.skipped == 1
    assert set(parsed.warnings) == {
        "dependency_cycle",
        "component_missing_identity",
        "dependency_unknown_ref",
    }
    assert parsed.direct_refs == frozenset({refs["requests"]})
    root = next(c for c in parsed.components if c.is_root)
    assert (root.name, root.ecosystem, root.purl) == ("my-service", "unknown", None)


# --- Registration and reads -------------------------------------------------


@pytest.fixture
def sbom_client(client: TestClient):
    assert isinstance(client.app, FastAPI)
    client.app.state.evidence_store = MemoryEvidenceStore()
    return client


def upload(
    client: TestClient, payload: bytes, headers=ADMIN_HEADERS, evidence_class="sbom"
) -> str:
    response = client.post(
        "/api/v1/evidence",
        content=payload,
        headers={
            **headers,
            "Content-Type": "application/json",
            "X-Evidence-SHA256": hashlib.sha256(payload).hexdigest(),
            "X-Evidence-Class": evidence_class,
        },
    )
    assert response.status_code == 201, response.text
    return cast(str, response.json()["evidenceId"])


def register(
    client: TestClient,
    evidence_id: str,
    subject: dict[str, Any] | None = None,
    headers=ADMIN_HEADERS,
):
    return client.post(
        "/api/v1/sboms",
        json={
            "schemaVersion": "sbom-registration-v1",
            "evidenceId": evidence_id,
            "subject": {"artifactDigest": DIGEST} if subject is None else subject,
        },
        headers=headers,
    )


def test_catalogue_filters_exact_artifact_and_binds_cursor(
    sbom_client: TestClient,
) -> None:
    digest = "sha256:" + "a" * 64
    other = "sha256:" + "b" * 64
    first_evidence = upload(sbom_client, fixture())
    second_evidence = upload(sbom_client, fixture().rstrip() + b"\n\n")
    expected = [
        register(sbom_client, evidence, {"artifactDigest": digest}).json()["sbomId"]
        for evidence in (first_evidence, second_evidence)
    ]
    assert (
        register(sbom_client, first_evidence, {"artifactDigest": other}).status_code
        == 201
    )
    endpoint = "/api/v1/sboms/catalogue"
    params = {"artifactDigest": digest, "limit": "1"}
    response = sbom_client.get(endpoint, params=params, headers=ADMIN_HEADERS)
    assert response.status_code == 200
    page = response.json()
    assert page["artifactDigest"] == digest
    assert [item["sbomId"] for item in page["items"]] == [expected[1]]
    cursor = page["nextCursor"]
    assert cursor
    following = sbom_client.get(
        endpoint, params={**params, "cursor": cursor}, headers=ADMIN_HEADERS
    )
    assert following.status_code == 200
    assert [item["sbomId"] for item in following.json()["items"]] == [expected[0]]
    assert following.json()["nextCursor"] is None
    missing_digest = "sha256:" + "c" * 64
    empty = sbom_client.get(
        endpoint, params={"artifactDigest": missing_digest}, headers=ADMIN_HEADERS
    )
    assert empty.status_code == 200
    assert empty.json() == {
        "schemaVersion": "sbom-catalogue-page-v1",
        "organisationId": page["organisationId"],
        "artifactDigest": missing_digest,
        "items": [],
        "nextCursor": None,
    }
    for wrong in ({"artifactDigest": other}, {"artifactDigest": "invalid"}, {}):
        rejected = sbom_client.get(
            endpoint,
            params={**wrong, "limit": "1", "cursor": cursor},
            headers=ADMIN_HEADERS,
        )
        assert rejected.status_code == 400


def test_catalogue_reaches_older_readings_and_binds_continuation(
    sbom_client: TestClient,
) -> None:
    from datetime import UTC, datetime

    from repocheck_api.supply_chain.catalogue import list_catalogue
    from repocheck_api.supply_chain.service import SupplyChainError
    from sqlalchemy import update

    assert isinstance(sbom_client.app, FastAPI)
    evidence_id = upload(sbom_client, fixture())
    expected = set()
    for number in range(111):
        response = register(
            sbom_client, evidence_id, {"artifactDigest": f"sha256:{number:064x}"}
        )
        assert response.status_code == 201, response.text
        expected.add(response.json()["sbomId"])
    # Exercise deterministic tie-breaking and SQLite's normalized timestamp key.
    with sbom_client.app.state.session_factory.begin() as session:
        session.execute(
            update(Sbom).values(created_at=datetime(2026, 11, 1, tzinfo=UTC))
        )
    legacy = sbom_client.get("/api/v1/sboms", headers=ADMIN_HEADERS).json()
    assert len(legacy["items"]) == 100 and legacy["truncated"] is True
    seen: list[str] = []
    cursor = None
    first_cursor = None
    organisation_id = None
    while True:
        params = {"limit": "25"}
        if cursor is not None:
            params["cursor"] = cursor
        response = sbom_client.get(
            "/api/v1/sboms/catalogue", params=params, headers=ADMIN_HEADERS
        )
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        page = response.json()
        assert page["schemaVersion"] == "sbom-catalogue-page-v1"
        assert "artifactDigest" not in page
        organisation_id = page["organisationId"]
        seen.extend(item["sbomId"] for item in page["items"])
        cursor = page["nextCursor"]
        first_cursor = first_cursor or cursor
        if cursor is None:
            break
    assert len(seen) == len(expected) and set(seen) == expected
    assert seen == sorted(expected, reverse=True)
    response = sbom_client.get(
        "/api/v1/sboms/catalogue",
        params={"limit": "24", "cursor": first_cursor},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 400
    with sbom_client.app.state.session_factory() as session:
        other_org = str(uuid4())
        assert list_catalogue(session, organisation_id=other_org)["items"] == []
        with pytest.raises(SupplyChainError):
            list_catalogue(session, organisation_id=other_org, cursor=first_cursor)
    assert organisation_id is not None
    for query in (
        "limit=0",
        "limit=101",
        "limit=01",
        "limit=25&limit=25",
        "cursor=invalid",
        "extra=x",
    ):
        response = sbom_client.get(
            f"/api/v1/sboms/catalogue?{query}", headers=ADMIN_HEADERS
        )
        assert response.status_code == 400, response.text
    assert sbom_client.get("/api/v1/sboms/catalogue").status_code == 401


def test_register_reads_components_graph_and_usage(sbom_client: TestClient) -> None:
    evidence_id = upload(sbom_client, fixture())
    created = register(sbom_client, evidence_id)
    assert created.status_code == 201, created.text
    sbom = created.json()
    assert (sbom["specVersion"], sbom["componentCount"], sbom["dependencyCount"]) == (
        "1.6",
        5,
        4,
    )
    assert sbom["ecosystems"] == {"pypi": 5}
    assert sbom["subjectIdentity"] == DIGEST
    again = register(sbom_client, evidence_id)
    assert again.status_code == 200 and again.json()["sbomId"] == sbom["sbomId"]

    page = sbom_client.get(
        f"/api/v1/sboms/{sbom['sbomId']}/components?limit=2", headers=ADMIN_HEADERS
    ).json()
    assert len(page["items"]) == 2 and page["nextOffset"] == 2
    every = sbom_client.get(
        f"/api/v1/sboms/{sbom['sbomId']}/components", headers=ADMIN_HEADERS
    ).json()["items"]
    requests_row = next(item for item in every if item["name"] == "requests")
    assert requests_row["dependsOnCount"] == 4 and requests_row["dependentCount"] == 0
    assert requests_row["purl"] == "pkg:pypi/requests@2.32.3"
    assert next(item for item in every if item["name"] == "idna")["dependentCount"] == 1
    assert page["items"] == every[:2]
    tail = sbom_client.get(
        f"/api/v1/sboms/{sbom['sbomId']}/components?offset=2&limit=3",
        headers=ADMIN_HEADERS,
    ).json()
    assert tail["offset"] == 2 and tail["nextOffset"] is None
    assert tail["items"] == every[2:]

    # The same document for a second artifact reuses tenant component identities.
    second = register(
        sbom_client, evidence_id, {"artifactDigest": "sha256:" + "b" * 64}
    )
    assert second.status_code == 201
    usage = sbom_client.get(
        "/api/v1/components?purl=pkg:pypi/requests@2.32.3", headers=ADMIN_HEADERS
    ).json()
    assert {item["subjectIdentity"] for item in usage["items"]} == {
        DIGEST,
        "sha256:" + "b" * 64,
    }
    listed = sbom_client.get("/api/v1/sboms", headers=ADMIN_HEADERS).json()
    assert len(listed["items"]) == 2 and listed["truncated"] is False
    assert isinstance(sbom_client.app, FastAPI)
    with sbom_client.app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Component)) == 5
        # Inventory never becomes a Finding.
        assert session.scalar(select(func.count()).select_from(Finding)) == 0
        audit = session.scalars(
            select(AuditEvent).where(AuditEvent.action == "sbom.registered")
        ).all()
        assert len(audit) == 2 and audit[0].payload["components"] == 5


def test_registration_rejects_bad_evidence_subjects_and_documents(
    sbom_client: TestClient,
) -> None:
    report = upload(
        sbom_client, b'{"SchemaVersion":2}', evidence_class="raw_scan_report"
    )
    assert (
        register(sbom_client, report).json()["error"]["code"] == "SBOM_EVIDENCE_INVALID"
    )
    unsupported = document()
    unsupported["specVersion"] = "1.2"
    bad = upload(sbom_client, encode(unsupported))
    response = register(sbom_client, bad)
    assert (response.status_code, response.json()["error"]["code"]) == (
        400,
        "SBOM_UNSUPPORTED_VERSION",
    )
    good = upload(sbom_client, fixture("1.4"))
    for subject in (
        {"artifactDigest": "sha256:" + "A" * 64},
        {"artifactDigest": "md5:abc"},
        {"artifactDigest": DIGEST, "revision": "c" * 40},
        {"repositoryId": str(uuid4()), "revision": "c" * 40},
        {},
    ):
        failed = register(sbom_client, good, subject)
        assert failed.status_code == 400, subject
    assert register(sbom_client, str(uuid4())).status_code == 404
    assert isinstance(sbom_client.app, FastAPI)
    with sbom_client.app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Sbom)) == 0


def test_repository_revision_subject_and_tenant_boundaries(
    sbom_client: TestClient,
) -> None:
    assert isinstance(sbom_client.app, FastAPI)
    fixture_v2 = build_v2_ingest_fixture(sbom_client.app.state.session_factory)
    ingest = create_service(sbom_client, "sbom-ci", ["sboms:ingest", "evidence:write"])
    reader = create_service(sbom_client, "sbom-reader", ["sboms:read"])
    ci = {"Authorization": f"Bearer {ingest['token']}"}
    evidence_id = upload(sbom_client, fixture("1.5"), headers=ci)
    # The fixture's repository belongs to another organisation than local-admin's.
    foreign = register(
        sbom_client,
        evidence_id,
        {"repositoryId": fixture_v2.repository_id, "revision": fixture_v2.revision},
        headers=ci,
    )
    assert foreign.json()["error"]["code"] == "SBOM_SUBJECT_INVALID"
    created = register(sbom_client, evidence_id, headers=ci)
    assert created.status_code == 201
    sbom_id = created.json()["sbomId"]
    read = {"Authorization": f"Bearer {reader['token']}"}
    assert sbom_client.get(f"/api/v1/sboms/{sbom_id}", headers=read).status_code == 200
    assert register(sbom_client, evidence_id, headers=read).status_code == 403
    assert sbom_client.get("/api/v1/sboms", headers=ci).status_code == 403
    # Another tenant's user sees nothing.
    other_org = fixture_v2.organisation_id
    sbom_client.app.dependency_overrides[sbom_actor] = lambda: Actor(
        "user", str(uuid4()), other_org, "administrator"
    )
    try:
        assert sbom_client.get(f"/api/v1/sboms/{sbom_id}").status_code == 404
        assert sbom_client.get("/api/v1/sboms").json()["items"] == []
        assert (
            sbom_client.get("/api/v1/components?purl=pkg:pypi/requests@2.32.3").json()[
                "items"
            ]
            == []
        )
        assert register(sbom_client, evidence_id).status_code == 404
    finally:
        sbom_client.app.dependency_overrides.clear()
    for role in ("viewer", "developer", "project_owner"):
        sbom_client.app.dependency_overrides[sbom_actor] = lambda role=role: Actor(
            "user", str(uuid4()), other_org, role
        )
        try:
            assert register(sbom_client, evidence_id).status_code == 403
        finally:
            sbom_client.app.dependency_overrides.clear()


def test_http_contract_strictness_pause_and_openapi(sbom_client: TestClient) -> None:
    assert isinstance(sbom_client.app, FastAPI)
    evidence_id = upload(sbom_client, fixture())
    for body in (
        {
            "schemaVersion": "sbom-registration-v2",
            "evidenceId": evidence_id,
            "subject": {"artifactDigest": DIGEST},
        },
        {
            "schemaVersion": "sbom-registration-v1",
            "evidenceId": evidence_id,
            "subject": {"artifactDigest": DIGEST},
            "parse": "async",
        },
        {
            "schemaVersion": "sbom-registration-v1",
            "evidenceId": "x",
            "subject": {"artifactDigest": DIGEST},
        },
    ):
        assert (
            sbom_client.post(
                "/api/v1/sboms", json=body, headers=ADMIN_HEADERS
            ).status_code
            == 400
        )
    for query in (
        "limit=0",
        "limit=501",
        "offset=-1",
        "offset=99",
        "limit=a",
        "sort=name",
    ):
        created = register(sbom_client, evidence_id).json()
        response = sbom_client.get(
            f"/api/v1/sboms/{created['sbomId']}/components?{query}",
            headers=ADMIN_HEADERS,
        )
        assert response.status_code == 400, query
    assert (
        sbom_client.get("/api/v1/components", headers=ADMIN_HEADERS).status_code == 400
    )
    assert (
        sbom_client.get(
            "/api/v1/components?purl=requests", headers=ADMIN_HEADERS
        ).status_code
        == 400
    )
    assert sbom_client.get("/api/v1/sboms").status_code == 401
    settings = sbom_client.app.state.settings
    sbom_client.app.state.settings = type(settings)(
        **{
            **{f: getattr(settings, f) for f in settings.__slots__},
            "sbom_ingest_enabled": False,
        }
    )
    try:
        paused = register(sbom_client, upload(sbom_client, fixture("1.5")))
        assert paused.json()["error"]["code"] == "SBOM_INGEST_PAUSED"
        assert (
            sbom_client.get("/api/v1/sboms", headers=ADMIN_HEADERS).status_code == 200
        )
    finally:
        sbom_client.app.state.settings = settings
    paths = sbom_client.get("/openapi.json").json()["paths"]
    assert set(paths["/api/v1/sboms"]) == {"get", "post"}
    assert set(paths["/api/v1/sboms/{sbom_id}/components"]) == {"get"}
    assert set(paths["/api/v1/components"]) == {"get"}


# --- Migration --------------------------------------------------------------


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0016_migration_matches_models_and_downgrades_cleanly(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'sbom.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0016")
    engine = build_engine(url)
    tables = ("sboms", "components", "component_occurrences", "component_dependencies")
    try:
        inspector = inspect(engine)
        assert set(tables) <= set(inspector.get_table_names())
        # sboms changes again in 0017 and is compared at head there.
        for name in tables[1:]:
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
            assert {i["name"] for i in inspector.get_indexes(name)} == {
                cast(str, i.name) for i in table.indexes
            }
        command.downgrade(config, "20261024_0015")
        assert not set(tables) & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
