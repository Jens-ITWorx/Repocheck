from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, cast

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine
from repocheck_api.models import (
    AuditEvent,
    ComponentOccurrence,
    OrganisationMembership,
    User,
)
from repocheck_api.settings import Settings
from repocheck_api.supply_chain import common
from repocheck_api.supply_chain.adapters import detect_format, parse_current
from repocheck_api.supply_chain.common import SbomError, canonical_purl
from repocheck_api.supply_chain.cyclonedx import ADAPTER_V1, ADAPTER_V2, parse_cyclonedx
from repocheck_api.supply_chain.reprocess import run_reprocess
from repocheck_api.supply_chain.service import register_sbom
from repocheck_api.supply_chain.spdx import parse_spdx
from sqlalchemy import CheckConstraint, func, inspect, select, text
from test_evidence_api import ADMIN_HEADERS
from test_sbom_components import DIGEST, register, upload
from test_scan_v2_ingest import MemoryEvidenceStore

FIXTURES = Path(__file__).parent / "fixtures"
SYFT_CDX = FIXTURES / "cyclonedx" / "python-requests-site-packages.syft.cdx-1.6.json"


def spdx(version: str = "2.3") -> bytes:
    return (
        FIXTURES / "spdx" / f"python-requests-site-packages.syft.spdx-{version}.json"
    ).read_bytes()


def spdx_document(version: str = "2.3") -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(spdx(version)))


def view(parsed) -> tuple:
    """What both formats can say: identities, edges, licences and roots."""
    refs = {c.bom_ref: c.identity_key for c in parsed.components}
    return (
        sorted(c.identity_key for c in parsed.components),
        sorted((refs[a], refs[b]) for a, b in parsed.edges),
        sorted((c.identity_key, c.licenses) for c in parsed.components if c.purl),
        sorted(c.identity_key for c in parsed.components if c.is_root),
    )


def rejected(call) -> str:
    with pytest.raises(SbomError) as caught:
        call()
    return caught.value.code


# --- Adapters ---------------------------------------------------------------


def test_real_spdx_fixtures_map_to_the_same_model_as_cyclonedx() -> None:
    cdx = parse_cyclonedx(SYFT_CDX.read_bytes(), ADAPTER_V2)
    for version in ("2.2", "2.3"):
        parsed = parse_spdx(spdx(version))
        assert parsed.spec_version == f"SPDX-{version}"
        assert (len(parsed.components), len(parsed.edges), parsed.ignored) == (
            6,
            4,
            124,
        )
        assert parsed.warnings == ["file_components_ignored"]
        assert view(parsed) == view(cdx)
        requests = next(c for c in parsed.components if c.name == "requests")
        assert requests.licenses == ("Apache-2.0",)
        assert {
            target for source, target in parsed.edges if source == requests.bom_ref
        } == {c.bom_ref for c in parsed.components if c.purl and c.name != "requests"}
        root = next(c for c in parsed.components if c.is_root)
        assert (root.name, root.purl, root.licenses) == ("/scan", None, ())


def test_cyclonedx_v2_only_changes_files_and_purl_spelling() -> None:
    syft_v1 = parse_cyclonedx(SYFT_CDX.read_bytes(), ADAPTER_V1)
    syft_v2 = parse_cyclonedx(SYFT_CDX.read_bytes(), ADAPTER_V2)
    assert (len(syft_v1.components), syft_v1.ignored) == (130, 0)
    assert (len(syft_v2.components), syft_v2.ignored) == (6, 124)
    # Syft's root declares no dependencies, so direct use stays unknown.
    assert syft_v2.direct_refs is None
    # Where semantics already matched, v1 and v2 agree exactly.
    for version in ("1.4", "1.5", "1.6"):
        data = (
            FIXTURES / "cyclonedx" / f"python-requests-environment.cdx-{version}.json"
        ).read_bytes()
        assert view(parse_cyclonedx(data, ADAPTER_V1)) == view(
            parse_cyclonedx(data, ADAPTER_V2)
        )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("pkg:PyPI/Charset_Normalizer@3.5.2", "pkg:pypi/charset-normalizer@3.5.2"),
        ("pkg:pypi/zope.interface@6.0?b=2&A=1", "pkg:pypi/zope-interface@6.0?a=1&b=2"),
        ("pkg:npm/%40Scope/Left-Pad@1.0.0", "pkg:npm/%40Scope/Left-Pad@1.0.0"),
        (
            "pkg:maven/org.Apache/Commons@1#src/x",
            "pkg:maven/org.Apache/Commons@1#src/x",
        ),
        ("pkg:golang/example.com/a/b", "pkg:golang/example.com/a/b"),
    ],
)
def test_purl_canonicalisation_only_touches_case_insensitive_parts(
    raw, expected
) -> None:
    assert canonical_purl(raw) == expected


def test_spdx_rejections_and_relationship_semantics() -> None:
    for version in ("SPDX-2.1", "SPDX-3.0", "SPDX-2.3-rc"):
        doc = spdx_document()
        doc["spdxVersion"] = version
        assert (
            rejected(lambda doc=doc: parse_spdx(json.dumps(doc).encode()))
            == "SBOM_UNSUPPORTED_VERSION"
        )
    doc = spdx_document()
    doc["spdxVersion"] = 2.3
    assert rejected(lambda: parse_spdx(json.dumps(doc).encode())) == "SBOM_NOT_SPDX"
    doc = spdx_document()
    doc["packages"].append(copy.deepcopy(doc["packages"][0]))
    assert (
        rejected(lambda: parse_spdx(json.dumps(doc).encode())) == "SBOM_DUPLICATE_REF"
    )
    doc = spdx_document()
    doc["packages"][0]["SPDXID"] = "not-an-id"
    assert (
        rejected(lambda: parse_spdx(json.dumps(doc).encode()))
        == "SBOM_INVALID_COMPONENT"
    )
    assert (
        rejected(lambda: detect_format({"hello": "world"})) == "SBOM_UNSUPPORTED_FORMAT"
    )
    assert (
        rejected(lambda: parse_current(b'{"x": 1}', ("spdx-json-v1",)))
        == "SBOM_UNSUPPORTED_FORMAT"
    )

    # DEPENDS_ON (a -> b) and DEPENDENCY_OF (a is a dependency of b) agree;
    # CONTAINS and unknown elements never become dependencies.
    doc = spdx_document()
    ids = {p["name"]: p["SPDXID"] for p in doc["packages"]}
    doc["relationships"] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": ids["requests"],
            "relationshipType": "DESCRIBES",
        },
        {
            "spdxElementId": ids["requests"],
            "relatedSpdxElement": ids["idna"],
            "relationshipType": "DEPENDS_ON",
        },
        {
            "spdxElementId": ids["urllib3"],
            "relatedSpdxElement": ids["requests"],
            "relationshipType": "DEPENDENCY_OF",
        },
        {
            "spdxElementId": ids["requests"],
            "relatedSpdxElement": ids["certifi"],
            "relationshipType": "CONTAINS",
        },
        {
            "spdxElementId": ids["requests"],
            "relatedSpdxElement": "SPDXRef-missing",
            "relationshipType": "DEPENDS_ON",
        },
    ]
    doc["packages"][0]["externalRefs"].append(
        {
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": "pkg:pypi/certifi@2026.10.24",
        }
    )
    doc["packages"][0]["licenseDeclared"] = "NOASSERTION"
    parsed = parse_spdx(json.dumps(doc).encode())
    names = {c.bom_ref: c.name for c in parsed.components}
    assert sorted((names[a], names[b]) for a, b in parsed.edges) == [
        ("requests", "idna"),
        ("requests", "urllib3"),
    ]
    assert parsed.direct_refs == frozenset({ids["idna"], ids["urllib3"]})
    assert {"dependency_unknown_ref", "package_multiple_purls"} <= set(parsed.warnings)
    certifi = next(c for c in parsed.components if c.name == "certifi")
    assert certifi.licenses == ()


def test_spdx_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(common, "MAX_COMPONENTS", 5)
    assert rejected(lambda: parse_spdx(spdx())) == "SBOM_LIMIT_EXCEEDED"
    monkeypatch.setattr(common, "MAX_COMPONENTS", 10)
    monkeypatch.setattr(common, "MAX_DEPENDENCY_EDGES", 3)
    assert rejected(lambda: parse_spdx(spdx())) == "SBOM_LIMIT_EXCEEDED"


# --- Registration, reprocessing and history -----------------------------------


@pytest.fixture
def sbom_client(client: TestClient) -> TestClient:
    assert isinstance(client.app, FastAPI)
    client.app.state.evidence_store = MemoryEvidenceStore()
    return client


def _admin(client: TestClient) -> tuple[str, str]:
    assert isinstance(client.app, FastAPI)
    with client.app.state.session_factory() as session:
        user, membership = session.execute(
            select(User, OrganisationMembership)
            .join(OrganisationMembership, OrganisationMembership.user_id == User.id)
            .where(User.external_subject == "local-admin")
        ).one()
        return membership.organisation_id, user.id


def _register_v1(client: TestClient, evidence_id: str, digest: str = DIGEST) -> str:
    """A projection made before v2 existed: only cyclonedx-json-v1 enabled."""
    assert isinstance(client.app, FastAPI)
    org, actor = _admin(client)
    with client.app.state.session_factory() as session, session.begin():
        result, created = register_sbom(
            session,
            organisation_id=org,
            actor_type="user",
            actor_id=actor,
            evidence_id=evidence_id,
            artifact_digest=digest,
            repository_id=None,
            revision=None,
            reader=client.app.state.evidence_store,
            request_id="r",
            enabled_adapters=(ADAPTER_V1,),
        )
    assert created and result["adapterVersion"] == ADAPTER_V1
    return cast(str, result["sbomId"])


def test_spdx_registration_uses_the_same_model(sbom_client: TestClient) -> None:
    created = register(sbom_client, upload(sbom_client, spdx("2.2")))
    assert created.status_code == 201, created.text
    body = created.json()
    assert (body["format"], body["specVersion"], body["adapterVersion"]) == (
        "spdx-json",
        "SPDX-2.2",
        "spdx-json-v1",
    )
    assert (body["componentCount"], body["dependencyCount"], body["ignoredCount"]) == (
        6,
        4,
        124,
    )
    usage = sbom_client.get(
        "/api/v1/components?purl=pkg:pypi/idna@3.20", headers=ADMIN_HEADERS
    ).json()
    assert [item["sbomId"] for item in usage["items"]] == [body["sbomId"]]


def test_reprocessing_adds_a_superseding_projection_and_keeps_history(
    sbom_client: TestClient,
) -> None:
    evidence_id = upload(sbom_client, SYFT_CDX.read_bytes())
    old_id = _register_v1(sbom_client, evidence_id)
    old_components = sbom_client.get(
        f"/api/v1/sboms/{old_id}/components?limit=500", headers=ADMIN_HEADERS
    ).json()["items"]
    assert len(old_components) == 130
    # Registering again is not an upgrade: it returns the current projection.
    again = register(sbom_client, evidence_id)
    assert again.status_code == 200 and again.json()["sbomId"] == old_id

    body = {"schemaVersion": "sbom-reprocess-v1"}
    response = sbom_client.post(
        f"/api/v1/sboms/{old_id}/reprocess", json=body, headers=ADMIN_HEADERS
    )
    assert response.status_code == 201, response.text
    new = response.json()
    catalogue = sbom_client.get("/api/v1/sboms/catalogue", headers=ADMIN_HEADERS)
    assert catalogue.status_code == 200, catalogue.text
    assert [item["sbomId"] for item in catalogue.json()["items"]] == [new["sbomId"]]
    assert (new["adapterVersion"], new["componentCount"], new["ignoredCount"]) == (
        ADAPTER_V2,
        6,
        124,
    )
    assert new["supersedesSbomId"] == old_id

    # The previous projection is unchanged and still readable.
    old = sbom_client.get(f"/api/v1/sboms/{old_id}", headers=ADMIN_HEADERS).json()
    assert (
        old["adapterVersion"],
        old["componentCount"],
        old["supersededBySbomId"],
    ) == (ADAPTER_V1, 130, new["sbomId"])
    assert (
        sbom_client.get(
            f"/api/v1/sboms/{old_id}/components?limit=500", headers=ADMIN_HEADERS
        ).json()["items"]
        == old_components
    )
    versions = sbom_client.get(
        f"/api/v1/sboms/{new['sbomId']}/versions", headers=ADMIN_HEADERS
    ).json()
    assert [
        (item["adapterVersion"], item["current"]) for item in versions["items"]
    ] == [(ADAPTER_V1, False), (ADAPTER_V2, True)]
    listed = sbom_client.get("/api/v1/sboms", headers=ADMIN_HEADERS).json()["items"]
    assert [item["sbomId"] for item in listed] == [new["sbomId"]]
    usage = sbom_client.get(
        "/api/v1/components?purl=pkg:pypi/requests@2.32.3", headers=ADMIN_HEADERS
    ).json()["items"]
    assert [item["sbomId"] for item in usage] == [new["sbomId"]]

    for target, code in (
        (new["sbomId"], "SBOM_ALREADY_CURRENT"),
        (old_id, "SBOM_SUPERSEDED"),
    ):
        refused = sbom_client.post(
            f"/api/v1/sboms/{target}/reprocess", json=body, headers=ADMIN_HEADERS
        )
        assert (refused.status_code, refused.json()["error"]["code"]) == (409, code)
    assert isinstance(sbom_client.app, FastAPI)
    with sbom_client.app.state.session_factory() as session:
        actions = session.scalars(
            select(AuditEvent.action)
            .where(AuditEvent.target_type == "sbom")
            .order_by(AuditEvent.occurred_at)
        ).all()
        assert actions == ["sbom.registered", "sbom.reprocessed"]
        occurrences = session.scalar(
            select(func.count()).select_from(ComponentOccurrence)
        )
        assert occurrences == 130 + 6
    for bad in ({}, {"schemaVersion": "sbom-reprocess-v2"}, {**body, "adapter": "v1"}):
        assert (
            sbom_client.post(
                f"/api/v1/sboms/{old_id}/reprocess", json=bad, headers=ADMIN_HEADERS
            ).status_code
            == 400
        )


def test_disabling_the_new_adapter_falls_back_without_rewriting(
    sbom_client: TestClient,
) -> None:
    assert isinstance(sbom_client.app, FastAPI)
    settings = sbom_client.app.state.settings
    sbom_client.app.state.settings = type(settings)(
        **{
            **{f: getattr(settings, f) for f in settings.__slots__},
            "sbom_adapters": (ADAPTER_V1, "spdx-json-v1"),
        }
    )
    try:
        created = register(
            sbom_client, upload(sbom_client, SYFT_CDX.read_bytes())
        ).json()
        assert created["adapterVersion"] == ADAPTER_V1
        refused = sbom_client.post(
            f"/api/v1/sboms/{created['sbomId']}/reprocess",
            json={"schemaVersion": "sbom-reprocess-v1"},
            headers=ADMIN_HEADERS,
        )
        assert refused.json()["error"]["code"] == "SBOM_ALREADY_CURRENT"
        sbom_client.app.state.settings = type(settings)(
            **{
                **{f: getattr(settings, f) for f in settings.__slots__},
                "sbom_adapters": (ADAPTER_V2,),
            }
        )
        spdx_refused = register(sbom_client, upload(sbom_client, spdx()))
        assert (spdx_refused.status_code, spdx_refused.json()["error"]["code"]) == (
            503,
            "SBOM_ADAPTER_UNAVAILABLE",
        )
    finally:
        sbom_client.app.state.settings = settings


def test_operator_job_reprocesses_stale_projections_idempotently(
    sbom_client: TestClient,
) -> None:
    assert isinstance(sbom_client.app, FastAPI)
    sessions = sbom_client.app.state.session_factory
    reader = sbom_client.app.state.evidence_store
    first = _register_v1(sbom_client, upload(sbom_client, SYFT_CDX.read_bytes()))
    second = _register_v1(
        sbom_client,
        upload(
            sbom_client,
            (
                FIXTURES / "cyclonedx" / "python-requests-environment.cdx-1.6.json"
            ).read_bytes(),
        ),
        "sha256:" + "c" * 64,
    )
    org, _ = _admin(sbom_client)
    enabled = (ADAPTER_V2, ADAPTER_V1, "spdx-json-v1")
    dry = run_reprocess(
        sessions,
        reader,
        organisation_id=org,
        enabled_adapters=enabled,
        limit=10,
        dry_run=True,
    )
    assert dry == {"candidates": 2, "dryRun": True}
    result = run_reprocess(
        sessions, reader, organisation_id=org, enabled_adapters=enabled, limit=10
    )
    assert result == {"candidates": 2, "dryRun": False, "reprocessed": 2}
    again = run_reprocess(
        sessions, reader, organisation_id=org, enabled_adapters=enabled, limit=10
    )
    assert again == {"candidates": 0, "dryRun": False}
    for previous in (first, second):
        versions = sbom_client.get(
            f"/api/v1/sboms/{previous}/versions", headers=ADMIN_HEADERS
        ).json()
        assert [item["current"] for item in versions["items"]] == [False, True]
    with pytest.raises(ValueError):
        run_reprocess(
            sessions, reader, organisation_id=org, enabled_adapters=enabled, limit=0
        )


def test_adapter_setting_is_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REPOCHECK_SBOM_ADAPTERS", "cyclonedx-json-v1, spdx-json-v1")
    assert Settings.from_env().sbom_adapters == ("cyclonedx-json-v1", "spdx-json-v1")
    for bad in ("cyclonedx-json-v9", "spdx-json-v1,spdx-json-v1"):
        monkeypatch.setenv("REPOCHECK_SBOM_ADAPTERS", bad)
        with pytest.raises(ValueError):
            Settings.from_env()


# --- Migration --------------------------------------------------------------


def _normalise(sql: str) -> str:
    return " ".join(sql.replace('"', "").split())


def test_0017_migration_matches_models_and_refuses_lossy_downgrade(
    tmp_path, monkeypatch
) -> None:
    api = Path(__file__).resolve().parents[1]
    url = f"sqlite+pysqlite:///{tmp_path / 'sbom17.db'}"
    monkeypatch.setenv("REPOCHECK_DATABASE_URL", url)
    config = Config(str(api / "alembic.ini"))
    config.set_main_option("script_location", str(api / "migrations"))
    config.set_main_option("prepend_sys_path", str(api / "src"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "20261024_0017")
    engine = build_engine(url)
    try:
        inspector = inspect(engine)
        table = Base.metadata.tables["sboms"]
        assert {c["name"] for c in inspector.get_columns("sboms")} == set(
            table.columns.keys()
        )
        migrated = {
            c["name"]: _normalise(c["sqltext"])
            for c in inspector.get_check_constraints("sboms")
        }
        modelled = {
            cast(str, c.name): _normalise(str(c.sqltext))
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert migrated == modelled
        assert {u["name"] for u in inspector.get_unique_constraints("sboms")} >= {
            "uq_sboms_evidence_subject_adapter",
            "uq_sboms_supersedes",
        }
        with engine.begin() as connection:
            connection.execute(text("PRAGMA foreign_keys=OFF"))
            connection.execute(
                text(
                    "INSERT INTO sboms (id, organisation_id, evidence_id, subject_kind, subject_identity, "
                    "format, spec_version, adapter_version, component_count, dependency_count, "
                    "skipped_count, cycle_count, ignored_count, warnings, registered_by_actor_type, "
                    "registered_by_actor_id, created_at) VALUES ('s', 'o', 'e', 'artifact', :digest, "
                    "'spdx-json', 'SPDX-2.3', 'spdx-json-v1', 0, 0, 0, 0, 0, '[]', 'user', 'u', "
                    "'2026-10-24T00:00:00')"
                ),
                {"digest": DIGEST},
            )
        with pytest.raises(RuntimeError, match="discard"):
            command.downgrade(config, "20261024_0016")
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM sboms"))
        command.downgrade(config, "20261024_0016")
        assert "uq_sboms_evidence_subject" in {
            u["name"] for u in inspect(engine).get_unique_constraints("sboms")
        }
    finally:
        engine.dispose()
