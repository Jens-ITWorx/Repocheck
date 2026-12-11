from __future__ import annotations

import hashlib
import io
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity.auth import Actor
from repocheck_api.models import EvidenceObject, Sbom
from repocheck_api.supply_chain import graph
from repocheck_api.supply_chain.graph import (
    BUILD_PROVENANCE_LIMIT,
    PATH_STEP_BUDGET,
    component_impact,
    dependency_paths,
    shared_components,
)
from repocheck_api.supply_chain.provenance import register_provenance
from repocheck_api.supply_chain.router import sbom_actor
from repocheck_api.supply_chain.service import (
    SupplyChainError,
    register_sbom,
    reprocess_sbom,
)
from sqlalchemy import event
from sqlalchemy.orm import Session
from test_evidence_api import ADMIN_HEADERS
from test_sbom_components import DIGEST, register, upload
from test_scan_v2_ingest import MemoryEvidenceStore, build_v2_ingest_fixture

FIXTURES = Path(__file__).parent / "fixtures"
ENV_16 = (
    FIXTURES / "cyclonedx" / "python-requests-environment.cdx-1.6.json"
).read_bytes()
SYFT = (
    FIXTURES / "cyclonedx" / "python-requests-site-packages.syft.cdx-1.6.json"
).read_bytes()


class Reader:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def get_verified(self, key, *, sha256, size_bytes, max_bytes=0):
        return io.BytesIO(self.objects[key])


def bom(
    components: list[tuple[str, str]],
    edges: list[tuple[str, list[str]]],
    root: str | None = None,
) -> bytes:
    """A synthetic CycloneDX 1.6 document: (bom-ref, name) components and edges."""
    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "bom-ref": ref,
                "name": name,
                "version": "1.0.0",
                "purl": f"pkg:generic/{name}@1.0.0",
            }
            for ref, name in components
        ],
        "dependencies": [{"ref": ref, "dependsOn": targets} for ref, targets in edges],
    }
    if root is not None:
        document["metadata"] = {
            "component": {"type": "application", "bom-ref": root, "name": root}
        }
    return json.dumps(document).encode()


class Org:
    """A tenant with a project, repository and verified revision (from the v2 fixture)."""

    def __init__(self, client: TestClient) -> None:
        assert isinstance(client.app, FastAPI)
        self.sessions = client.app.state.session_factory
        self.fixture = build_v2_ingest_fixture(self.sessions)
        self.org = self.fixture.organisation_id
        self.reader = Reader()

    def register(
        self,
        data: bytes,
        *,
        digest: str | None = None,
        revision: bool = False,
        enabled: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        sha = hashlib.sha256(data).hexdigest()
        with self.sessions() as session, session.begin():
            row = (
                session.query(EvidenceObject)
                .filter_by(organisation_id=self.org, sha256=sha)
                .one_or_none()
            )
            if row is None:
                row = EvidenceObject(
                    organisation_id=self.org,
                    sha256=sha,
                    object_key=f"evidence/{sha}",
                    content_type="application/json",
                    size_bytes=len(data),
                    evidence_class="sbom",
                    source_identity="test",
                )
                session.add(row)
                session.flush()
            self.reader.objects[row.object_key] = data
            kwargs: dict[str, Any] = {}
            if enabled is not None:
                kwargs["enabled_adapters"] = enabled
            result, _ = register_sbom(
                session,
                organisation_id=self.org,
                actor_type="user",
                actor_id=str(uuid4()),
                evidence_id=row.id,
                artifact_digest=None
                if revision
                else (digest or "sha256:" + uuid4().hex * 2),
                repository_id=self.fixture.repository_id if revision else None,
                revision=self.fixture.revision if revision else None,
                reader=self.reader,
                request_id="r",
                **kwargs,
            )
        return cast(dict[str, Any], result)

    def session(self) -> Session:
        return self.sessions()

    def component_id(self, sbom_id: str, name: str) -> str:
        from repocheck_api.supply_chain.service import list_sbom_components

        with self.session() as session:
            items = list_sbom_components(
                session, organisation_id=self.org, sbom_id=sbom_id, offset=0, limit=500
            )["items"]
        return next(
            cast(str, item["componentId"])
            for item in cast(list, items)
            if item["name"] == name
        )


@pytest.fixture
def org(client: TestClient) -> Org:
    return Org(client)


def retain_build_claim(org: Org, digest: str, nonce: str = "one") -> dict[str, object]:
    statement = json.loads(
        (FIXTURES / "provenance" / "buildkit-files-slsa-v1.json").read_bytes()
    )
    statement["subject"][0]["digest"]["sha256"] = digest.removeprefix("sha256:")
    statement["predicate"]["runDetails"]["builder"]["id"] = (
        "https://private-builder.invalid/hidden"
    )
    statement["predicate"]["runDetails"]["metadata"]["invocationId"] = (
        "private-invocation-" + nonce
    )
    data = json.dumps(statement).encode()
    sha = hashlib.sha256(data).hexdigest()
    with org.sessions() as session, session.begin():
        evidence = EvidenceObject(
            organisation_id=org.org,
            sha256=sha,
            object_key="private-object-key-" + sha,
            content_type="application/json",
            size_bytes=len(data),
            evidence_class="provenance",
            source_identity="test",
        )
        session.add(evidence)
        session.flush()
        org.reader.objects[evidence.object_key] = data
        return register_provenance(
            session,
            organisation_id=org.org,
            actor_type="user",
            actor_id=str(uuid4()),
            evidence_id=evidence.id,
            artifact_digest=digest,
            reader=org.reader,
            now=datetime.now(UTC),
        )


def test_build_provenance_matches_exact_artifact_without_disclosing_private_metadata(
    org: Org, client: TestClient
) -> None:
    sbom = org.register(ENV_16, digest=DIGEST)
    revision = org.register(ENV_16, revision=True)
    component = org.component_id(sbom["sbomId"], "urllib3")
    claim = retain_build_claim(org, DIGEST)
    retain_build_claim(org, "sha256:" + "b" * 64, "wrong-artifact")
    other = Org(client)
    retain_build_claim(other, DIGEST, "foreign")
    with org.session() as session:
        result = component_impact(
            session,
            organisation_id=org.org,
            component_id=component,
            include_build_provenance=True,
        )
    subjects = {row["sbomId"]: row for row in cast(list, result["subjects"])}
    projection = subjects[sbom["sbomId"]]["buildProvenance"]
    assert projection["state"] == "retained" and not projection["truncated"]
    assert projection["evidence"] == "provenance_claims"
    assert projection["signatureTrust"] == projection["execution"] == "not_assessed"
    assert [item["provenanceId"] for item in projection["items"]] == [
        claim["provenanceId"]
    ]
    assert projection["items"][0]["artifactDigest"] == DIGEST
    assert subjects[revision["sbomId"]]["buildProvenance"]["state"] == "unknown"
    assert all(
        row["builds"] is None and row["deployments"] is None
        for row in subjects.values()
    )
    exported = json.dumps(result)
    assert (
        "private-builder" not in exported
        and "private-invocation" not in exported
        and "private-object-key" not in exported
    )


def test_build_provenance_is_scope_gated_and_never_queried_without_access(
    org: Org, client: TestClient
) -> None:
    assert isinstance(client.app, FastAPI)
    sbom = org.register(ENV_16, digest=DIGEST)
    component = org.component_id(sbom["sbomId"], "urllib3")
    retain_build_claim(org, DIGEST)
    queries: list[str] = []
    with org.session() as session:
        connection = session.connection()

        def observed(
            _connection, _cursor, statement, _parameters, _context, _executemany
        ):
            queries.append(statement)

        event.listen(connection, "before_cursor_execute", observed)
        try:
            denied = component_impact(
                session, organisation_id=org.org, component_id=component
            )
        finally:
            event.remove(connection, "before_cursor_execute", observed)
    projection = cast(list, denied["subjects"])[0]["buildProvenance"]
    assert projection["state"] == "not_authorized" and projection["items"] == []
    assert not any("provenance_statements" in query for query in queries)
    path = f"/api/v1/components/{component}/impact"
    for scopes, state in (
        (("sboms:read",), "not_authorized"),
        (("sboms:read", "provenance:read"), "retained"),
    ):
        client.app.dependency_overrides[sbom_actor] = lambda scopes=scopes: Actor(
            "service", str(uuid4()), org.org, scopes=scopes
        )
        try:
            response = client.get(path)
            assert response.status_code == 200
            assert response.json()["subjects"][0]["buildProvenance"]["state"] == state
        finally:
            client.app.dependency_overrides.clear()


def test_build_provenance_limits_are_explicit_and_preserve_unknown(
    org: Org, monkeypatch
) -> None:
    import repocheck_api.supply_chain.graph as graph

    sbom = org.register(ENV_16, digest=DIGEST)
    component = org.component_id(sbom["sbomId"], "urllib3")
    for index in range(BUILD_PROVENANCE_LIMIT + 1):
        retain_build_claim(org, DIGEST, str(index))
    with org.session() as session:
        result = component_impact(
            session,
            organisation_id=org.org,
            component_id=component,
            include_build_provenance=True,
        )
    projection = cast(list, result["subjects"])[0]["buildProvenance"]
    assert (
        len(projection["items"]) == BUILD_PROVENANCE_LIMIT and projection["truncated"]
    )
    monkeypatch.setattr(graph, "BUILD_PROVENANCE_TOTAL_LIMIT", 2)
    org.register(ENV_16, digest="sha256:" + "c" * 64)
    with org.session() as session:
        bounded = component_impact(
            session,
            organisation_id=org.org,
            component_id=component,
            include_build_provenance=True,
        )
    assert (
        sum(
            len(row["buildProvenance"]["items"])
            for row in cast(list, bounded["subjects"])
        )
        == 2
    )
    assert all(
        row["buildProvenance"]["truncated"] for row in cast(list, bounded["subjects"])
    )


# --- Impact and shared components -----------------------------------------


def test_impact_lists_current_subjects_with_project_scope_and_evidence_labels(
    org: Org,
) -> None:
    artifact = org.register(ENV_16, digest=DIGEST)
    repo = org.register(ENV_16, revision=True)
    component = org.component_id(artifact["sbomId"], "urllib3")
    with org.session() as session:
        impact = component_impact(
            session, organisation_id=org.org, component_id=component
        )
        assert (impact["evidence"], impact["reachability"]) == (
            "declared_in_sbom",
            "not_assessed",
        )
        subjects = {s["subjectIdentity"]: s for s in cast(list, impact["subjects"])}
        assert set(subjects) == {DIGEST, f"git:sha1:{org.fixture.revision}"}
        assert subjects[DIGEST]["projectId"] is None
        assert (
            subjects[f"git:sha1:{org.fixture.revision}"]["projectId"]
            == org.fixture.project_id
        )
        assert all(
            s["builds"] is None and s["deployments"] is None for s in subjects.values()
        )
        assert impact["projects"] == [
            {
                "projectId": org.fixture.project_id,
                "projectName": "V2 verified project",
                "subjects": 1,
            }
        ]
        assert impact["unscopedSubjects"] == 1
        scoped = component_impact(
            session,
            organisation_id=org.org,
            component_id=component,
            project_id=org.fixture.project_id,
        )
        assert [s["sbomId"] for s in cast(list, scoped["subjects"])] == [repo["sbomId"]]
        with pytest.raises(SupplyChainError) as missing:
            component_impact(
                session, organisation_id=str(uuid4()), component_id=component
            )
        assert missing.value.status_code == 404


def test_exact_sbom_impact_filters_before_bound_and_checks_tenant(
    client: TestClient, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(graph, "IMPACT_LIMIT", 1)
    first = org.register(bom([("older", "dependency")], []))
    newer = org.register(bom([("newer", "dependency")], []))
    other = Org(client).register(bom([("foreign", "dependency")], []))
    component = org.component_id(first["sbomId"], "dependency")
    with org.session() as session, session.begin():
        row = session.get(Sbom, first["sbomId"])
        assert row is not None
        row.created_at = datetime(2026, 1, 1, tzinfo=UTC)
    route = f"/api/v1/components/{component}/impact"
    assert isinstance(client.app, FastAPI)
    overrides = client.app.dependency_overrides
    overrides[sbom_actor] = lambda: Actor("user", str(uuid4()), org.org, role="viewer")
    try:
        legacy = client.get(route).json()
        assert "sbomFilter" not in legacy
        assert legacy["truncated"] is True
        assert [row["sbomId"] for row in legacy["subjects"]] == [newer["sbomId"]]
        selected = client.get(route, params={"sbomId": first["sbomId"]})
        assert selected.status_code == 200, selected.text
        body = selected.json()
        assert body["sbomFilter"] == first["sbomId"]
        assert body["truncated"] is False
        assert [row["bomRef"] for row in body["subjects"]] == ["older"]
        empty = client.get(
            route,
            params={"sbomId": first["sbomId"], "projectId": org.fixture.project_id},
        )
        assert empty.status_code == 200, empty.text
        assert empty.json()["subjects"] == []
        assert empty.json()["sbomFilter"] == first["sbomId"]
        assert client.get(route, params={"sbomId": other["sbomId"]}).status_code == 404
        assert (
            client.get(route, params={"sbomId": first["sbomId"] + "\n"}).status_code
            == 400
        )
        assert (
            client.get(
                route, params=[("sbomId", first["sbomId"]), ("sbomId", newer["sbomId"])]
            ).status_code
            == 400
        )
    finally:
        overrides.pop(sbom_actor, None)


def test_superseded_readings_drop_out_of_impact_and_ranking(org: Org) -> None:
    old = org.register(SYFT, digest=DIGEST, enabled=("cyclonedx-json-v1",))
    with org.session() as session, session.begin():
        new = reprocess_sbom(
            session,
            organisation_id=org.org,
            sbom_id=old["sbomId"],
            actor_type="user",
            actor_id=str(uuid4()),
            reader=org.reader,
            request_id="r",
        )
    requests_id = org.component_id(cast(str, new["sbomId"]), "requests")
    with org.session() as session:
        impact = component_impact(
            session, organisation_id=org.org, component_id=requests_id
        )
        assert [s["sbomId"] for s in cast(list, impact["subjects"])] == [new["sbomId"]]
        ranking = shared_components(
            session, organisation_id=org.org, query=None, offset=0, limit=100
        )
        # File components only exist in the superseded v1 reading.
        assert all(
            item["ecosystem"] != "unknown" or item["name"] == "/scan"
            for item in cast(list, ranking["items"])
        )


def test_shared_ranking_search_and_bounds(org: Org) -> None:
    org.register(ENV_16, digest=DIGEST)
    org.register(ENV_16, digest="sha256:" + "b" * 64)
    org.register(bom([("x", "requests")], []), digest="sha256:" + "c" * 64)
    with org.session() as session:
        ranking = shared_components(
            session, organisation_id=org.org, query=None, offset=0, limit=3
        )
        items = cast(list, ranking["items"])
        assert [item["subjects"] for item in items] == [2, 2, 2]
        assert ranking["nextOffset"] == 3
        found = shared_components(
            session, organisation_id=org.org, query="URLL", offset=0, limit=10
        )
        assert [item["name"] for item in cast(list, found["items"])] == ["urllib3"]
        # Wildcards in the query are literal text, not patterns.
        literal = shared_components(
            session, organisation_id=org.org, query="%_", offset=0, limit=10
        )
        assert literal["items"] == []
        for query, offset, limit in (
            (None, 0, 0),
            (None, 0, 101),
            (None, -1, 10),
            ("x", 0, 10),
        ):
            with pytest.raises(SupplyChainError):
                shared_components(
                    session,
                    organisation_id=org.org,
                    query=query,
                    offset=offset,
                    limit=limit,
                )


# --- Dependency paths -------------------------------------------------------


def paths(org: Org, sbom_id: str, ref: str, **kwargs: int) -> dict[str, Any]:
    with org.session() as session:
        return cast(
            dict[str, Any],
            dependency_paths(
                session,
                organisation_id=org.org,
                sbom_id=sbom_id,
                bom_ref=ref,
                max_depth=kwargs.get("max_depth", 16),
                limit=kwargs.get("limit", 10),
            ),
        )


def test_paths_from_entry_points_and_a_root_without_declared_edges(org: Org) -> None:
    env = org.register(ENV_16)
    target = "urllib3==2.8.0"
    result = paths(org, env["sbomId"], target)
    assert result["startsFrom"] == "entry_points"
    assert [[step["name"] for step in path] for path in result["paths"]] == [
        ["requests", "urllib3"]
    ]
    assert (result["truncated"], result["evidence"], result["reachability"]) == (
        False,
        "declared_in_sbom",
        "not_assessed",
    )
    syft = org.register(SYFT)
    certifi_ref = next(
        item for item in json.loads(SYFT)["components"] if item.get("name") == "certifi"
    )["bom-ref"]
    missing_edges = paths(org, syft["sbomId"], certifi_ref)
    # The root declares nothing, so no declared path exists; that is not "unused".
    assert (
        missing_edges["startsFrom"],
        missing_edges["paths"],
        missing_edges["truncated"],
    ) == ("root", [], False)
    with org.session() as session:
        for kwargs in (
            {"max_depth": 0},
            {"max_depth": 33},
            {"limit": 0},
            {"limit": 51},
        ):
            with pytest.raises(SupplyChainError):
                dependency_paths(
                    session,
                    organisation_id=org.org,
                    sbom_id=env["sbomId"],
                    bom_ref=target,
                    **{"max_depth": 16, "limit": 10, **kwargs},
                )
        with pytest.raises(SupplyChainError) as unknown:
            dependency_paths(
                session,
                organisation_id=org.org,
                sbom_id=env["sbomId"],
                bom_ref="nope",
                max_depth=16,
                limit=10,
            )
        assert unknown.value.status_code == 404


def test_cycles_terminate_and_every_path_is_simple(org: Org) -> None:
    sbom = org.register(
        bom(
            [("a", "a"), ("b", "b"), ("c", "c"), ("d", "d")],
            [("app", ["a"]), ("a", ["b"]), ("b", ["c", "a"]), ("c", ["a", "d"])],
            root="app",
        )
    )
    result = paths(org, sbom["sbomId"], "d")
    assert [[step["bomRef"] for step in path] for path in result["paths"]] == [
        ["app", "a", "b", "c", "d"]
    ]
    for path in result["paths"]:
        refs = [step["bomRef"] for step in path]
        assert len(refs) == len(set(refs))


def test_deep_wide_and_dense_graphs_stop_at_their_bounds_quickly(org: Org) -> None:
    chain = [(f"n{i}", f"n{i}") for i in range(1000)]
    deep = org.register(
        bom(
            chain,
            [("app", ["n0"])] + [(f"n{i}", [f"n{i + 1}"]) for i in range(999)],
            root="app",
        )
    )
    started = time.perf_counter()
    result = paths(org, deep["sbomId"], "n999", max_depth=32)
    assert (result["paths"], result["truncationReason"]) == ([], "depth")
    near = paths(org, deep["sbomId"], "n20", max_depth=32)
    assert len(near["paths"]) == 1 and len(near["paths"][0]) == 22
    assert time.perf_counter() - started < 5

    wide_children = [(f"w{i}", f"w{i}") for i in range(3000)]
    wide = org.register(
        bom(
            wide_children + [("t", "target")],
            [("app", [ref for ref, _ in wide_children])]
            + [(ref, ["t"]) for ref, _ in wide_children],
            root="app",
        )
    )
    started = time.perf_counter()
    result = paths(org, wide["sbomId"], "t", limit=50)
    assert len(result["paths"]) == 50 and result["truncationReason"] == "limit"
    assert time.perf_counter() - started < 5

    layer = 260  # 260 * 260 = 67,600 edges: more than the step budget, within limits
    left = [(f"l{i}", f"l{i}") for i in range(layer)]
    right = [(f"r{i}", f"r{i}") for i in range(layer)]
    dense = org.register(
        bom(
            left + right + [("z", "unreached")],
            [("app", [ref for ref, _ in left])]
            + [(ref, [r for r, _ in right]) for ref, _ in left],
            root="app",
        )
    )
    started = time.perf_counter()
    result = paths(org, dense["sbomId"], "z", max_depth=32)
    assert (result["paths"], result["truncationReason"]) == ([], "budget")
    assert layer * layer > PATH_STEP_BUDGET
    assert time.perf_counter() - started < 10


# --- HTTP surface -----------------------------------------------------------


def test_http_routes_bounds_switch_and_tenancy(client: TestClient) -> None:
    assert isinstance(client.app, FastAPI)
    client.app.state.evidence_store = MemoryEvidenceStore()
    created = register(client, upload(client, ENV_16)).json()
    sbom_id = created["sbomId"]
    components = client.get(
        f"/api/v1/sboms/{sbom_id}/components", headers=ADMIN_HEADERS
    ).json()["items"]
    urllib3 = next(item for item in components if item["name"] == "urllib3")
    impact = client.get(
        f"/api/v1/components/{urllib3['componentId']}/impact", headers=ADMIN_HEADERS
    )
    assert impact.status_code == 200 and impact.json()["reachability"] == "not_assessed"
    assert impact.headers["cache-control"] == "no-store"
    found = client.get(
        "/api/v1/components/search?q=urllib", headers=ADMIN_HEADERS
    ).json()
    assert found["items"][0]["componentId"] == urllib3["componentId"]
    path = client.get(
        f"/api/v1/sboms/{sbom_id}/paths?to=urllib3%3D%3D2.8.0", headers=ADMIN_HEADERS
    )
    assert path.status_code == 200 and len(path.json()["paths"]) == 1
    for bad in (
        f"/api/v1/sboms/{sbom_id}/paths",
        f"/api/v1/sboms/{sbom_id}/paths?to=x&maxDepth=40",
        f"/api/v1/sboms/{sbom_id}/paths?to=x&limit=-1",
        f"/api/v1/sboms/{sbom_id}/paths?to=x&sort=1",
        f"/api/v1/components/{urllib3['componentId']}/impact?projectId=nope",
        "/api/v1/components/search?q=x",
        "/api/v1/components/search?limit=500",
    ):
        assert client.get(bad, headers=ADMIN_HEADERS).status_code == 400, bad

    settings = client.app.state.settings
    client.app.state.settings = type(settings)(
        **{
            **{f: getattr(settings, f) for f in settings.__slots__},
            "sbom_graph_enabled": False,
        }
    )
    try:
        for route in (
            f"/api/v1/components/{urllib3['componentId']}/impact",
            f"/api/v1/sboms/{sbom_id}/paths?to=x",
        ):
            off = client.get(route, headers=ADMIN_HEADERS)
            assert (off.status_code, off.json()["error"]["code"]) == (
                503,
                "SBOM_GRAPH_DISABLED",
            )
        # Component lists stay available when the graph is off.
        for route in (
            f"/api/v1/sboms/{sbom_id}/components",
            "/api/v1/components/search",
            "/api/v1/components?purl=pkg:pypi/idna@3.20",
        ):
            assert client.get(route, headers=ADMIN_HEADERS).status_code == 200, route
    finally:
        client.app.state.settings = settings

    other = build_v2_ingest_fixture(client.app.state.session_factory).organisation_id
    client.app.dependency_overrides[sbom_actor] = lambda: Actor(
        "user", str(uuid4()), other, "viewer"
    )
    try:
        assert (
            client.get(
                f"/api/v1/components/{urllib3['componentId']}/impact"
            ).status_code
            == 404
        )
        assert client.get(f"/api/v1/sboms/{sbom_id}/paths?to=x").status_code == 404
        assert client.get("/api/v1/components/search").json()["items"] == []
    finally:
        client.app.dependency_overrides.clear()
    paths_doc = client.get("/openapi.json").json()["paths"]
    for route in (
        "/api/v1/components/search",
        "/api/v1/components/{component_id}/impact",
        "/api/v1/sboms/{sbom_id}/paths",
    ):
        assert set(paths_doc[route]) == {"get"}
