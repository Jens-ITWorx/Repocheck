"""Content proofs never infer registry, live runtime or security authority."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any
from uuid import uuid4

import pytest
from repocheck_api.identity.auth import Actor
from repocheck_api.models import AuditEvent, Component, RuntimeInventorySnapshot
from repocheck_api.runtime.artifact_links import (
    DOCUMENT_LIMIT,
    LinkQuery,
    main,
    verify_path,
)
from repocheck_api.runtime.router import human_actor
from repocheck_api.runtime.service import CollectorError
from sqlalchemy import func, select
from test_evidence_api import ADMIN_HEADERS, create_service
from test_runtime_inventory import DIGEST, body, grant, submit
from test_sbom_components import fixture, register, upload
from test_scan_v2_ingest import MemoryEvidenceStore

OCI_IMAGE = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"


def encoded(value):
    return json.dumps(value, separators=(",", ":"))


def identity(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def leaf():
    return encoded(
        {
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": DIGEST,
                "size": 123,
            },
            "layers": [],
            "annotations": {"private": "not projected"},
        }
    )


def index(child, media=OCI_IMAGE):
    return encoded(
        {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [
                {
                    "mediaType": media,
                    "digest": identity(child),
                    "size": len(child.encode()),
                    "urls": ["http://169.254.169.254/private"],
                }
            ],
        }
    )


def query(documents=None):
    documents = documents or [leaf()]
    return LinkQuery(
        schemaVersion="runtime-artifact-link-query-v1",
        artifactDigest=identity(documents[0]),
        configDigest=DIGEST,
        manifests=documents,
        limit=25,
        offset=0,
    )


@pytest.fixture
def world(client):
    actual = client.get("/api/v1/me", headers=ADMIN_HEADERS).json()
    actor = Actor(
        actual["actor_type"],
        actual["actor_id"],
        actual["organisation_id"],
        actual["role"],
    )
    enrolled = grant(client, actor)
    snapshot = body(enrolled)
    submit(client, enrolled, snapshot)
    url = f"/api/v1/collectors/{enrolled['collectorId']}/inventory/snapshots/{snapshot.snapshotId}/artifact-links/query"
    return actor, enrolled, snapshot, url


def test_exact_leaf_index_and_nested_content_paths_without_raw_echo():
    image = leaf()
    first = index(image)
    root = index(first, OCI_INDEX)
    path = verify_path(query([root, first, image]))
    assert [entry["digest"] for entry in path] == [
        identity(value) for value in (root, first, image)
    ]
    assert [entry["sizeBytes"] for entry in path] == [
        len(value.encode()) for value in (root, first, image)
    ]
    assert verify_path(query([first, image])) == path[1:]
    assert verify_path(query([image])) == path[2:]
    assert "private" not in json.dumps(path) and "169.254" not in json.dumps(path)
    docker = json.loads(image)
    docker["mediaType"] = "application/vnd.docker.distribution.manifest.v2+json"
    docker["config"]["mediaType"] = "application/vnd.docker.container.image.v1+json"
    assert len(verify_path(query([encoded(docker)]))) == 1


def test_tampered_missing_ambiguous_and_oversized_proofs_fail_closed():
    image = leaf()
    base = query()
    invalid = [
        base.model_copy(update={"artifactDigest": DIGEST}),
        base.model_copy(update={"configDigest": "sha256:" + "b" * 64}),
        query([image, image]),
        query([image + " "]),
        query(["[]"]),
        query(["x" * (DOCUMENT_LIMIT + 1)]),
    ]
    # Raw hash, not JSON semantic equivalence, determines the root identity.
    invalid[3] = invalid[3].model_copy(update={"artifactDigest": identity(image)})
    for descriptor_change in ({"size": 1}, {"mediaType": OCI_INDEX}):
        parent = json.loads(index(image))
        parent["manifests"][0].update(descriptor_change)
        invalid.append(query([encoded(parent), image]))
    duplicate = json.loads(index(image))
    duplicate["manifests"] *= 2
    invalid.append(query([encoded(duplicate), image]))
    for change in (
        {"schemaVersion": True},
        {"unknown": 1},
        {"layers": [{"mediaType": "type", "digest": DIGEST, "size": True}]},
        {"annotations": {"deep": [[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]}},
    ):
        value = json.loads(image)
        value.update(change)
        invalid.append(query([encoded(value)]))
    invalid.append(
        query(
            [image.replace('"schemaVersion":2', '"schemaVersion":2,"schemaVersion":2')]
        )
    )
    for value in invalid:
        with pytest.raises(CollectorError) as caught:
            verify_path(value)
        assert caught.value.code == "RUNTIME_ARTIFACT_PROOF_INVALID"


def test_real_inventory_and_sbom_reads_page_exact_subject_without_domain_writes(
    client, world
):
    actor, _, _, url = world
    image = leaf()
    request = query([index(image), image])
    client.app.state.evidence_store = MemoryEvidenceStore()
    first = upload(client, fixture("1.4"))
    second = upload(client, fixture("1.5"))
    for evidence in (first, second):
        result = register(client, evidence, {"artifactDigest": request.artifactDigest})
        assert result.status_code == 201, result.text
    unmatched = json.loads(fixture())
    unmatched["components"] = [
        {
            "type": "library",
            "name": "unlinked-only",
            "version": "1.0.0",
            "purl": "pkg:pypi/unlinked-only@1.0.0",
            "bom-ref": "unlinked-only",
        }
    ]
    unmatched["dependencies"] = []
    unmatched_evidence = upload(client, json.dumps(unmatched).encode())
    assert (
        register(
            client, unmatched_evidence, {"artifactDigest": "sha256:" + "e" * 64}
        ).status_code
        == 201
    )
    with client.app.state.session_factory() as session:
        before = session.scalar(select(func.count()).select_from(AuditEvent))
        matching_component = session.scalar(
            select(Component.id).where(
                Component.organisation_id == actor.organisation_id,
                Component.purl == "pkg:pypi/requests@2.32.3",
            )
        )
        unmatched_component = session.scalar(
            select(Component.id).where(
                Component.organisation_id == actor.organisation_id,
                Component.purl == "pkg:pypi/unlinked-only@1.0.0",
            )
        )
        assert matching_component is not None and unmatched_component is not None
    data = request.model_dump()
    data["limit"] = 1
    response = client.post(url, headers=ADMIN_HEADERS, json=data)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result["schemaVersion"] == "runtime-artifact-link-result-v1"
    assert "offset" not in result and "limit" not in result
    assert result["organisationId"] == actor.organisation_id
    assert result["observedWorkloadCount"] == 1
    assert len(result["sboms"]) == 1 and result["nextOffset"] == 1
    assert result["sboms"][0]["componentCount"] == 5
    assert result["semantics"] == {
        "authority": "verified_content_digest_path",
        "runtimePresence": "collector_reported_at_snapshot",
        "sbomEvidence": "declared_in_sbom",
        "reachability": "not_assessed",
        "overallClean": None,
        "signatureSourceTestTrust": "not_assessed",
        "proofRetained": False,
    }
    data["offset"] = 1
    other = client.post(url, headers=ADMIN_HEADERS, json=data).json()
    assert (
        other["nextOffset"] is None
        and other["sboms"][0]["sbomId"] != result["sboms"][0]["sbomId"]
    )
    paged = client.post(
        url,
        headers=ADMIN_HEADERS,
        json={**data, "schemaVersion": "runtime-artifact-link-query-v2"},
    )
    assert paged.status_code == 200, paged.text
    assert paged.headers["cache-control"] == "no-store"
    page = paged.json()
    assert page["schemaVersion"] == "runtime-artifact-link-result-v2"
    assert (page["offset"], page["limit"], page["nextOffset"]) == (1, 1, None)
    assert page["sboms"] == other["sboms"]
    assert "169.254" not in response.text and "not projected" not in response.text
    filtered = client.post(
        url,
        headers=ADMIN_HEADERS,
        json={**data, "offset": 0, "limit": 25, "componentId": matching_component},
    )
    assert filtered.status_code == 200, filtered.text
    assert filtered.json()["componentId"] == matching_component
    assert len(filtered.json()["sboms"]) == 2
    absent = client.post(
        url,
        headers=ADMIN_HEADERS,
        json={**data, "offset": 0, "componentId": unmatched_component},
    )
    assert absent.status_code == 200 and absent.json()["sboms"] == []
    pinned = {
        **data,
        "schemaVersion": "runtime-artifact-link-query-v3",
        "offset": 0,
        "sbomId": other["sboms"][0]["sbomId"],
        "componentId": matching_component,
    }
    exact = client.post(url, headers=ADMIN_HEADERS, json=pinned)
    assert exact.status_code == 200, exact.text
    exact_result = exact.json()
    assert exact_result["schemaVersion"] == "runtime-artifact-link-result-v3"
    assert exact_result["sbomId"] == pinned["sbomId"]
    assert (
        exact_result["sboms"] == other["sboms"] and exact_result["nextOffset"] is None
    )
    for changes in ({"componentId": unmatched_component}, {"sbomId": str(uuid4())}):
        refused = client.post(url, headers=ADMIN_HEADERS, json={**pinned, **changes})
        assert refused.status_code == 200 and refused.json()["sboms"] == []
    for changes in (
        {"offset": 1},
        {"sbomId": None},
        {"schemaVersion": "runtime-artifact-link-query-v2"},
    ):
        refused = client.post(url, headers=ADMIN_HEADERS, json={**pinned, **changes})
        assert refused.status_code == 400, refused.text
    assert (
        client.post(
            url, headers=ADMIN_HEADERS, json={**data, "componentId": str(uuid4())}
        ).status_code
        == 404
    )
    with client.app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(AuditEvent)) == before


def test_config_snapshot_tenant_and_service_identity_restrictions(client, world):
    actor, _, snapshot, url = world
    data = query().model_dump()
    denied = client.post(
        url, headers=ADMIN_HEADERS, json={**data, "configDigest": "sha256:" + "b" * 64}
    )
    assert denied.status_code == 404
    assert denied.headers["cache-control"] == "no-store"
    ci = create_service(
        client, "no-runtime-content-proof", ["sboms:read", "provenance:read"]
    )
    assert (
        client.post(
            url, headers={"Authorization": "Bearer " + ci["token"]}, json=data
        ).status_code
        == 403
    )
    client.app.dependency_overrides[human_actor] = lambda: Actor(
        "user", actor.actor_id, str(uuid4()), "administrator"
    )
    assert client.post(url, headers=ADMIN_HEADERS, json=data).status_code == 404
    client.app.dependency_overrides.pop(human_actor)
    with client.app.state.session_factory() as session, session.begin():
        row = session.get(RuntimeInventorySnapshot, snapshot.snapshotId)
        row.manifest_json = ""
    # Missing retirement proof is corruption, never an empty result or legacy fallback.
    failed = client.post(url, headers=ADMIN_HEADERS, json=data)
    assert failed.status_code == 503 and failed.headers["cache-control"] == "no-store"


def test_request_shape_and_proof_failures_are_safe_no_store(client, world):
    _, _, _, url = world
    data = query().model_dump()
    mutations: list[dict[str, Any]] = [
        {"offset": -1},
        {"limit": True},
        {"manifests": []},
        {"componentId": "invalid"},
        {"unknown": "private"},
        {"manifests": ["private invalid JSON"]},
    ]
    for mutation in mutations:
        response = client.post(url, headers=ADMIN_HEADERS, json={**data, **mutation})
        assert response.status_code == 400
        assert response.headers["cache-control"] == "no-store"
        assert "private" not in response.text
    assert (
        client.post(url + "?unknown=1", headers=ADMIN_HEADERS, json=data).status_code
        == 400
    )


def test_offline_request_preparation_exclusive_output_and_preserved_bytes(
    tmp_path, capsys, monkeypatch
):
    image = leaf()
    root = index(image)
    files = [tmp_path / name for name in ("root.json", "image.json")]
    for file, text in zip(files, (root, image), strict=True):
        file.write_bytes(text.encode())
    output = tmp_path / "request.json"
    args = [
        "--artifact-digest",
        identity(root),
        "--config-digest",
        DIGEST,
        "--manifest",
        str(files[0]),
        "--manifest",
        str(files[1]),
        "--limit",
        "10",
        "--offset",
        "20",
        "--output",
        str(output),
    ]
    assert main(args) == 0
    original = output.read_bytes()
    assert json.loads(original)["manifests"] == [root, image]
    assert (json.loads(original)["limit"], json.loads(original)["offset"]) == (10, 20)
    assert main(args) == 2 and output.read_bytes() == original
    output.unlink()

    def interrupted_write(_descriptor):
        raise OSError("simulated write failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", interrupted_write)
        assert main(args) == 2 and not output.exists()
    assert sorted(tmp_path.iterdir()) == sorted(files)
    files[1].write_bytes((image + " ").encode())
    assert main(args) == 2 and not output.exists()
    assert str(files[0]) not in capsys.readouterr().err


def test_offline_cli_exports_observation_bound_browser_file(tmp_path, capsys):
    image = leaf() + "\r\n"
    manifest = tmp_path / "image.json"
    manifest.write_bytes(image.encode())
    output = tmp_path / "proof.json"
    ids = [f"00000000-0000-4000-8000-{n:012d}" for n in range(1, 4)]
    args = [
        "--artifact-digest",
        identity(image),
        "--config-digest",
        DIGEST,
        "--manifest",
        str(manifest),
        "--output",
        str(output),
    ]
    selectors = [
        "--organisation-id",
        ids[0],
        "--collector-id",
        ids[1],
        "--snapshot-id",
        ids[2],
        "--inventory-manifest-digest",
        DIGEST,
    ]
    assert main(args + selectors[:-2]) == 2
    assert main(args + selectors[:-1] + [DIGEST + "\n"]) == 2
    assert not output.exists()
    assert main(args + selectors) == 0
    encoded = output.read_bytes()
    actual = json.loads(encoded)
    assert list(actual) == ["schemaVersion", "observation", "request"]
    assert actual["schemaVersion"] == "runtime-artifact-observation-proof-v1"
    assert actual["observation"] == dict(
        zip(
            ("organisationId", "collectorId", "snapshotId", "sourceInventoryDigest"),
            [*ids, DIGEST],
            strict=True,
        )
    )
    assert actual["request"]["manifests"] == [image]
    assert list(actual["request"]) == sorted(actual["request"])
    assert main(args + selectors) == 2 and output.read_bytes() == encoded
    output.unlink()
    sbom_id = str(uuid4())
    selected = ["--sbom-id", sbom_id]
    assert main(args + selected + ["--offset", "1"]) == 2
    assert not output.exists()
    assert main(args + selected) == 0
    request = LinkQuery.model_validate_json(output.read_bytes())
    assert request.sbomId == sbom_id
    assert request.manifests == [image]
    assert request.schemaVersion == "runtime-artifact-link-query-v3"
    output.unlink()
    assert main(args + selectors + selected) == 0
    exact = json.loads(output.read_bytes())
    assert exact["schemaVersion"] == "runtime-artifact-observation-proof-v2"
    assert exact["observation"] == actual["observation"]
    assert exact["request"] == request.model_dump()
    assert list(exact["request"]) == sorted(exact["request"])
    assert str(manifest) not in capsys.readouterr().err
