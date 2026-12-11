from __future__ import annotations

import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from io import BytesIO
from threading import Event
from typing import TYPE_CHECKING
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.identity.auth import Actor
from repocheck_api.models import Organisation, Scan
from repocheck_api.scan_provenance import service
from repocheck_api.scans.service_v2 import ingest_scan_v2
from sqlalchemy import event
from test_scan_v2_ingest import (
    DEFAULT_V2_REPORT,
    MemoryEvidenceStore,
    _create_service,
    build_v2_ingest_fixture,
)

if TYPE_CHECKING:
    from scan_test_support import ScanServiceContext

pytest_plugins = ["scan_test_support"]

ADMIN_HEADERS = {"X-Repocheck-User": "local-admin"}


def _service_token(client: TestClient, name: str, scopes: list[str]) -> str:
    response = client.post(
        "/api/v1/admin/service-identities",
        headers=ADMIN_HEADERS,
        json={"name": name, "kind": "integration", "scopes": scopes},
    )
    assert response.status_code == 201
    return response.json()["token"]


def test_scoped_service_can_provision_project_without_user_admin_auth(
    client: TestClient,
) -> None:
    token = _service_token(client, "inventory-provisioner", ["inventory:write"])
    response = client.post(
        "/api/v2/projects",
        headers={"Authorization": f"Bearer {token}"},
        json={"slug": "service-owned", "name": "Service-owned project"},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["slug"] == "service-owned"
    assert body["name"] == "Service-owned project"
    assert body["organisationId"]


def test_scan_uploader_cannot_provision_inventory_or_supply_unsafe_validation_details(
    client: TestClient,
) -> None:
    token = _service_token(client, "raw-uploader", ["scans:ingest"])
    headers = {"Authorization": f"Bearer {token}"}

    denied = client.post(
        "/api/v2/projects",
        headers=headers,
        json={"slug": "untrusted", "name": "Untrusted"},
    )
    assert denied.status_code == 403

    invalid = client.post(
        "/api/v2/projects",
        headers={
            "Authorization": f"Bearer {_service_token(client, 'inventory-2', ['inventory:write'])}"
        },
        json={"slug": "bad-value-should-not-echo", "unexpected": "secret"},
    )
    assert invalid.status_code == 422
    serialized = invalid.text
    assert "bad-value-should-not-echo" not in serialized
    assert "secret" not in serialized


def test_provenance_rejects_ambiguous_nonfinite_and_oversized_json_safely(
    client: TestClient,
) -> None:
    token = _service_token(client, "strict-provenance", ["inventory:write"])
    headers = {"Authorization": f"Bearer {token}"}
    duplicate = client.post(
        "/api/v2/projects",
        headers=headers,
        content=b'{"slug":"first","slug":"second","name":"Duplicate"}',
    )
    nonfinite = client.post(
        "/api/v2/projects",
        headers=headers,
        content=b'{"slug":"finite","name":NaN}',
    )
    oversized = client.post(
        "/api/v2/projects",
        headers=headers,
        content=b"{" + b" " * (1_048_576 + 1) + b"}",
    )

    assert (
        duplicate.status_code == nonfinite.status_code == oversized.status_code == 422
    )
    for response in (duplicate, nonfinite, oversized):
        assert "first" not in response.text
        assert "NaN" not in response.text


def test_scoped_services_provision_verified_lineage_and_bound_receipt(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = client.app
    assert isinstance(app, FastAPI)
    inventory = _service_token(
        client, "provenance-inventory", ["inventory:write", "scan-profiles:write"]
    )
    verifier = _service_token(client, "provenance-verifier", ["inventory:write"])
    issuer = _service_token(client, "provenance-issuer", ["scan-runs:write"])
    uploader = _service_token(client, "provenance-uploader", ["scans:ingest"])
    producer = _service_token(client, "provenance-producer", ["scan-receipts:write"])

    def post(path: str, token: str, body: dict[str, object]):
        return client.post(
            path, headers={"Authorization": f"Bearer {token}"}, json=body
        )

    def get(path: str, token: str):
        return client.get(path, headers={"Authorization": f"Bearer {token}"})

    project = post(
        "/api/v2/projects", inventory, {"slug": "lineage", "name": "Lineage"}
    ).json()
    repository = post(
        "/api/v2/repositories",
        inventory,
        {
            "projectId": project["projectId"],
            "canonicalKey": "example/lineage",
            "displayUri": "https://example.invalid/example/lineage",
        },
    ).json()
    repository_id = repository["repositoryId"]
    verifier_actor = client.get(
        "/api/v1/me", headers={"Authorization": f"Bearer {verifier}"}
    ).json()
    grant = post(
        f"/api/v2/repositories/{repository['repositoryId']}/inventory-verifiers",
        inventory,
        {"serviceIdentityId": verifier_actor["actor_id"]},
    )
    assert grant.status_code == 201
    revision_sha = "c" * 40
    revision = post(
        f"/api/v2/repositories/{repository['repositoryId']}/revisions",
        verifier,
        {
            "objectFormat": "sha1",
            "revision": revision_sha,
            "verificationSource": "git-provider",
            "verificationRef": "push-1",
            "verificationDigest": "d" * 64,
        },
    )
    assert revision.status_code == 201
    branch = post(
        f"/api/v2/repositories/{repository['repositoryId']}/branches",
        verifier,
        {"canonicalRef": "refs/heads/main"},
    )
    assert branch.status_code == 201
    head_path = f"/api/v2/repositories/{repository_id}/branches/{branch.json()['branchId']}/head"
    empty = get(head_path, verifier)
    assert empty.status_code == 200 and empty.json() == {"head": None}
    assert empty.headers["cache-control"] == "no-store"
    assert client.get(head_path, headers=ADMIN_HEADERS).status_code == 403
    assert get(head_path, uploader).status_code == 403
    ungranted = get(head_path, inventory)
    assert ungranted.status_code == 403
    assert ungranted.json()["error"]["code"] == "PROVENANCE_VERIFIER_REQUIRED"
    assert (
        get(
            f"/api/v2/repositories/{repository_id}/branches/{uuid4()}/head", verifier
        ).status_code
        == 404
    )
    other_repo = post(
        "/api/v2/repositories",
        inventory,
        {"projectId": project["projectId"], "canonicalKey": "example/other"},
    )
    assert other_repo.status_code == 201
    other_repo_id = other_repo.json()["repositoryId"]
    assert (
        post(
            f"/api/v2/repositories/{other_repo_id}/inventory-verifiers",
            inventory,
            {"serviceIdentityId": verifier_actor["actor_id"]},
        ).status_code
        == 201
    )
    assert (
        get(head_path.replace(repository_id, other_repo_id), verifier).status_code
        == 404
    )
    head = post(
        head_path,
        verifier,
        {
            "expectedGeneration": 0,
            "revisionId": revision.json()["revisionId"],
            "verificationSource": "git-provider",
            "sourceEventRef": "push-1",
            "proofDigest": "e" * 64,
        },
    )
    assert head.status_code == 201
    assert head.json()["generation"] == 1
    observed = get(head_path, verifier)
    assert observed.status_code == 200 and observed.json() == {"head": head.json()}

    profile = {
        "schemaVersion": "trivy-scan-profile-v1",
        "scannerKind": "trivy",
        "scannerVersion": "0.57.1",
        "scannerArtifactDigest": f"sha256:{'a' * 64}",
        "adapterId": "trivy-json",
        "adapterVersion": "1",
        "normalizerVersion": "scan-normalization-v1",
        "reportFormat": "trivy-json",
        "reportSchema": 2,
        "subjectType": "repository",
        "scopeMode": "whole_subject",
        "enabledAnalyzers": ["vulnerability_os", "vulnerability_library"],
        "filters": {},
        "externalConfigDigest": None,
        "externalConfigMode": "default_full",
    }
    profile_row = post(
        "/api/v2/scan-profiles",
        inventory,
        {"profileKey": "default-trivy", "profileVersion": 1, "profile": profile},
    )
    assert profile_row.status_code == 201
    issuer_actor = client.get(
        "/api/v1/me", headers={"Authorization": f"Bearer {issuer}"}
    ).json()
    uploader_actor = client.get(
        "/api/v1/me", headers={"Authorization": f"Bearer {uploader}"}
    ).json()
    producer_actor = client.get(
        "/api/v1/me", headers={"Authorization": f"Bearer {producer}"}
    ).json()
    trust = post(
        "/api/v2/scan-profile-trust",
        inventory,
        {
            "scanProfileId": profile_row.json()["scanProfileId"],
            "repositoryId": repository["repositoryId"],
            "scopeSubjectType": "repository",
            "scopeSubjectIdentity": None,
            "issuerServiceIdentityId": issuer_actor["actor_id"],
            "reportUploaderServiceIdentityId": uploader_actor["actor_id"],
            "receiptProducerServiceIdentityId": producer_actor["actor_id"],
        },
    )
    assert trust.status_code == 201
    issued = post(
        "/api/v2/scan-runs",
        issuer,
        {
            "trustId": trust.json()["trustId"],
            "branchHeadEventId": head.json()["branchHeadEventId"],
        },
    )
    assert issued.status_code == 201
    run = issued.json()
    run_path = f"/api/v2/scan-runs/{run['scanRunId']}"
    status_path = f"{run_path}/status"
    initial = get(status_path, issuer)
    assert initial.status_code == 200
    assert initial.headers["cache-control"] == "no-store"
    expires_at = datetime.fromisoformat(run["expiresAt"])
    expires_at = (
        expires_at.replace(tzinfo=UTC) if expires_at.tzinfo is None else expires_at
    )
    assert initial.json() == {
        "scanRunId": run["scanRunId"],
        "repositoryId": repository_id,
        "branchHeadEventId": head.json()["branchHeadEventId"],
        "scanId": None,
        "scanStatus": None,
        "receiptId": None,
        "evidenceId": None,
        "expiresAt": expires_at.isoformat().replace("+00:00", "Z"),
        "serverExpired": False,
        "cancelledAt": None,
    }
    assert client.get(status_path, headers=ADMIN_HEADERS).status_code == 403
    assert get(status_path, uploader).status_code == 403
    assert get(status_path, producer).status_code == 403
    unrelated = _service_token(client, "unrelated-issuer", ["scan-runs:write"])
    unavailable = get(status_path, unrelated)
    assert unavailable.status_code == 404
    assert unavailable.json()["error"]["code"] == "PROVENANCE_NOT_FOUND"
    with app.state.session_factory() as session, session.begin():
        foreign_org = Organisation(
            id=str(uuid4()), slug="foreign-provenance", name="Foreign"
        )
        session.add(foreign_org)
        session.flush()
        _, foreign_token, _ = _create_service(
            session,
            organisation_id=foreign_org.id,
            name="foreign-provenance",
            scopes=("inventory:write", "scan-runs:write"),
        )
    assert get(head_path, foreign_token).status_code == 403
    assert get(status_path, foreign_token).status_code == 404
    started = datetime.fromisoformat(
        run["run"]["issuedAt"].replace("Z", "+00:00")
    ) + timedelta(seconds=1)
    report = DEFAULT_V2_REPORT
    digest = hashlib.sha256(report).hexdigest()
    started_at = started.isoformat().replace("+00:00", "Z")
    completed_at = (started + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    receipt_id = str(uuid4())
    accepted = post(
        f"/api/v2/scan-runs/{run['scanRunId']}/receipt",
        producer,
        {
            "schemaVersion": "trusted-run-receipt-v1",
            "receiptId": receipt_id,
            "organizationId": project["organisationId"],
            "runId": run["scanRunId"],
            "producerId": producer_actor["actor_id"],
            "profileDigest": run["profileDigest"],
            "subjectType": run["subjectType"],
            "subjectIdentity": run["subjectIdentity"],
            "reportSha256": digest,
            "reportSizeBytes": len(report),
            "startedAt": started_at,
            "completedAt": completed_at,
            "outcome": "succeeded",
            "analyzerOutcomes": [
                {"analyzer": "vulnerability_os", "outcome": "complete"},
                {"analyzer": "vulnerability_library", "outcome": "complete"},
            ],
        },
    )
    assert accepted.status_code == 201
    assert accepted.json()["receiptId"] == receipt_id
    assert accepted.json()["receipt"]["receiptId"] == receipt_id
    assert get(status_path, issuer).json() == initial.json()
    app.state.evidence_store = MemoryEvidenceStore()
    metadata = {
        "schemaVersion": "2",
        "scanRunId": run["scanRunId"],
        "receiptId": receipt_id,
        "source": {"kind": "trivy", "version": "0.57.1", "adapterHint": "trivy-json"},
        "subject": {
            "type": "repository",
            "projectId": project["projectId"],
            "repositoryId": repository_id,
            "revision": revision_sha,
        },
        "execution": {
            "runId": "fixture-provenance-readback",
            "pipeline": "fixture-pipeline",
            "environment": "test",
            "startedAt": started_at,
            "completedAt": completed_at,
        },
        "report": {"format": "trivy-json", "sha256": digest, "size": len(report)},
    }
    ingested = client.post(
        "/api/v2/scans/ingest",
        headers={"Authorization": f"Bearer {uploader}", "Idempotency-Key": "readback"},
        files={
            "metadata": (None, json.dumps(metadata), "application/json"),
            "report": ("report.json", report, "application/json"),
        },
    )
    assert ingested.status_code == 201
    scan_id = ingested.json()["scanId"]
    with app.state.session_factory() as session:
        evidence_id = session.get(Scan, scan_id).evidence_id
    final = get(status_path, issuer)
    assert final.status_code == 200
    assert final.json() == {
        **initial.json(),
        "scanId": scan_id,
        "scanStatus": "accepted",
        "receiptId": receipt_id,
        "evidenceId": evidence_id,
    }
    cancelled = post(f"{run_path}/cancel", issuer, {})
    assert cancelled.status_code == 200
    cancelled_status = get(status_path, issuer).json()
    assert cancelled_status.pop("cancelledAt")
    assert cancelled_status == {
        key: value for key, value in final.json().items() if key != "cancelledAt"
    }

    class ExpiredClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return (
                expires_at.replace(tzinfo=None)
                if tz is None
                else expires_at.astimezone(tz)
            )

    with monkeypatch.context() as scoped:
        scoped.setattr(service, "datetime", ExpiredClock)
        expired = get(status_path, issuer)
    assert expired.status_code == 200
    assert expired.json()["serverExpired"] is True
    assert expired.json()["scanId"] == scan_id
    revoked = post(
        f"/api/v2/repositories/{repository['repositoryId']}/inventory-verifiers/{grant.json()['verifierGrantId']}/revoke",
        inventory,
        {},
    )
    assert revoked.status_code == 200
    assert revoked.json()["revokedAt"]
    assert get(head_path, verifier).status_code == 403
    denied_advance = post(
        f"/api/v2/repositories/{repository['repositoryId']}/branches/{branch.json()['branchId']}/head",
        verifier,
        {
            "expectedGeneration": 1,
            "revisionId": revision.json()["revisionId"],
            "verificationSource": "git-provider",
            "proofDigest": "e" * 64,
        },
    )
    assert denied_advance.status_code == 403


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="requires isolated PostgreSQL/MinIO/Redis services",
)
def test_status_waits_for_an_uncommitted_scan_before_reading_its_projection(
    scan_services: ScanServiceContext,
) -> None:
    fixture = build_v2_ingest_fixture(scan_services.sessions)
    issuer = Actor(
        "service",
        fixture.issuer_id,
        fixture.organisation_id,
        scopes=("scan-runs:write",),
    )
    run_lock_requested = Event()

    def observe_lock(_conn, _cursor, statement, _params, _context, _executemany):
        if "FROM issued_scan_runs" in statement and "FOR UPDATE" in statement:
            run_lock_requested.set()

    def poll() -> dict[str, object]:
        with scan_services.sessions() as session, session.begin():
            return service.get_scan_run_status(session, issuer, run_id=fixture.run_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with scan_services.sessions() as session, session.begin():
            accepted = ingest_scan_v2(
                session,
                fixture.uploader_actor,
                fixture.envelope,
                BytesIO(fixture.report),
                idempotency_key="status-during-ingest",
                store_factory=lambda: scan_services.store,
            ).scan.id
            event.listen(scan_services.engine, "before_cursor_execute", observe_lock)
            try:
                result = pool.submit(poll)
                assert run_lock_requested.wait(5)
                assert not result.done()
            finally:
                event.remove(
                    scan_services.engine, "before_cursor_execute", observe_lock
                )
        readback = result.result(timeout=10)
    assert readback["scanId"] == accepted
    assert readback["scanStatus"] == "accepted"
    assert readback["serverExpired"] is False
