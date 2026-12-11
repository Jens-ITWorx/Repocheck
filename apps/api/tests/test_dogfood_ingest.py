from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr


@pytest.fixture
def boundary_module(monkeypatch: pytest.MonkeyPatch):
    """Keep the real boundary predicate; only downstream effects are test doubles."""
    path = Path(__file__).resolve().parents[3] / "scripts/dogfood_ingest.py"
    monkeypatch.syspath_prepend(str(path.parent))
    spec = importlib.util.spec_from_file_location("dogfood_ingest_boundary_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    return module


@pytest.mark.parametrize("entry", ["prepare", "complete", "cancel"])
def test_native_ingest_entry_delegates_to_real_context_validator(
    boundary_module, monkeypatch: pytest.MonkeyPatch, entry: str
) -> None:
    import qualification_context as guard

    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v2"
    )
    monkeypatch.delenv("GITEA_ACTIONS", raising=False)
    calls = []

    def validate(*, environ):
        assert environ is os.environ
        calls.append(True)
        return SimpleNamespace(schema_version="itworx.native-source-qualification/v2")

    monkeypatch.setattr(guard, "require_native_context", validate)

    class AfterBoundary(Exception):
        pass

    def stop_at_origin(_value):
        raise AfterBoundary

    monkeypatch.setattr(boundary_module, "_validate_origin", stop_at_origin)
    monkeypatch.setattr(
        boundary_module, "_client", lambda: pytest.fail("no network in boundary test")
    )
    with pytest.raises(AfterBoundary):
        if entry == "prepare":
            boundary_module.prepare_public_run(
                "http://127.0.0.1:18763",
                SecretStr("test-token"),
                organisation_id=str(uuid4()),
                service_identity_id=str(uuid4()),
                provisioner_credential=SecretStr("provision-token"),
                provisioner_identity_id=str(uuid4()),
                scan_preparation=_preparation("HEAD"),
                source_ref="HEAD",
            )
        elif entry == "complete":
            boundary_module.complete_public_ingest(
                "http://127.0.0.1:18763",
                SecretStr("test-token"),
                SecretStr("read-token"),
                prepared=None,
                scan_result=None,
            )
        else:
            boundary_module.cancel_public_run(
                "http://127.0.0.1:18763",
                SecretStr("test-token"),
                prepared=None,
            )
    assert calls == [True]


@pytest.mark.parametrize(
    "provider",
    [
        "",
        "unknown",
        "itworx.native-source-qualification/v1",
        "itworx.native-source-qualification/v2",
    ],
)
def test_native_ingest_context_refusal_never_falls_back_to_legacy(
    boundary_module, monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    import qualification_context as guard

    _legacy_boundary_environment(boundary_module, monkeypatch)
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", provider)
    calls = []

    def refuse(*, environ):
        assert environ is os.environ
        calls.append(True)
        raise guard.QualificationContextError()

    monkeypatch.setattr(guard, "require_native_context", refuse)
    assert not boundary_module._managed_context_allowed()
    assert calls == [True]
    with pytest.raises(boundary_module.DogfoodIngestError) as error:
        boundary_module._require_managed_context()
    assert error.value.code == "BOUNDARY_REQUIRED"


def _legacy_boundary_environment(module, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module.sys, "platform", "linux")
    for name, value in {
        "GITEA_ACTIONS": "true",
        "REQUESTED_PROFILE": "full",
        "REPOCHECK_TEST_SERVICES": "1",
        "REPOCHECK_TEST_COMPOSE_PROJECT": "vwevidence-123-456",
        "REPOCHECK_TEST_DATABASE_URL": "postgresql+psycopg://postgres/db_test",
        "REPOCHECK_TEST_S3_ENDPOINT": "http://minio:9000",
        "REPOCHECK_TEST_REDIS_URL": "redis://redis:6379/0",
    }.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize(
    "tamper", [None, "ci", "project", "database_query", "storage", "redis"]
)
def test_ingest_legacy_boundary_is_unchanged(
    boundary_module, monkeypatch: pytest.MonkeyPatch, tamper: str | None
) -> None:
    _legacy_boundary_environment(boundary_module, monkeypatch)
    changes = {
        "ci": ("GITEA_ACTIONS", "false"),
        "project": ("REPOCHECK_TEST_COMPOSE_PROJECT", "vwqualification-123"),
        "database_query": (
            "REPOCHECK_TEST_DATABASE_URL",
            "postgresql+psycopg://postgres/db_test?connect_timeout=5",
        ),
        "storage": ("REPOCHECK_TEST_S3_ENDPOINT", "http://foreign:9000"),
        "redis": ("REPOCHECK_TEST_REDIS_URL", "redis://redis:6379/1"),
    }
    if tamper is not None:
        monkeypatch.setenv(*changes[tamper])
    assert boundary_module._managed_context_allowed() is (tamper is None)


@pytest.fixture
def ingest_module(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    path = Path(__file__).resolve().parents[3] / "scripts/dogfood_ingest.py"
    monkeypatch.syspath_prepend(str(path.parent))
    spec = importlib.util.spec_from_file_location("dogfood_ingest_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "_managed_context_allowed", lambda: True)
    return module


@pytest.fixture
def identities():
    return SimpleNamespace(
        org=str(uuid4()),
        writer=str(uuid4()),
        provisioner=str(uuid4()),
        reader=str(uuid4()),
        project=str(uuid4()),
        repo=str(uuid4()),
        verifier=str(uuid4()),
        revision=str(uuid4()),
        branch=str(uuid4()),
        head=str(uuid4()),
        profile=str(uuid4()),
        trust=str(uuid4()),
        run=str(uuid4()),
        receipt=str(uuid4()),
        scan=str(uuid4()),
        evidence=str(uuid4()),
    )


def _preparation(source_ref: str = "refs/heads/validation/dogfood"):
    return SimpleNamespace(
        source_revision="a" * 40,
        source_tree="e" * 40,
        source_archive_sha256="b" * 64,
        source_ref=source_ref,
        scanner_version="0.75.0",
        scanner_artifact_digest="sha256:" + "c" * 64,
        enabled_analyzers=(
            "vulnerability_os",
            "vulnerability_library",
            "misconfiguration_config",
            "secret_filesystem",
            "license_package",
            "license_file",
        ),
        external_config_digest="sha256:" + "d" * 64,
        external_config_mode="default_full",
        public_manifest={"schemaVersion": "dogfood-scanner-v1"},
    )


@pytest.mark.parametrize(
    "tamper", [None, "ref", "revision", "tree", "identity", "archive", "unprepared"]
)
def test_native_ingest_ref_is_bound_to_same_verified_detached_preparation(
    ingest_module, monkeypatch: pytest.MonkeyPatch, tamper: str | None
):
    import native_dogfood_preparation as native
    import qualification_context as guard
    from dogfood_scanner import PreparedDogfoodScan, ScannerInputError

    public = _preparation("HEAD")
    preparation = object.__new__(PreparedDogfoodScan)
    for name, value in vars(public).items():
        setattr(preparation, name, value)
    context = SimpleNamespace(source_tree=preparation.source_tree)
    monkeypatch.setenv(
        "REPOCHECK_QUALIFICATION_PROVIDER", "itworx.native-source-qualification/v2"
    )
    monkeypatch.setattr(guard, "require_native_context", lambda: context)
    identity = (preparation.source_revision, "HEAD")
    monkeypatch.setattr(native, "native_source_identity", lambda: identity)
    verified = []

    def verify(actual):
        verified.append(actual)
        if tamper == "archive":
            raise ScannerInputError

    monkeypatch.setattr(native, "verify_native_preparation", verify)
    value = "HEAD"
    if tamper == "ref":
        value = "refs/heads/invented"
    elif tamper == "revision":
        preparation.source_revision = "f" * 40
    elif tamper == "tree":
        preparation.source_tree = "f" * 40
    elif tamper == "identity":

        def reject():
            raise guard.QualificationContextError()

        monkeypatch.setattr(native, "native_source_identity", reject)
    elif tamper == "unprepared":
        preparation = public
    if tamper is None:
        assert ingest_module._validate_preparation(preparation, value)[:2] == (
            preparation.source_revision,
            preparation.source_tree,
        )
        assert verified == [preparation]
    else:
        with pytest.raises(ingest_module.DogfoodIngestError) as error:
            ingest_module._validate_preparation(preparation, value)
        assert error.value.code == "INVALID_INPUT"


def test_managed_ingest_ref_still_rejects_detached_sentinel(ingest_module):
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module._canonical_source_ref("HEAD")
    assert error.value.code == "INVALID_INPUT"


def _identity_body(org_id: str, actor_id: str, scopes: list[str]) -> dict[str, object]:
    return {
        "actor_type": "service",
        "actor_id": actor_id,
        "organisation_id": org_id,
        "role": None,
        "scopes": scopes,
    }


def _api_handler(
    identities, *, reader_org: str | None = None, reject_project: bool = False
):
    now = datetime.now(UTC)
    issued = now.isoformat().replace("+00:00", "Z")
    expires = (now + timedelta(minutes=15)).isoformat().replace("+00:00", "Z")
    paths: list[tuple[str, str]] = []
    bearers: list[tuple[str, str]] = []
    payloads: dict[str, dict[str, object]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        paths.append((request.method, path))
        bearers.append((path, request.headers.get("authorization", "")))
        raw = request.read()
        if path == "/api/v1/me":
            if request.headers.get("authorization") == "Bearer provision-secret":
                return httpx.Response(
                    200,
                    json=_identity_body(
                        identities.org,
                        identities.provisioner,
                        ["inventory:write", "scan-profiles:write"],
                    ),
                )
            if request.headers.get("authorization") == "Bearer read-secret":
                return httpx.Response(
                    200,
                    json=_identity_body(
                        reader_org or identities.org,
                        identities.reader,
                        ["scans:read", "findings:read", "evidence:read"],
                    ),
                )
            return httpx.Response(
                200,
                json=_identity_body(
                    identities.org,
                    identities.writer,
                    [
                        "inventory:write",
                        "scan-profiles:write",
                        "scan-runs:write",
                        "scan-receipts:write",
                        "scans:ingest",
                    ],
                ),
            )
        if path == "/api/v2/projects":
            if reject_project:
                return httpx.Response(409, json={"detail": "writer-secret-token"})
            payloads["project"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "projectId": identities.project,
                    "organisationId": identities.org,
                },
            )
        if path == "/api/v2/repositories":
            payloads["repository"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "repositoryId": identities.repo,
                    "organisationId": identities.org,
                    "projectId": identities.project,
                },
            )
        if path.endswith("/inventory-verifiers"):
            return httpx.Response(
                201,
                json={
                    "verifierGrantId": identities.verifier,
                    "repositoryId": identities.repo,
                    "serviceIdentityId": identities.writer,
                },
            )
        if path.endswith("/revisions"):
            payloads["revision"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "revisionId": identities.revision,
                    "repositoryId": identities.repo,
                },
            )
        if path.endswith("/branches"):
            payloads["branch"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "branchId": identities.branch,
                    "repositoryId": identities.repo,
                    "headGeneration": 0,
                },
            )
        if path.endswith("/head"):
            payloads["head"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "branchHeadEventId": identities.head,
                    "repositoryId": identities.repo,
                    "branchId": identities.branch,
                    "revisionId": identities.revision,
                    "generation": 1,
                },
            )
        if path == "/api/v2/scan-profiles":
            payloads["profile"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "scanProfileId": identities.profile,
                    "organisationId": identities.org,
                    "profileDigest": "e" * 64,
                },
            )
        if path == "/api/v2/scan-profile-trust":
            payloads["trust"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "trustId": identities.trust,
                    "scanProfileId": identities.profile,
                    "repositoryId": identities.repo,
                    "issuerServiceIdentityId": identities.writer,
                    "reportUploaderServiceIdentityId": identities.writer,
                    "receiptProducerServiceIdentityId": identities.writer,
                },
            )
        if path == "/api/v2/scan-runs":
            payloads["run"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "scanRunId": identities.run,
                    "organisationId": identities.org,
                    "profileDigest": "e" * 64,
                    "trustId": identities.trust,
                    "issuerServiceIdentityId": identities.writer,
                    "reportUploaderServiceIdentityId": identities.writer,
                    "receiptProducerServiceIdentityId": identities.writer,
                    "subjectType": "repository",
                    "subjectIdentity": "git:sha1:" + "a" * 40,
                    "branchHeadEventId": identities.head,
                    "expiresAt": expires,
                    "run": {
                        "schemaVersion": "issued-scan-run-v1",
                        "organizationId": identities.org,
                        "runId": identities.run,
                        "profileDigest": "e" * 64,
                        "receiptProducerId": identities.writer,
                        "issuedAt": issued,
                    },
                },
            )
        if path.endswith("/receipt"):
            payloads["receipt"] = json.loads(raw)
            return httpx.Response(
                201,
                json={
                    "receiptId": payloads["receipt"]["receiptId"],
                    "scanRunId": payloads["receipt"]["runId"],
                    "reportDigest": "sha256:"
                    + str(payloads["receipt"]["reportSha256"]),
                    "reportSizeBytes": payloads["receipt"]["reportSizeBytes"],
                },
            )
        if path == "/api/v2/scans/ingest":
            payloads["upload"] = {"body": raw, "headers": dict(request.headers)}
            return httpx.Response(
                201,
                json={
                    "scanId": identities.scan,
                    "state": "accepted",
                    "reportDigest": "sha256:"
                    + hashlib.sha256(b'{"Results":[]}').hexdigest(),
                    "deduplicated": False,
                },
            )
        if path == f"/api/v1/scans/{identities.scan}":
            return httpx.Response(
                200,
                json={
                    "scanId": identities.scan,
                    "evidenceId": identities.evidence,
                    "state": "accepted",
                    "source": {
                        "reportDigest": "sha256:"
                        + hashlib.sha256(b'{"Results":[]}').hexdigest()
                    },
                },
            )
        return httpx.Response(404, json={"detail": "unexpected"})

    handler.bearers = bearers  # type: ignore[attr-defined]
    return handler, paths, payloads, now


def _install_transport(monkeypatch, module, handler):
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        module,
        "_client",
        lambda: httpx.Client(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=10,
        ),
    )


def test_public_v2_flow_binds_profile_run_receipt_report_and_evidence(
    ingest_module, identities, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    handler, paths, payloads, issued_at = _api_handler(identities)
    _install_transport(monkeypatch, ingest_module, handler)
    preparation = _preparation()
    prepared = ingest_module.prepare_public_run(
        "http://127.0.0.1:18763",
        SecretStr("writer-secret-token"),
        organisation_id=identities.org,
        service_identity_id=identities.writer,
        provisioner_credential=SecretStr("provision-secret"),
        provisioner_identity_id=identities.provisioner,
        scan_preparation=preparation,
        source_ref=preparation.source_ref,
    )
    # Grants come from the provisioner; the runner records inventory and issues.
    used = dict(handler.bearers)  # type: ignore[attr-defined]
    provisioner_paths = {
        "/api/v2/projects",
        "/api/v2/repositories",
        f"/api/v2/repositories/{identities.repo}/inventory-verifiers",
        "/api/v2/scan-profiles",
        "/api/v2/scan-profile-trust",
    }
    for path in provisioner_paths:
        assert used[path] == "Bearer provision-secret"
    for path in (
        f"/api/v2/repositories/{identities.repo}/revisions",
        f"/api/v2/repositories/{identities.repo}/branches",
        "/api/v2/scan-runs",
    ):
        assert used[path] == "Bearer writer-secret-token"
    assert payloads  # the flow reached the API

    report = b'{"Results":[]}'
    report_path = tmp_path / "trivy-report.json"
    report_path.write_bytes(report)
    started = issued_at + timedelta(seconds=2)
    completed = issued_at + timedelta(seconds=8)
    scan_result = SimpleNamespace(
        source_revision=preparation.source_revision,
        source_tree=preparation.source_tree,
        source_ref=preparation.source_ref,
        source_archive_sha256=preparation.source_archive_sha256,
        report_path=report_path,
        report_sha256=hashlib.sha256(report).hexdigest(),
        report_size_bytes=len(report),
        scanner_version=preparation.scanner_version,
        scanner_artifact_digest=preparation.scanner_artifact_digest,
        enabled_analyzers=preparation.enabled_analyzers,
        external_config_digest=preparation.external_config_digest,
        external_config_mode=preparation.external_config_mode,
        started_at=started.isoformat().replace("+00:00", "Z"),
        completed_at=completed.isoformat().replace("+00:00", "Z"),
        analyzer_outcomes=tuple(
            (name, "complete") for name in preparation.enabled_analyzers
        ),
        public_manifest={"schemaVersion": "dogfood-scanner-v1"},
    )
    result = ingest_module.complete_public_ingest(
        "http://127.0.0.1:18763",
        SecretStr("writer-secret-token"),
        SecretStr("read-secret"),
        prepared=prepared,
        scan_result=scan_result,
    )

    assert result.organisation_id == identities.org
    assert result.project_id == identities.project
    assert result.scan_id == identities.scan
    assert result.evidence_id == identities.evidence
    assert result.report_sha256 == hashlib.sha256(report).hexdigest()
    assert prepared.source_tree == preparation.source_tree
    assert result.report_digest == "sha256:" + result.report_sha256
    assert result.state == "accepted"
    assert result.deduplicated is False
    assert "writer-secret-token" not in repr(prepared)
    assert "writer-secret-token" not in repr(result)

    assert payloads["project"] == {
        "slug": "vulnweave-dogfood",
        "name": "Repocheck dogfood",
    }
    assert payloads["repository"]["canonicalKey"] == "vulnweave"
    assert payloads["repository"]["displayUri"] is None
    assert payloads["revision"]["revision"] == preparation.source_revision
    assert (
        payloads["revision"]["verificationDigest"] == preparation.source_archive_sha256
    )
    assert payloads["branch"]["canonicalRef"] == preparation.source_ref
    assert payloads["branch"]["isTracked"] is True
    assert payloads["head"]["proofDigest"] == preparation.source_archive_sha256
    assert payloads["profile"]["profile"]["scopeMode"] == "whole_subject"
    assert payloads["profile"]["profile"]["enabledAnalyzers"] == sorted(
        preparation.enabled_analyzers
    )
    assert (
        payloads["profile"]["profile"]["externalConfigDigest"]
        == preparation.external_config_digest
    )
    assert payloads["trust"]["scopeSubjectIdentity"] is None
    assert payloads["run"]["branchHeadEventId"] == identities.head
    assert payloads["receipt"]["reportSha256"] == result.report_sha256
    assert payloads["receipt"]["outcome"] == "succeeded"
    assert len(payloads["receipt"]["analyzerOutcomes"]) == 6
    multipart = payloads["upload"]["body"]
    assert isinstance(multipart, bytes)
    assert report in multipart
    assert b'"schemaVersion":"2"' in multipart
    assert paths.index(
        ("POST", "/api/v2/scan-runs/" + identities.run + "/receipt")
    ) < paths.index(("POST", "/api/v2/scans/ingest"))
    assert paths[-1] == ("GET", f"/api/v1/scans/{identities.scan}")


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:12345",
        "http://127.0.0.2:12345",
        "https://127.0.0.1:12345",
        "http://127.0.0.1:80",
        "http://127.0.0.1:65536",
        "http://user:pass@127.0.0.1:12345",
        "http://127.0.0.1:12345/path",
        "http://127.0.0.1:12345?query=1",
        "http://127.0.0.1:12345#fragment",
    ],
)
def test_api_origin_rejects_non_loopback_or_non_bare_urls(
    ingest_module, origin: str
) -> None:
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module._validate_origin(origin)
    assert error.value.code == "INVALID_ORIGIN"


def test_managed_boundary_refuses_before_network(ingest_module, monkeypatch) -> None:
    monkeypatch.setattr(ingest_module, "_managed_context_allowed", lambda: False)
    monkeypatch.setattr(
        ingest_module,
        "_client",
        lambda: pytest.fail("network client must not be constructed"),
    )
    preparation = _preparation()
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.prepare_public_run(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            organisation_id=str(uuid4()),
            service_identity_id=str(uuid4()),
            provisioner_credential=SecretStr("provision-secret"),
            provisioner_identity_id=str(uuid4()),
            scan_preparation=preparation,
            source_ref=preparation.source_ref,
        )
    assert error.value.code == "BOUNDARY_REQUIRED"


def test_wrong_writer_tenant_or_scope_stops_before_inventory(
    ingest_module, identities, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(
            200,
            json=_identity_body(
                str(uuid4()), identities.writer, ["inventory:write", "scans:ingest"]
            ),
        )

    _install_transport(monkeypatch, ingest_module, handler)
    preparation = _preparation()
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.prepare_public_run(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            organisation_id=identities.org,
            service_identity_id=identities.writer,
            provisioner_credential=SecretStr("provision-secret"),
            provisioner_identity_id=identities.provisioner,
            scan_preparation=preparation,
            source_ref=preparation.source_ref,
        )
    assert error.value.code == "IDENTITY_DENIED"
    assert paths == ["/api/v1/me"]


def test_api_error_body_is_never_reflected(
    ingest_module, identities, monkeypatch
) -> None:
    handler, _paths, _payloads, _now = _api_handler(identities, reject_project=True)
    _install_transport(monkeypatch, ingest_module, handler)
    preparation = _preparation()
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.prepare_public_run(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            organisation_id=identities.org,
            service_identity_id=identities.writer,
            provisioner_credential=SecretStr("provision-secret"),
            provisioner_identity_id=identities.provisioner,
            scan_preparation=preparation,
            source_ref=preparation.source_ref,
        )
    assert "writer-secret-token" not in str(error.value)
    assert "writer-secret-token" not in repr(error.value)
    assert error.value.code == "PUBLIC_API_REJECTED"


def test_preparation_rejects_foreign_or_invalid_canonical_source_ref(
    ingest_module, identities, monkeypatch
) -> None:
    monkeypatch.setattr(
        ingest_module,
        "_client",
        lambda: pytest.fail("invalid source identity must fail before network"),
    )
    prep = _preparation("refs/heads/one")
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.prepare_public_run(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            organisation_id=identities.org,
            service_identity_id=identities.writer,
            provisioner_credential=SecretStr("provision-secret"),
            provisioner_identity_id=identities.provisioner,
            scan_preparation=prep,
            source_ref="refs/heads/two",
        )
    assert error.value.code == "INVALID_INPUT"


@pytest.mark.parametrize("source_tree", [None, "x" * 40, "f" * 39, "f" * 64, "A" * 40])
def test_preparation_rejects_non_sha1_tree_oid(
    ingest_module, identities, monkeypatch, source_tree
) -> None:
    monkeypatch.setattr(
        ingest_module,
        "_client",
        lambda: pytest.fail("invalid tree identity must fail before network"),
    )
    preparation = _preparation()
    preparation.source_tree = source_tree
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.prepare_public_run(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            organisation_id=identities.org,
            service_identity_id=identities.writer,
            provisioner_credential=SecretStr("provision-secret"),
            provisioner_identity_id=identities.provisioner,
            scan_preparation=preparation,
            source_ref=preparation.source_ref,
        )
    assert error.value.code == "INVALID_INPUT"


@pytest.mark.parametrize(
    ("field", "replacement"),
    (
        ("source_revision", "f" * 40),
        ("source_tree", "f" * 40),
        ("source_ref", "refs/heads/another-source"),
        ("source_archive_sha256", "f" * 64),
    ),
)
def test_source_mismatch_fails_before_report_open_or_receipt(
    ingest_module, identities, monkeypatch, tmp_path: Path, field, replacement
) -> None:
    handler, paths, _payloads, issued_at = _api_handler(identities)
    _install_transport(monkeypatch, ingest_module, handler)
    preparation = _preparation()
    prepared = ingest_module.prepare_public_run(
        "http://127.0.0.1:18763",
        SecretStr("writer-secret-token"),
        organisation_id=identities.org,
        service_identity_id=identities.writer,
        provisioner_credential=SecretStr("provision-secret"),
        provisioner_identity_id=identities.provisioner,
        scan_preparation=preparation,
        source_ref=preparation.source_ref,
    )
    paths_before_completion = len(paths)
    result_fields = {
        "source_revision": preparation.source_revision,
        "source_tree": preparation.source_tree,
        "source_ref": preparation.source_ref,
        "source_archive_sha256": preparation.source_archive_sha256,
    }
    result_fields[field] = replacement
    scan_result = SimpleNamespace(
        **result_fields,
        report_path=tmp_path / "missing-report.json",
        report_sha256="1" * 64,
        report_size_bytes=1,
        scanner_version=preparation.scanner_version,
        scanner_artifact_digest=preparation.scanner_artifact_digest,
        enabled_analyzers=preparation.enabled_analyzers,
        external_config_digest=preparation.external_config_digest,
        external_config_mode=preparation.external_config_mode,
        started_at=issued_at + timedelta(seconds=1),
        completed_at=issued_at + timedelta(seconds=2),
        analyzer_outcomes=tuple(
            (name, "complete") for name in preparation.enabled_analyzers
        ),
    )
    monkeypatch.setattr(
        ingest_module,
        "_open_report",
        lambda _path: pytest.fail("source mismatch must fail before report open"),
    )
    monkeypatch.setattr(
        ingest_module,
        "_client",
        lambda: pytest.fail("source mismatch must fail before network"),
    )

    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.complete_public_ingest(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            SecretStr("read-secret"),
            prepared=prepared,
            scan_result=scan_result,
        )

    assert error.value.code == "INVALID_INPUT"
    assert len(paths) == paths_before_completion
    assert ("POST", f"/api/v2/scan-runs/{identities.run}/receipt") not in paths


def test_report_digest_mismatch_is_rejected_before_receipt_or_upload(
    ingest_module, identities, monkeypatch, tmp_path: Path
) -> None:
    prepared = ingest_module.DogfoodPreparedRun(
        organisation_id=identities.org,
        service_identity_id=identities.writer,
        project_id=identities.project,
        repository_id=identities.repo,
        revision_id=identities.revision,
        branch_id=identities.branch,
        branch_head_event_id=identities.head,
        scan_profile_id=identities.profile,
        profile_digest="e" * 64,
        trust_id=identities.trust,
        scan_run_id=identities.run,
        receipt_id=identities.receipt,
        source_revision="a" * 40,
        source_tree="e" * 40,
        source_ref="refs/heads/validation/dogfood",
        source_archive_sha256="b" * 64,
        subject_identity="git:sha1:" + "a" * 40,
        scanner_version="0.75.0",
        scanner_artifact_digest="sha256:" + "c" * 64,
        enabled_analyzers=tuple(sorted(_preparation().enabled_analyzers)),
        external_config_digest="sha256:" + "d" * 64,
        external_config_mode="default_full",
        issued_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    report = b'{"Results":[]}'
    report_path = tmp_path / "report.json"
    report_path.write_bytes(report)
    scan_result = SimpleNamespace(
        source_revision=prepared.source_revision,
        source_tree=prepared.source_tree,
        source_ref=prepared.source_ref,
        source_archive_sha256=prepared.source_archive_sha256,
        report_path=report_path,
        report_sha256="f" * 64,
        report_size_bytes=len(report),
        scanner_version="0.75.0",
        scanner_artifact_digest="sha256:" + "c" * 64,
        enabled_analyzers=prepared.enabled_analyzers,
        external_config_digest=prepared.external_config_digest,
        external_config_mode="default_full",
        started_at=prepared.issued_at + timedelta(seconds=1),
        completed_at=prepared.issued_at + timedelta(seconds=2),
        analyzer_outcomes=tuple(
            (name, "complete") for name in prepared.enabled_analyzers
        ),
    )
    monkeypatch.setattr(
        ingest_module,
        "_client",
        lambda: pytest.fail("report hash mismatch must fail before network"),
    )
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.complete_public_ingest(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            SecretStr("read-secret"),
            prepared=prepared,
            scan_result=scan_result,
        )
    assert error.value.code == "REPORT_INVALID"


def test_reader_tenant_mismatch_blocks_receipt_and_multipart(
    ingest_module, identities, monkeypatch, tmp_path: Path
) -> None:
    handler, paths, _payloads, issued_at = _api_handler(
        identities, reader_org=str(uuid4())
    )
    _install_transport(monkeypatch, ingest_module, handler)
    preparation = _preparation()
    prepared = ingest_module.prepare_public_run(
        "http://127.0.0.1:18763",
        SecretStr("writer-secret-token"),
        organisation_id=identities.org,
        service_identity_id=identities.writer,
        provisioner_credential=SecretStr("provision-secret"),
        provisioner_identity_id=identities.provisioner,
        scan_preparation=preparation,
        source_ref=preparation.source_ref,
    )
    report = b'{"Results":[]}'
    report_path = tmp_path / "report.json"
    report_path.write_bytes(report)
    scan_result = SimpleNamespace(
        source_revision=preparation.source_revision,
        source_tree=preparation.source_tree,
        source_ref=preparation.source_ref,
        source_archive_sha256=preparation.source_archive_sha256,
        report_path=report_path,
        report_sha256=hashlib.sha256(report).hexdigest(),
        report_size_bytes=len(report),
        scanner_version=preparation.scanner_version,
        scanner_artifact_digest=preparation.scanner_artifact_digest,
        enabled_analyzers=preparation.enabled_analyzers,
        external_config_digest=preparation.external_config_digest,
        external_config_mode=preparation.external_config_mode,
        started_at=issued_at + timedelta(seconds=1),
        completed_at=issued_at + timedelta(seconds=2),
        analyzer_outcomes=tuple(
            (name, "complete") for name in preparation.enabled_analyzers
        ),
    )
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.complete_public_ingest(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            SecretStr("read-secret"),
            prepared=prepared,
            scan_result=scan_result,
        )
    assert error.value.code == "IDENTITY_DENIED"
    assert ("POST", f"/api/v2/scan-runs/{identities.run}/receipt") not in paths
    assert ("POST", "/api/v2/scans/ingest") not in paths


def test_prepare_refuses_one_identity_as_both_provisioner_and_runner(
    ingest_module, identities, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler, paths, _, _ = _api_handler(identities)
    _install_transport(monkeypatch, ingest_module, handler)
    preparation = _preparation()
    with pytest.raises(ingest_module.DogfoodIngestError) as error:
        ingest_module.prepare_public_run(
            "http://127.0.0.1:18763",
            SecretStr("writer-secret-token"),
            organisation_id=identities.org,
            service_identity_id=identities.writer,
            provisioner_credential=SecretStr("writer-secret-token"),
            provisioner_identity_id=identities.writer,
            scan_preparation=preparation,
            source_ref=preparation.source_ref,
        )
    assert error.value.code == "INVALID_INPUT"
    assert paths == []
