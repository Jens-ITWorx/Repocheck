"""Public, authenticated Slice 11 dogfood provenance and ingest client.

This module performs no work at import time. Its write functions are restricted
to the disposable managed FULL CI boundary and use the same-origin loopback API.
Inventory, profile, trust, run, receipt and scan records are created only through
the public API; the harness provisions service identities separately.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from pydantic import SecretStr

MAX_REPORT_BYTES = 100 * 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_METADATA_BYTES = 256 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SHA256_PREFIXED = re.compile(r"sha256:[0-9a-f]{64}\Z")
_SHA1_OBJECT_ID = re.compile(r"[0-9a-f]{40}\Z")
_REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_RFC3339_UTC = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)\Z"
)
_PROFILE_ANALYZERS = (
    "vulnerability_os",
    "vulnerability_library",
    "misconfiguration_config",
    "secret_filesystem",
    "license_package",
    "license_file",
)
# A service never grants trust to itself, so provisioning and running are two
# identities: the provisioner registers inventory, profile and trust; the runner
# is the granted verifier, issuer, receipt producer and uploader.
_PROVISIONER_SCOPES = frozenset({"inventory:write", "scan-profiles:write"})
_RUNNER_SCOPES = frozenset(
    {
        "inventory:write",
        "scan-runs:write",
        "scan-receipts:write",
        "scans:ingest",
    }
)


class DogfoodIngestError(RuntimeError):
    """Fixed-message failure that never embeds a credential or API response."""

    _MESSAGES = {
        "BOUNDARY_REQUIRED": "Dogfood ingest requires isolated managed FULL CI.",
        "INVALID_INPUT": "Dogfood ingest input is invalid.",
        "INVALID_ORIGIN": "Dogfood API origin is not an allowed loopback origin.",
        "IDENTITY_DENIED": "Dogfood API identity is not authorized for this run.",
        "PUBLIC_API_REJECTED": "The dogfood API rejected a required request.",
        "PUBLIC_API_UNAVAILABLE": "The dogfood API request could not be completed.",
        "PUBLIC_API_RESPONSE_INVALID": "The dogfood API response is invalid.",
        "REPORT_INVALID": "The scanner report does not match its attested digest.",
        "RUN_WINDOW_INVALID": "The scanner receipt is outside the issued run window.",
    }

    def __init__(self, code: str) -> None:
        self.code = code if code in self._MESSAGES else "INVALID_INPUT"
        super().__init__(self._MESSAGES[self.code])


class DogfoodScanPreparation(Protocol):
    @property
    def source_revision(self) -> str: ...

    @property
    def source_tree(self) -> str: ...

    @property
    def source_archive_sha256(self) -> str: ...

    @property
    def source_ref(self) -> str: ...

    @property
    def scanner_version(self) -> str: ...

    @property
    def scanner_artifact_digest(self) -> str: ...

    @property
    def enabled_analyzers(self) -> Sequence[str]: ...

    @property
    def external_config_digest(self) -> str | None: ...

    @property
    def external_config_mode(self) -> str: ...


class DogfoodScanResult(Protocol):
    @property
    def source_revision(self) -> str: ...

    @property
    def source_tree(self) -> str: ...

    @property
    def source_ref(self) -> str: ...

    @property
    def source_archive_sha256(self) -> str: ...

    @property
    def report_path(self) -> Path: ...

    @property
    def report_sha256(self) -> str: ...

    @property
    def report_size_bytes(self) -> int: ...

    @property
    def scanner_version(self) -> str: ...

    @property
    def scanner_artifact_digest(self) -> str: ...

    @property
    def enabled_analyzers(self) -> Sequence[str]: ...

    @property
    def external_config_digest(self) -> str | None: ...

    @property
    def external_config_mode(self) -> str: ...

    @property
    def started_at(self) -> datetime | str: ...

    @property
    def completed_at(self) -> datetime | str: ...

    @property
    def analyzer_outcomes(self) -> Sequence[tuple[str, str]]: ...


@dataclass(frozen=True, slots=True)
class DogfoodPreparedRun:
    """Public IDs and immutable run bounds needed to finish one scan."""

    organisation_id: str
    service_identity_id: str
    project_id: str
    repository_id: str
    revision_id: str
    branch_id: str
    branch_head_event_id: str
    scan_profile_id: str
    profile_digest: str
    trust_id: str
    scan_run_id: str
    receipt_id: str
    source_revision: str
    source_tree: str
    source_ref: str
    source_archive_sha256: str
    subject_identity: str
    scanner_version: str
    scanner_artifact_digest: str
    enabled_analyzers: tuple[str, ...]
    external_config_digest: str | None
    external_config_mode: str
    issued_at: datetime = field(repr=False)
    expires_at: datetime = field(repr=False)


@dataclass(frozen=True, slots=True)
class DogfoodIngestResult:
    """Actual public API identifiers and report binding; contains no token."""

    organisation_id: str
    service_identity_id: str
    project_id: str
    repository_id: str
    revision_id: str
    branch_id: str
    branch_head_event_id: str
    scan_profile_id: str
    profile_digest: str
    trust_id: str
    scan_run_id: str
    receipt_id: str
    scan_id: str
    evidence_id: str
    source_revision: str
    source_ref: str
    report_sha256: str
    report_size_bytes: int
    state: str
    deduplicated: bool

    @property
    def report_digest(self) -> str:
        return f"sha256:{self.report_sha256}"


def _managed_context_allowed() -> bool:
    """Restrict public mutations to the isolated managed FULL service aliases."""
    if "REPOCHECK_QUALIFICATION_PROVIDER" in os.environ:
        from qualification_context import require_native_context

        try:
            context = require_native_context(environ=os.environ)
            return context.schema_version == "itworx.native-source-qualification/v2"
        except ValueError:
            return False
    try:
        database = urlsplit(os.environ.get("REPOCHECK_TEST_DATABASE_URL", ""))
        storage = urlsplit(os.environ.get("REPOCHECK_TEST_S3_ENDPOINT", ""))
        redis = urlsplit(os.environ.get("REPOCHECK_TEST_REDIS_URL", ""))
        aliases = (
            database.scheme == "postgresql+psycopg"
            and database.hostname == "postgres"
            and database.port in {None, 5432}
            and database.path.endswith("_test")
            and not database.query
            and not database.fragment
            and storage.scheme == "http"
            and storage.hostname == "minio"
            and storage.port == 9000
            and storage.path in {"", "/"}
            and not storage.username
            and not storage.password
            and not storage.query
            and not storage.fragment
            and redis.scheme == "redis"
            and redis.hostname == "redis"
            and redis.port in {None, 6379}
            and redis.path in {"", "/0"}
            and not redis.query
            and not redis.fragment
        )
    except ValueError:
        return False
    return (
        sys.platform == "linux"
        and os.environ.get("GITEA_ACTIONS") == "true"
        and os.environ.get("REQUESTED_PROFILE") == "full"
        and os.environ.get("REPOCHECK_TEST_SERVICES") == "1"
        and re.fullmatch(
            r"vwevidence-[0-9]+-[0-9]+",
            os.environ.get("REPOCHECK_TEST_COMPOSE_PROJECT", ""),
        )
        is not None
        and aliases
    )


def _require_managed_context() -> None:
    if not _managed_context_allowed():
        raise DogfoodIngestError("BOUNDARY_REQUIRED")


def _validate_origin(api_origin: str) -> str:
    if type(api_origin) is not str:
        raise DogfoodIngestError("INVALID_ORIGIN")
    try:
        parsed = urlsplit(api_origin)
        port = parsed.port
    except ValueError:
        raise DogfoodIngestError("INVALID_ORIGIN") from None
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or port is None
        or not 1024 <= port <= 65535
        or parsed.netloc != f"127.0.0.1:{port}"
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise DogfoodIngestError("INVALID_ORIGIN")
    return api_origin


def _client() -> httpx.Client:
    return httpx.Client(
        trust_env=False,
        follow_redirects=False,
        timeout=httpx.Timeout(connect=5, read=20, write=120, pool=5),
        limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
    )


def _token_header(credential: SecretStr) -> str:
    if not isinstance(credential, SecretStr):
        raise DogfoodIngestError("INVALID_INPUT")
    token = credential.get_secret_value()
    if (
        not token
        or len(token) > 4096
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in token)
    ):
        raise DogfoodIngestError("INVALID_INPUT")
    return f"Bearer {token}"


def _canonical_json(value: Mapping[str, object]) -> bytes:
    try:
        raw = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except TypeError, ValueError, UnicodeEncodeError:
        raise DogfoodIngestError("INVALID_INPUT") from None
    if len(raw) > MAX_METADATA_BYTES:
        raise DogfoodIngestError("INVALID_INPUT")
    return raw


def _read_response(response: httpx.Response) -> bytes:
    content_length = response.headers.get("content-length")
    if content_length is not None:
        if not content_length.isdecimal() or int(content_length) > MAX_RESPONSE_BYTES:
            raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")
    payload = bytearray()
    try:
        for chunk in response.iter_bytes():
            payload.extend(chunk)
            if len(payload) > MAX_RESPONSE_BYTES:
                raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")
    except httpx.HTTPError:
        raise DogfoodIngestError("PUBLIC_API_UNAVAILABLE") from None
    return bytes(payload)


def _request(
    client: httpx.Client,
    api_origin: str,
    method: str,
    path: str,
    credential: SecretStr,
    *,
    allowed_statuses: frozenset[int],
    body: Mapping[str, object] | None = None,
    files: Mapping[str, tuple[Any, ...]] | None = None,
    idempotency_key: str | None = None,
) -> bytes:
    headers = {"Authorization": _token_header(credential), "Accept": "application/json"}
    kwargs: dict[str, Any] = {"headers": headers}
    if body is not None:
        kwargs["content"] = _canonical_json(body)
        headers["Content-Type"] = "application/json"
    if files is not None:
        kwargs["files"] = files
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    try:
        with client.stream(method, f"{api_origin}{path}", **kwargs) as response:
            if response.status_code not in allowed_statuses:
                raise DogfoodIngestError("PUBLIC_API_REJECTED")
            return _read_response(response)
    except DogfoodIngestError:
        raise
    except httpx.HTTPError, OSError, ValueError, TypeError:
        raise DogfoodIngestError("PUBLIC_API_UNAVAILABLE") from None


def _json_object(raw: bytes) -> dict[str, Any]:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def reject_constant(_value: str) -> object:
        raise ValueError

    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except UnicodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError:
        raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID") from None
    if type(value) is not dict:
        raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")
    return value


def _request_object(
    client: httpx.Client,
    api_origin: str,
    method: str,
    path: str,
    credential: SecretStr,
    *,
    allowed_statuses: frozenset[int] = frozenset({200, 201}),
    body: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    return _json_object(
        _request(
            client,
            api_origin,
            method,
            path,
            credential,
            allowed_statuses=allowed_statuses,
            body=body,
        )
    )


def _require_text(value: object, *, nonempty: bool = True) -> str:
    if (
        type(value) is not str
        or (nonempty and not value)
        or len(value) > 4096
        or not value.isprintable()
    ):
        raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")
    return value


def _canonical_uuid(value: object) -> str:
    if type(value) is not str:
        raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")
    try:
        if str(UUID(value)) != value:
            raise ValueError
    except ValueError, TypeError, AttributeError:
        raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID") from None
    return value


def _expect_equal(value: object, expected: str) -> None:
    if type(value) is not str or value != expected:
        raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")


def _verify_identity(
    client: httpx.Client,
    api_origin: str,
    credential: SecretStr,
    *,
    organisation_id: str,
    service_identity_id: str | None,
    required_scopes: frozenset[str],
) -> None:
    actor = _request_object(
        client,
        api_origin,
        "GET",
        "/api/v1/me",
        credential,
        allowed_statuses=frozenset({200}),
    )
    if (
        actor.get("actor_type") != "service"
        or actor.get("organisation_id") != organisation_id
        or (
            service_identity_id is not None
            and actor.get("actor_id") != service_identity_id
        )
        or type(actor.get("scopes")) is not list
        or any(type(scope) is not str for scope in actor["scopes"])
        or not required_scopes.issubset(set(actor["scopes"]))
    ):
        raise DogfoodIngestError("IDENTITY_DENIED")
    _canonical_uuid(actor.get("actor_id"))


def _canonical_source_ref(value: object) -> str:
    if (
        type(value) is not str
        or not value.startswith("refs/heads/")
        or len(value) > 256
        or len(value) <= len("refs/heads/")
        or not value.isascii()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or any(character in value for character in "~^:?*[\\")
        or ".." in value
        or "@{" in value
        or value.endswith(("/", ".", ".lock"))
        or "//" in value
        or any(
            part.startswith(".") or part.endswith(".lock") for part in value.split("/")
        )
    ):
        raise DogfoodIngestError("INVALID_INPUT")
    return value


def _preparation_source_ref(value: object, preparation: DogfoodScanPreparation) -> str:
    if "REPOCHECK_QUALIFICATION_PROVIDER" not in os.environ:
        return _canonical_source_ref(value)
    from dogfood_scanner import PreparedDogfoodScan, ScannerError
    from native_dogfood_preparation import (
        native_source_identity,
        verify_native_preparation,
    )
    from qualification_context import require_native_context

    try:
        context = require_native_context()
        if (
            value != "HEAD"
            or not isinstance(preparation, PreparedDogfoodScan)
            or native_source_identity() != (preparation.source_revision, value)
            or preparation.source_tree != context.source_tree
        ):
            raise DogfoodIngestError("INVALID_INPUT")
        verify_native_preparation(preparation)
    except ValueError, AttributeError, ScannerError:
        raise DogfoodIngestError("INVALID_INPUT") from None
    return "HEAD"


def _validate_preparation(
    preparation: DogfoodScanPreparation, source_ref: str
) -> tuple[str, str, tuple[str, ...]]:
    try:
        revision = preparation.source_revision
        source_tree = preparation.source_tree
        archive_sha256 = preparation.source_archive_sha256
        prepared_ref = preparation.source_ref
        scanner_version = preparation.scanner_version
        artifact_digest = preparation.scanner_artifact_digest
        analyzers = tuple(preparation.enabled_analyzers)
        config_digest = preparation.external_config_digest
        config_mode = preparation.external_config_mode
    except AttributeError, TypeError:
        raise DogfoodIngestError("INVALID_INPUT") from None
    source_ref = _preparation_source_ref(source_ref, preparation)
    if (
        type(revision) is not str
        or _REVISION.fullmatch(revision) is None
        or type(source_tree) is not str
        or _SHA1_OBJECT_ID.fullmatch(source_tree) is None
        or type(archive_sha256) is not str
        or _SHA256.fullmatch(archive_sha256) is None
        or prepared_ref != source_ref
        or scanner_version != "0.75.0"
        or type(artifact_digest) is not str
        or _SHA256_PREFIXED.fullmatch(artifact_digest) is None
        or set(analyzers) != set(_PROFILE_ANALYZERS)
        or len(analyzers) != len(_PROFILE_ANALYZERS)
        or type(config_digest) is not str
        or _SHA256_PREFIXED.fullmatch(config_digest) is None
        or config_mode != "default_full"
    ):
        raise DogfoodIngestError("INVALID_INPUT")
    return revision, source_tree, tuple(sorted(_PROFILE_ANALYZERS))


def _parse_timestamp(value: object) -> datetime:
    if type(value) is datetime:
        parsed = value
    elif type(value) is str and _RFC3339_UTC.fullmatch(value) is not None:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise DogfoodIngestError("INVALID_INPUT") from None
    else:
        raise DogfoodIngestError("INVALID_INPUT")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise DogfoodIngestError("INVALID_INPUT")
    try:
        normalized = parsed.astimezone(UTC)
    except OverflowError, ValueError:
        raise DogfoodIngestError("INVALID_INPUT") from None
    if normalized.utcoffset() != UTC.utcoffset(normalized):
        raise DogfoodIngestError("INVALID_INPUT")
    return normalized


def _format_timestamp(value: datetime) -> str:
    return (
        value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    )


def _identity_args(organisation_id: str, service_identity_id: str) -> None:
    try:
        _canonical_uuid(organisation_id)
        _canonical_uuid(service_identity_id)
    except DogfoodIngestError:
        raise DogfoodIngestError("INVALID_INPUT") from None


def prepare_public_run(
    api_origin: str,
    credential: SecretStr,
    *,
    organisation_id: str,
    service_identity_id: str,
    provisioner_credential: SecretStr,
    provisioner_identity_id: str,
    scan_preparation: DogfoodScanPreparation,
    source_ref: str,
) -> DogfoodPreparedRun:
    """Create real inventory/profile/trust and issue a public source scan run.

    The provisioner grants the runner (``credential``) its verifier and trust
    roles; the runner then records the revision and head and issues the run.
    """
    _require_managed_context()
    api_origin = _validate_origin(api_origin)
    _identity_args(organisation_id, service_identity_id)
    _identity_args(organisation_id, provisioner_identity_id)
    if provisioner_identity_id == service_identity_id:
        raise DogfoodIngestError("INVALID_INPUT")
    _token_header(credential)
    _token_header(provisioner_credential)
    revision, source_tree, analyzers = _validate_preparation(
        scan_preparation, source_ref
    )
    archive_sha256 = scan_preparation.source_archive_sha256
    scanner_version = scan_preparation.scanner_version
    artifact_digest = scan_preparation.scanner_artifact_digest
    config_digest = scan_preparation.external_config_digest
    config_mode = scan_preparation.external_config_mode
    source_ref = _preparation_source_ref(source_ref, scan_preparation)

    with _client() as client:
        _verify_identity(
            client,
            api_origin,
            credential,
            organisation_id=organisation_id,
            service_identity_id=service_identity_id,
            required_scopes=_RUNNER_SCOPES,
        )
        _verify_identity(
            client,
            api_origin,
            provisioner_credential,
            organisation_id=organisation_id,
            service_identity_id=provisioner_identity_id,
            required_scopes=_PROVISIONER_SCOPES,
        )

        project = _request_object(
            client,
            api_origin,
            "POST",
            "/api/v2/projects",
            provisioner_credential,
            body={"slug": "vulnweave-dogfood", "name": "Repocheck dogfood"},
        )
        project_id = _canonical_uuid(project.get("projectId"))
        _expect_equal(project.get("organisationId"), organisation_id)

        repository = _request_object(
            client,
            api_origin,
            "POST",
            "/api/v2/repositories",
            provisioner_credential,
            body={
                "projectId": project_id,
                "canonicalKey": "vulnweave",
                "displayUri": None,
            },
        )
        repository_id = _canonical_uuid(repository.get("repositoryId"))
        _expect_equal(repository.get("organisationId"), organisation_id)
        _expect_equal(repository.get("projectId"), project_id)

        verifier = _request_object(
            client,
            api_origin,
            "POST",
            f"/api/v2/repositories/{repository_id}/inventory-verifiers",
            provisioner_credential,
            body={"serviceIdentityId": service_identity_id},
        )
        _canonical_uuid(verifier.get("verifierGrantId"))
        _expect_equal(verifier.get("repositoryId"), repository_id)
        _expect_equal(verifier.get("serviceIdentityId"), service_identity_id)

        object_format = "sha1" if len(revision) == 40 else "sha256"
        revision_row = _request_object(
            client,
            api_origin,
            "POST",
            f"/api/v2/repositories/{repository_id}/revisions",
            credential,
            body={
                "objectFormat": object_format,
                "revision": revision,
                "verificationSource": "managed-dogfood-ci-v1",
                "verificationRef": source_ref,
                "verificationDigest": archive_sha256,
            },
        )
        revision_id = _canonical_uuid(revision_row.get("revisionId"))
        _expect_equal(revision_row.get("repositoryId"), repository_id)

        branch = _request_object(
            client,
            api_origin,
            "POST",
            f"/api/v2/repositories/{repository_id}/branches",
            credential,
            body={"canonicalRef": source_ref, "isTracked": True},
        )
        branch_id = _canonical_uuid(branch.get("branchId"))
        _expect_equal(branch.get("repositoryId"), repository_id)
        if (
            type(branch.get("headGeneration")) is not int
            or branch["headGeneration"] != 0
        ):
            raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")

        head = _request_object(
            client,
            api_origin,
            "POST",
            f"/api/v2/repositories/{repository_id}/branches/{branch_id}/head",
            credential,
            body={
                "expectedGeneration": 0,
                "revisionId": revision_id,
                "verificationSource": "managed-dogfood-ci-v1",
                "sourceEventRef": None,
                "proofDigest": archive_sha256,
            },
        )
        head_event_id = _canonical_uuid(head.get("branchHeadEventId"))
        _expect_equal(head.get("repositoryId"), repository_id)
        _expect_equal(head.get("branchId"), branch_id)
        _expect_equal(head.get("revisionId"), revision_id)
        if type(head.get("generation")) is not int or head["generation"] != 1:
            raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")

        profile = {
            "schemaVersion": "trivy-scan-profile-v1",
            "scannerKind": "trivy",
            "scannerVersion": scanner_version,
            "scannerArtifactDigest": artifact_digest,
            "adapterId": "trivy-json",
            "adapterVersion": "1",
            "normalizerVersion": "scan-normalization-v1",
            "reportFormat": "trivy-json",
            "reportSchema": 2,
            "subjectType": "repository",
            "scopeMode": "whole_subject",
            "enabledAnalyzers": list(analyzers),
            "filters": {
                "includePaths": [],
                "excludePaths": [],
                "excludedRuleIds": [],
                "excludedPackageIds": [],
                "severityAllowlist": None,
                "ignoreUnfixed": False,
                "ignorePolicyDigest": None,
            },
            "externalConfigDigest": config_digest,
            "externalConfigMode": config_mode,
        }
        profile_row = _request_object(
            client,
            api_origin,
            "POST",
            "/api/v2/scan-profiles",
            provisioner_credential,
            body={
                "profileKey": "vulnweave-trivy-dogfood-v1",
                "profileVersion": 1,
                "profile": profile,
            },
        )
        profile_id = _canonical_uuid(profile_row.get("scanProfileId"))
        _expect_equal(profile_row.get("organisationId"), organisation_id)
        profile_digest = profile_row.get("profileDigest")
        if type(profile_digest) is not str or _SHA256.fullmatch(profile_digest) is None:
            raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")

        trust_row = _request_object(
            client,
            api_origin,
            "POST",
            "/api/v2/scan-profile-trust",
            provisioner_credential,
            body={
                "scanProfileId": profile_id,
                "repositoryId": repository_id,
                "scopeSubjectType": "repository",
                "scopeSubjectIdentity": None,
                "issuerServiceIdentityId": service_identity_id,
                "reportUploaderServiceIdentityId": service_identity_id,
                "receiptProducerServiceIdentityId": service_identity_id,
            },
        )
        trust_id = _canonical_uuid(trust_row.get("trustId"))
        _expect_equal(trust_row.get("scanProfileId"), profile_id)
        _expect_equal(trust_row.get("repositoryId"), repository_id)
        for field_name in (
            "issuerServiceIdentityId",
            "reportUploaderServiceIdentityId",
            "receiptProducerServiceIdentityId",
        ):
            _expect_equal(trust_row.get(field_name), service_identity_id)

        run_row = _request_object(
            client,
            api_origin,
            "POST",
            "/api/v2/scan-runs",
            credential,
            body={
                "trustId": trust_id,
                "branchHeadEventId": head_event_id,
                "expiresInSeconds": 900,
            },
        )
        run_id = _canonical_uuid(run_row.get("scanRunId"))
        _expect_equal(run_row.get("organisationId"), organisation_id)
        _expect_equal(run_row.get("profileDigest"), profile_digest)
        _expect_equal(run_row.get("trustId"), trust_id)
        _expect_equal(run_row.get("issuerServiceIdentityId"), service_identity_id)
        _expect_equal(
            run_row.get("reportUploaderServiceIdentityId"), service_identity_id
        )
        _expect_equal(
            run_row.get("receiptProducerServiceIdentityId"), service_identity_id
        )
        _expect_equal(run_row.get("subjectType"), "repository")
        _expect_equal(run_row.get("subjectIdentity"), f"git:{object_format}:{revision}")
        _expect_equal(run_row.get("branchHeadEventId"), head_event_id)
        run_snapshot = run_row.get("run")
        if type(run_snapshot) is not dict:
            raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")
        _expect_equal(run_snapshot.get("runId"), run_id)
        _expect_equal(run_snapshot.get("organizationId"), organisation_id)
        _expect_equal(run_snapshot.get("profileDigest"), profile_digest)
        _expect_equal(run_snapshot.get("receiptProducerId"), service_identity_id)
        issued_at = _parse_timestamp(run_snapshot.get("issuedAt"))
        expires_at = _parse_timestamp(run_row.get("expiresAt"))
        if expires_at <= issued_at:
            raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")

    return DogfoodPreparedRun(
        organisation_id=organisation_id,
        service_identity_id=service_identity_id,
        project_id=project_id,
        repository_id=repository_id,
        revision_id=revision_id,
        branch_id=branch_id,
        branch_head_event_id=head_event_id,
        scan_profile_id=profile_id,
        profile_digest=profile_digest,
        trust_id=trust_id,
        scan_run_id=run_id,
        receipt_id=str(uuid4()),
        source_revision=revision,
        source_tree=source_tree,
        source_ref=source_ref,
        source_archive_sha256=archive_sha256,
        subject_identity=f"git:{object_format}:{revision}",
        scanner_version=scanner_version,
        scanner_artifact_digest=artifact_digest,
        enabled_analyzers=analyzers,
        external_config_digest=config_digest,
        external_config_mode=config_mode,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def _validated_scan_result(
    prepared: DogfoodPreparedRun, scan_result: DogfoodScanResult
) -> tuple[Path, str, int, datetime, datetime, tuple[tuple[str, str], ...]]:
    try:
        source_revision = scan_result.source_revision
        source_tree = scan_result.source_tree
        source_ref = scan_result.source_ref
        source_archive_sha256 = scan_result.source_archive_sha256
    except AttributeError, TypeError, ValueError:
        raise DogfoodIngestError("INVALID_INPUT") from None
    if (
        type(source_revision) is not str
        or _REVISION.fullmatch(source_revision) is None
        or type(source_tree) is not str
        or _SHA1_OBJECT_ID.fullmatch(source_tree) is None
        or type(source_archive_sha256) is not str
        or _SHA256.fullmatch(source_archive_sha256) is None
        or type(source_ref) is not str
        or source_ref != prepared.source_ref
        or source_revision != prepared.source_revision
        or source_tree != prepared.source_tree
        or source_archive_sha256 != prepared.source_archive_sha256
    ):
        raise DogfoodIngestError("INVALID_INPUT")
    try:
        report_path = scan_result.report_path
        report_sha256 = scan_result.report_sha256
        report_size = scan_result.report_size_bytes
        scanner_version = scan_result.scanner_version
        artifact_digest = scan_result.scanner_artifact_digest
        analyzers = tuple(scan_result.enabled_analyzers)
        config_digest = scan_result.external_config_digest
        config_mode = scan_result.external_config_mode
        started_at = _parse_timestamp(scan_result.started_at)
        completed_at = _parse_timestamp(scan_result.completed_at)
        raw_outcomes = scan_result.analyzer_outcomes
    except AttributeError, TypeError, ValueError:
        raise DogfoodIngestError("INVALID_INPUT") from None
    checked_outcomes: list[tuple[str, str]] = []
    for item in raw_outcomes:
        if (
            type(item) not in (tuple, list)
            or len(item) != 2
            or type(item[0]) is not str
            or type(item[1]) is not str
        ):
            raise DogfoodIngestError("INVALID_INPUT")
        checked_outcomes.append((item[0], item[1]))
    outcomes = tuple(checked_outcomes)
    if (
        not isinstance(report_path, Path)
        or type(report_sha256) is not str
        or _SHA256.fullmatch(report_sha256) is None
        or type(report_size) is not int
        or not 1 <= report_size <= MAX_REPORT_BYTES
        or scanner_version != prepared.scanner_version
        or artifact_digest != prepared.scanner_artifact_digest
        or tuple(sorted(analyzers)) != prepared.enabled_analyzers
        or config_digest != prepared.external_config_digest
        or config_mode != prepared.external_config_mode
        or started_at < prepared.issued_at
        or completed_at < started_at
        or completed_at > prepared.expires_at
        or len(outcomes) != len(prepared.enabled_analyzers)
        or set(outcomes) != {(name, "complete") for name in prepared.enabled_analyzers}
    ):
        raise DogfoodIngestError("RUN_WINDOW_INVALID")
    return report_path, report_sha256, report_size, started_at, completed_at, outcomes


def _open_report(path: Path) -> Any:
    try:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise DogfoodIngestError("REPORT_INVALID")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        stream = os.fdopen(descriptor, "rb")
        opened = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != metadata.st_dev
            or opened.st_ino != metadata.st_ino
            or opened.st_size != metadata.st_size
            or not 1 <= opened.st_size <= MAX_REPORT_BYTES
        ):
            stream.close()
            raise DogfoodIngestError("REPORT_INVALID")
        return stream, opened
    except DogfoodIngestError:
        raise
    except OSError, ValueError, TypeError:
        raise DogfoodIngestError("REPORT_INVALID") from None


def _hash_stream(stream: Any) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        stream.seek(0)
        while chunk := stream.read(64 * 1024):
            size += len(chunk)
            if size > MAX_REPORT_BYTES:
                raise DogfoodIngestError("REPORT_INVALID")
            digest.update(chunk)
        stream.seek(0)
    except DogfoodIngestError:
        raise
    except OSError, ValueError:
        raise DogfoodIngestError("REPORT_INVALID") from None
    return digest.hexdigest(), size


def complete_public_ingest(
    api_origin: str,
    credential: SecretStr,
    read_credential: SecretStr,
    *,
    prepared: DogfoodPreparedRun,
    scan_result: DogfoodScanResult,
) -> DogfoodIngestResult:
    """Attest the actual completed scan, upload its bytes, and read lineage."""
    _require_managed_context()
    api_origin = _validate_origin(api_origin)
    _identity_args(prepared.organisation_id, prepared.service_identity_id)
    _token_header(credential)
    _token_header(read_credential)
    report_path, report_sha256, report_size, started_at, completed_at, outcomes = (
        _validated_scan_result(prepared, scan_result)
    )
    stream, initial_stat = _open_report(report_path)
    try:
        actual_sha256, actual_size = _hash_stream(stream)
        if actual_sha256 != report_sha256 or actual_size != report_size:
            raise DogfoodIngestError("REPORT_INVALID")

        with _client() as client:
            _verify_identity(
                client,
                api_origin,
                credential,
                organisation_id=prepared.organisation_id,
                service_identity_id=prepared.service_identity_id,
                required_scopes=_RUNNER_SCOPES,
            )
            _verify_identity(
                client,
                api_origin,
                read_credential,
                organisation_id=prepared.organisation_id,
                service_identity_id=None,
                required_scopes=frozenset({"scans:read"}),
            )

            receipt = {
                "schemaVersion": "trusted-run-receipt-v1",
                "receiptId": prepared.receipt_id,
                "organizationId": prepared.organisation_id,
                "runId": prepared.scan_run_id,
                "producerId": prepared.service_identity_id,
                "profileDigest": prepared.profile_digest,
                "subjectType": "repository",
                "subjectIdentity": prepared.subject_identity,
                "reportSha256": report_sha256,
                "reportSizeBytes": report_size,
                "startedAt": _format_timestamp(started_at),
                "completedAt": _format_timestamp(completed_at),
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": name, "outcome": outcome} for name, outcome in outcomes
                ],
            }
            receipt_row = _request_object(
                client,
                api_origin,
                "POST",
                f"/api/v2/scan-runs/{prepared.scan_run_id}/receipt",
                credential,
                body=receipt,
            )
            _expect_equal(receipt_row.get("receiptId"), prepared.receipt_id)
            _expect_equal(receipt_row.get("scanRunId"), prepared.scan_run_id)
            _expect_equal(receipt_row.get("reportDigest"), f"sha256:{report_sha256}")
            if (
                type(receipt_row.get("reportSizeBytes")) is not int
                or receipt_row["reportSizeBytes"] != report_size
            ):
                raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")

            envelope = {
                "schemaVersion": "2",
                "scanRunId": prepared.scan_run_id,
                "receiptId": prepared.receipt_id,
                "source": {
                    "kind": "trivy",
                    "version": prepared.scanner_version,
                    "adapterHint": "trivy-json",
                },
                "subject": {
                    "type": "repository",
                    "projectId": prepared.project_id,
                    "repositoryId": prepared.repository_id,
                    "revision": prepared.source_revision,
                },
                "execution": {
                    "runId": None,
                    "pipeline": "managed-dogfood-ci-v1",
                    "environment": "ci",
                    "startedAt": _format_timestamp(started_at),
                    "completedAt": _format_timestamp(completed_at),
                },
                "report": {
                    "format": "trivy-json",
                    "sha256": report_sha256,
                    "size": report_size,
                },
            }
            metadata = _canonical_json(envelope)
            if len(metadata) > MAX_METADATA_BYTES:
                raise DogfoodIngestError("INVALID_INPUT")
            upload_row = _json_object(
                _request(
                    client,
                    api_origin,
                    "POST",
                    "/api/v2/scans/ingest",
                    credential,
                    allowed_statuses=frozenset({200, 201}),
                    files={
                        "metadata": (None, metadata, "application/json; charset=utf-8"),
                        "report": ("report.json", stream, "application/octet-stream"),
                    },
                    idempotency_key=f"vulnweave-dogfood-v1:{prepared.scan_run_id}",
                )
            )
            scan_id = _canonical_uuid(upload_row.get("scanId"))
            _expect_equal(upload_row.get("reportDigest"), f"sha256:{report_sha256}")
            state = _require_text(upload_row.get("state"))
            deduplicated = upload_row.get("deduplicated")
            if type(deduplicated) is not bool:
                raise DogfoodIngestError("PUBLIC_API_RESPONSE_INVALID")

            after_stat = os.fstat(stream.fileno())
            uploaded_sha256, uploaded_size = _hash_stream(stream)
            if (
                after_stat.st_dev != initial_stat.st_dev
                or after_stat.st_ino != initial_stat.st_ino
                or after_stat.st_size != initial_stat.st_size
                or uploaded_sha256 != report_sha256
                or uploaded_size != report_size
            ):
                raise DogfoodIngestError("REPORT_INVALID")

            scan_row = _request_object(
                client,
                api_origin,
                "GET",
                f"/api/v1/scans/{scan_id}",
                read_credential,
                allowed_statuses=frozenset({200}),
            )
            _expect_equal(scan_row.get("scanId"), scan_id)
            _expect_equal(
                scan_row.get("source", {}).get("reportDigest")
                if type(scan_row.get("source")) is dict
                else None,
                f"sha256:{report_sha256}",
            )
            evidence_id = _canonical_uuid(scan_row.get("evidenceId"))
            state = _require_text(scan_row.get("state"))
    finally:
        stream.close()

    return DogfoodIngestResult(
        organisation_id=prepared.organisation_id,
        service_identity_id=prepared.service_identity_id,
        project_id=prepared.project_id,
        repository_id=prepared.repository_id,
        revision_id=prepared.revision_id,
        branch_id=prepared.branch_id,
        branch_head_event_id=prepared.branch_head_event_id,
        scan_profile_id=prepared.scan_profile_id,
        profile_digest=prepared.profile_digest,
        trust_id=prepared.trust_id,
        scan_run_id=prepared.scan_run_id,
        receipt_id=prepared.receipt_id,
        scan_id=scan_id,
        evidence_id=evidence_id,
        source_revision=prepared.source_revision,
        source_ref=prepared.source_ref,
        report_sha256=report_sha256,
        report_size_bytes=report_size,
        state=state,
        deduplicated=deduplicated,
    )


def cancel_public_run(
    api_origin: str,
    credential: SecretStr,
    *,
    prepared: DogfoodPreparedRun,
) -> None:
    """Cancel an issued run after a scanner or receipt/upload failure."""
    _require_managed_context()
    api_origin = _validate_origin(api_origin)
    _identity_args(prepared.organisation_id, prepared.service_identity_id)
    _token_header(credential)
    with _client() as client:
        _verify_identity(
            client,
            api_origin,
            credential,
            organisation_id=prepared.organisation_id,
            service_identity_id=prepared.service_identity_id,
            required_scopes=frozenset({"scan-runs:write"}),
        )
        cancelled = _request_object(
            client,
            api_origin,
            "POST",
            f"/api/v2/scan-runs/{prepared.scan_run_id}/cancel",
            credential,
            body={},
        )
        _expect_equal(cancelled.get("scanRunId"), prepared.scan_run_id)


__all__ = [
    "DogfoodIngestError",
    "DogfoodIngestResult",
    "DogfoodPreparedRun",
    "cancel_public_run",
    "complete_public_ingest",
    "prepare_public_run",
]
