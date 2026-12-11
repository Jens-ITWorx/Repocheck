"""Strict public manifests and narrow external-assessment machine messages."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    field_serializer,
    model_validator,
)
from repocheck_api.governance.policy_core import digest, instant_text
from repocheck_api.runtime.scan_schemas import Databases, Digest, Id, Scanner

ANALYZERS = [
    "misconfiguration_config",
    "secret_filesystem",
    "vulnerability_library",
    "vulnerability_os",
]


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Limits(Dto):
    timeoutSeconds: Literal[300]
    maximumReportBytes: Literal[16777216]
    maximumOutputBytes: Literal[65536]
    maximumArchiveBytes: Literal[67108864]
    maximumSourceBytes: Literal[268435456]
    maximumFileBytes: Literal[16777216]
    maximumFiles: Literal[20000]
    maximumDepth: Literal[32]
    maximumPathBytes: Literal[512]


class Manifest(Dto):
    schemaVersion: Literal["assessment-executor-manifest-v1"]
    profileName: Literal["external-quick-offline-v1"]
    commandTemplateVersion: Literal["trivy-assessment-quick-v1"]
    imageReference: StrictStr = Field(
        pattern=r"^[a-z0-9][a-z0-9._:/-]{0,254}@sha256:[0-9a-f]{64}$"
    )
    executorArtifactDigest: Digest
    isolationProfile: Literal["docker-rootless-isolated-v1"]
    isolationEnvironmentDigest: Digest
    scanner: Scanner
    database: Databases
    limits: Limits

    @model_validator(mode="after")
    def image_reference_valid(self):
        if "//" in self.imageReference or ".." in self.imageReference:
            raise ValueError("Invalid pinned image reference")
        return self


class Approval(Dto):
    schemaVersion: Literal["assessment-profile-approval-v1"]
    manifest: Manifest


class Revoke(Dto):
    schemaVersion: Literal["assessment-revoke-v1"]


def canonical_repository(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() != "github.com"
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise ValueError("Only public GitHub HTTPS repositories are supported")
    match = re.fullmatch(
        r"/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/([A-Za-z0-9_.-]{1,100})/?",
        parsed.path,
    )
    if match is None:
        raise ValueError("Invalid repository")
    owner, repo = match.groups()
    repo = re.sub(r"(?i)\.git$", "", repo)
    if (
        not repo
        or repo in {".", ".."}
        or repo.endswith(".")
        or repo.lower().endswith(".git")
    ):
        raise ValueError("Invalid repository")
    return f"https://github.com/{owner.lower()}/{repo.lower()}"


_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)


def canonical_source_url(value: str) -> str:
    """GitHub, or a self-hosted Gitea-shaped ``https://host[:port]/owner/name``.

    Shape only: whether a non-GitHub origin is operator-allowlisted is decided
    with settings by the service (``sources.provider_for``). IP literals, ports
    on github.com, credentials, queries and fragments never pass.
    """
    parsed = urlsplit(value)
    if parsed.netloc.lower() == "github.com":
        return canonical_repository(value)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid repository") from None
    host = parsed.hostname
    if (
        parsed.scheme != "https"
        or host is None
        or not value.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
        or re.fullmatch(_HOST, host) is None
        or re.fullmatch(r"[0-9.]+", host) is not None
        or host in {"github.com", "api.github.com", "codeload.github.com"}
        or parsed.query
        or parsed.fragment
        or "?" in value
        or "#" in value
        or parsed.username
        or parsed.password
        or port == 0
    ):
        raise ValueError("Unsupported repository provider")
    match = re.fullmatch(
        r"/([A-Za-z0-9](?:[A-Za-z0-9_.-]{0,38}[A-Za-z0-9])?)/([A-Za-z0-9_.-]{1,100})/?",
        parsed.path,
    )
    if match is None or ".." in match.group(1):
        raise ValueError("Invalid repository")
    owner, repo = match.groups()
    repo = re.sub(r"(?i)\.git$", "", repo)
    if (
        not repo
        or repo in {".", ".."}
        or repo.endswith(".")
        or repo.lower().endswith(".git")
    ):
        raise ValueError("Invalid repository")
    origin = f"https://{host}" if port in {None, 443} else f"https://{host}:{port}"
    return f"{origin}/{owner.lower()}/{repo.lower()}"


def valid_branch(value: str) -> str:
    """A bare branch name with the same rules as ``branch:<name>`` refs."""
    valid_ref("branch:" + value)
    return value


def valid_ref(value: str | None):
    if value is None or re.fullmatch(r"[0-9a-f]{40}", value):
        return value
    if not value.startswith(("branch:", "tag:")):
        raise ValueError("Invalid requested ref")
    name = value.split(":", 1)[1]
    if (
        not name
        or len(name) > 200
        or not name.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in name)
        or any(c in name for c in "~^:?*[\\")
        or ".." in name
        or "@{" in name
        or "//" in name
        or name.startswith(("/", "."))
        or name.endswith(("/", "."))
        or any(
            part.startswith(".") or part.endswith(".lock") for part in name.split("/")
        )
    ):
        raise ValueError("Invalid requested ref")
    return value


class RequestBody(Dto):
    schemaVersion: Literal["external-assessment-request-v1"]
    repositoryUrl: StrictStr = Field(max_length=512)
    requestedRef: StrictStr | None
    profileId: Id

    @model_validator(mode="after")
    def checked(self):
        self.repositoryUrl = canonical_source_url(self.repositoryUrl)
        valid_ref(self.requestedRef)
        return self


class Cancel(Dto):
    schemaVersion: Literal["external-assessment-cancel-v1"]


class Retry(Dto):
    schemaVersion: Literal["external-assessment-retry-v1"]


class Connect(Dto):
    schemaVersion: Literal["assessment-executor-connect-v1"]
    manifestDigest: Digest


class Claim(Dto):
    schemaVersion: Literal["assessment-claim-v1"]
    manifestDigest: Digest


class Fence(Dto):
    attemptId: Id
    leaseToken: StrictStr = Field(pattern=r"^vwal_[A-Za-z0-9_-]{43}$")


class Renew(Fence):
    schemaVersion: Literal["assessment-renew-v1"]


class Failure(Fence):
    schemaVersion: Literal["assessment-fail-v1"]
    errorCode: Literal[
        "EXTERNAL_SOURCE_UNAVAILABLE",
        "EXTERNAL_SOURCE_INVALID",
        "EXTERNAL_SCANNER_FAILED",
        "EXTERNAL_SCANNER_CANCELLED",
        "EXTERNAL_SCANNER_LIMIT",
        "EXTERNAL_SCANNER_REPORT_INVALID",
    ]


class Repository(Dto):
    repositoryId: StrictInt = Field(ge=1)
    canonicalUrl: StrictStr = Field(max_length=512)
    owner: StrictStr = Field(max_length=39)
    name: StrictStr = Field(max_length=100)

    @model_validator(mode="after")
    def checked(self):
        if (
            canonical_repository(self.canonicalUrl) != self.canonicalUrl
            or canonical_repository(f"https://github.com/{self.owner}/{self.name}")
            != self.canonicalUrl
        ):
            raise ValueError("Repository identity mismatch")
        return self


class Archive(Dto):
    sha256: Digest
    bytes: StrictInt = Field(ge=1, le=67108864)


class Fetch(Dto):
    schemaVersion: Literal["github-public-fetch-v1"]
    repository: Repository
    requestedRef: StrictStr | None
    resolvedSha: StrictStr = Field(pattern=r"^[0-9a-f]{40}$")
    archive: Archive
    providerBinding: Literal["github-api-commit-and-codeload-v1"]
    sourceBinding: Literal["provider_asserted"]


class GiteaRepository(Dto):
    repositoryId: StrictInt = Field(ge=1)
    canonicalUrl: StrictStr = Field(max_length=512)
    origin: StrictStr = Field(max_length=300)
    owner: StrictStr = Field(max_length=40)
    name: StrictStr = Field(max_length=100)

    @model_validator(mode="after")
    def checked(self):
        if (
            urlsplit(self.canonicalUrl).netloc == "github.com"
            or canonical_source_url(self.canonicalUrl) != self.canonicalUrl
            or canonical_source_url(f"{self.origin}/{self.owner}/{self.name}")
            != self.canonicalUrl
            or self.canonicalUrl != f"{self.origin}/{self.owner}/{self.name}"
        ):
            raise ValueError("Repository identity mismatch")
        return self


class GiteaFetch(Dto):
    schemaVersion: Literal["gitea-fetch-v1"]
    repository: GiteaRepository
    requestedRef: StrictStr | None
    resolvedSha: StrictStr = Field(pattern=r"^[0-9a-f]{40}$")
    archive: Archive
    providerBinding: Literal["gitea-api-commit-and-archive-v1"]
    sourceBinding: Literal["provider_asserted"]
    authenticated: StrictBool


AnyFetch = Annotated[Fetch | GiteaFetch, Field(discriminator="schemaVersion")]
FETCH: TypeAdapter[Fetch | GiteaFetch] = TypeAdapter(AnyFetch)


def source_identity(fetch: Fetch | GiteaFetch, tree_digest: str) -> dict:
    """Provider repository IDs are unique per provider instance only."""
    value: dict[str, object] = {
        "schemaVersion": "assessment-source-v1",
        "provider": "github",
        "repositoryId": fetch.repository.repositoryId,
        "resolvedSha": fetch.resolvedSha,
        "treeDigest": tree_digest,
    }
    if isinstance(fetch, GiteaFetch):
        value["provider"] = "gitea"
        value["providerOrigin"] = fetch.repository.origin
    return value


class File(Dto):
    path: StrictStr = Field(min_length=1, max_length=512)
    bytes: StrictInt = Field(ge=0, le=16777216)
    sha256: Digest

    @model_validator(mode="after")
    def checked(self):
        parts = self.path.split("/")
        if (
            len(self.path.encode()) > 512
            or len(parts) > 32
            or unicodedata.normalize("NFC", self.path) != self.path
            or "\\" in self.path
            or any(ord(c) < 32 or ord(c) == 127 for c in self.path)
            or any(
                p in {"", ".", ".."} or ":" in p or p.endswith((".", " "))
                for p in parts
            )
        ):
            raise ValueError("Invalid tree path")
        return self


class Tree(Dto):
    schemaVersion: Literal["assessment-tree-v1"]
    files: list[File] = Field(max_length=20000)
    fileCount: StrictInt = Field(ge=0, le=20000)
    totalBytes: StrictInt = Field(ge=0, le=268435456)
    treeDigest: Digest

    @model_validator(mode="after")
    def checked(self):
        value = self.model_dump(mode="json")
        value.pop("treeDigest")
        if (
            self.fileCount != len(self.files)
            or self.totalBytes != sum(f.bytes for f in self.files)
            or [f.path for f in self.files] != sorted({f.path for f in self.files})
            or self.treeDigest != "sha256:" + digest(value)
        ):
            raise ValueError("Invalid canonical tree")
        return self


class Resolve(Fence):
    schemaVersion: Literal["assessment-source-binding-v1"]
    fetchManifest: AnyFetch
    treeManifest: Tree


class Analyzer(Dto):
    analyzer: Literal[
        "misconfiguration_config",
        "secret_filesystem",
        "vulnerability_library",
        "vulnerability_os",
    ]
    outcome: Literal["complete", "partial", "failed"]


class Execution(Dto):
    schemaVersion: Literal["assessment-scan-execution-v1"]
    startedAt: AwareDatetime
    completedAt: AwareDatetime
    subjectDigest: Digest
    sourceBindingDigest: Digest
    profileDigest: Digest
    manifestDigest: Digest
    scannerArtifactDigest: Digest
    reportSha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    reportSizeBytes: StrictInt = Field(ge=1, le=16777216)
    outcome: Literal["succeeded", "partial", "failed"]
    analyzerOutcomes: list[Analyzer] = Field(min_length=4, max_length=4)

    @field_serializer("startedAt", "completedAt")
    def times(self, value: datetime):
        return instant_text(value)

    @model_validator(mode="after")
    def checked(self):
        if (
            self.completedAt < self.startedAt
            or (self.completedAt - self.startedAt).total_seconds() > 310
            or [a.analyzer for a in self.analyzerOutcomes] != ANALYZERS
        ):
            raise ValueError("Invalid execution")
        return self


class Upload(Fence):
    schemaVersion: Literal["assessment-upload-v1"]
    attemptNonce: Id
    execution: Execution


class EvidenceRef(Dto):
    evidenceId: Id
    sha256: Digest
    sizeBytes: StrictInt = Field(ge=1, le=1048576)


class Checks(Dto):
    realExecutor: Literal[True]
    noNetwork: Literal[True]
    noHostMounts: Literal[True]
    nonRoot: Literal[True]
    resourceLimits: Literal[True]
    cancellation: Literal[True]
    cleanup: Literal[True]
    hostCrashBounded: Literal[True]
    maliciousSource: Literal[True]
    normalIngest: Literal[True]
    secretProjection: Literal[True]

    @model_validator(mode="before")
    @classmethod
    def booleans(cls, value):
        if not isinstance(value, dict) or any(
            type(v) is not bool for v in value.values()
        ):
            raise ValueError("Explicit boolean checks required")
        return value


class QualificationPayload(Dto):
    schemaVersion: Literal["assessment-native-qualification-v1"]
    qualificationId: Id
    organisationId: Id
    manifestDigest: Digest
    profileDigest: Digest
    executorArtifactDigest: Digest
    isolationProfile: Literal["docker-rootless-isolated-v1"]
    platform: Literal["linux-amd64"]
    executedAt: AwareDatetime
    expiresAt: AwareDatetime
    evidenceReferences: list[EvidenceRef] = Field(min_length=1, max_length=10)
    checks: Checks

    @field_serializer("executedAt", "expiresAt")
    def times(self, value: datetime):
        return instant_text(value)

    @model_validator(mode="after")
    def checked(self):
        if (
            self.expiresAt <= self.executedAt
            or (self.expiresAt - self.executedAt).total_seconds() > 30 * 86400
            or len({r.evidenceId for r in self.evidenceReferences})
            != len(self.evidenceReferences)
        ):
            raise ValueError("Invalid qualification")
        return self


class Envelope(Dto):
    schemaVersion: Literal["assessment-qualification-envelope-v1"]
    keyId: StrictStr = Field(pattern=r"^[a-zA-Z0-9._-]{1,80}$")
    algorithm: Literal["ed25519"]
    payload: QualificationPayload
    signature: StrictStr = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


class ImportQualification(Dto):
    schemaVersion: Literal["assessment-qualification-import-v1"]
    envelope: Envelope


# --- Repository watches -----------------------------------------------------

WATCH_MIN_INTERVAL = 6 * 3600
WATCH_MAX_INTERVAL = 7 * 86400
WATCH_DEFAULT_INTERVAL = 86400


class WatchCreate(Dto):
    schemaVersion: Literal["repository-watch-create-v1"]
    projectId: Id
    repositoryUrl: StrictStr = Field(max_length=512)
    branch: StrictStr = Field(min_length=1, max_length=200)
    intervalSeconds: StrictInt = Field(
        default=WATCH_DEFAULT_INTERVAL, ge=WATCH_MIN_INTERVAL, le=WATCH_MAX_INTERVAL
    )
    profileId: Id

    @model_validator(mode="after")
    def checked(self):
        self.repositoryUrl = canonical_source_url(self.repositoryUrl)
        valid_branch(self.branch)
        return self


class WatchUpdate(Dto):
    schemaVersion: Literal["repository-watch-update-v1"]
    enabled: StrictBool | None = None
    branch: StrictStr | None = Field(default=None, max_length=200)
    intervalSeconds: StrictInt | None = Field(
        default=None, ge=WATCH_MIN_INTERVAL, le=WATCH_MAX_INTERVAL
    )

    @model_validator(mode="after")
    def checked(self):
        if self.branch is not None:
            valid_branch(self.branch)
        if (
            self.enabled is None
            and self.branch is None
            and self.intervalSeconds is None
        ):
            raise ValueError("No change requested")
        return self


class WatchScan(Dto):
    schemaVersion: Literal["repository-watch-scan-v1"]


class WatchRemove(Dto):
    schemaVersion: Literal["repository-watch-remove-v1"]
