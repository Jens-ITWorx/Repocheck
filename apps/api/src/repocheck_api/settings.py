from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import SecretStr

from repocheck_api.evidence import MAX_EVIDENCE_BYTES
from repocheck_api.identity.oidc_config import OidcConfig


@dataclass(frozen=True, slots=True)
class Settings:
    environment: str = "development"
    database_url: str = field(default="sqlite+pysqlite:///./vulnweave.db", repr=False)
    local_admin_subject: str = "local-admin"
    local_admin_display_name: str = "Local Administrator"
    local_org_slug: str = "local"
    local_org_name: str = "Local Repocheck"
    s3_endpoint_url: str | None = field(default=None, repr=False)
    s3_access_key_id: str | None = field(default=None, repr=False)
    s3_secret_access_key: str | None = field(default=None, repr=False)
    s3_bucket: str | None = None
    s3_region: str = "us-east-1"
    evidence_max_bytes: int = MAX_EVIDENCE_BYTES
    scan_secret_hmac_key_hex: SecretStr | None = field(default=None, repr=False)
    scan_secret_hmac_key_id: str | None = field(default=None, repr=False)
    redis_url: str = field(default="redis://127.0.0.1:6379/0", repr=False)
    scan_job_lease_seconds: int = 60
    # Upper bound on one processing attempt; the worker stops renewing the
    # lease after it, so the attempt expires and PostgreSQL fences its result.
    scan_job_max_processing_seconds: int = 1800
    scan_job_max_attempts: int = 3
    scan_job_retry_delay_seconds: int = 2
    scan_job_publish_interval_seconds: int = 15
    worker_poll_seconds: int = 1
    lab_execution_enabled: bool = False
    lab_qualification_keys_path: Path | None = field(default=None, repr=False)
    external_assessment_dispatch_enabled: bool = False
    external_assessment_qualification_keys_path: Path | None = field(
        default=None, repr=False
    )
    # Self-hosted Gitea origins accepted for assessments and repository watches,
    # in addition to an https ``gitea_base_url``. Canonical https://host[:port].
    assessment_gitea_origins: tuple[str, ...] = ()
    assessment_gitea_token: SecretStr | None = field(default=None, repr=False)
    triage_writes_enabled: bool = True
    triage_bulk_enabled: bool = True
    exception_requests_enabled: bool = True
    remediation_writes_enabled: bool = True
    sbom_ingest_enabled: bool = True
    sbom_graph_enabled: bool = True
    policy_evaluation_enabled: bool = True
    intelligence_refresh_enabled: bool = False
    gitea_integration_enabled: bool = False
    gitea_status_publishing_enabled: bool = True
    gitea_base_url: str | None = None
    gitea_webhook_secret: SecretStr | None = field(default=None, repr=False)
    gitea_status_token: SecretStr | None = field(default=None, repr=False)
    gitea_evidence_wait_minutes: int = 120
    public_origin: str | None = None
    agent_api_enabled: bool = True
    agent_writes_enabled: bool = True
    lesson_retrieval_enabled: bool = True
    provenance_ingest_enabled: bool = True
    lesson_candidates_enabled: bool = True
    lesson_context_enabled: bool = True
    semantic_search_enabled: bool = True
    embedder_url: str | None = None
    embedder_token: SecretStr | None = field(default=None, repr=False)
    notify_url: str | None = field(default=None, repr=False)
    notify_format: str = "json"
    notify_token: SecretStr | None = field(default=None, repr=False)
    agent_tools_disabled: frozenset[str] = frozenset()
    sbom_adapters: tuple[str, ...] = (
        "cyclonedx-json-v2",
        "cyclonedx-json-v1",
        "spdx-json-v1",
    )
    oidc: OidcConfig | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.oidc is not None and self.environment != "production":
            raise ValueError("OIDC requires explicit production environment")
        if (
            isinstance(self.evidence_max_bytes, bool)
            or not isinstance(self.evidence_max_bytes, int)
            or not 1 <= self.evidence_max_bytes <= MAX_EVIDENCE_BYTES
        ):
            raise ValueError("evidence_max_bytes must be between 1 and 104857600")
        bounds = (
            ("scan_job_lease_seconds", 1, 3600),
            ("scan_job_max_processing_seconds", 1, 86400),
            ("scan_job_max_attempts", 1, 20),
            ("scan_job_retry_delay_seconds", 1, 3600),
            ("scan_job_publish_interval_seconds", 1, 3600),
            ("worker_poll_seconds", 1, 30),
            ("gitea_evidence_wait_minutes", 1, 10080),
        )
        for name, minimum, maximum in bounds:
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not minimum <= value <= maximum
            ):
                raise ValueError(f"{name} must be between {minimum} and {maximum}")

        for name in ("gitea_base_url", "public_origin"):
            value = getattr(self, name)
            if value is not None and not _origin_ok(value, self.environment):
                raise ValueError(f"{name} must be an https origin")
        for origin in self.assessment_gitea_origins:
            if assessment_gitea_origin(origin) != origin:
                raise ValueError("assessment Gitea origins must be https origins")
        if self.notify_format not in NOTIFY_FORMATS:
            raise ValueError("notify_format must be json or ntfy")
        if self.notify_url is not None and not _notify_url_ok(
            self.notify_url, self.environment, self.notify_format
        ):
            # The URL itself is never echoed: an ntfy topic is a shared secret.
            raise ValueError("notify_url must be an https URL")

    @property
    def assessment_gitea_allowed_origins(self) -> frozenset[str]:
        """Explicit assessment origins plus an https Gitea integration origin."""
        origins = set(self.assessment_gitea_origins)
        if self.gitea_base_url is not None:
            origin = assessment_gitea_origin(self.gitea_base_url)
            if origin is not None:
                origins.add(origin)
        return frozenset(origins)

    @property
    def notifications_configured(self) -> bool:
        return self.notify_url is not None

    @property
    def development(self) -> bool:
        return self.environment == "development"

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            lab_execution_enabled=os.getenv("REPOCHECK_LAB_EXECUTION", "false").lower()
            == "true",
            lab_qualification_keys_path=Path(
                os.environ["REPOCHECK_LAB_QUALIFICATION_KEYS"]
            )
            if os.getenv("REPOCHECK_LAB_QUALIFICATION_KEYS")
            else None,
            external_assessment_dispatch_enabled=os.getenv(
                "REPOCHECK_EXTERNAL_ASSESSMENT_DISPATCH_ENABLED", "false"
            ).lower()
            == "true",
            external_assessment_qualification_keys_path=Path(
                os.environ["REPOCHECK_EXTERNAL_ASSESSMENT_QUALIFICATION_KEYS"]
            )
            if os.getenv("REPOCHECK_EXTERNAL_ASSESSMENT_QUALIFICATION_KEYS")
            else None,
            oidc=_oidc_from_env(),
            environment=os.getenv("REPOCHECK_ENV", "development"),
            database_url=os.getenv(
                "REPOCHECK_DATABASE_URL",
                "sqlite+pysqlite:///./vulnweave.db",
            ),
            local_admin_subject=os.getenv(
                "REPOCHECK_LOCAL_ADMIN_SUBJECT",
                "local-admin",
            ),
            local_admin_display_name=os.getenv(
                "REPOCHECK_LOCAL_ADMIN_DISPLAY_NAME",
                "Local Administrator",
            ),
            local_org_slug=os.getenv("REPOCHECK_LOCAL_ORG_SLUG", "local"),
            local_org_name=os.getenv(
                "REPOCHECK_LOCAL_ORG_NAME",
                "Local Repocheck",
            ),
            s3_endpoint_url=os.getenv(
                "REPOCHECK_S3_ENDPOINT",
                os.getenv("REPOCHECK_S3_ENDPOINT_URL"),
            ),
            s3_access_key_id=os.getenv(
                "REPOCHECK_S3_ACCESS_KEY",
                os.getenv("REPOCHECK_S3_ACCESS_KEY_ID"),
            ),
            s3_secret_access_key=os.getenv(
                "REPOCHECK_S3_SECRET_KEY",
                os.getenv("REPOCHECK_S3_SECRET_ACCESS_KEY"),
            ),
            s3_bucket=os.getenv("REPOCHECK_S3_BUCKET"),
            s3_region=os.getenv("REPOCHECK_S3_REGION", "us-east-1"),
            evidence_max_bytes=int(
                os.getenv("REPOCHECK_EVIDENCE_MAX_BYTES", str(MAX_EVIDENCE_BYTES))
            ),
            scan_secret_hmac_key_hex=_secret_from_env(
                "REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX"
            ),
            scan_secret_hmac_key_id=os.getenv("REPOCHECK_SCAN_SECRET_HMAC_KEY_ID"),
            redis_url=os.getenv("REPOCHECK_REDIS_URL", "redis://127.0.0.1:6379/0"),
            scan_job_lease_seconds=int(
                os.getenv("REPOCHECK_SCAN_JOB_LEASE_SECONDS", "60")
            ),
            scan_job_max_processing_seconds=int(
                os.getenv("REPOCHECK_SCAN_JOB_MAX_PROCESSING_SECONDS", "1800")
            ),
            scan_job_max_attempts=int(
                os.getenv("REPOCHECK_SCAN_JOB_MAX_ATTEMPTS", "3")
            ),
            scan_job_retry_delay_seconds=int(
                os.getenv("REPOCHECK_SCAN_JOB_RETRY_DELAY_SECONDS", "2")
            ),
            scan_job_publish_interval_seconds=int(
                os.getenv("REPOCHECK_SCAN_JOB_PUBLISH_INTERVAL_SECONDS", "15")
            ),
            worker_poll_seconds=int(os.getenv("REPOCHECK_WORKER_POLL_SECONDS", "1")),
            triage_writes_enabled=_flag_from_env("REPOCHECK_TRIAGE_WRITES", "true"),
            triage_bulk_enabled=_flag_from_env("REPOCHECK_TRIAGE_BULK", "true"),
            exception_requests_enabled=_flag_from_env(
                "REPOCHECK_EXCEPTION_REQUESTS", "true"
            ),
            remediation_writes_enabled=_flag_from_env(
                "REPOCHECK_REMEDIATION_WRITES", "true"
            ),
            sbom_ingest_enabled=_flag_from_env("REPOCHECK_SBOM_INGEST", "true"),
            sbom_graph_enabled=_flag_from_env("REPOCHECK_SBOM_GRAPH", "true"),
            policy_evaluation_enabled=_flag_from_env(
                "REPOCHECK_POLICY_EVALUATION", "true"
            ),
            intelligence_refresh_enabled=_flag_from_env(
                "REPOCHECK_INTELLIGENCE_REFRESH", "false"
            ),
            gitea_integration_enabled=_flag_from_env(
                "REPOCHECK_GITEA_INTEGRATION", "false"
            ),
            gitea_status_publishing_enabled=_flag_from_env(
                "REPOCHECK_GITEA_STATUS_PUBLISHING", "true"
            ),
            gitea_base_url=os.getenv("REPOCHECK_GITEA_BASE_URL") or None,
            gitea_webhook_secret=_secret_file_from_env(
                "REPOCHECK_GITEA_WEBHOOK_SECRET_FILE"
            ),
            gitea_status_token=_secret_file_from_env(
                "REPOCHECK_GITEA_STATUS_TOKEN_FILE"
            ),
            gitea_evidence_wait_minutes=int(
                os.getenv("REPOCHECK_GITEA_EVIDENCE_WAIT_MINUTES", "120")
            ),
            public_origin=os.getenv("REPOCHECK_PUBLIC_ORIGIN") or None,
            agent_api_enabled=_flag_from_env("REPOCHECK_AGENT_API", "true"),
            agent_writes_enabled=_flag_from_env("REPOCHECK_AGENT_WRITES", "true"),
            lesson_retrieval_enabled=_flag_from_env(
                "REPOCHECK_LESSON_RETRIEVAL", "true"
            ),
            provenance_ingest_enabled=_flag_from_env(
                "REPOCHECK_PROVENANCE_INGEST", "true"
            ),
            lesson_candidates_enabled=_flag_from_env(
                "REPOCHECK_LESSON_CANDIDATES", "true"
            ),
            lesson_context_enabled=_flag_from_env("REPOCHECK_LESSON_CONTEXT", "true"),
            semantic_search_enabled=_flag_from_env("REPOCHECK_SEMANTIC_SEARCH", "true"),
            embedder_url=os.getenv("REPOCHECK_EMBEDDER_URL") or None,
            embedder_token=_secret_file_from_env("REPOCHECK_EMBEDDER_TOKEN_FILE"),
            notify_url=os.getenv("REPOCHECK_NOTIFY_URL") or None,
            notify_format=os.getenv("REPOCHECK_NOTIFY_FORMAT") or "json",
            # Compose passes an empty value when no token file is mounted.
            notify_token=_secret_file_from_env("REPOCHECK_NOTIFY_TOKEN_FILE")
            if os.getenv("REPOCHECK_NOTIFY_TOKEN_FILE")
            else None,
            agent_tools_disabled=_agent_tools_disabled_from_env(),
            sbom_adapters=_sbom_adapters_from_env(),
            assessment_gitea_origins=_assessment_gitea_origins_from_env(),
            # Compose passes an empty value when no token file is mounted.
            assessment_gitea_token=_secret_file_from_env(
                "REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE"
            )
            if os.getenv("REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE")
            else None,
        )


_GITEA_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z"
)
_GITHUB_HOSTS = frozenset({"github.com", "api.github.com", "codeload.github.com"})


def assessment_gitea_origin(value: object) -> str | None:
    """Canonical ``https://host[:port]`` or ``None``; mirrors the runner's rule."""
    from urllib.parse import urlsplit

    if (
        not isinstance(value, str)
        or not value
        or len(value) > 300
        or not value.isascii()
        or any(ord(char) <= 32 or ord(char) == 127 for char in value)
    ):
        return None
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if (
        parts.scheme != "https"
        or host is None
        or not _GITEA_HOST.fullmatch(host)
        or host in _GITHUB_HOSTS
        or parts.username is not None
        or parts.password is not None
        or parts.path not in {"", "/"}
        or parts.query
        or parts.fragment
        or "?" in value
        or "#" in value
        or port == 0
    ):
        return None
    return f"https://{host}" if port in {None, 443} else f"https://{host}:{port}"


def _assessment_gitea_origins_from_env() -> tuple[str, ...]:
    """Comma-separated https origins; an invalid entry is refused, never skipped."""
    origins = []
    for entry in os.getenv("REPOCHECK_ASSESSMENT_GITEA_ORIGINS", "").split(","):
        if not entry.strip():
            continue
        origin = assessment_gitea_origin(entry.strip())
        if origin is None:
            raise ValueError("Invalid REPOCHECK_ASSESSMENT_GITEA_ORIGINS configuration")
        if origin not in origins:
            origins.append(origin)
    return tuple(origins)


def _sbom_adapters_from_env() -> tuple[str, ...]:
    """Comma-separated enabled SBOM adapter versions; unknown names are refused."""
    from repocheck_api.supply_chain.adapters import ALL_ADAPTERS, DEFAULT_ENABLED

    raw = os.getenv("REPOCHECK_SBOM_ADAPTERS")
    if raw is None:
        return DEFAULT_ENABLED
    names = tuple(name.strip() for name in raw.split(",") if name.strip())
    if not set(names) <= ALL_ADAPTERS or len(set(names)) != len(names):
        raise ValueError("Invalid REPOCHECK_SBOM_ADAPTERS configuration")
    return names


def _agent_tools_disabled_from_env() -> frozenset[str]:
    """Comma-separated tool names to switch off; unknown names are refused."""
    from repocheck_api.agents.tools import TOOL_NAMES

    raw = os.getenv("REPOCHECK_AGENT_TOOLS_DISABLED", "")
    names = frozenset(name.strip() for name in raw.split(",") if name.strip())
    if not names <= TOOL_NAMES:
        raise ValueError("Invalid REPOCHECK_AGENT_TOOLS_DISABLED configuration")
    return names


def _origin_ok(value: str, environment: str) -> bool:
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    allowed = {"https"} if environment == "production" else {"https", "http"}
    return (
        parts.scheme in allowed
        and bool(parts.hostname)
        and parts.path in {"", "/"}
        and not parts.query
        and not parts.fragment
        and parts.username is None
        and parts.password is None
    )


NOTIFY_FORMATS = frozenset({"json", "ntfy"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_NTFY_TOPIC = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


def _notify_url_ok(value: str, environment: str, notify_format: str) -> bool:
    """One outbound channel URL: https, or http only for development or loopback."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return False
    if (
        len(value) > 2048
        or any(char.isspace() or ord(char) < 32 for char in value)
        or not parts.hostname
        or parts.query
        or parts.fragment
        or parts.username is not None
        or parts.password is not None
    ):
        return False
    if parts.scheme != "https" and not (
        parts.scheme == "http"
        and (environment != "production" or parts.hostname in _LOOPBACK_HOSTS)
    ):
        return False
    if notify_format == "ntfy":
        # ntfy JSON publishing posts to the server root; the topic is the path.
        return _NTFY_TOPIC.fullmatch(parts.path.removeprefix("/")) is not None
    return True


def _secret_file_from_env(name: str) -> SecretStr | None:
    """Read a secret from an absolute file path; the value never sits in the env."""
    path_text = os.getenv(name)
    if path_text is None:
        return None
    try:
        path = Path(path_text)
        if not path.is_absolute():
            raise ValueError
        with path.open("rb") as handle:
            contents = handle.read(4097)
        if len(contents) > 4096:
            raise ValueError
        secret = contents.decode("utf-8").rstrip("\r\n")
        if len(secret) < 16:
            raise ValueError
    except OSError, UnicodeError, ValueError:
        raise ValueError(f"Invalid {name} configuration") from None
    return SecretStr(secret)


def _flag_from_env(name: str, default: str) -> bool:
    flag = os.getenv(name, default)
    if flag not in {"true", "false"}:
        raise ValueError(f"Invalid {name} configuration")
    return flag == "true"


def _secret_from_env(name: str) -> SecretStr | None:
    value = os.getenv(name)
    return SecretStr(value) if value is not None else None


def _oidc_from_env() -> OidcConfig | None:
    flag = os.getenv("REPOCHECK_OIDC_ENABLED", "false")
    if flag not in {"true", "false"}:
        raise ValueError("Invalid OIDC enable configuration")
    if flag == "false":
        return None
    secret = os.getenv("REPOCHECK_OIDC_CLIENT_SECRET")
    secret_file = os.getenv("REPOCHECK_OIDC_CLIENT_SECRET_FILE")
    if secret is not None and secret_file is not None:
        raise ValueError("Conflicting OIDC secret configuration")
    if secret_file is not None:
        try:
            path = Path(secret_file)
            if not path.is_absolute():
                raise ValueError
            with path.open("rb") as handle:
                contents = handle.read(4097)
            if len(contents) > 4096:
                raise ValueError
            secret = contents.decode("utf-8").rstrip("\r\n")
        except OSError, UnicodeError, ValueError:
            raise ValueError("Invalid OIDC secret file configuration") from None
    if secret is None:
        raise ValueError("Missing OIDC client secret configuration")
    return OidcConfig(
        public_origin=os.getenv("REPOCHECK_PUBLIC_ORIGIN", ""),
        issuer=os.getenv("REPOCHECK_OIDC_ISSUER", ""),
        client_id=os.getenv("REPOCHECK_OIDC_CLIENT_ID", ""),
        client_secret=SecretStr(secret),
        role_claim=os.getenv("REPOCHECK_OIDC_ROLE_CLAIM", "roles"),
        scopes=os.getenv("REPOCHECK_OIDC_SCOPES", "openid profile roles"),
        ca_bundle=os.getenv("REPOCHECK_OIDC_CA_BUNDLE"),
    )
