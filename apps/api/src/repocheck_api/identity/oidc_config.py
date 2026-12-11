from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from pydantic import SecretStr


def https_url(value: str, *, origin_only: bool = False) -> str:
    """Validate a configured trust anchor without reflecting its contents."""
    if not isinstance(value, str):
        raise ValueError("Invalid OIDC HTTPS configuration")
    try:
        url = urlsplit(value)
        valid = (
            isinstance(value, str)
            and len(value) <= 512
            and not re.search(r"[\s\x00-\x1f\x7f]", value)
            and url.scheme == "https"
            and bool(url.hostname)
            and url.username is None
            and url.password is None
            and "?" not in value
            and "#" not in value
            and "%" not in url.netloc
            and "%" not in url.path
            and "\\" not in value
            and url.port != 0
            and (not origin_only or url.path == "")
        )
        if not valid:
            raise ValueError
        if origin_only:
            host = url.hostname or ""
            host = f"[{host}]" if ":" in host else host.encode("idna").decode("ascii")
            port = f":{url.port}" if url.port is not None and url.port != 443 else ""
            if value != f"https://{host}{port}":
                raise ValueError
    except TypeError, ValueError, UnicodeError:
        raise ValueError("Invalid OIDC HTTPS configuration") from None
    return value


@dataclass(frozen=True, slots=True)
class OidcConfig:
    public_origin: str
    issuer: str
    client_id: str
    client_secret: SecretStr = field(repr=False)
    role_claim: str = "roles"
    scopes: str = "openid profile roles"
    ca_bundle: str | None = field(default=None, repr=False)
    session_seconds: int = 28_800
    transaction_seconds: int = 600

    def __post_init__(self) -> None:
        https_url(self.public_origin, origin_only=True)
        https_url(self.issuer)
        for value, maximum in ((self.client_id, 200), (self.role_claim, 80)):
            if (
                not isinstance(value, str)
                or not value
                or len(value) > maximum
                or re.search(r"[\s\x00-\x1f\x7f]", value)
            ):
                raise ValueError("Invalid OIDC configuration")
        secret = self.client_secret.get_secret_value()
        if not secret or len(secret) > 4096 or re.search(r"[\x00-\x1f\x7f]", secret):
            raise ValueError("Invalid OIDC client secret configuration")
        scope_tokens = self.scopes.split(" ")
        if (
            "openid" not in scope_tokens
            or len(self.scopes) > 256
            or any(
                not re.fullmatch(r"[A-Za-z0-9._:/-]+", token) for token in scope_tokens
            )
        ):
            raise ValueError("Invalid OIDC scope configuration")
        for lifetime, maximum in (
            (self.session_seconds, 28_800),
            (self.transaction_seconds, 600),
        ):
            if type(lifetime) is not int or not 60 <= lifetime <= maximum:
                raise ValueError("Invalid OIDC lifetime configuration")

    @property
    def redirect_uri(self) -> str:
        return f"{self.public_origin}/api/auth/callback/authentik"

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"
