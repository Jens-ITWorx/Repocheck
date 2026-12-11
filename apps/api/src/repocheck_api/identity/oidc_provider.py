from __future__ import annotations

import base64
import hmac
import json
import re
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm

from repocheck_api.identity.oidc_config import OidcConfig

_MAX_JSON_BYTES = 64 * 1024
_MAX_ID_TOKEN_CHARS = 16 * 1024
_CACHE_SECONDS = 300.0
_MAX_JWKS_KEYS = 64
_ALLOWED_PROVIDER_ROLES = ("Administrator", "SupportAgent", "ReadOnly")
_ROLE_STRENGTH = {"ReadOnly": 0, "SupportAgent": 1, "Administrator": 2}
_PROVIDER_ROLE_CLAIM_LIMIT = 32
_PROVIDER_ROLE_VALUE_LIMIT = 64
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_PKCE_VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_OPAQUE_VALUE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


class OidcProviderError(Exception):
    """Safe, fixed-message failure for untrusted OIDC provider responses."""

    code = "OIDC_PROVIDER_INVALID"

    def __init__(self) -> None:
        super().__init__("The identity provider response could not be verified.")


@dataclass(frozen=True, slots=True)
class VerifiedIdentity:
    subject: str
    provider_role: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class _Discovery:
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


def _reject() -> OidcProviderError:
    return OidcProviderError()


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _strict_json(data: bytes) -> dict[str, Any]:
    try:

        def reject_constant(_: str) -> None:
            raise ValueError

        value = json.loads(
            data, object_pairs_hook=_strict_pairs, parse_constant=reject_constant
        )
    except UnicodeDecodeError, ValueError, json.JSONDecodeError:
        raise _reject() from None
    if not isinstance(value, dict):
        raise _reject()
    return value


def _decode_segment(segment: str, maximum: int) -> dict[str, Any]:
    if not segment or len(segment) > maximum or not _B64URL.fullmatch(segment):
        raise _reject()
    try:
        padded = segment + "=" * (-len(segment) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != segment:
            raise ValueError
        return _strict_json(decoded)
    except ValueError, UnicodeEncodeError:
        raise _reject() from None


def _origin(url: str) -> tuple[str, str, int]:
    try:
        parsed = urlsplit(url)
        port = parsed.port or 443
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or "%" in parsed.netloc
            or "\\" in url
            or re.search(r"[\s\x00-\x1f\x7f]", url)
        ):
            raise ValueError
        return (parsed.scheme, parsed.hostname.lower(), port)
    except TypeError, ValueError:
        raise _reject() from None


def _same_origin_endpoint(value: Any, configured_issuer: str) -> str:
    if not isinstance(value, str) or len(value) > 2048:
        raise _reject()
    parsed = urlsplit(value)
    if not parsed.path.startswith("/") or parsed.path.startswith("//"):
        raise _reject()
    if _origin(value) != _origin(configured_issuer):
        raise _reject()
    return urlunsplit(("https", parsed.netloc, parsed.path, "", ""))


def _valid_text(value: Any, *, maximum: int) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= maximum
        and not re.search(r"[\x00-\x1f\x7f]", value)
    )


def _provider_role(claim: Any) -> str:
    if isinstance(claim, str):
        values = [claim]
    elif isinstance(claim, list) and 0 < len(claim) <= _PROVIDER_ROLE_CLAIM_LIMIT:
        values = claim
    else:
        raise _reject()

    if any(
        not _valid_text(value, maximum=_PROVIDER_ROLE_VALUE_LIMIT)
        or value not in _ALLOWED_PROVIDER_ROLES
        for value in values
    ):
        raise _reject()
    return max(values, key=_ROLE_STRENGTH.__getitem__)


class OidcProvider:
    """Small, fixed-issuer OIDC authorization-code client with strict ID-token checks."""

    def __init__(self, config: OidcConfig, client: httpx.Client | None = None) -> None:
        self.config = config
        self._owns_client = client is None
        self._client = client or httpx.Client(
            verify=config.ca_bundle or True,
            timeout=httpx.Timeout(5.0),
            follow_redirects=False,
            trust_env=False,
        )
        self._cache_lock = threading.RLock()
        self._discovery_cache: tuple[float, _Discovery] | None = None
        self._jwks_cache: tuple[float, tuple[dict[str, Any], ...]] | None = None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> OidcProvider:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def check_public_metadata(self) -> None:
        """Require a usable public signing key under the configured issuer."""
        keys = self._jwks()
        for kid in dict.fromkeys(key["kid"] for key in keys):
            try:
                self._signing_key(kid)
            except OidcProviderError:
                continue
            return
        raise _reject()

    def authorization_url(self, state: str, nonce: str, challenge: str) -> str:
        if (
            not isinstance(state, str)
            or not isinstance(nonce, str)
            or not _OPAQUE_VALUE.fullmatch(state)
            or not _OPAQUE_VALUE.fullmatch(nonce)
        ):
            raise _reject()
        if (
            not isinstance(challenge, str)
            or len(challenge) != 43
            or not _B64URL.fullmatch(challenge)
        ):
            raise _reject()
        endpoint = self._discovery().authorization_endpoint
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.config.client_id,
                "redirect_uri": self.config.redirect_uri,
                "scope": self.config.scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{endpoint}?{query}"

    def exchange(self, code: str, verifier: str, nonce: str) -> VerifiedIdentity:
        if not _valid_text(code, maximum=2048):
            raise _reject()
        if (
            not isinstance(verifier, str)
            or not isinstance(nonce, str)
            or not _PKCE_VERIFIER.fullmatch(verifier)
            or not _OPAQUE_VALUE.fullmatch(nonce)
        ):
            raise _reject()

        token = self._request_json(
            "POST",
            self._discovery().token_endpoint,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.config.redirect_uri,
                "code_verifier": verifier,
            },
            auth=(self.config.client_id, self.config.client_secret.get_secret_value()),
        )
        id_token = token.get("id_token")
        if not isinstance(id_token, str) or len(id_token) > _MAX_ID_TOKEN_CHARS:
            raise _reject()
        return self._verify_id_token(id_token, nonce)

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        data: dict[str, str] | None = None,
        auth: tuple[str, str] | None = None,
    ) -> dict[str, Any]:
        try:
            with self._client.stream(
                method,
                url,
                data=data,
                auth=auth,
                follow_redirects=False,
                timeout=5.0,
                headers={"accept": "application/json"},
            ) as response:
                if response.status_code != 200:
                    raise _reject()
                content_type = (
                    response.headers.get("content-type", "")
                    .split(";", 1)[0]
                    .strip()
                    .lower()
                )
                if content_type != "application/json":
                    raise _reject()
                content_length = response.headers.get("content-length")
                if content_length is not None:
                    if (
                        not content_length.isascii()
                        or not content_length.isdecimal()
                        or int(content_length) > _MAX_JSON_BYTES
                    ):
                        raise _reject()
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes(chunk_size=8192):
                    size += len(chunk)
                    if size > _MAX_JSON_BYTES:
                        raise _reject()
                    chunks.append(chunk)
                return _strict_json(b"".join(chunks))
        except OidcProviderError:
            raise
        except Exception:
            # Transport exception strings can contain URLs or provider-controlled details.
            raise _reject() from None

    def _discovery(self, *, force: bool = False) -> _Discovery:
        now = time.monotonic()
        with self._cache_lock:
            cached = self._discovery_cache
            if not force and cached is not None and cached[0] > now:
                return cached[1]

        metadata = self._request_json("GET", self.config.discovery_url)
        if metadata.get("issuer") != self.config.issuer:
            raise _reject()
        discovery = _Discovery(
            authorization_endpoint=_same_origin_endpoint(
                metadata.get("authorization_endpoint"), self.config.issuer
            ),
            token_endpoint=_same_origin_endpoint(
                metadata.get("token_endpoint"), self.config.issuer
            ),
            jwks_uri=_same_origin_endpoint(
                metadata.get("jwks_uri"), self.config.issuer
            ),
        )
        with self._cache_lock:
            self._discovery_cache = (time.monotonic() + _CACHE_SECONDS, discovery)
        return discovery

    def _jwks(self, *, force: bool = False) -> tuple[dict[str, Any], ...]:
        now = time.monotonic()
        with self._cache_lock:
            cached = self._jwks_cache
            if not force and cached is not None and cached[0] > now:
                return cached[1]

        document = self._request_json("GET", self._discovery().jwks_uri)
        keys = document.get("keys")
        if not isinstance(keys, list) or not 0 < len(keys) <= _MAX_JWKS_KEYS:
            raise _reject()
        checked: list[dict[str, Any]] = []
        for key in keys:
            if not isinstance(key, dict):
                raise _reject()
            if any(name in key for name in ("d", "p", "q", "dp", "dq", "qi", "oth")):
                raise _reject()
            kid = key.get("kid")
            if not _valid_text(kid, maximum=128):
                raise _reject()
            checked.append(key)
        result = tuple(checked)
        with self._cache_lock:
            self._jwks_cache = (time.monotonic() + _CACHE_SECONDS, result)
        return result

    def _signing_key(self, kid: str) -> Any:
        keys = self._jwks()
        matches = [item for item in keys if item.get("kid") == kid]
        if not matches:
            # A single forced refresh permits normal signing-key rotation.
            keys = self._jwks(force=True)
            matches = [item for item in keys if item.get("kid") == kid]
        if len(matches) != 1:
            raise _reject()

        jwk = matches[0]
        if jwk.get("kty") != "RSA" or jwk.get("use", "sig") != "sig":
            raise _reject()
        if jwk.get("alg", "RS256") != "RS256":
            raise _reject()
        try:
            key = RSAAlgorithm.from_jwk(json.dumps(jwk))
            if getattr(key, "key_size", 0) < 2048:
                raise ValueError
            return key
        except Exception:
            raise _reject() from None

    def _verify_id_token(self, token: str, expected_nonce: str) -> VerifiedIdentity:
        if not token or any(ord(char) < 0x20 or ord(char) == 0x7F for char in token):
            raise _reject()
        parts = token.split(".")
        if (
            len(parts) != 3
            or any(not part for part in parts)
            or not _B64URL.fullmatch(parts[2])
        ):
            raise _reject()
        header = _decode_segment(parts[0], 4096)
        claims = _decode_segment(parts[1], 8192)
        if header.get("alg") != "RS256" or any(
            name in header for name in ("jku", "x5u", "jwk", "crit", "b64", "zip")
        ):
            raise _reject()
        if header.get("typ") not in (None, "JWT"):
            raise _reject()
        kid = header.get("kid")
        if not isinstance(kid, str) or not _valid_text(kid, maximum=128):
            raise _reject()

        subject = claims.get("sub")
        if not isinstance(subject, str) or not _valid_text(subject, maximum=255):
            raise _reject()
        if claims.get("iss") != self.config.issuer:
            raise _reject()
        aud = claims.get("aud")
        if isinstance(aud, str):
            audiences = [aud]
        elif (
            isinstance(aud, list)
            and 0 < len(aud) <= 16
            and all(_valid_text(value, maximum=512) for value in aud)
        ):
            audiences = aud
        else:
            raise _reject()
        if self.config.client_id not in audiences:
            raise _reject()
        azp = claims.get("azp")
        if azp is not None and azp != self.config.client_id:
            raise _reject()
        if len(audiences) > 1 and azp != self.config.client_id:
            raise _reject()
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not _OPAQUE_VALUE.fullmatch(nonce):
            raise _reject()
        if not hmac.compare_digest(
            nonce.encode("ascii"), expected_nonce.encode("ascii")
        ):
            raise _reject()

        for name in ("exp", "iat"):
            if type(claims.get(name)) is not int:
                raise _reject()
        if "nbf" in claims and type(claims["nbf"]) is not int:
            raise _reject()
        provider_role = _provider_role(claims.get(self.config.role_claim))

        key = self._signing_key(kid)
        try:
            verified = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                audience=self.config.client_id,
                issuer=self.config.issuer,
                options={
                    "require": ["iss", "aud", "sub", "exp", "iat", "nonce"],
                    "verify_signature": True,
                },
                leeway=0,
            )
        except Exception:
            raise _reject() from None

        if verified != claims:
            raise _reject()
        try:
            expires_at = datetime.fromtimestamp(claims["exp"], tz=UTC)
        except OverflowError, OSError, ValueError:
            raise _reject() from None
        if expires_at <= datetime.now(UTC):
            raise _reject()
        return VerifiedIdentity(
            subject=subject, provider_role=provider_role, expires_at=expires_at
        )
