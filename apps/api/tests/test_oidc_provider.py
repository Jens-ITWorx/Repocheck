from __future__ import annotations

import base64
import hashlib
import json
import time
from datetime import UTC
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr
from repocheck_api.identity.oidc_config import OidcConfig
from repocheck_api.identity.oidc_provider import OidcProvider, OidcProviderError

ISSUER = "https://auth.example.test/application/o/vulnweave/"
CLIENT_ID = "vulnweave-test-client"
NONCE = "N" * 43
STATE = "S" * 43
VERIFIER = "v" * 43
FUTURE_NBF = object()
EXPIRED_EXP = object()
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest())
    .decode()
    .rstrip("=")
)
PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(key: rsa.RSAPrivateKey = PRIVATE_KEY, kid: str = "key-1") -> dict[str, object]:
    return json.loads(RSAAlgorithm.to_jwk(key.public_key())) | {
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
    }


def _token(
    *,
    key: rsa.RSAPrivateKey = PRIVATE_KEY,
    kid: str = "key-1",
    claim_overrides: dict[str, object] | None = None,
    algorithm: str = "RS256",
) -> str:
    claims: dict[str, object] = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "authentik-subject-123",
        "iat": int(time.time()),
        "exp": int(time.time()) + 300,
        "nonce": NONCE,
        "roles": "ReadOnly",
    }
    if claim_overrides:
        claims.update(claim_overrides)
    signing_key = (
        key if algorithm == "RS256" else "a sufficiently long HMAC test secret"
    )
    return jwt.encode(claims, signing_key, algorithm=algorithm, headers={"kid": kid})


class MockOidc:
    def __init__(
        self,
        *,
        jwks: list[dict[str, object]] | None = None,
        token: str | None = None,
        metadata: dict[str, object] | None = None,
        token_status: int = 200,
        token_body: bytes | None = None,
    ) -> None:
        self.requests: list[httpx.Request] = []
        self.jwks = jwks if jwks is not None else [_jwk()]
        self.token = token or _token()
        self.metadata = metadata or {
            "issuer": ISSUER,
            "authorization_endpoint": "https://auth.example.test/application/o/authorize/",
            "token_endpoint": "https://auth.example.test/application/o/token/",
            "jwks_uri": "https://auth.example.test/application/o/vulnweave/jwks/",
        }
        self.token_status = token_status
        self.token_body = token_body
        self.jwks_responses: list[list[dict[str, object]]] | None = None
        self._jwks_calls = 0

    @property
    def jwks_calls(self) -> int:
        return self._jwks_calls

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=self.metadata)
        if request.url.path.endswith("/jwks/"):
            self._jwks_calls += 1
            keys = self.jwks
            if self.jwks_responses is not None:
                index = min(self._jwks_calls - 1, len(self.jwks_responses) - 1)
                keys = self.jwks_responses[index]
            return httpx.Response(200, json={"keys": keys})
        if request.url.path.endswith("/token/"):
            if self.token_status != 200:
                return httpx.Response(
                    self.token_status,
                    content=self.token_body or b"provider body should never escape",
                    headers={"content-type": "application/json"},
                )
            return httpx.Response(
                200,
                json={
                    "id_token": self.token,
                    "access_token": "discard-me",
                    "token_type": "Bearer",
                },
            )
        return httpx.Response(404, content=b"unexpected request")


def _provider(mock: MockOidc) -> OidcProvider:
    return OidcProvider(
        OidcConfig(
            public_origin="https://vulnweave.example.test",
            issuer=ISSUER,
            client_id=CLIENT_ID,
            client_secret=SecretStr("test-client-secret"),
        ),
        httpx.Client(transport=httpx.MockTransport(mock.handler), trust_env=True),
    )


def test_public_metadata_probe_reads_only_discovery_and_public_signing_keys() -> None:
    mock = MockOidc(jwks=[{**_jwk(kid="other"), "alg": "PS256"}, _jwk()])
    with _provider(mock) as provider:
        provider.check_public_metadata()
    assert [request.method for request in mock.requests] == ["GET", "GET"]
    assert mock.requests[0].url.path.endswith("/.well-known/openid-configuration")
    assert mock.requests[1].url.path.endswith("/jwks/")
    assert all("authorization" not in request.headers for request in mock.requests)

    duplicates = MockOidc(jwks=[_jwk(), _jwk(key=OTHER_PRIVATE_KEY)])
    with _provider(duplicates) as provider, pytest.raises(OidcProviderError):
        provider.check_public_metadata()
    assert duplicates.jwks_calls == 1

    foreign = MockOidc()
    foreign.metadata["jwks_uri"] = "https://other.example.test/jwks/"
    with _provider(foreign) as provider, pytest.raises(OidcProviderError):
        provider.check_public_metadata()
    assert len(foreign.requests) == 1


def test_provider_is_lazy_builds_fixed_pkce_url_and_exchanges_code() -> None:
    mock = MockOidc()
    provider = _provider(mock)
    assert mock.requests == []

    url = provider.authorization_url(STATE, NONCE, CHALLENGE)
    parsed = urlsplit(url)
    query = parse_qs(parsed.query)
    assert parsed.scheme == "https"
    assert parsed.netloc == "auth.example.test"
    assert query == {
        "response_type": ["code"],
        "client_id": [CLIENT_ID],
        "redirect_uri": ["https://vulnweave.example.test/api/auth/callback/authentik"],
        "scope": ["openid profile roles"],
        "state": [STATE],
        "nonce": [NONCE],
        "code_challenge": [CHALLENGE],
        "code_challenge_method": ["S256"],
    }

    verified = provider.exchange("single-use-code", VERIFIER, NONCE)
    assert verified.subject == "authentik-subject-123"
    assert verified.provider_role == "ReadOnly"
    assert verified.expires_at.tzinfo is UTC

    token_request = next(
        request for request in mock.requests if request.url.path.endswith("/token/")
    )
    form = parse_qs(token_request.content.decode())
    assert form["code"] == ["single-use-code"]
    assert form["code_verifier"] == [VERIFIER]
    assert form["redirect_uri"] == [
        "https://vulnweave.example.test/api/auth/callback/authentik"
    ]
    assert token_request.headers["authorization"].startswith("Basic ")
    assert "test-client-secret" not in token_request.url.query.decode()
    assert all(request.url.scheme == "https" for request in mock.requests)


def test_discovery_requires_exact_issuer_and_same_origin_https_endpoints() -> None:
    wrong_issuer = MockOidc(metadata={"issuer": "https://attacker.example.test/"})
    with pytest.raises(OidcProviderError):
        _provider(wrong_issuer).authorization_url(STATE, NONCE, CHALLENGE)

    for endpoint in (
        "http://auth.example.test/token",
        "https://evil.example.test/token",
        "https://auth.example.test:444/token",
        "https://client:secret@auth.example.test/token",
    ):
        mock = MockOidc(
            metadata={
                "issuer": ISSUER,
                "authorization_endpoint": endpoint,
                "token_endpoint": "https://auth.example.test/token",
                "jwks_uri": "https://auth.example.test/jwks",
            }
        )
        with pytest.raises(OidcProviderError):
            _provider(mock).authorization_url(STATE, NONCE, CHALLENGE)


def test_metadata_redirect_and_oversized_json_are_not_followed_or_read_unbounded() -> (
    None
):
    requests: list[httpx.Request] = []

    def redirect(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(302, headers={"location": "https://evil.example.test/"})

    provider = OidcProvider(
        OidcConfig(
            "https://vulnweave.example.test",
            ISSUER,
            CLIENT_ID,
            SecretStr("secret"),
        ),
        httpx.Client(transport=httpx.MockTransport(redirect)),
    )
    with pytest.raises(OidcProviderError):
        provider.authorization_url(STATE, NONCE, CHALLENGE)
    assert len(requests) == 1

    def oversized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b"{" + b" " * (64 * 1024),
            headers={"content-type": "application/json"},
        )

    bounded = OidcProvider(
        OidcConfig(
            "https://vulnweave.example.test",
            ISSUER,
            CLIENT_ID,
            SecretStr("secret"),
        ),
        httpx.Client(transport=httpx.MockTransport(oversized)),
    )
    with pytest.raises(OidcProviderError):
        bounded.authorization_url(STATE, NONCE, CHALLENGE)


def test_unknown_signing_key_causes_one_jwks_refresh_and_caches_success() -> None:
    mock = MockOidc(token=_token(kid="key-2"))
    mock.jwks_responses = [[_jwk(kid="key-1")], [_jwk(kid="key-2")]]
    provider = _provider(mock)

    first = provider.exchange("one", VERIFIER, NONCE)
    second = provider.exchange("two", VERIFIER, NONCE)
    assert first.subject == second.subject
    assert mock.jwks_calls == 2
    assert (
        sum(
            request.url.path.endswith("/.well-known/openid-configuration")
            for request in mock.requests
        )
        == 1
    )


def test_ambiguous_or_non_rsa_jwks_keys_fail_closed() -> None:
    ambiguous = MockOidc(jwks=[_jwk(), _jwk()])
    with pytest.raises(OidcProviderError):
        _provider(ambiguous).exchange("code", VERIFIER, NONCE)

    non_rsa = MockOidc(jwks=[dict(_jwk(), kty="oct")])
    with pytest.raises(OidcProviderError):
        _provider(non_rsa).exchange("code", VERIFIER, NONCE)


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://attacker.example.test/"},
        {"aud": "another-client"},
        {"aud": [CLIENT_ID, "other-client"], "azp": "another-client"},
        {"aud": [CLIENT_ID, "other-client"]},
        {"nonce": "wrong-nonce"},
        {"nonce": "é" + NONCE},
        {"sub": ""},
        {"exp": True},
        {"exp": 10**1000},
        {"iat": 1.5},
        {"nbf": False},
        {"nbf": FUTURE_NBF},
        {"exp": EXPIRED_EXP},
        {"roles": []},
        {"roles": ["ReadOnly", "Unknown"]},
    ],
)
def test_invalid_id_token_claims_are_rejected(overrides: dict[str, object]) -> None:
    claims = dict(overrides)
    if claims.get("nbf") is FUTURE_NBF:
        claims["nbf"] = int(time.time()) + 60
    if claims.get("exp") is EXPIRED_EXP:
        claims["exp"] = int(time.time()) - 60

    mock = MockOidc(token=_token(claim_overrides=claims))
    with pytest.raises(OidcProviderError):
        _provider(mock).exchange("code", VERIFIER, NONCE)


@pytest.mark.parametrize(
    ("role_claim", "expected"),
    [
        ("ReadOnly", "ReadOnly"),
        (["SupportAgent", "ReadOnly"], "SupportAgent"),
        (["ReadOnly", "Administrator", "SupportAgent"], "Administrator"),
    ],
)
def test_provider_role_is_strict_and_selects_strongest_recognized(
    role_claim: object, expected: str
) -> None:
    mock = MockOidc(token=_token(claim_overrides={"roles": role_claim}))
    assert _provider(mock).exchange("code", VERIFIER, NONCE).provider_role == expected


def test_signature_algorithm_pkce_nonce_and_provider_errors_fail_closed_without_echo() -> (
    None
):
    for token in (
        _token(algorithm="HS256"),
        _token(key=OTHER_PRIVATE_KEY),
        _token(claim_overrides={"nonce": NONCE + "x"}),
    ):
        with pytest.raises(OidcProviderError):
            _provider(MockOidc(token=token)).exchange("code", VERIFIER, NONCE)

    for verifier in ("bad", "x" * 129, "v" * 42):
        with pytest.raises(OidcProviderError):
            _provider(MockOidc()).exchange("code", verifier, NONCE)

    mock = MockOidc(token_status=500, token_body=b"secret provider payload")
    with pytest.raises(OidcProviderError) as error:
        _provider(mock).exchange("sensitive-code", VERIFIER, NONCE)
    assert "secret provider payload" not in str(error.value)
    assert "sensitive-code" not in str(error.value)


def test_duplicate_json_fields_and_untrusted_jwt_key_urls_are_rejected() -> None:
    duplicate = MockOidc()

    def duplicate_metadata(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                content=b'{"issuer":"https://auth.example.test/application/o/vulnweave/","issuer":"https://evil/"}',
                headers={"content-type": "application/json"},
            )
        return duplicate.handler(request)

    provider = OidcProvider(
        OidcConfig(
            "https://vulnweave.example.test",
            ISSUER,
            CLIENT_ID,
            SecretStr("secret"),
        ),
        httpx.Client(transport=httpx.MockTransport(duplicate_metadata)),
    )
    with pytest.raises(OidcProviderError):
        provider.authorization_url(STATE, NONCE, CHALLENGE)

    token = jwt.encode(
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "authentik-subject-123",
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
            "nonce": NONCE,
            "roles": "ReadOnly",
        },
        PRIVATE_KEY,
        algorithm="RS256",
        headers={"kid": "key-1", "jku": "https://evil.example.test/keys"},
    )
    with pytest.raises(OidcProviderError):
        _provider(MockOidc(token=token)).exchange("code", VERIFIER, NONCE)
