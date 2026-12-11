from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from repocheck_api.identity.browser_sessions import (
    BINDING_COOKIE,
    SESSION_COOKIE,
    csrf_token,
    hash_session_secret,
    issue_browser_session,
    provider_role_allows,
    resolve_browser_actor,
    revoke_browser_session,
    valid_cookie_secret,
)
from repocheck_api.identity.oidc_provider import OidcProviderError
from repocheck_api.models import (
    FederatedIdentity,
    OidcLoginTransaction,
    OrganisationMembership,
    User,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])

_OPAQUE_VALUE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_CSRF_VALUE = re.compile(r"^[0-9a-f]{64}$")
_MAX_CALLBACK_BYTES = 4096
_MAX_COOKIE_HEADER_BYTES = 8192
_MAX_PENDING_PER_BINDING = 3
_MAX_PENDING_GLOBAL = 1000
_MAX_LOGIN_STARTS_PER_MINUTE = 30
_LOGIN_RATE_WINDOW = timedelta(seconds=60)
_CLEANUP_LIMIT = 100
_PG_LOGIN_CAPACITY_LOCK = 0x56574F494443


class SsoApiError(Exception):
    """Safe, fixed-message error for browser authentication endpoints."""

    def __init__(self, status_code: int, code: str) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code


_ERROR_MESSAGES = {
    "AUTHENTICATION_UNAVAILABLE": "The sign-in service is unavailable.",
    "AUTHENTICATION_REQUIRED": "Sign-in is required.",
    "SIGN_IN_FAILED": "Sign-in could not be completed.",
    "INVALID_AUTH_REQUEST": "The authentication request is invalid.",
    "CSRF_REJECTED": "The sign-out request could not be verified.",
    "LOGIN_RATE_LIMITED": "Too many sign-in attempts. Try again shortly.",
}


async def sso_error_handler(request: Request, exc: Exception) -> JSONResponse:
    del request
    if isinstance(exc, SsoApiError):
        status_code = exc.status_code
        code = exc.code
    else:
        status_code = 500
        code = "AUTHENTICATION_UNAVAILABLE"
    return JSONResponse(
        {
            "error": {
                "code": code,
                "message": _ERROR_MESSAGES.get(code, _ERROR_MESSAGES["SIGN_IN_FAILED"]),
                "details": {},
            }
        },
        status_code=status_code,
        headers=_no_store_headers(),
    )


def _no_store_headers() -> dict[str, str]:
    return {
        "cache-control": "no-store",
        "pragma": "no-cache",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
    }


def _configured(request: Request) -> Any:
    config = request.app.state.oidc_config
    provider = request.app.state.oidc_provider
    if config is None or provider is None:
        raise SsoApiError(503, "AUTHENTICATION_UNAVAILABLE")
    return config, provider


def _reject_authorization_header(request: Request) -> None:
    if request.headers.getlist("authorization"):
        raise SsoApiError(401, "AUTHENTICATION_REQUIRED")


def _canonical_uuid(value: str) -> bool:
    try:
        return str(UUID(value)) == value
    except TypeError, ValueError:
        return False


def _parse_organisation_query(request: Request) -> str | None:
    raw = request.scope.get("query_string", b"")
    if not isinstance(raw, bytes) or len(raw) > 1024:
        raise SsoApiError(400, "INVALID_AUTH_REQUEST")
    try:
        pairs = parse_qsl(
            raw.decode("ascii"),
            keep_blank_values=True,
            strict_parsing=True,
            encoding="utf-8",
            errors="strict",
            max_num_fields=2,
        )
    except UnicodeDecodeError, ValueError:
        raise SsoApiError(400, "INVALID_AUTH_REQUEST") from None
    if not pairs:
        return None
    if len(pairs) != 1 or pairs[0][0] != "organisationId":
        raise SsoApiError(400, "INVALID_AUTH_REQUEST")
    value = pairs[0][1]
    if not _canonical_uuid(value):
        raise SsoApiError(400, "INVALID_AUTH_REQUEST")
    return value


def _read_auth_cookies(request: Request) -> dict[str, str | None]:
    values: dict[str, list[str]] = {SESSION_COOKIE: [], BINDING_COOKIE: []}
    cookie_headers = request.headers.getlist("cookie")
    if sum(len(header) for header in cookie_headers) > _MAX_COOKIE_HEADER_BYTES:
        raise SsoApiError(401, "AUTHENTICATION_REQUIRED")
    for header in cookie_headers:
        for part in header.split(";"):
            name, separator, value = part.partition("=")
            if not separator:
                continue
            key = name.strip()
            if key not in values:
                continue
            values[key].append(value.strip())

    result: dict[str, str | None] = {}
    for name, candidates in values.items():
        if len(candidates) > 1:
            raise SsoApiError(401, "AUTHENTICATION_REQUIRED")
        if not candidates:
            result[name] = None
            continue
        candidate = candidates[0]
        if not valid_cookie_secret(candidate):
            raise SsoApiError(401, "AUTHENTICATION_REQUIRED")
        result[name] = candidate
    return result


def _cookie_header(name: str, value: str, *, max_age: int) -> str:
    return f"{name}={value}; Max-Age={max_age}; Path=/; Secure; HttpOnly; SameSite=Lax"


def _clear_cookie_header(name: str) -> str:
    return f"{name}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"


def _session_factory(request: Request) -> Any:
    return request.app.state.session_factory


def _hash_opaque(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _lock_login_capacity(session: Session) -> None:
    if session.get_bind().dialect.name == "postgresql":
        session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": _PG_LOGIN_CAPACITY_LOCK},
        )


def _cleanup_transactions(session: Session, now: datetime) -> None:
    expired = (
        select(OidcLoginTransaction.state_hash)
        .where(OidcLoginTransaction.expires_at <= now)
        .order_by(OidcLoginTransaction.expires_at, OidcLoginTransaction.state_hash)
        .limit(_CLEANUP_LIMIT)
    )
    session.execute(
        delete(OidcLoginTransaction).where(OidcLoginTransaction.state_hash.in_(expired))
    )


def _store_login_transaction(
    session: Session,
    *,
    state: str,
    binding: str,
    nonce: str,
    verifier: str,
    organisation_id: str | None,
    now: datetime,
    expires_at: datetime,
) -> None:
    _lock_login_capacity(session)
    _cleanup_transactions(session, now)
    recent_starts = session.scalar(
        select(func.count())
        .select_from(OidcLoginTransaction)
        .where(OidcLoginTransaction.created_at > now - _LOGIN_RATE_WINDOW)
    )
    if int(recent_starts or 0) >= _MAX_LOGIN_STARTS_PER_MINUTE:
        raise SsoApiError(429, "LOGIN_RATE_LIMITED")

    binding_hash = hash_session_secret(binding)
    pending_for_binding = session.scalar(
        select(func.count())
        .select_from(OidcLoginTransaction)
        .where(
            OidcLoginTransaction.binding_hash == binding_hash,
            OidcLoginTransaction.expires_at > now,
            OidcLoginTransaction.consumed_at.is_(None),
        )
    )
    pending_total = session.scalar(
        select(func.count())
        .select_from(OidcLoginTransaction)
        .where(
            OidcLoginTransaction.expires_at > now,
            OidcLoginTransaction.consumed_at.is_(None),
        )
    )
    if (
        int(pending_for_binding or 0) >= _MAX_PENDING_PER_BINDING
        or int(pending_total or 0) >= _MAX_PENDING_GLOBAL
    ):
        raise SsoApiError(503, "AUTHENTICATION_UNAVAILABLE")
    session.add(
        OidcLoginTransaction(
            state_hash=_hash_opaque(state),
            binding_hash=binding_hash,
            nonce=nonce,
            pkce_verifier=verifier,
            requested_organisation_id=organisation_id,
            created_at=now,
            expires_at=expires_at,
        )
    )
    session.flush()


def _consume_login_transaction(
    session: Session,
    *,
    state: str,
    binding: str,
    now: datetime,
) -> tuple[str, str, str | None] | None:
    result = session.execute(
        update(OidcLoginTransaction)
        .where(
            OidcLoginTransaction.state_hash == _hash_opaque(state),
            OidcLoginTransaction.binding_hash == hash_session_secret(binding),
            OidcLoginTransaction.created_at <= now,
            OidcLoginTransaction.expires_at > now,
            OidcLoginTransaction.consumed_at.is_(None),
        )
        .values(consumed_at=now)
        .returning(
            OidcLoginTransaction.nonce,
            OidcLoginTransaction.pkce_verifier,
            OidcLoginTransaction.requested_organisation_id,
        )
    )
    row = result.one_or_none()
    if row is None:
        return None
    return row.nonce, row.pkce_verifier, row.requested_organisation_id


def _callback_value(value: object, *, minimum: int, maximum: int) -> bool:
    return (
        isinstance(value, str)
        and minimum <= len(value) <= maximum
        and value == value.strip()
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    )


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


async def _parse_callback_body(request: Request) -> tuple[str, str]:
    content_types = request.headers.getlist("content-type")
    if (
        len(content_types) != 1
        or content_types[0].split(";", 1)[0].strip().lower() != "application/json"
    ):
        raise SsoApiError(400, "SIGN_IN_FAILED")
    content_lengths = request.headers.getlist("content-length")
    if len(content_lengths) > 1:
        raise SsoApiError(400, "SIGN_IN_FAILED")
    if content_lengths:
        length = content_lengths[0]
        if (
            not length.isascii()
            or not length.isdecimal()
            or len(length) > 10
            or int(length) > _MAX_CALLBACK_BYTES
        ):
            raise SsoApiError(400, "SIGN_IN_FAILED")

    chunks: list[bytes] = []
    size = 0
    try:
        async for chunk in request.stream():
            size += len(chunk)
            if size > _MAX_CALLBACK_BYTES:
                raise SsoApiError(400, "SIGN_IN_FAILED")
            chunks.append(chunk)
    except SsoApiError:
        raise
    except Exception:
        raise SsoApiError(400, "SIGN_IN_FAILED") from None

    def reject_constant(_: str) -> None:
        raise ValueError

    try:
        body = json.loads(
            b"".join(chunks).decode("utf-8"),
            object_pairs_hook=_strict_pairs,
            parse_constant=reject_constant,
        )
    except UnicodeDecodeError, ValueError, json.JSONDecodeError:
        raise SsoApiError(400, "SIGN_IN_FAILED") from None
    if not isinstance(body, dict) or set(body) != {"code", "state"}:
        raise SsoApiError(400, "SIGN_IN_FAILED")
    code = body["code"]
    state = body["state"]
    if (
        not _callback_value(code, minimum=1, maximum=2048)
        or not isinstance(state, str)
        or not _OPAQUE_VALUE.fullmatch(state)
    ):
        raise SsoApiError(400, "SIGN_IN_FAILED")
    return code, state


def _verified_org_membership(
    session: Session,
    *,
    issuer: str,
    subject: str,
    provider_role: str,
    requested_organisation_id: str | None,
) -> tuple[User, FederatedIdentity, str] | None:
    row = session.execute(
        select(FederatedIdentity, User)
        .join(User, User.id == FederatedIdentity.user_id)
        .where(FederatedIdentity.issuer == issuer, FederatedIdentity.subject == subject)
    ).one_or_none()
    if row is None:
        return None
    federated_identity, user = row
    if user.disabled_at is not None:
        return None

    memberships = list(
        session.scalars(
            select(OrganisationMembership).where(
                OrganisationMembership.user_id == user.id
            )
        )
    )
    eligible = [
        item for item in memberships if provider_role_allows(provider_role, item.role)
    ]
    if requested_organisation_id is not None:
        eligible = [
            item
            for item in eligible
            if item.organisation_id == requested_organisation_id
        ]
    if len(eligible) != 1:
        return None
    return user, federated_identity, eligible[0].organisation_id


@router.get("/config")
def config_status(request: Request) -> Response:
    return JSONResponse(
        {"enabled": request.app.state.oidc_config is not None},
        headers=_no_store_headers(),
    )


@router.get("/login")
def login(request: Request) -> Response:
    config, provider = _configured(request)
    _reject_authorization_header(request)
    requested_organisation_id = _parse_organisation_query(request)
    cookies = _read_auth_cookies(request)
    binding = cookies[BINDING_COOKIE] or secrets.token_urlsafe(32)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(32)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )

    try:
        location = provider.authorization_url(state, nonce, challenge)
        now = datetime.now(UTC)
        with _session_factory(request)() as session, session.begin():
            _store_login_transaction(
                session,
                state=state,
                binding=binding,
                nonce=nonce,
                verifier=verifier,
                organisation_id=requested_organisation_id,
                now=now,
                expires_at=now + timedelta(seconds=config.transaction_seconds),
            )
    except SsoApiError:
        raise
    except IntegrityError:
        raise SsoApiError(503, "AUTHENTICATION_UNAVAILABLE") from None
    except OidcProviderError:
        raise SsoApiError(503, "AUTHENTICATION_UNAVAILABLE") from None
    except Exception:
        raise SsoApiError(503, "AUTHENTICATION_UNAVAILABLE") from None

    return Response(
        status_code=302,
        headers={
            **_no_store_headers(),
            "location": location,
            "set-cookie": _cookie_header(
                BINDING_COOKIE, binding, max_age=config.transaction_seconds
            ),
        },
    )


@router.post("/callback/authentik")
async def callback(request: Request) -> Response:
    config, provider = _configured(request)
    _reject_authorization_header(request)
    cookies = _read_auth_cookies(request)
    binding = cookies[BINDING_COOKIE]
    if binding is None:
        raise SsoApiError(401, "SIGN_IN_FAILED")
    code, state = await _parse_callback_body(request)
    now = datetime.now(UTC)

    try:
        with _session_factory(request)() as session, session.begin():
            transaction = _consume_login_transaction(
                session, state=state, binding=binding, now=now
            )
            if transaction is None:
                raise SsoApiError(401, "SIGN_IN_FAILED")
        nonce, verifier, requested_organisation_id = transaction
        verified = provider.exchange(code, verifier, nonce)
    except SsoApiError:
        raise
    except OidcProviderError:
        raise SsoApiError(401, "SIGN_IN_FAILED") from None
    except Exception:
        raise SsoApiError(503, "AUTHENTICATION_UNAVAILABLE") from None

    try:
        with _session_factory(request)() as session, session.begin():
            resolved = _verified_org_membership(
                session,
                issuer=config.issuer,
                subject=verified.subject,
                provider_role=verified.provider_role,
                requested_organisation_id=requested_organisation_id,
            )
            if resolved is None:
                raise SsoApiError(401, "SIGN_IN_FAILED")
            user, federated_identity, organisation_id = resolved
            raw_session, _ = issue_browser_session(
                session,
                user=user,
                federated_identity=federated_identity,
                organisation_id=organisation_id,
                provider_role=verified.provider_role,
                token_expires_at=verified.expires_at,
                config=config,
                now=now,
            )
    except SsoApiError:
        raise
    except Exception:
        raise SsoApiError(401, "SIGN_IN_FAILED") from None

    response = Response(
        status_code=302,
        headers={
            **_no_store_headers(),
            "location": f"{config.public_origin}/",
            "set-cookie": _cookie_header(
                SESSION_COOKIE, raw_session, max_age=config.session_seconds
            ),
        },
    )
    response.headers.append("set-cookie", _clear_cookie_header(BINDING_COOKIE))
    return response


@router.get("/session")
def browser_session(request: Request) -> Response:
    config, _ = _configured(request)
    _reject_authorization_header(request)
    cookies = _read_auth_cookies(request)
    raw_session = cookies[SESSION_COOKIE]
    if raw_session is None:
        raise SsoApiError(401, "AUTHENTICATION_REQUIRED")
    with _session_factory(request)() as session:
        identity = resolve_browser_actor(session, raw_session, config)
    if identity is None:
        raise SsoApiError(401, "AUTHENTICATION_REQUIRED")
    return JSONResponse(
        {"csrfToken": csrf_token(raw_session)}, headers=_no_store_headers()
    )


def _csrf_valid(request: Request, config: Any, raw_session: str) -> bool:
    origins = request.headers.getlist("origin")
    supplied_values = request.headers.getlist("x-csrf-token")
    if (
        len(origins) != 1
        or origins[0] != config.public_origin
        or len(supplied_values) != 1
    ):
        return False
    supplied = supplied_values[0]
    if not _CSRF_VALUE.fullmatch(supplied):
        return False
    expected = csrf_token(raw_session)
    try:
        supplied_bytes = supplied.encode("ascii")
        expected_bytes = expected.encode("ascii")
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(supplied_bytes, expected_bytes)


@router.post("/logout")
def logout(request: Request) -> Response:
    config, _ = _configured(request)
    _reject_authorization_header(request)
    cookies = _read_auth_cookies(request)
    raw_session = cookies[SESSION_COOKIE]
    if raw_session is None:
        raise SsoApiError(401, "AUTHENTICATION_REQUIRED")
    if not _csrf_valid(request, config, raw_session):
        raise SsoApiError(403, "CSRF_REJECTED")
    now = datetime.now(UTC)
    with _session_factory(request)() as session, session.begin():
        identity = resolve_browser_actor(session, raw_session, config, now=now)
        if identity is None or not revoke_browser_session(
            session, raw_session, now=now
        ):
            raise SsoApiError(401, "AUTHENTICATION_REQUIRED")
    return Response(
        status_code=204,
        headers={
            **_no_store_headers(),
            "set-cookie": _clear_cookie_header(SESSION_COOKIE),
        },
    )


@router.api_route(
    "/{unmatched:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
def unsupported_auth_route(unmatched: str) -> Response:
    del unmatched
    raise SsoApiError(404, "AUTHENTICATION_UNAVAILABLE")
