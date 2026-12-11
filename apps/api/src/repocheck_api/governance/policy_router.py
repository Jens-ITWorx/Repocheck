"""Policy versions, audited activation and explainable evaluations (G01)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from repocheck_api.identity.auth import Actor, current_actor

router = APIRouter(tags=["policies"])
_READ_ROLES = frozenset(
    {"viewer", "developer", "security_analyst", "project_owner", "administrator"}
)
_BODY_LIMIT = 8192
_PATH = re.compile(
    r"/api/v1/(?:policies(?:/[^/]+)?|policy-evaluations(?:/[^/]+){0,2}"
    r"|releases/(?:readiness|exception-expiry|evaluations(?:/[^/]+){0,2}))\Z"
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


class PolicyApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


_MESSAGES = {
    "POLICY_AUTHENTICATION_REQUIRED": "Authentication required.",
    "POLICY_ACCESS_DENIED": "Policy access is not permitted.",
    "POLICY_AUTHENTICATION_UNAVAILABLE": "Authentication could not be completed.",
    "POLICY_INVALID_REQUEST": "The policy request is invalid.",
    "POLICY_DEFINITION_INVALID": "The policy definition does not match the typed policy schema.",
    "POLICY_VERSION_EXISTS": "A policy version with this name already exists.",
    "POLICY_ACTIVATION_CONFLICT": "The active policy changed; reload and try again.",
    "POLICY_ALREADY_ACTIVE": "This policy version is already active.",
    "POLICY_NOT_FOUND": "The requested resource was not found.",
    "POLICY_SCAN_NOT_FOUND": "Both scans must exist in this organisation.",
    "POLICY_EVALUATION_PAUSED": "Policy evaluation is temporarily paused.",
    "POLICY_INTEGRITY_ERROR": "Policy data could not be verified.",
    "POLICY_INTERNAL_ERROR": "The policy request could not be completed.",
    "POLICY_METHOD_NOT_ALLOWED": "The policy endpoint does not support this method.",
}


def is_policy_path(path: str) -> bool:
    return _PATH.fullmatch(path) is not None


def _request_id(request: Request) -> str:
    request_id = getattr(request.state, "policy_request_id", None)
    if request_id is None:
        request_id = str(uuid.uuid7())
        request.state.policy_request_id = request_id
    return str(request_id)


def _response_headers(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = _request_id(request)


def policy_error_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    if isinstance(exc, PolicyApiError):
        code, status_code = exc.code, exc.status_code
    elif isinstance(exc, StarletteHTTPException):
        status_code = exc.status_code
        code = (
            "POLICY_METHOD_NOT_ALLOWED"
            if status_code == 405
            else "POLICY_NOT_FOUND"
            if status_code == 404
            else "POLICY_INVALID_REQUEST"
        )
    else:
        code, status_code = "POLICY_INTERNAL_ERROR", 500
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": _MESSAGES[code],
                "requestId": request_id,
                "details": {},
            }
        },
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


class _Dto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PolicyVersionBody(_Dto):
    schemaVersion: Literal["policy-version-registration-v1"]
    definition: dict[str, object]


class PolicyActivationBody(_Dto):
    schemaVersion: Literal["policy-activation-v1"]
    policyVersionId: str = Field(min_length=36, max_length=36)
    expectedSequence: int = Field(strict=True, ge=0)


class PolicyEvaluationBody(_Dto):
    schemaVersion: Literal["policy-evaluation-request-v1"]
    targetScanId: str = Field(min_length=36, max_length=36)
    baselineScanId: str = Field(min_length=36, max_length=36)


def policy_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_repocheck_user: str | None = Header(default=None),
) -> Actor:
    try:
        return current_actor(request, authorization, x_repocheck_user)
    except HTTPException as exc:
        if exc.status_code == 401:
            raise PolicyApiError(401, "POLICY_AUTHENTICATION_REQUIRED") from None
        raise PolicyApiError(403, "POLICY_ACCESS_DENIED") from None
    except Exception:
        raise PolicyApiError(503, "POLICY_AUTHENTICATION_UNAVAILABLE") from None


def _require_read(actor: Actor) -> None:
    if not (
        actor.actor_type == "user"
        and actor.role in _READ_ROLES
        or actor.actor_type == "service"
        and "policy:read" in actor.scopes
    ):
        raise PolicyApiError(403, "POLICY_ACCESS_DENIED")


def _require_admin(actor: Actor) -> None:
    from repocheck_api.governance.policy import POLICY_ADMIN_ROLES

    if actor.actor_type != "user" or actor.role not in POLICY_ADMIN_ROLES:
        raise PolicyApiError(403, "POLICY_ACCESS_DENIED")


def _require_evaluate(actor: Actor) -> None:
    from repocheck_api.governance.policy import EVALUATE_ROLES

    if not (
        actor.actor_type == "user"
        and actor.role in EVALUATE_ROLES
        or actor.actor_type == "service"
        and "policy:evaluate" in actor.scopes
    ):
        raise PolicyApiError(403, "POLICY_ACCESS_DENIED")


def _uuid(value: str) -> str:
    if not _UUID.fullmatch(value):
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
    return value


def _query(request: Request, allowed: frozenset[str]) -> dict[str, str]:
    items = request.query_params.multi_items()
    keys = [key for key, _ in items]
    if len(set(keys)) != len(keys) or not set(keys) <= allowed:
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
    return dict(items)


def _kind(values: dict[str, str]) -> str:
    kind = values.get("kind", "pull_request")
    if kind not in ("pull_request", "release", "estate"):
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
    return kind


def _digest(value: str | None) -> str:
    if value is None or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
    return value


def _bounded_int(value: str | None, *, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if not value.isdigit() or len(value) > 6 or not minimum <= int(value) <= maximum:
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
    return int(value)


def _run(
    request: Request, operation: Callable[[Session], dict[str, object]]
) -> dict[str, object]:
    from repocheck_api.governance.policy import PolicyError

    try:
        with request.app.state.session_factory() as session, session.begin():
            # Reads may insert the immutable built-in versions on first use.
            return operation(session)
    except PolicyError as exc:
        raise PolicyApiError(exc.status_code, exc.code) from None


async def _body[T: BaseModel](request: Request, model: type[T]) -> T:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _BODY_LIMIT:
            raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
        body.extend(chunk)
    try:

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError("Duplicate key")
            return dict(pairs)

        return model.model_validate(json.loads(body, object_pairs_hook=unique_object))
    except ValueError, ValidationError, RecursionError:
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST") from None


def _schema(model: type[BaseModel]) -> dict[str, object]:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": model.model_json_schema()}},
        }
    }


@router.get("/api/v1/policies")
def policies(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_read(actor)
    kind = _kind(_query(request, frozenset({"kind"})))
    from repocheck_api.governance.policy import list_policies

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_policies(
            session, organisation_id=actor.organisation_id, kind=kind
        ),
    )


@router.post(
    "/api/v1/policies/versions",
    status_code=201,
    openapi_extra=_schema(PolicyVersionBody),
)
async def register_version(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_admin(actor)
    _query(request, frozenset())
    body = await _body(request, PolicyVersionBody)
    from repocheck_api.governance.policy import register_policy_version

    _response_headers(request, response)
    return _run(
        request,
        lambda session: register_policy_version(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            definition=body.definition,
            request_id=_request_id(request),
        ),
    )


@router.get("/api/v1/policies/activations")
def activations(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_read(actor)
    kind = _kind(_query(request, frozenset({"kind"})))
    from repocheck_api.governance.policy import list_activations

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_activations(
            session, organisation_id=actor.organisation_id, kind=kind
        ),
    )


@router.post(
    "/api/v1/policies/activations",
    status_code=201,
    openapi_extra=_schema(PolicyActivationBody),
)
async def activate(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_admin(actor)
    _query(request, frozenset())
    body = await _body(request, PolicyActivationBody)
    version_id = _uuid(body.policyVersionId)
    from repocheck_api.governance.policy import activate_policy_version

    _response_headers(request, response)
    return _run(
        request,
        lambda session: activate_policy_version(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            actor_role=actor.role,
            policy_version_id=version_id,
            expected_sequence=body.expectedSequence,
            request_id=_request_id(request),
        ),
    )


@router.get("/api/v1/policy-evaluations")
def evaluations(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_read(actor)
    values = _query(
        request, frozenset({"targetScanId", "baselineScanId", "offset", "limit"})
    )
    target = values.get("targetScanId")
    baseline = values.get("baselineScanId")
    target_id = None if target is None else _uuid(target)
    baseline_id = None if baseline is None else _uuid(baseline)
    if baseline_id is not None and (target_id is None or target_id == baseline_id):
        raise PolicyApiError(400, "POLICY_INVALID_REQUEST")
    offset = _bounded_int(values.get("offset"), default=0, minimum=0, maximum=100_000)
    limit = _bounded_int(values.get("limit"), default=25, minimum=1, maximum=100)
    from repocheck_api.governance.policy import list_policy_evaluations

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_policy_evaluations(
            session,
            organisation_id=actor.organisation_id,
            target_scan_id=target_id,
            baseline_scan_id=baseline_id,
            offset=offset,
            limit=limit,
        ),
    )


@router.post(
    "/api/v1/policy-evaluations",
    status_code=201,
    openapi_extra=_schema(PolicyEvaluationBody),
)
async def evaluate(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_evaluate(actor)
    if not request.app.state.settings.policy_evaluation_enabled:
        raise PolicyApiError(503, "POLICY_EVALUATION_PAUSED")
    _query(request, frozenset())
    body = await _body(request, PolicyEvaluationBody)
    target_id, baseline_id = _uuid(body.targetScanId), _uuid(body.baselineScanId)
    from repocheck_api.governance.policy import evaluate_policy

    _response_headers(request, response)
    return _run(
        request,
        lambda session: evaluate_policy(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            target_scan_id=target_id,
            baseline_scan_id=baseline_id,
            request_id=_request_id(request),
        ),
    )


@router.get("/api/v1/policy-evaluations/{evaluation_id}")
def evaluation(
    evaluation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    selected = _uuid(evaluation_id)
    from repocheck_api.governance.policy import get_policy_evaluation

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_policy_evaluation(
            session, organisation_id=actor.organisation_id, evaluation_id=selected
        ),
    )


@router.get("/api/v1/policy-evaluations/{evaluation_id}/replay")
def replay(
    evaluation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    selected = _uuid(evaluation_id)
    from repocheck_api.governance.policy import replay_policy_evaluation

    _response_headers(request, response)
    return _run(
        request,
        lambda session: replay_policy_evaluation(
            session, organisation_id=actor.organisation_id, evaluation_id=selected
        ),
    )


class ReleaseEvaluationBody(_Dto):
    schemaVersion: Literal["release-evaluation-request-v1"]
    artifactDigest: str = Field(min_length=71, max_length=71)


@router.get("/api/v1/releases/readiness")
def readiness(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_read(actor)
    digest = _digest(
        _query(request, frozenset({"artifactDigest"})).get("artifactDigest")
    )
    from repocheck_api.governance.release import release_readiness

    _response_headers(request, response)
    return _run(
        request,
        lambda session: release_readiness(
            session, organisation_id=actor.organisation_id, digest=digest
        ),
    )


@router.post(
    "/api/v1/releases/evaluations",
    status_code=201,
    openapi_extra=_schema(ReleaseEvaluationBody),
)
async def record_release(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_evaluate(actor)
    if not request.app.state.settings.policy_evaluation_enabled:
        raise PolicyApiError(503, "POLICY_EVALUATION_PAUSED")
    _query(request, frozenset())
    body = await _body(request, ReleaseEvaluationBody)
    digest = _digest(body.artifactDigest)
    from repocheck_api.governance.release import evaluate_release_readiness

    _response_headers(request, response)
    return _run(
        request,
        lambda session: evaluate_release_readiness(
            session,
            organisation_id=actor.organisation_id,
            actor_type=actor.actor_type,
            actor_id=actor.actor_id,
            digest=digest,
            request_id=_request_id(request),
        ),
    )


@router.get("/api/v1/releases/evaluations")
def release_evaluations(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_read(actor)
    values = _query(request, frozenset({"artifactDigest", "offset", "limit"}))
    raw = values.get("artifactDigest")
    digest = None if raw is None else _digest(raw)
    offset = _bounded_int(values.get("offset"), default=0, minimum=0, maximum=100_000)
    limit = _bounded_int(values.get("limit"), default=25, minimum=1, maximum=100)
    from repocheck_api.governance.release import list_release_evaluations

    _response_headers(request, response)
    return _run(
        request,
        lambda session: list_release_evaluations(
            session,
            organisation_id=actor.organisation_id,
            digest=digest,
            offset=offset,
            limit=limit,
        ),
    )


@router.get("/api/v1/releases/evaluations/{evaluation_id}")
def release_evaluation(
    evaluation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    selected = _uuid(evaluation_id)
    from repocheck_api.governance.release import get_release_evaluation

    _response_headers(request, response)
    return _run(
        request,
        lambda session: get_release_evaluation(
            session, organisation_id=actor.organisation_id, evaluation_id=selected
        ),
    )


@router.get("/api/v1/releases/evaluations/{evaluation_id}/replay")
def release_replay(
    evaluation_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    selected = _uuid(evaluation_id)
    from repocheck_api.governance.release import replay_release_evaluation

    _response_headers(request, response)
    return _run(
        request,
        lambda session: replay_release_evaluation(
            session, organisation_id=actor.organisation_id, evaluation_id=selected
        ),
    )


@router.get("/api/v1/releases/exception-expiry")
def exception_expiry(
    request: Request, response: Response, actor: Actor = Depends(policy_actor)
) -> dict[str, object]:
    _require_read(actor)
    _query(request, frozenset())
    from repocheck_api.governance.release import exception_expiry_overview

    _response_headers(request, response)
    return _run(
        request,
        lambda session: exception_expiry_overview(
            session, organisation_id=actor.organisation_id
        ),
    )


__all__ = ["PolicyApiError", "is_policy_path", "policy_error_handler", "router"]
