"""Human metadata reads and a dedicated, qualification-scoped machine protocol."""

from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from repocheck_api.models import LabExecutionQualification
from repocheck_api.runtime.service import _lock_org

from . import (
    execution_jobs as jobs,
)
from . import (
    execution_profiles as profiles,
)
from . import (
    execution_qualification as qualification,
)
from . import (
    execution_schemas as schemas,
)
from .core import LabError
from .router import _headers, _query, _run, _store, _uuid, lab_actor

BASE = "/api/v1/lab"
router = APIRouter(tags=["lab-execution"])


def _page(request):
    q = _query(request, frozenset({"limit", "offset"}))
    values = [q.get("limit", "25"), q.get("offset", "0")]
    if any(re.fullmatch(r"[0-9]{1,6}", v) is None for v in values):
        raise LabError(400, "LAB_INVALID_REQUEST")
    limit, offset = map(int, values)
    if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
        raise LabError(400, "LAB_INVALID_REQUEST")
    return limit, offset


async def _body(request, model, maximum=2097152):
    _query(request)
    if (
        request.headers.get("content-type", "").split(";")[0].strip().lower()
        != "application/json"
    ):
        raise LabError(400, "LAB_INVALID_REQUEST")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > maximum:
            raise LabError(413, "LAB_BODY_TOO_LARGE")
        raw.extend(chunk)
    try:

        def unique(pairs):
            if len({k for k, _ in pairs}) != len(pairs):
                raise ValueError
            return dict(pairs)

        return model.model_validate(
            json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=unique,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
            )
        )
    except ValueError, TypeError, RecursionError:
        raise LabError(400, "LAB_INVALID_REQUEST") from None


@router.get(BASE + "/execution-profiles")
def list_profiles(request: Request, response: Response, actor=Depends(lab_actor)):
    _headers(response)
    limit, offset = _page(request)
    return _run(
        request,
        actor,
        lambda s, store: profiles.listing(
            s, actor, request.app.state.settings, store, limit, offset
        ),
    )


@router.post(BASE + "/execution-profiles", status_code=201)
async def create_profile(
    request: Request, response: Response, actor=Depends(lab_actor)
):
    body = await _body(request, schemas.RegisterProfile, 65536)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda s, store: profiles.register(
            s, actor, body, request.app.state.settings, store
        ),
        write=True,
    )


@router.get(BASE + "/execution-qualifications")
def list_qualifications(request: Request, response: Response, actor=Depends(lab_actor)):
    _headers(response)
    limit, offset = _page(request)
    return _run(
        request,
        actor,
        lambda s, store: qualification.listing(
            s, actor, request.app.state.settings, store, limit, offset
        ),
    )


@router.post(BASE + "/execution-qualifications", status_code=201)
async def import_qualification(
    request: Request, response: Response, actor=Depends(lab_actor)
):
    body = await _body(request, schemas.ImportQualification, 65536)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda s, store: qualification.import_qualification(
            s, actor, body, request.app.state.settings, store
        ),
        write=True,
    )


@router.post(BASE + "/execution-qualifications/{identifier}/revoke")
async def revoke_qualification(
    identifier: str, request: Request, response: Response, actor=Depends(lab_actor)
):
    identifier = _uuid(identifier)
    await _body(request, schemas.Revoke, 1024)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda s, store: qualification.revoke(
            s, actor, identifier, request.app.state.settings, store
        ),
        write=True,
    )


@router.post(BASE + "/runs", status_code=201)
async def submit(request: Request, response: Response, actor=Depends(lab_actor)):
    body = await _body(request, schemas.Submit)
    _headers(response)
    value, created = await run_in_threadpool(
        _run,
        request,
        actor,
        lambda s, store: jobs.submit(s, actor, body, store, request.app.state.settings),
        write=True,
    )
    response.status_code = 201 if created else 200
    return value


@router.get(BASE + "/runs")
def list_runs(request: Request, response: Response, actor=Depends(lab_actor)):
    _headers(response)
    limit, offset = _page(request)
    return _run(
        request, actor, lambda s, store: jobs.listing(s, actor, store, limit, offset)
    )


@router.get(BASE + "/runs/{identifier}")
def detail(
    identifier: str, request: Request, response: Response, actor=Depends(lab_actor)
):
    _query(request)
    identifier = _uuid(identifier)
    _headers(response)
    return _run(
        request,
        actor,
        lambda s, store: jobs.dto(
            s, jobs._run(s, actor.organisation_id, identifier), store
        ),
    )


@router.get(BASE + "/runs/{identifier}/receipt")
def receipt(identifier: str, request: Request, actor=Depends(lab_actor)):
    _query(request)
    identifier = _uuid(identifier)
    raw = _run(
        request, actor, lambda s, store: jobs.receipt(s, actor, identifier, store)
    )
    return Response(
        content=raw,
        media_type="application/json",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="lab-run-{identifier}-receipt.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post(BASE + "/runs/{identifier}/cancel")
async def cancel(
    identifier: str, request: Request, response: Response, actor=Depends(lab_actor)
):
    identifier = _uuid(identifier)
    await _body(request, schemas.Cancel, 1024)
    _headers(response)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda s, store: jobs.cancel(s, actor, identifier, store),
        write=True,
    )


def _machine(request, operation):
    value = request.headers.get("authorization", "")
    if not value.startswith("Bearer "):
        raise LabError(401, "LAB_EXECUTOR_AUTHENTICATION_REQUIRED")
    try:
        with request.app.state.session_factory() as session, session.begin():
            row = qualification.credential(session, value[7:])
            _lock_org(session, row.organisation_id)
            row = session.scalar(
                select(LabExecutionQualification)
                .where(
                    LabExecutionQualification.organisation_id == row.organisation_id,
                    LabExecutionQualification.id == row.id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            result = operation(session, row, lambda: _store(request))
        # Acknowledgements are visible only after successful COMMIT.
        return result
    except LabError:
        raise
    except Exception:
        raise LabError(503, "LAB_REQUEST_UNAVAILABLE") from None


@router.post(BASE + "/executor/connect")
async def connect(request: Request, response: Response):
    body = await _body(request, schemas.Connect, 1024)
    _headers(response)
    return await run_in_threadpool(
        _machine,
        request,
        lambda s, q, store: jobs.connect(s, q, body, request.app.state.settings, store),
    )


@router.post(BASE + "/executor/claim")
async def claim(request: Request, response: Response):
    body = await _body(request, schemas.Claim, 1024)
    _headers(response)
    return await run_in_threadpool(
        _machine,
        request,
        lambda s, q, store: jobs.claim(s, q, body, request.app.state.settings, store),
    )


@router.post(BASE + "/executor/runs/{identifier}/renew")
async def renew(identifier: str, request: Request, response: Response):
    identifier = _uuid(identifier)
    body = await _body(request, schemas.Renew, 1024)
    _headers(response)
    return await run_in_threadpool(
        _machine,
        request,
        lambda s, q, store: jobs.renew(
            s, q, identifier, body, request.app.state.settings, store
        ),
    )


@router.post(BASE + "/executor/runs/{identifier}/report")
async def report(identifier: str, request: Request, response: Response):
    identifier = _uuid(identifier)
    body = await _body(request, schemas.Report, 65536)
    _headers(response)
    return await run_in_threadpool(
        _machine,
        request,
        lambda s, q, store: jobs.report(
            s, q, identifier, body, request.app.state.settings, store
        ),
    )


@router.post(BASE + "/executor/runs/{identifier}/fail")
async def fail(identifier: str, request: Request, response: Response):
    identifier = _uuid(identifier)
    body = await _body(request, schemas.Fail, 1024)
    _headers(response)
    return await run_in_threadpool(
        _machine,
        request,
        lambda s, q, store: jobs.fail(
            s, q, identifier, body, request.app.state.settings, store
        ),
    )
