from uuid import uuid4

from fastapi import APIRouter, Depends, Request, Response
from starlette.concurrency import run_in_threadpool

from repocheck_api.identity.auth import Actor

from . import estate_jobs, estate_schedule
from .estate_router import EstateApiError, _page, _run, _scope
from .estate_schedule_schemas import Job, JobList, Schedule, ScheduleRequest
from .policy_router import _body, _query, _uuid, policy_actor

router = APIRouter(tags=["estate-scheduler"])


def is_estate_schedule_path(path):
    parts = path.split("/")
    return parts[:4] == ["", "api", "v1", "collectors"] and (
        len(parts) == 6
        and parts[5] in {"estate-schedule", "estate-jobs"}
        or len(parts) == 7
        and parts[5] == "estate-jobs"
    )


@router.get(
    "/api/v1/collectors/{collector_id}/estate-schedule", response_model=Schedule
)
def schedule(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    _query(request, frozenset())
    return _run(
        request,
        actor,
        lambda session: estate_schedule.read_schedule(
            session, actor, _uuid(collector_id)
        ),
    )


@router.post(
    "/api/v1/collectors/{collector_id}/estate-schedule", response_model=Schedule
)
async def update(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    if actor.role != "administrator":
        raise EstateApiError(403, "ESTATE_ACCESS_DENIED")
    _query(request, frozenset())
    body = await _body(request, ScheduleRequest)
    identifier = _uuid(collector_id)
    return await run_in_threadpool(
        _run,
        request,
        actor,
        lambda session: estate_schedule.update_schedule(
            session, actor, identifier, body, str(uuid4())
        ),
    )


@router.get("/api/v1/collectors/{collector_id}/estate-jobs", response_model=JobList)
def jobs(
    collector_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    limit, offset = _page(request)
    return _run(
        request,
        actor,
        lambda session: estate_jobs.history(
            session, actor, _uuid(collector_id), limit, offset
        ),
    )


@router.get(
    "/api/v1/collectors/{collector_id}/estate-jobs/{job_id}", response_model=Job
)
def job_detail(
    collector_id: str,
    job_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(policy_actor),
):
    _scope(actor, response)
    _query(request, frozenset())
    collector, identifier = _uuid(collector_id), _uuid(job_id)
    return _run(
        request,
        actor,
        lambda session: estate_jobs.detail(session, actor, collector, identifier),
    )
