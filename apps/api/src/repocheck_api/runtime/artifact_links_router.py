"""Human-only, stateless content proof query; no evidence/registry ingestion."""

from fastapi import APIRouter, Depends, Request, Response
from starlette.concurrency import run_in_threadpool

from repocheck_api.identity.auth import Actor

from .artifact_links import (
    BODY_LIMIT,
    LinkQuery,
    LinkResult,
    PagedLinkResult,
    SelectedSbomLinkResult,
    read_links,
)
from .router import _body, _headers, _query, _run, _schema, _uuid, human_actor

router = APIRouter(tags=["runtime-artifact-links"])


@router.post(
    "/api/v1/collectors/{collector_id}/inventory/snapshots/{snapshot_id}/artifact-links/query",
    response_model=LinkResult | PagedLinkResult | SelectedSbomLinkResult,
    openapi_extra=_schema(LinkQuery),
)
async def query_links(
    collector_id: str,
    snapshot_id: str,
    request: Request,
    response: Response,
    actor: Actor = Depends(human_actor),
):
    _query(request)
    collector, snapshot = _uuid(collector_id), _uuid(snapshot_id)
    body = await _body(request, LinkQuery, limit=BODY_LIMIT)
    _headers(request, response)
    return await run_in_threadpool(
        _run,
        request,
        lambda session: read_links(session, actor, collector, snapshot, body),
    )
