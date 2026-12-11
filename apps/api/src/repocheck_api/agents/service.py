"""Agent authorisation, tool calls and identity management (A01)."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import cast

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repocheck_api.identity.access import PROJECT_SUMMARY_SCOPE, bound_summary_project
from repocheck_api.identity.auth import Actor
from repocheck_api.models import ApiToken, AuditEvent, ServiceIdentity, new_id
from repocheck_api.settings import Settings

from .tasks import WRITE_SCOPE
from .tools import (
    BY_NAME,
    MESSAGES,
    RESULT_SCHEMA,
    TOOLS,
    UNTRUSTED_NOTICE,
    Tool,
    ToolError,
    project_summary,
)

AGENT_SCOPE = "agent:read"
AGENT_KIND = "agent"
PROJECT_SUMMARY_TOOL = "security.project.summary"
MAX_RESULT_BYTES = 64 * 1024


class AgentAccessError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


def authorise_agent(session: Session, actor: Actor) -> ServiceIdentity:
    """Require an enabled agent with an organisation read or bound summary scope."""
    if actor.actor_type != "service" or not {
        AGENT_SCOPE,
        PROJECT_SUMMARY_SCOPE,
    }.intersection(actor.scopes):
        raise AgentAccessError(403, "AGENT_ACCESS_DENIED")
    identity = session.scalar(
        select(ServiceIdentity).where(
            ServiceIdentity.organisation_id == actor.organisation_id,
            ServiceIdentity.id == actor.actor_id,
        )
    )
    if identity is None or identity.kind != AGENT_KIND or identity.disabled_at:
        raise AgentAccessError(403, "AGENT_ACCESS_DENIED")
    if (
        PROJECT_SUMMARY_SCOPE in actor.scopes
        and _summary_project(session, actor) is None
    ):
        raise AgentAccessError(403, "AGENT_ACCESS_DENIED")
    return identity


def _summary_project(session: Session, actor: Actor) -> str | None:
    if actor.scopes != (PROJECT_SUMMARY_SCOPE,):
        return None
    return bound_summary_project(
        session, organisation_id=actor.organisation_id, identity_id=actor.actor_id
    )


def _usable(tool: Tool, settings: Settings, actor: Actor) -> bool:
    if PROJECT_SUMMARY_SCOPE in actor.scopes and tool.name != PROJECT_SUMMARY_TOOL:
        return False
    if tool.name in settings.agent_tools_disabled or not all(
        getattr(settings, switch) for switch in tool.switches
    ):
        return False
    if tool.write:
        return settings.agent_writes_enabled and WRITE_SCOPE in actor.scopes
    return True


def enabled_tools(settings: Settings, actor: Actor) -> list[dict[str, object]]:
    """Only the tools this identity may call; write tools need agent:remediate."""
    return [
        {
            "name": tool.name,
            "title": tool.title,
            "description": "Finding counts and latest scan metadata for the bound project."
            if PROJECT_SUMMARY_SCOPE in actor.scopes
            else tool.description,
            "inputSchema": tool.input_schema,
            "annotations": {"readOnlyHint": not tool.write, "openWorldHint": False},
        }
        for tool in TOOLS
        if _usable(tool, settings, actor)
    ]


def call_tool(
    session: Session,
    *,
    settings: Settings,
    actor: Actor,
    name: str,
    arguments: object,
    request_id: str,
    validate_result: Callable[[dict[str, object]], None] | None = None,
) -> dict[str, object]:
    """Run one scoped tool and audit the call (tool name and outcome only)."""
    tool = BY_NAME.get(name)
    outcome = "ok"
    try:
        restricted = PROJECT_SUMMARY_SCOPE in actor.scopes
        if restricted and name != PROJECT_SUMMARY_TOOL:
            raise ToolError("ACCESS_DENIED")
        if tool is None:
            raise ToolError("UNKNOWN_TOOL")
        if (
            name in settings.agent_tools_disabled
            or (tool.write and not settings.agent_writes_enabled)
            or not all(getattr(settings, switch) for switch in tool.switches)
        ):
            raise ToolError("TOOL_DISABLED")
        if tool.write and WRITE_SCOPE not in actor.scopes:
            raise ToolError("ACCESS_DENIED")
        if restricted:
            project = _summary_project(session, actor)
            if project is None:
                raise ToolError("ACCESS_DENIED")
            data = project_summary(session, actor, arguments, bound_project=project)
        else:
            data = tool.handler(session, actor, arguments)
        result: dict[str, object] = {
            "schemaVersion": RESULT_SCHEMA,
            "tool": name,
            "notice": UNTRUSTED_NOTICE,
            "data": data,
        }
        if len(json.dumps(result, separators=(",", ":"))) > MAX_RESULT_BYTES:
            raise ToolError("RESULT_TOO_LARGE")
        if validate_result is not None:
            # Transport wrapping/escaping can exceed its limit even when the
            # inner result fits. Refuse before committing task/lesson writes.
            validate_result(result)
        # Read tools write nothing; lesson retrieval keeps its use-references.
        session.commit()
        return result
    except ToolError as exc:
        outcome = exc.code
        session.rollback()
        raise
    finally:
        with session.begin():
            session.add(
                AuditEvent(
                    id=new_id(),
                    organisation_id=actor.organisation_id,
                    actor_type=actor.actor_type,
                    actor_id=actor.actor_id,
                    action="agent.tool_called",
                    target_type="agent_tool",
                    target_id=None,
                    request_id=request_id,
                    # Arguments can carry client text; only the shape is kept.
                    payload={
                        "tool": name if name in BY_NAME else None,
                        "outcome": outcome,
                    },
                    occurred_at=datetime.now(UTC),
                )
            )


def tool_error_text(code: str) -> str:
    return f"{code}: {MESSAGES[code]}"


def agent_access(
    session: Session, *, organisation_id: str, settings: Settings
) -> dict[str, object]:
    rows = session.execute(
        select(ServiceIdentity, func.max(ApiToken.last_used_at))
        .join(
            ApiToken, ApiToken.service_identity_id == ServiceIdentity.id, isouter=True
        )
        .where(
            ServiceIdentity.organisation_id == organisation_id,
            ServiceIdentity.kind == AGENT_KIND,
        )
        .group_by(ServiceIdentity.id)
        .order_by(ServiceIdentity.created_at, ServiceIdentity.id)
        .limit(100)
    ).all()
    scopes = {
        identity_id: sorted(set(cast(list[str], token_scopes)))
        for identity_id, token_scopes in session.execute(
            select(ApiToken.service_identity_id, ApiToken.scopes).where(
                ApiToken.service_identity_id.in_([row[0].id for row in rows])
            )
        ).all()
    }
    return {
        "enabled": settings.agent_api_enabled,
        "endpoint": "/api/v1/agents/mcp",
        "tools": [
            {
                "name": tool.name,
                "title": tool.title,
                "description": tool.description,
                "enabled": tool.name not in settings.agent_tools_disabled,
            }
            for tool in TOOLS
        ],
        "identities": [
            {
                "identityId": identity.id,
                "name": identity.name,
                "scopes": scopes.get(identity.id, []),
                "canUseTools": AGENT_SCOPE in scopes.get(identity.id, []),
                "lastUsedAt": None if last is None else _iso(last),
                "revokedAt": None
                if identity.disabled_at is None
                else _iso(identity.disabled_at),
            }
            for identity, last in rows
        ],
    }


def _iso(value: datetime) -> str:
    utc = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return utc.isoformat().replace("+00:00", "Z")


def revoke_identity(
    session: Session,
    *,
    organisation_id: str,
    actor: Actor,
    identity_id: str,
    request_id: str,
) -> dict[str, object]:
    """Disable one agent identity; all its tokens stop working immediately."""
    if actor.actor_type != "user" or actor.role != "administrator":
        raise AgentAccessError(403, "AGENT_ACCESS_DENIED")
    identity = session.scalar(
        select(ServiceIdentity)
        .where(
            ServiceIdentity.organisation_id == organisation_id,
            ServiceIdentity.id == identity_id,
            ServiceIdentity.kind == AGENT_KIND,
        )
        .with_for_update()
    )
    if identity is None:
        raise AgentAccessError(404, "AGENT_NOT_FOUND")
    if identity.disabled_at is None:
        now = datetime.now(UTC)
        identity.disabled_at = now
        session.add(
            AuditEvent(
                id=new_id(),
                organisation_id=organisation_id,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="agent.identity_revoked",
                target_type="service_identity",
                target_id=identity.id,
                request_id=request_id,
                payload={"kind": identity.kind},
                occurred_at=now,
            )
        )
        session.flush()
    return {
        "identityId": identity.id,
        "revokedAt": _iso(cast(datetime, identity.disabled_at)),
    }
