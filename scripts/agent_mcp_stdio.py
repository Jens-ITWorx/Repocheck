"""Opt-in, read-only stdio adapter for Repocheck's fixed JSON MCP endpoint.

No credentials are accepted in argv and nothing is performed on import.
This is a consumer adapter for the existing server, not a general HTTP proxy.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import sys
from datetime import datetime
from typing import Any, BinaryIO
from urllib.parse import urlsplit

import httpx

LIMIT = 64 * 1024
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9._~+/=-]{16,4096}")
UUID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
VERSIONS = {"2025-06-18", "2025-03-26"}
CHECK_INITIALIZE_PARAMS = {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "vulnweave-connection-check", "version": "1"},
}
UPSTREAM_STATUS_FAILURES = {
    401: ("Repocheck authentication required", "MCP_CHECK_AUTHENTICATION_REQUIRED"),
    403: ("Repocheck access denied", "MCP_CHECK_ACCESS_DENIED"),
    404: ("Repocheck MCP route not found", "MCP_CHECK_ROUTE_NOT_FOUND"),
    503: ("Repocheck endpoint unavailable", "MCP_CHECK_ENDPOINT_UNAVAILABLE"),
}
RPC_REJECTION_MESSAGES = {
    -32600: "Repocheck rejected the request",
    -32601: "Method not supported by Repocheck",
    -32602: "Invalid parameters",
}
TOOL_REFUSAL_CODES = frozenset(
    {
        "INVALID_ARGUMENTS",
        "NOT_FOUND",
        "NOT_EVALUATED",
        "INTEGRITY_ERROR",
        "RESULT_TOO_LARGE",
        "TOOL_DISABLED",
        "ACCESS_DENIED",
    }
)
PROJECT_SUMMARY_TOOL = "security.project.summary"
READ_TOOLS = frozenset(
    {
        "security.projects.list",
        PROJECT_SUMMARY_TOOL,
        "security.findings.list",
        "security.finding.get",
        "security.finding.risk.explain",
        "security.finding.evidence",
        "security.policy.evaluation.get",
    }
)


RESULT_ID_FIELDS = {
    PROJECT_SUMMARY_TOOL: "projectId",
    "security.finding.get": "findingId",
    "security.finding.risk.explain": "findingId",
    "security.finding.evidence": "findingId",
    "security.policy.evaluation.get": "evaluationId",
}


class AdapterError(Exception):
    """Fixed diagnostic; no upstream body, URL or credential in exceptions."""


def endpoint(value: str) -> str:
    try:
        url = urlsplit(value)
        valid = (
            len(value) <= 2048
            and all(33 <= ord(char) < 127 for char in value)
            and url.username is None
            and url.password is None
            and "?" not in value
            and "#" not in value
            and url.hostname
            and url.port != 0
            and "%" not in url.netloc
            and "\\" not in value
            and url.path in {"/api/v1/agents/mcp", "/api/agents/mcp"}
            and (
                url.scheme == "https"
                or (
                    url.scheme == "http"
                    and url.hostname in {"127.0.0.1", "::1"}
                    and url.path == "/api/v1/agents/mcp"
                )
            )
        )
    except ValueError:
        valid = False
    if not valid:
        raise AdapterError("MCP_ADAPTER_CONFIGURATION_INVALID")
    return value


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError
    return dict(pairs)


def _finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError
    return value


def parse(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_float=_finite_float,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        if type(value) is not dict or value.get("jsonrpc") != "2.0":
            raise ValueError
        return value
    except ValueError, RecursionError:
        raise AdapterError("MCP_ADAPTER_MESSAGE_INVALID") from None


def error(message_id: object, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": message_id,
        "error": {"code": code, "message": message},
    }


def _bounded_page(
    data: dict[str, Any],
    key: str,
    arguments: object,
    default_limit: int,
    *,
    identity_field: str | None = None,
) -> list[Any]:
    limit = (
        arguments.get("limit", default_limit)
        if isinstance(arguments, dict)
        else default_limit
    )
    rows, cursor = data.get(key), data.get("nextCursor")
    fields = {key, "nextCursor"}
    if identity_field is not None:
        fields.add(identity_field)
    if (
        set(data) != fields
        or type(limit) is not int
        or not 1 <= limit <= 50
        or not isinstance(rows, list)
        or len(rows) > limit
        or cursor is not None
        and (not isinstance(cursor, str) or not 1 <= len(cursor) <= 4096)
    ):
        raise AdapterError("upstream")
    return rows


def _verify_project_page(data: dict[str, Any], arguments: object) -> None:
    projects = _bounded_page(data, "projects", arguments, 25)
    seen: set[str] = set()
    for row in projects:
        if not isinstance(row, dict) or set(row) != {"projectId", "untrusted"}:
            raise AdapterError("upstream")
        identifier, metadata = row["projectId"], row["untrusted"]
        if (
            not isinstance(identifier, str)
            or UUID_PATTERN.fullmatch(identifier) is None
            or identifier in seen
            or not isinstance(metadata, dict)
            or set(metadata) != {"name", "slug"}
            or any(
                value is not None
                and (not isinstance(value, str) or not 1 <= len(value) <= maximum)
                for value, maximum in ((metadata["name"], 200), (metadata["slug"], 120))
            )
        ):
            raise AdapterError("upstream")
        seen.add(identifier)


def _verify_finding_page(data: dict[str, Any], arguments: object) -> None:
    findings = _bounded_page(data, "findings", arguments, 20)
    filters = arguments if isinstance(arguments, dict) else {}
    scope = {
        field: filters[field]
        for field in ("projectId", "repositoryId", "state", "type")
        if field in filters
    }
    for field in ("projectId", "repositoryId"):
        if field in scope and (
            not isinstance(scope[field], str)
            or UUID_PATTERN.fullmatch(scope[field]) is None
        ):
            raise AdapterError("upstream")
    seen: set[str] = set()
    for finding in findings:
        if not isinstance(finding, dict):
            raise AdapterError("upstream")
        identifier = finding.get("findingId")
        if (
            not isinstance(identifier, str)
            or UUID_PATTERN.fullmatch(identifier) is None
            or identifier in seen
            or any(finding.get(field) != value for field, value in scope.items())
        ):
            raise AdapterError("upstream")
        if "riskBand" in filters:
            risk = finding.get("risk")
            if (
                not isinstance(risk, dict)
                or risk.get("status") == "not_evaluated"
                or risk.get("band") != filters["riskBand"]
            ):
                raise AdapterError("upstream")
        seen.add(identifier)


def _verify_evidence_page(data: dict[str, Any], arguments: object) -> None:
    rows = _bounded_page(data, "evidence", arguments, 20, identity_field="findingId")
    identities = {"evidenceId", "scanId", "observationId"}
    fields = identities | {"createdAt"}
    seen: set[str] = set()
    for row in rows:
        if (
            not isinstance(row, dict)
            or set(row) != fields
            or any(
                not isinstance(row[field], str)
                or UUID_PATTERN.fullmatch(row[field]) is None
                for field in identities
            )
            or row["observationId"] in seen
        ):
            raise AdapterError("upstream")
        timestamp = row["createdAt"]
        if (
            not isinstance(timestamp, str)
            or len(timestamp) != 27
            or not timestamp.endswith("Z")
        ):
            raise AdapterError("upstream")
        normalized = datetime.fromisoformat(timestamp).isoformat(
            timespec="microseconds"
        )
        if normalized != timestamp[:-1] + "+00:00":
            raise AdapterError("upstream")
        seen.add(row["observationId"])


def verify_tool_result(result: dict[str, Any], name: str, arguments: object) -> None:
    content = result.get("content")
    if (
        not isinstance(content, list)
        or len(content) != 1
        or not isinstance(content[0], dict)
        or set(content[0]) != {"type", "text"}
        or content[0]["type"] != "text"
        or not isinstance(content[0]["text"], str)
    ):
        raise AdapterError("upstream")
    text = content[0]["text"]

    if result.get("isError") is True:
        code, _, _ = text.partition(": ")
        if set(result) != {"isError", "content"} or code not in TOOL_REFUSAL_CODES:
            raise AdapterError("upstream")
        content[0]["text"] = f"{code}: Repocheck refused the tool call."
        return

    structured = result.get("structuredContent")
    if (
        result.get("isError") is not False
        or set(result) != {"isError", "content", "structuredContent"}
        or not isinstance(structured, dict)
        or set(structured) != {"schemaVersion", "tool", "notice", "data"}
        or structured["schemaVersion"] != "agent-tool-result-v1"
        or structured["tool"] != name
        or not isinstance(structured["notice"], str)
        or not isinstance(structured["data"], dict)
        or text != json.dumps(structured, separators=(",", ":"))
    ):
        raise AdapterError("upstream")

    data = structured["data"]
    if name == "security.projects.list":
        _verify_project_page(data, arguments)
    elif name == "security.findings.list":
        _verify_finding_page(data, arguments)
    elif name == "security.finding.evidence":
        _verify_evidence_page(data, arguments)
    identity_field = RESULT_ID_FIELDS.get(name)
    if identity_field is not None:
        requested = (
            arguments.get(identity_field) if isinstance(arguments, dict) else None
        )
        if (
            not isinstance(requested, str)
            or UUID_PATTERN.fullmatch(requested) is None
            or data.get(identity_field) != requested
        ):
            raise AdapterError("upstream")


class Adapter:
    def __init__(self, url: str, token: str, client: httpx.AsyncClient) -> None:
        self.url = endpoint(url)
        if TOKEN_PATTERN.fullmatch(token) is None:
            raise AdapterError("MCP_ADAPTER_CONFIGURATION_INVALID")
        self._token = token
        self.client = client
        self.version: str | None = None

    async def handle(
        self, raw: bytes, *, expected_discovery: frozenset[str] | None = None
    ) -> dict[str, Any] | None:
        message = parse(raw)
        message_id = message.get("id")
        method = message.get("method")
        if type(method) is not str or set(message) - {
            "jsonrpc",
            "id",
            "method",
            "params",
        }:
            return error(None, -32600, "Invalid request")
        if "id" not in message:
            # No stateful sessions, subscriptions or queued operations to cancel.
            return None
        if not (
            (type(message_id) is str and 0 < len(message_id) <= 128)
            or (type(message_id) is int and abs(message_id) < 2**53)
        ):
            return error(None, -32600, "Invalid request")
        params = message.get("params", {})
        if type(params) is not dict:
            return error(message_id, -32602, "Invalid parameters")
        if method not in {"initialize", "ping", "tools/list", "tools/call"}:
            return error(message_id, -32601, "Method not supported")
        if method == "initialize":
            if self.version is not None:
                return error(message_id, -32600, "Already initialized")
            if (
                type(params.get("protocolVersion")) is not str
                or re.fullmatch(
                    r"[0-9]{4}-[0-9]{2}-[0-9]{2}", params["protocolVersion"]
                )
                is None
            ):
                return error(message_id, -32602, "Unsupported protocol version")
        elif self.version is None:
            return error(message_id, -32600, "Initialize first")
        if method == "tools/call" and (
            type(params.get("name")) is not str or params["name"] not in READ_TOOLS
        ):
            return error(message_id, -32602, "Tool not supported by read-only adapter")
        if method == "tools/list" and params:
            if set(params) != {"_meta"} or type(params["_meta"]) is not dict:
                return error(message_id, -32602, "Invalid parameters")
            # Client progress metadata has no role in stateless discovery.
            del message["params"]
            raw = json.dumps(message, separators=(",", ":")).encode()
        self.client.cookies.clear()
        try:
            async with asyncio.timeout(10):
                async with self.client.stream(
                    "POST",
                    self.url,
                    content=raw,
                    headers={
                        "Authorization": f"Bearer {self._token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "Accept-Encoding": "identity",
                        "MCP-Protocol-Version": self.version
                        or params["protocolVersion"],
                    },
                    auth=None,
                    follow_redirects=False,
                ) as response:
                    status = response.status_code
                    refusal = UPSTREAM_STATUS_FAILURES.get(status)
                    if refusal is not None:
                        return error(message_id, -32603, refusal[0])
                    if status != 200:
                        raise AdapterError("upstream")
                    if (
                        response.headers.get("content-encoding", "identity")
                        != "identity"
                    ):
                        raise AdapterError("upstream")
                    if (
                        response.headers.get("content-type", "")
                        .split(";", 1)[0]
                        .strip()
                        .lower()
                        != "application/json"
                    ):
                        raise AdapterError("upstream")
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(body) + len(chunk) > LIMIT:
                            raise AdapterError("upstream")
                        body.extend(chunk)
            if self._token.encode() in body:
                raise AdapterError("upstream")
            reply = parse(bytes(body))
            if self._token in json.dumps(reply, ensure_ascii=True):
                raise AdapterError("upstream")
            if (
                type(reply.get("id")) is not type(message_id)
                or reply["id"] != message_id
            ):
                raise AdapterError("upstream")
            if set(reply) == {"jsonrpc", "id", "error"}:
                failure = reply["error"]
                code = failure.get("code") if type(failure) is dict else None
                if type(code) is int and code in RPC_REJECTION_MESSAGES:
                    return error(message_id, code, RPC_REJECTION_MESSAGES[code])
                raise AdapterError("upstream")
            if (
                set(reply) != {"jsonrpc", "id", "result"}
                or type(reply["result"]) is not dict
            ):
                raise AdapterError("upstream")
            result = reply["result"]
            if method == "initialize":
                negotiated = result.get("protocolVersion")
                requested = params["protocolVersion"]
                if (
                    type(negotiated) is not str
                    or negotiated not in VERSIONS
                    or (requested in VERSIONS and negotiated != requested)
                ):
                    raise AdapterError("upstream")
                self.version = negotiated
                result["capabilities"] = {"tools": {}}
            elif method == "tools/list":
                tools = result.get("tools")
                if (
                    "nextCursor" in result
                    or type(tools) is not list
                    or any(
                        type(tool) is not dict or type(tool.get("name")) is not str
                        for tool in tools
                    )
                ):
                    raise AdapterError("upstream")
                if expected_discovery is not None and (
                    len(tools) != len(expected_discovery)
                    or {tool["name"] for tool in tools} != expected_discovery
                ):
                    raise AdapterError("upstream")
                visible = []
                seen = set()
                for tool in tools:
                    name = tool["name"]
                    if name not in READ_TOOLS:
                        continue
                    schema = tool.get("inputSchema")
                    if (
                        name in seen
                        or type(schema) is not dict
                        or schema.get("type") != "object"
                    ):
                        raise AdapterError("upstream")
                    seen.add(name)
                    visible.append(
                        {
                            **tool,
                            "annotations": {
                                "readOnlyHint": True,
                                "openWorldHint": False,
                            },
                        }
                    )
                reply["result"] = {"tools": visible}
            elif method == "tools/call":
                verify_tool_result(result, params["name"], params.get("arguments"))
            return reply
        except AdapterError, httpx.HTTPError, TimeoutError, ValueError, RecursionError:
            return error(message_id, -32603, "Repocheck request could not be completed")
        finally:
            self.client.cookies.clear()


async def serve(adapter: Adapter, source: BinaryIO, sink: BinaryIO) -> None:
    while raw := await asyncio.to_thread(source.readline, LIMIT + 2):
        if len(raw) > LIMIT + 1 or not raw.endswith(b"\n"):
            # Stop rather than interpreting the tail of an oversized frame as a message.
            raise AdapterError("MCP_ADAPTER_FRAME_INVALID")
        try:
            reply = await adapter.handle(raw[:-1])
        except AdapterError:
            reply = error(None, -32700, "Invalid JSON-RPC message")
        if reply is not None:
            encoded = json.dumps(
                reply, ensure_ascii=True, separators=(",", ":"), allow_nan=False
            ).encode()
            if len(encoded) > LIMIT:
                encoded = json.dumps(
                    error(reply["id"], -32603, "Response too large")
                ).encode()
            sink.write(encoded + b"\n")
            sink.flush()


async def probe_route(
    url: str, client: httpx.AsyncClient, *, rejected_token: str | None = None
) -> None:
    url = endpoint(url)
    headers = {"Accept": "application/json, text/event-stream"}
    if rejected_token is not None:
        if TOKEN_PATTERN.fullmatch(rejected_token) is None:
            raise AdapterError("MCP_ADAPTER_CONFIGURATION_INVALID")
        headers["Authorization"] = f"Bearer {rejected_token}"
    client.cookies.clear()
    try:
        async with (
            asyncio.timeout(10),
            client.stream(
                "POST",
                url,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": CHECK_INITIALIZE_PARAMS,
                },
                auth=None,
                follow_redirects=False,
            ) as response,
        ):
            status = response.status_code
            challenges = response.headers.get_list("www-authenticate")
    except TimeoutError, httpx.RequestError:
        raise AdapterError("MCP_PROBE_CONNECTION_UNAVAILABLE") from None
    finally:
        client.cookies.clear()

    if status == 401 and challenges == ['Bearer realm="vulnweave"']:
        return
    if status in (403, 404, 503):
        raise AdapterError(UPSTREAM_STATUS_FAILURES[status][1])
    raise AdapterError("MCP_PROBE_UNEXPECTED_RESPONSE")


async def check_connection(
    adapter: Adapter,
    *,
    project_id: str | None = None,
    other_project_id: str | None = None,
) -> None:
    if project_id is not None and UUID_PATTERN.fullmatch(project_id) is None:
        raise AdapterError("MCP_CHECK_PROJECT_INVALID")
    bound = other_project_id is not None
    if other_project_id is not None and (
        project_id is None
        or other_project_id == project_id
        or UUID_PATTERN.fullmatch(other_project_id) is None
    ):
        raise AdapterError("MCP_CHECK_PROJECT_INVALID")

    async def request(
        message_id: int,
        method: str,
        params: dict,
        failure: str,
        *,
        expected_discovery: frozenset[str] | None = None,
    ) -> dict:
        reply = await adapter.handle(
            json.dumps(
                {"jsonrpc": "2.0", "id": message_id, "method": method, "params": params}
            ).encode(),
            expected_discovery=expected_discovery,
        )
        result = reply.get("result") if reply is not None else None
        if not isinstance(result, dict):
            rejected = reply.get("error") if reply is not None else None
            if isinstance(rejected, dict) and rejected.get("code") == -32603:
                for message, check_code in UPSTREAM_STATUS_FAILURES.values():
                    if rejected.get("message") == message:
                        raise AdapterError(check_code)
            raise AdapterError(failure)
        return result

    await request(
        1,
        "initialize",
        CHECK_INITIALIZE_PARAMS,
        "MCP_CHECK_INITIALIZE_FAILED",
    )
    expected_tools = frozenset({PROJECT_SUMMARY_TOOL}) if bound else READ_TOOLS
    discovered = await request(
        2,
        "tools/list",
        {},
        "MCP_CHECK_DISCOVERY_FAILED",
        expected_discovery=expected_tools if bound else None,
    )
    if {tool["name"] for tool in discovered["tools"]} != expected_tools:
        raise AdapterError("MCP_CHECK_DISCOVERY_FAILED")

    tool_name = (
        PROJECT_SUMMARY_TOOL if project_id is not None else "security.projects.list"
    )
    arguments = {"projectId": project_id} if project_id is not None else {"limit": 1}
    failure = (
        "MCP_CHECK_PROJECT_FAILED"
        if project_id is not None
        else "MCP_CHECK_READ_FAILED"
    )
    result = await request(
        3,
        "tools/call",
        {"name": tool_name, "arguments": arguments},
        failure,
    )
    structured = result.get("structuredContent")
    if (
        result.get("isError") is not False
        or not isinstance(structured, dict)
        or structured.get("schemaVersion") != "agent-tool-result-v1"
        or structured.get("tool") != tool_name
    ):
        raise AdapterError(failure)
    data = structured.get("data")
    if project_id is not None:
        if (
            not isinstance(data, dict)
            or data.get("projectId") != project_id
            or not isinstance(data.get("counts"), dict)
        ):
            raise AdapterError(failure)
        if bound:
            if set(data) != {
                "projectId",
                "counts",
                "newFindings",
                "regressedFindings",
                "latestScan",
            }:
                raise AdapterError(failure)
            denied = await request(
                4,
                "tools/call",
                {"name": tool_name, "arguments": {"projectId": other_project_id}},
                "MCP_CHECK_PROJECT_BOUNDARY_FAILED",
            )
            if denied.get("isError") is not True or not denied["content"][0][
                "text"
            ].startswith("NOT_FOUND: "):
                raise AdapterError("MCP_CHECK_PROJECT_BOUNDARY_FAILED")
        return
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(projects, list) or len(projects) > 1:
        raise AdapterError("MCP_CHECK_READ_FAILED")


async def run(
    *,
    check: bool = False,
    project_id: str | None = None,
    other_project_id: str | None = None,
    probe: bool = False,
    check_rejected_token: bool = False,
) -> None:
    url = os.environ.get("REPOCHECK_MCP_ENDPOINT", "")
    async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
        if probe:
            await probe_route(url, client)
            print("MCP_PROBE_BEARER_CHALLENGE_OBSERVED")
            return
        token = os.environ.get("REPOCHECK_MCP_TOKEN", "")
        if check_rejected_token:
            await probe_route(url, client, rejected_token=token)
            print("MCP_CHECK_TOKEN_REFUSAL_OBSERVED")
            return
        adapter = Adapter(url, token, client)
        if check:
            await check_connection(
                adapter, project_id=project_id, other_project_id=other_project_id
            )
            result = "MCP_CHECK_PASSED"
            if other_project_id is not None:
                result = "MCP_CHECK_BOUND_PROJECT_PASSED"
            elif project_id is not None:
                result = "MCP_CHECK_PROJECT_PASSED"
            print(result)
        else:
            await serve(adapter, sys.stdin.buffer, sys.stdout.buffer)


def main() -> int:
    args = sys.argv[1:]
    bound = (
        len(args) == 5
        and args[:2] == ["--check", "--bound-project-id"]
        and args[3] == "--other-project-id"
    )
    project_id = (
        args[2]
        if bound or len(args) == 3 and args[:2] == ["--check", "--project-id"]
        else None
    )
    check = args == ["--check"] or project_id is not None
    probe = args == ["--probe"]
    check_rejected_token = args == ["--check-rejected-token"]
    if args and not (check or probe or check_rejected_token):
        sys.stderr.write(
            "Optional arguments: --probe, --check-rejected-token, --check [--project-id UUID], or "
            "--check --bound-project-id UUID --other-project-id UUID. Supply credentials through the environment.\n"
        )
        return 2
    try:
        asyncio.run(
            run(
                check=check,
                project_id=project_id,
                other_project_id=args[4] if bound else None,
                probe=probe,
                check_rejected_token=check_rejected_token,
            )
        )
    except AdapterError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    except KeyboardInterrupt, BrokenPipeError:
        return 130 if check or probe or check_rejected_token else 0
    except Exception:
        sys.stderr.write("MCP_ADAPTER_FAILED\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
