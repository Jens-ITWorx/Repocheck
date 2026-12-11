"""Check public or private Repocheck machine routes without using credentials."""

from __future__ import annotations

import argparse
import json
import ssl
import sys
from http.client import HTTPException
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

if TYPE_CHECKING:
    import httpx


COLLECTOR_ROUTE = (
    "/api/v1/collectors/enroll",
    400,
    "COLLECTOR_INVALID_REQUEST",
    b'{"schemaVersion":"collector-enroll-v1"}',
)
HEARTBEAT_ROUTE = (
    "/api/v1/collectors/00000000-0000-0000-0000-000000000000/heartbeat",
    401,
    "COLLECTOR_AUTHENTICATION_REQUIRED",
    b"{}",
)
COLLECTOR_ROUTES = (COLLECTOR_ROUTE, HEARTBEAT_ROUTE)
COLLECTOR_INVENTORY_ROUTES = (
    (
        "/api/v1/collectors/enroll",
        400,
        "COLLECTOR_INVALID_REQUEST",
        b'{"schemaVersion":"collector-enroll-v2","inventoryProfile":"docker-list-v1"}',
    ),
    HEARTBEAT_ROUTE,
    (
        "/api/v1/collectors/00000000-0000-4000-8000-000000000000/inventory",
        401,
        "COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED",
        b"{}",
    ),
)
PRIVATE_ROUTES = (
    *COLLECTOR_ROUTES,
    ("/api/v1/agents/mcp", 401, "AGENT_AUTHENTICATION_REQUIRED", b"{}"),
)
BRIDGE_ROUTE = (
    "/api/agents/mcp",
    401,
    "AGENT_AUTHENTICATION_REQUIRED",
    b"{}",
)
MCP_BEARER_CHALLENGE = 'Bearer realm="vulnweave"'
CHATGPT_PATH = "/mcp/vulnweave/prod"
CHATGPT_METADATA_PATH = "/.well-known/oauth-protected-resource" + CHATGPT_PATH
CHATGPT_SCOPES = ("openid", "profile", "email", "offline_access")
CHATGPT_INITIALIZE = (
    b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
    b'{"protocolVersion":"2025-11-25","capabilities":{},'
    b'"clientInfo":{"name":"vulnweave-route-preflight","version":"1"}}}'
)
INVALID_JSON = (ValueError, RecursionError)
TRANSPORT_ERRORS = (OSError, ValueError, HTTPException)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def origin(value: str, *, loopback: bool) -> str:
    try:
        parsed = urlsplit(value)
        if (
            len(value) <= 2048
            and all(33 <= ord(char) < 127 for char in value)
            and not any(char in value for char in "\\?#%")
            and parsed.hostname
            and parsed.port != 0
            and parsed.username is None
            and parsed.password is None
            and parsed.path in ("", "/")
            and (
                parsed.scheme == "https"
                or (
                    loopback
                    and parsed.scheme == "http"
                    and parsed.hostname in {"127.0.0.1", "::1"}
                )
            )
        ):
            return value.rstrip("/")
    except ValueError:
        pass
    raise argparse.ArgumentTypeError(
        "Supply an HTTPS origin or a private loopback HTTP origin"
    )


def oauth_issuer(value: str) -> str:
    try:
        parsed = urlsplit(value)
        origin(f"{parsed.scheme}://{parsed.netloc}", loopback=False)
        if (
            len(value) <= 2048
            and all(33 <= ord(char) < 127 for char in value)
            and not any(char in value for char in "\\?#%")
            and parsed.path.endswith("/")
        ):
            return value
    except ValueError, argparse.ArgumentTypeError:
        pass
    raise argparse.ArgumentTypeError(
        "Supply the exact HTTPS OAuth issuer with its trailing slash"
    )


def _open(opener, request: Request):
    try:
        return opener.open(request, timeout=5)
    except HTTPError as refusal:
        return refusal


def _route_opener():
    if sys.platform != "win32":
        return build_opener(ProxyHandler({}), NoRedirect())
    # Use the checkout's Collector TLS profile without installing the Collector.
    collector_source = str(Path(__file__).resolve().parents[1] / "apps/collector/src")
    if collector_source not in sys.path:
        sys.path.insert(0, collector_source)
    from repocheck_collector.tls import client_tls_context

    return build_opener(
        ProxyHandler({}), NoRedirect(), HTTPSHandler(context=client_tls_context())
    )


def _unique_json_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Ambiguous JSON fields")
    return fields


def probe(base: str, route: tuple[str, int, str, bytes]) -> dict[str, object]:
    path, expected, expected_code, payload = route
    mcp = expected_code == "AGENT_AUTHENTICATION_REQUIRED"
    request = Request(  # noqa: S310 -- CLI admits HTTPS and literal loopback HTTP only.
        base + path,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with _open(_route_opener(), request) as response:
            # An unexpected status is already sufficient. Inspect a bounded
            # error body only when it could identify the expected route.
            status = response.status
            code = None
            if (
                status == expected
                and response.headers.get_content_type() == "application/json"
            ):
                raw = response.read(4097)
                if len(raw) <= 4096:
                    try:
                        body = json.loads(raw, object_pairs_hook=_unique_json_fields)
                        envelope = body.get("error") if isinstance(body, dict) else None
                        candidate = (
                            envelope.get("code") if isinstance(envelope, dict) else None
                        )
                        if candidate == expected_code:
                            code = candidate
                    except INVALID_JSON:
                        pass
            result: dict[str, object] = {
                "path": path,
                "status": status,
                "expectedRefusal": code,
            }
            if mcp:
                result["bearerChallengeMatches"] = (
                    status == 401
                    and response.headers.get_all("WWW-Authenticate")
                    == [MCP_BEARER_CHALLENGE]
                )
            return result
    except TRANSPORT_ERRORS as error:
        reason = error.reason if isinstance(error, URLError) else error
        return {
            "path": path,
            "status": None,
            "expectedRefusal": None,
            "transportFailure": "TLS_VERIFICATION_FAILED"
            if isinstance(reason, ssl.SSLCertVerificationError)
            else "CONNECTION_UNAVAILABLE",
        }


def probe_chatgpt(
    base: str, issuer: str, *, transport: httpx.BaseTransport | None = None
) -> dict[str, object]:
    """Check the Hub resource challenge and metadata without starting OAuth."""
    import httpx

    metadata_url = base + CHATGPT_METADATA_PATH
    resource_url = base + CHATGPT_PATH
    scopes = " ".join(CHATGPT_SCOPES)
    initialize_status = metadata_status = None
    challenge_matches = metadata_matches = False
    with httpx.Client(
        verify=True,
        trust_env=False,
        follow_redirects=False,
        timeout=5,
        transport=transport,
    ) as client:
        try:
            with client.stream(
                "POST",
                resource_url,
                content=CHATGPT_INITIALIZE,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
            ) as response:
                initialize_status = response.status_code
                challenge_matches = (
                    initialize_status == 401
                    and response.headers.get_list("WWW-Authenticate")
                    == [f'Bearer resource_metadata="{metadata_url}", scope="{scopes}"']
                )
        except httpx.HTTPError:
            pass
        # The metadata request is independent, even if the endpoint set a cookie.
        client.cookies.clear()
        try:
            with client.stream(
                "GET",
                metadata_url,
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            ) as response:
                metadata_status = response.status_code
                content_type = (
                    response.headers.get("Content-Type", "")
                    .partition(";")[0]
                    .strip()
                    .lower()
                )
                if metadata_status == 200 and content_type == "application/json":
                    raw = next(response.iter_raw(chunk_size=4097), b"")
                    if len(raw) <= 4096:
                        body = json.loads(raw, object_pairs_hook=_unique_json_fields)
                        metadata_matches = isinstance(body, dict) and (
                            body.get("resource") == resource_url
                            and body.get("authorization_servers") == [issuer]
                            and body.get("scopes_supported") == list(CHATGPT_SCOPES)
                        )
        except (httpx.HTTPError, *INVALID_JSON):
            pass
    return {
        "initializeStatus": initialize_status,
        "resourceMetadataStatus": metadata_status,
        "challengeMatches": challenge_matches,
        "resourceMetadataMatches": metadata_matches,
        "passed": challenge_matches and metadata_matches,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-origin", type=lambda value: origin(value, loopback=True))
    parser.add_argument(
        "--bridge-origin", type=lambda value: origin(value, loopback=False)
    )
    parser.add_argument(
        "--collector-origin", type=lambda value: origin(value, loopback=False)
    )
    parser.add_argument(
        "--collector-inventory-origin", type=lambda value: origin(value, loopback=False)
    )
    parser.add_argument(
        "--chatgpt-hub-origin", type=lambda value: origin(value, loopback=False)
    )
    parser.add_argument("--chatgpt-oauth-issuer", type=oauth_issuer)
    args = parser.parse_args()
    if bool(args.chatgpt_hub_origin) != bool(args.chatgpt_oauth_issuer):
        parser.error(
            "Provide the ChatGPT Hub origin and expected OAuth issuer together"
        )
    if not (
        args.api_origin
        or args.bridge_origin
        or args.collector_origin
        or args.collector_inventory_origin
        or args.chatgpt_hub_origin
    ):
        parser.error("Provide at least one origin")

    surfaces = (
        ("private-api", args.api_origin, PRIVATE_ROUTES),
        ("mcp-bridge", args.bridge_origin, (BRIDGE_ROUTE,)),
        ("collector-contact", args.collector_origin, COLLECTOR_ROUTES),
        (
            "collector-inventory",
            args.collector_inventory_origin,
            COLLECTOR_INVENTORY_ROUTES,
        ),
    )
    checks = [
        {
            "surface": surface,
            "expectedStatus": route[1],
            "expectedCode": route[2],
            **probe(base, route),
        }
        for surface, base, routes in surfaces
        if base
        for route in routes
    ]
    passed = all(
        check["expectedRefusal"] is not None
        and (
            check["expectedCode"] != "AGENT_AUTHENTICATION_REQUIRED"
            or check.get("bearerChallengeMatches") is True
        )
        for check in checks
    )
    result: dict[str, object] = {"expectedRefusalsObserved": passed, "checks": checks}
    if args.chatgpt_hub_origin:
        try:
            oauth = probe_chatgpt(args.chatgpt_hub_origin, args.chatgpt_oauth_issuer)
        except ModuleNotFoundError:
            parser.error(
                "The ChatGPT probe requires the repository Python environment with httpx"
            )
        result["chatgptOAuth"] = oauth
        passed = passed and oauth["passed"] is True
        result["expectedRefusalsObserved"] = passed
    print(json.dumps(result, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
