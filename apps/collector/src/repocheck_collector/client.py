"""Bounded direct HTTP transport: TLS, no proxy, no redirects, fixed paths."""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import threading
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__ as VERSION
from .state import StateError, identity, load_state, save_state
from .tls import client_tls_context

MAX_RESPONSE_BYTES = 65536
MAX_REQUEST_BYTES = 8192
TIMEOUT_SECONDS = 10


class ClientError(Exception):
    def __init__(
        self, code: str = "COLLECTOR_REQUEST_FAILED", *, http_status: int | None = None
    ) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(code)


def server_url(
    value: str, *, allow_loopback_http: bool = False
) -> tuple[str, str, int]:
    try:
        parsed = urlsplit(value)
        if (
            not value
            or len(value) > 2048
            or any(ord(c) < 33 or ord(c) == 127 for c in value)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
            or parsed.hostname is None
        ):
            raise ValueError
        host, port = (
            parsed.hostname,
            parsed.port
            if parsed.port is not None
            else (443 if parsed.scheme == "https" else 80),
        )
        if not 1 <= port <= 65535:
            raise ValueError
        if parsed.scheme == "https":
            return "https", host, port
        if (
            parsed.scheme == "http"
            and allow_loopback_http
            and host in {"127.0.0.1", "::1", "localhost"}
        ):
            return "http", "127.0.0.1" if host == "localhost" else host, port
        raise ValueError
    except ValueError:
        raise ClientError("COLLECTOR_SERVER_INVALID") from None


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError
    return dict(pairs)


def request(
    server: str,
    path: str,
    payload: dict[str, object],
    *,
    credential: str | None = None,
    allow_loopback_http: bool = False,
    _raw_body: bytes | None = None,
    _content_type: str = "application/json",
    _expected_refusal: tuple[int, str] | None = None,
) -> dict[str, object]:
    scheme, host, port = server_url(server, allow_loopback_http=allow_loopback_http)
    if _expected_refusal is not None and credential is not None:
        raise ClientError("COLLECTOR_REQUEST_INVALID")
    if (
        re.fullmatch(
            r"/api/v1/collectors/(?:enroll|[0-9a-f-]{36}/(?:heartbeat|inventory|scan-connect|scan-jobs/claim|scan-jobs/[0-9a-f-]{36}/(?:renew|fail|report)))",
            path,
        )
        is None
    ):
        raise ClientError("COLLECTOR_REQUEST_INVALID")
    try:
        encoded = (
            _raw_body
            if _raw_body is not None
            else json.dumps(
                payload,
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        )
        if len(encoded) > (
            16777216 + 32768
            if path.endswith("/report")
            else 1024 * 1024
            if path.endswith("/inventory")
            else MAX_REQUEST_BYTES
        ):
            raise ClientError("COLLECTOR_REQUEST_INVALID")
        headers = {
            "Content-Type": _content_type,
            "Accept": "application/json",
            "User-Agent": f"Repocheck-Collector/{VERSION}",
        }
        if credential is not None:
            if (
                re.fullmatch(r"vwc[cis]_[A-Za-z0-9_-]{43}", credential) is None
                or path.endswith("/inventory")
                and not credential.startswith("vwci_")
                or "/scan-" in path
                and not credential.startswith("vwcs_")
                or "/scan-" not in path
                and credential.startswith("vwcs_")
            ):
                raise ClientError("COLLECTOR_REQUEST_INVALID")
            headers["Authorization"] = "Bearer " + credential
        connection = (
            http.client.HTTPSConnection(
                host,
                port,
                timeout=TIMEOUT_SECONDS,
                context=client_tls_context(),
            )
            if scheme == "https"
            else http.client.HTTPConnection(host, port, timeout=TIMEOUT_SECONDS)
        )
        expired = threading.Event()
        active_socket: list[socket.socket | None] = [None]

        def expire() -> None:
            expired.set()
            current = active_socket[0] or connection.sock
            if current is not None:
                try:
                    current.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        watchdog = threading.Timer(TIMEOUT_SECONDS, expire)
        watchdog.daemon = True
        watchdog.start()
        try:
            connection.connect()
            active_socket[0] = connection.sock
            if expired.is_set():
                raise ClientError("COLLECTOR_CONNECTION_UNAVAILABLE")
            connection.request("POST", path, encoded, headers)
            response = connection.getresponse()
            if (
                _expected_refusal is not None
                and response.status != _expected_refusal[0]
            ):
                raise ClientError(
                    "COLLECTOR_PROBE_REFUSAL_UNEXPECTED", http_status=response.status
                )
            if response.status == 401 and _expected_refusal is None:
                raise ClientError("COLLECTOR_AUTHENTICATION_FAILED")
            success = response.status in {200, 201}
            if (
                _expected_refusal is None
                and not success
                and response.status not in {400, 403, 409}
            ):
                raise ClientError()  # 3xx is never followed.
            if (
                response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
                != "application/json"
            ):
                raise ClientError("COLLECTOR_RESPONSE_INVALID")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ClientError("COLLECTOR_RESPONSE_INVALID")

            def finite(_value: str):
                raise ValueError

            if expired.is_set():
                raise ClientError("COLLECTOR_CONNECTION_UNAVAILABLE")
            decoded = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=finite
            )
            if not isinstance(decoded, dict):
                raise ClientError("COLLECTOR_RESPONSE_INVALID")
            if _expected_refusal is not None:
                error = decoded.get("error")
                if (
                    isinstance(error, dict)
                    and error.get("code") == _expected_refusal[1]
                ):
                    return {"httpStatus": response.status}
                raise ClientError(
                    "COLLECTOR_PROBE_REFUSAL_UNEXPECTED", http_status=response.status
                )
            if not success:
                error = decoded.get("error")
                code = error.get("code") if isinstance(error, dict) else None
                if code in (
                    "COLLECTOR_INVENTORY_TIME_INVALID",
                    "COLLECTOR_INVENTORY_OUT_OF_ORDER",
                    "COLLECTOR_INVENTORY_CONFLICT",
                    "RUNTIME_SCAN_LEASE_EXPIRED",
                    "RUNTIME_SCAN_LEASE_INVALID",
                    "RUNTIME_SCAN_PROFILE_MISMATCH",
                    "RUNTIME_SCAN_REPLAY_CONFLICT",
                    "RUNTIME_SCAN_GRANT_UNAVAILABLE",
                ):
                    raise ClientError(str(code))
                raise ClientError()
            return decoded
        except ValueError:
            # The watchdog can interrupt a buffered HTTP read with a closed
            # stream error before http.client reports a socket exception.
            if expired.is_set():
                raise ClientError("COLLECTOR_CONNECTION_UNAVAILABLE") from None
            raise
        finally:
            watchdog.cancel()
            connection.close()
            watchdog.join()
    except ssl.SSLCertVerificationError:
        raise ClientError("COLLECTOR_TLS_VERIFICATION_FAILED") from None
    except OSError, http.client.HTTPException:
        raise ClientError("COLLECTOR_CONNECTION_UNAVAILABLE") from None
    except ValueError, RecursionError, UnicodeError:
        raise ClientError("COLLECTOR_RESPONSE_INVALID") from None


def probe_enrollment(
    server: str, *, inventory: bool = False, allow_loopback_http: bool = False
) -> dict[str, object]:
    """Observe the fixed contact refusals without sending a credential or host ID."""
    server_url(server, allow_loopback_http=allow_loopback_http)
    enrollment: dict[str, object] = {
        "schemaVersion": "collector-enroll-v2" if inventory else "collector-enroll-v1"
    }
    routes = [
        (
            "enrollment",
            "/api/v1/collectors/enroll",
            enrollment,
            (400, "COLLECTOR_INVALID_REQUEST"),
        ),
        (
            "heartbeat",
            "/api/v1/collectors/00000000-0000-0000-0000-000000000000/heartbeat",
            {},
            (401, "COLLECTOR_AUTHENTICATION_REQUIRED"),
        ),
    ]
    if inventory:
        enrollment["inventoryProfile"] = "docker-list-v1"
        routes.append(
            (
                "inventory",
                "/api/v1/collectors/00000000-0000-4000-8000-000000000000/inventory",
                {},
                (401, "COLLECTOR_INVENTORY_AUTHENTICATION_REQUIRED"),
            )
        )
    checks: list[dict[str, object]] = []
    for name, path, payload, expected in routes:
        try:
            result = request(
                server,
                path,
                payload,
                allow_loopback_http=allow_loopback_http,
                _expected_refusal=expected,
            )
        except ClientError as exc:
            checks.append(
                {"route": name, "httpStatus": exc.http_status, "failure": exc.code}
            )
        else:
            checks.append(
                {
                    "route": name,
                    "httpStatus": result["httpStatus"],
                    "expectedRefusal": expected[1],
                }
            )
    return {
        "schemaVersion": "collector-probe-v1",
        "profile": "docker-list-v1" if inventory else "heartbeat",
        "expectedRefusalsObserved": all("expectedRefusal" in check for check in checks),
        "checks": checks,
    }


def enroll(
    path: Path,
    server: str,
    token: str,
    *,
    allow_loopback_http: bool = False,
    inventory: bool = False,
) -> str:
    server_url(server, allow_loopback_http=allow_loopback_http)
    if re.fullmatch(r"vwce_[A-Za-z0-9_-]{43}", token) is None:
        raise ClientError("COLLECTOR_ENROLLMENT_INVALID")
    state = identity(path)
    if state.get("pendingScan") is not None:
        raise ClientError("RUNTIME_SCAN_PENDING")
    response = request(
        server,
        "/api/v1/collectors/enroll",
        {
            "schemaVersion": "collector-enroll-v2"
            if inventory
            else "collector-enroll-v1",
            "enrollmentToken": token,
            "hostIdentity": state["hostIdentity"],
            "collectorVersion": VERSION,
            "protocolVersion": 1,
            "capabilities": ["heartbeat"],
            **({"inventoryProfile": "docker-list-v1"} if inventory else {}),
        },
        allow_loopback_http=allow_loopback_http,
    )
    identifier, credential = response.get("collectorId"), response.get("credential")
    if (
        response.get("schemaVersion")
        != ("collector-enrolled-v2" if inventory else "collector-enrolled-v1")
        or response.get("hostIdentity") != state["hostIdentity"]
        or type(response.get("protocolVersion")) is not int
        or response.get("protocolVersion") != 1
        or type(response.get("nextSequence")) is not int
        or response.get("nextSequence") != 1
        or response.get("heartbeatIntervalSeconds") != 60
        or not isinstance(identifier, str)
        or re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", identifier
        )
        is None
        or not isinstance(credential, str)
        or re.fullmatch(
            r"vwci_[A-Za-z0-9_-]{43}" if inventory else r"vwcc_[A-Za-z0-9_-]{43}",
            credential,
        )
        is None
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    generation = response.get("credentialGeneration")
    if inventory and (
        response.get("inventoryProfile") != "docker-list-v1"
        or response.get("inventoryIntervalSeconds") != 300
        or type(response.get("nextInventorySequence")) is not int
        or response.get("nextInventorySequence") != 1
        or not isinstance(generation, str)
        or re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            generation,
        )
        is None
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    for key in (
        "inventoryProfile",
        "credentialGeneration",
        "inventorySequence",
        "pendingInventory",
        "scanCredential",
        "scanGrantId",
        "scanProfileId",
        "scanProfileDigest",
        "scanManifestDigest",
        "pendingScan",
    ):
        state.pop(key, None)
    state.update(
        {
            "server": server.rstrip("/"),
            "collectorId": identifier,
            "credential": credential,
            "sequence": 0,
            "allowLoopbackHttp": allow_loopback_http,
        }
    )
    if inventory:
        state.update(
            {
                "inventoryProfile": "docker-list-v1",
                "credentialGeneration": response["credentialGeneration"],
                "inventorySequence": 0,
            }
        )
    save_state(path, state)
    return identifier


def heartbeat_once(path: Path) -> str:
    state = load_state(path)
    if "credential" not in state:
        raise StateError()
    sequence = state["sequence"]
    if type(sequence) is not int or sequence >= 9007199254740991:
        raise StateError()
    sequence += 1
    state["sequence"] = sequence
    save_state(path, state)  # Reserve durably before network; never rewind.
    server, credential, identifier = (
        state["server"],
        state["credential"],
        state["collectorId"],
    )
    if (
        not isinstance(server, str)
        or not isinstance(credential, str)
        or not isinstance(identifier, str)
    ):
        raise StateError()
    response = request(
        server,
        f"/api/v1/collectors/{identifier}/heartbeat",
        {
            "schemaVersion": "collector-heartbeat-v1",
            "hostIdentity": state["hostIdentity"],
            "collectorVersion": VERSION,
            "protocolVersion": 1,
            "capabilities": ["heartbeat"],
            "sequence": sequence,
        },
        credential=credential,
        allow_loopback_http=state["allowLoopbackHttp"] is True,
    )
    status = response.get("status")
    if (
        response.get("schemaVersion") != "collector-v1"
        or response.get("collectorId") != identifier
        or response.get("hostIdentity") != state["hostIdentity"]
        or type(response.get("lastSequence")) is not int
        or response.get("lastSequence") != sequence
        or not isinstance(status, str)
        or status not in {"healthy", "stale", "offline", "incompatible", "revoked"}
    ):
        raise ClientError("COLLECTOR_RESPONSE_INVALID")
    return str(status)
