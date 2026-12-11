"""Opt-in local Docker projection. Three fixed GETs; never inspect or execute.

Engine API 1.44 ImageSummary.Id is a configuration digest, not a registry
manifest digest. Keep that distinction in every emitted identity.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import stat
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

API_VERSION = "1.44"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_PROJECTED_BYTES = 1024 * 1024 - 4096
COLLECTION_SECONDS = 15.0
ROUTES = frozenset(
    {"/version", "/v1.44/containers/json?all=1&size=0", "/v1.44/images/json?all=1"}
)
HEX = re.compile(r"^[a-f0-9]{64}$")
CONFIG = re.compile(r"^sha256:[a-f0-9]{64}$")
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
TAG = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:/\[\]-]{0,255}$")
REPO_DIGEST = re.compile(
    r"^[A-Za-z0-9\[][A-Za-z0-9._:/\[\]-]{0,439}@sha256:[a-f0-9]{64}$"
)
VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,79}$")
STATES = frozenset(
    {"created", "restarting", "running", "removing", "paused", "exited", "dead"}
)


class InventoryError(Exception):
    def __init__(self, code: str = "invalid_docker_metadata") -> None:
        self.code = code
        super().__init__(code)


class _DeadlineSocket(socket.socket):
    def __init__(self, deadline: float) -> None:
        family = getattr(socket, "AF_UNIX", None)
        if family is None:
            raise InventoryError("docker_unavailable")
        super().__init__(family, socket.SOCK_STREAM)
        self.deadline = deadline

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.settimeout(min(5.0, remaining))
        return super().recv_into(buffer, nbytes, flags)


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, deadline: float) -> None:
        super().__init__(
            "localhost", timeout=min(5.0, max(0.001, deadline - time.monotonic()))
        )
        self.path, self.deadline = path, deadline

    def connect(self) -> None:
        transport = _DeadlineSocket(self.deadline)
        try:
            transport.settimeout(self.timeout)
            transport.connect(str(self.path))
        except BaseException:
            transport.close()
            raise
        self.sock = transport


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise InventoryError()
    return dict(pairs)


def _not_finite(_value: str) -> None:
    raise InventoryError()


def _read_json(
    path: Path, route: str, deadline: float, *, byte_budget: int = MAX_RESPONSE_BYTES
) -> tuple[Any, int]:
    if route not in ROUTES or time.monotonic() >= deadline:
        raise InventoryError("docker_unavailable")
    connection = _UnixConnection(path, deadline)
    try:
        connection.request(
            "GET", route, headers={"Accept": "application/json", "Connection": "close"}
        )
        response = connection.getresponse()
        if (
            response.status != 200
            or response.getheader("Content-Encoding", "identity") != "identity"
        ):
            raise InventoryError("docker_unavailable")
        if (
            response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            raise InventoryError()
        content_length = response.getheader("Content-Length")
        if content_length is not None and (
            not content_length.isascii()
            or not content_length.isdecimal()
            or int(content_length) > byte_budget
        ):
            raise InventoryError("inventory_budget_exceeded")
        chunks, size = [], 0
        while True:
            if time.monotonic() >= deadline:
                raise InventoryError("docker_unavailable")
            chunk = response.read1(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > byte_budget:
                raise InventoryError("inventory_budget_exceeded")
            chunks.append(chunk)
        raw = b"".join(chunks)
        if content_length is not None and len(raw) != int(content_length):
            raise InventoryError()
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_not_finite
        )
        return value, size
    except OSError, http.client.HTTPException:
        raise InventoryError("docker_unavailable") from None
    except ValueError, RecursionError, UnicodeError:
        raise InventoryError() from None
    finally:
        connection.close()


def _record(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InventoryError()
    return value


def _nullable_record(value: Any) -> dict[str, Any]:
    return _record({} if value is None else value)


def _string(value: Any, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise InventoryError()
    return value


def _list(value: Any, maximum: int) -> list[Any]:
    if not isinstance(value, list):
        raise InventoryError()
    if len(value) > maximum:
        raise InventoryError("inventory_budget_exceeded")
    return value


def _created(value: Any) -> str | None:
    if value is None:
        return None
    if type(value) is not int or not 0 < value <= 253402300799:
        if value == 0 and type(value) is int:
            return None
        raise InventoryError()
    return (
        datetime.fromtimestamp(value, UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _references(value: Any, pattern: re.Pattern[str], placeholder: str) -> list[str]:
    values = _list([] if value is None else value, 32)
    return sorted({_string(item, pattern) for item in values if item != placeholder})


def _port(value: Any) -> dict[str, Any]:
    raw = _record(value)
    private, public = raw.get("PrivatePort"), raw.get("PublicPort")
    if (
        type(private) is not int
        or not 1 <= private <= 65535
        or public is not None
        and (type(public) is not int or not 1 <= public <= 65535)
    ):
        raise InventoryError()
    protocol = raw.get("Type")
    if not isinstance(protocol, str) or protocol not in {"tcp", "udp", "sctp"}:
        raise InventoryError()
    address = raw.get("IP")
    if address == "" or address is None:
        host_ip = None
    else:
        if not isinstance(address, str) or len(address) > 45 or "%" in address:
            raise InventoryError()
        try:
            host_ip = ipaddress.ip_address(address).compressed
        except ValueError:
            raise InventoryError() from None
    return {
        "containerPort": private,
        "hostPort": public,
        "hostIp": host_ip,
        "protocol": protocol,
    }


def _project(version: Any, containers: Any, images: Any) -> dict[str, Any]:
    version = _record(version)
    api, minimum = version.get("ApiVersion"), version.get("MinAPIVersion")
    for item in (api, minimum):
        if (
            not isinstance(item, str)
            or re.fullmatch(r"[1-9][0-9]?\.[0-9]{1,3}", item) is None
        ):
            raise InventoryError("docker_api_incompatible")

    def number(value: str) -> tuple[int, ...]:
        return tuple(int(part) for part in value.split("."))

    if not number(minimum) <= (1, 44) <= number(api):
        raise InventoryError("docker_api_incompatible")
    engine_version = _string(version.get("Version"), VERSION)
    projected_images = []
    image_ids = set()
    for image in _list(images, 1024):
        raw = _record(image)
        identifier = _string(raw.get("Id"), CONFIG)
        if identifier in image_ids:
            raise InventoryError()
        image_ids.add(identifier)
        projected_images.append(
            {
                "configDigest": identifier,
                "repoTags": _references(raw.get("RepoTags"), TAG, "<none>:<none>"),
                "repoDigests": _references(
                    raw.get("RepoDigests"), REPO_DIGEST, "<none>@<none>"
                ),
                "createdAt": _created(raw.get("Created")),
            }
        )
    projected_workloads = []
    container_ids = set()
    for container in _list(containers, 512):
        raw = _record(container)
        identifier, config = (
            _string(raw.get("Id"), HEX),
            _string(raw.get("ImageID"), CONFIG),
        )
        if identifier in container_ids or config not in image_ids:
            raise InventoryError()
        container_ids.add(identifier)
        names = _list(raw.get("Names"), 32)
        if any(not isinstance(name, str) or len(name) > 512 for name in names):
            raise InventoryError()
        candidates = sorted(
            {
                name.removeprefix("/")
                for name in names
                if IDENTIFIER.fullmatch(name.removeprefix("/"))
            }
        )
        if not candidates:
            raise InventoryError()
        state = raw.get("State")
        if not isinstance(state, str) or len(state) > 32:
            raise InventoryError()
        state = state.lower() if state.lower() in STATES else "unknown"
        labels = _nullable_record(raw.get("Labels"))
        compose = {}
        for field in ("project", "service"):
            label = labels.get(f"com.docker.compose.{field}")
            compose[field] = None if label is None else _string(label, IDENTIFIER)
        settings = _nullable_record(raw.get("NetworkSettings"))
        networks = _nullable_record(settings.get("Networks"))
        if len(networks) > 32:
            raise InventoryError("inventory_budget_exceeded")
        network_names = sorted(_string(name, IDENTIFIER) for name in networks)
        raw_ports = raw.get("Ports")
        ports = [
            _port(port) for port in _list([] if raw_ports is None else raw_ports, 64)
        ]
        unique_ports = {json.dumps(port, sort_keys=True): port for port in ports}
        ports = sorted(
            unique_ports.values(),
            key=lambda port: (
                port["containerPort"],
                port["protocol"],
                port["hostIp"] or "",
                port["hostPort"] or 0,
            ),
        )
        projected_workloads.append(
            {
                "containerId": identifier,
                "name": candidates[0],
                "imageConfigDigest": config,
                "state": state,
                "createdAt": _created(raw.get("Created")),
                "ports": ports,
                "compose": compose,
                "networkNames": network_names,
            }
        )
    result: dict[str, Any] = {
        "docker": {"apiVersion": API_VERSION, "engineVersion": engine_version},
        "workloads": sorted(projected_workloads, key=lambda row: row["containerId"]),
        "images": sorted(projected_images, key=lambda row: row["configDigest"]),
        "complete": True,
        "gaps": [],
    }
    if (
        len(
            json.dumps(
                result, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        )
        > MAX_PROJECTED_BYTES
    ):
        raise InventoryError("inventory_budget_exceeded")
    return result


def collect_inventory(socket_path: Path) -> dict[str, object]:
    """Read exactly one projected snapshot from an explicitly chosen local socket."""
    if os.name != "posix" or not hasattr(socket, "AF_UNIX"):
        raise InventoryError("docker_unavailable")
    try:
        if (
            not socket_path.is_absolute()
            or len(str(socket_path)) > 4096
            or socket_path.is_symlink()
            or not stat.S_ISSOCK(socket_path.stat().st_mode)
        ):
            raise InventoryError("docker_unavailable")
        deadline = time.monotonic() + COLLECTION_SECONDS
        version, size1 = _read_json(
            socket_path, "/version", deadline, byte_budget=65536
        )
        # Reject incompatible daemons before requesting container metadata.
        _project(version, [], [])
        containers, size2 = _read_json(
            socket_path, "/v1.44/containers/json?all=1&size=0", deadline
        )
        remaining_budget = MAX_TOTAL_BYTES - size1 - size2
        if remaining_budget <= 0:
            raise InventoryError("inventory_budget_exceeded")
        images, size3 = _read_json(
            socket_path,
            "/v1.44/images/json?all=1",
            deadline,
            byte_budget=min(MAX_RESPONSE_BYTES, remaining_budget),
        )
        if size1 + size2 + size3 > MAX_TOTAL_BYTES:
            raise InventoryError("inventory_budget_exceeded")
        result = _project(version, containers, images)
        if time.monotonic() >= deadline:
            raise InventoryError("docker_unavailable")
        return result
    except OSError, ValueError, RecursionError:
        raise InventoryError("docker_unavailable") from None
