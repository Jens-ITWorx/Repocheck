from __future__ import annotations

import copy
import json
import os
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "apps" / "collector" / "src"))
from repocheck_collector import docker_inventory as inventory  # noqa: E402


def fixture():
    return json.loads((ROOT / "fixtures/runtime/docker-api-1.44.json").read_text())


def project(raw):
    return inventory._project(raw["version"], raw["containers"], raw["images"])


def test_docker_projection_separates_config_manifest_tag_and_discards_private_metadata():
    result = project(fixture())
    assert result["docker"] == {"apiVersion": "1.44", "engineVersion": "29.5.1"}
    assert result["complete"] is True and result["gaps"] == []
    workload = result["workloads"][0]
    image = result["images"][0]
    assert workload["name"] == "web" and workload["containerId"] == "a" * 64
    assert (
        workload["imageConfigDigest"] == image["configDigest"] == "sha256:" + "b" * 64
    )
    assert image["repoDigests"] == ["registry.example/web@sha256:" + "c" * 64]
    assert image["repoTags"] == [
        "registry.example/web:latest",
        "registry.example/web:stable",
    ]
    assert workload["ports"] == [
        {"containerPort": 53, "hostPort": None, "hostIp": None, "protocol": "udp"},
        {"containerPort": 8080, "hostPort": 8443, "hostIp": "::", "protocol": "tcp"},
    ]
    assert workload["compose"] == {"project": "platform", "service": "web"}
    assert workload["networkNames"] == ["platform_default"]
    rendered = json.dumps(result)
    assert "DO_NOT_EXPORT" not in rendered
    for field in (
        "Env",
        "Command",
        "Mounts",
        "Status",
        "IPAddress",
        "MacAddress",
        "artifactDigest",
    ):
        assert field not in rendered


@pytest.mark.parametrize(
    "api,minimum,allowed",
    [
        ("1.44", "1.24", True),
        ("1.56", "1.44", True),
        ("1.43", "1.24", False),
        ("1.56", "1.45", False),
        ("unknown", "1.24", False),
        (None, "1.24", False),
    ],
)
def test_api_profile_is_pinned_and_negotiated_before_collection(api, minimum, allowed):
    raw = fixture()
    raw["version"].update(ApiVersion=api, MinAPIVersion=minimum)
    if allowed:
        assert project(raw)["docker"]["apiVersion"] == "1.44"
    else:
        with pytest.raises(inventory.InventoryError, match="docker_api_incompatible"):
            project(raw)


@pytest.mark.parametrize(
    "change",
    [
        {"ImageID": "registry.example/web:latest"},
        {"Id": "a" * 12},
        {"Names": ["/../../private"]},
        {"Names": [False]},
        {"State": ["running"]},
        {"Ports": {}},
        {"Labels": []},
        {"Ports": [{"PrivatePort": True, "Type": "tcp"}]},
        {"Ports": [{"PrivatePort": 80, "Type": "tcp", "IP": "169.254.0.1%private"}]},
        {"Created": True},
        {"Created": -1},
    ],
)
def test_malformed_identity_or_shape_never_becomes_a_complete_empty_inventory(change):
    raw = fixture()
    raw["containers"][0].update(change)
    with pytest.raises(inventory.InventoryError, match="invalid_docker_metadata"):
        project(raw)


def test_unknown_optional_facts_stay_unknown_and_placeholders_are_not_image_references():
    raw = fixture()
    raw["containers"][0].update(
        Created=0, State="future-state", Labels=None, Ports=None, NetworkSettings=None
    )
    raw["images"][0].update(
        Created=None, RepoTags=["<none>:<none>"], RepoDigests=["<none>@<none>"]
    )
    result = project(raw)
    assert result["workloads"][0]["state"] == "unknown"
    assert result["workloads"][0]["createdAt"] is None
    assert result["images"][0]["createdAt"] is None
    assert result["images"][0]["repoTags"] == result["images"][0]["repoDigests"] == []


def test_missing_duplicate_and_over_budget_images_cannot_assert_disappearance():
    raw = fixture()
    raw["images"] = []
    with pytest.raises(inventory.InventoryError):
        project(raw)
    raw = fixture()
    raw["images"] *= 2
    with pytest.raises(inventory.InventoryError):
        project(raw)
    raw = fixture()
    raw["containers"] = [copy.deepcopy(raw["containers"][0]) for _ in range(513)]
    with pytest.raises(inventory.InventoryError, match="inventory_budget_exceeded"):
        project(raw)
    raw = fixture()
    raw["images"][0]["RepoTags"] = ["image:tag"] * 33
    with pytest.raises(inventory.InventoryError, match="inventory_budget_exceeded"):
        project(raw)


def test_projection_is_deterministic_and_supports_ipv6_registry_display_references():
    raw = fixture()
    raw["images"][0]["RepoTags"] = ["[::1]:5000/web:latest", "[::1]:5000/web:latest"]
    raw["images"][0]["RepoDigests"] = ["[::1]:5000/web@sha256:" + "c" * 64]
    first = project(raw)
    raw["containers"][0]["Ports"].reverse()
    raw["containers"][0]["Names"].reverse()
    assert project(raw) == first


def test_only_fixed_get_routes_are_supported_by_the_unix_transport(tmp_path):
    if os.name != "posix":
        with pytest.raises(inventory.InventoryError, match="docker_unavailable"):
            inventory.collect_inventory(tmp_path / "not-a-daemon.sock")
        return  # Windows proves refusal; canonical Linux proves actual AF_UNIX.
    raw = fixture()
    calls = []
    responses = {
        "/version": raw["version"],
        "/v1.44/containers/json?all=1&size=0": raw["containers"],
        "/v1.44/images/json?all=1": raw["images"],
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.command, self.path))
            body = json.dumps(responses[self.path]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    path = tmp_path / "local.sock"
    server_type = getattr(socketserver, "UnixStreamServer", None)
    assert server_type is not None
    server = server_type(str(path), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert inventory.collect_inventory(path) == project(raw)
        assert calls == [
            ("GET", path)
            for path in (
                "/version",
                "/v1.44/containers/json?all=1&size=0",
                "/v1.44/images/json?all=1",
            )
        ]
        with pytest.raises(inventory.InventoryError):
            inventory._read_json(
                path, "/containers/anything/json", time.monotonic() + 1
            )
        assert len(calls) == 3
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_deadline_socket_never_resets_the_total_deadline():
    if not hasattr(inventory.socket, "AF_UNIX"):
        return
    transport = inventory._DeadlineSocket(time.monotonic() - 1)
    try:
        with pytest.raises(TimeoutError):
            transport.recv_into(bytearray(1))
    finally:
        transport.close()
