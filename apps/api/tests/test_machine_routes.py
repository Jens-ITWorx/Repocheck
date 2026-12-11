import json
import ssl
import sys
from email.message import Message
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError, URLError

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import check_machine_routes as routes  # noqa: E402

BASE = "https://hub.example.test"
ISSUER = "https://issuer.example.test/application/o/vulnweave/"


def test_operator_collector_probe_cannot_pass_without_heartbeat(monkeypatch, capsys):
    seen = []

    def probe(base, route):
        assert base == BASE
        seen.append(route)
        path, status, code, _ = route
        if route == routes.HEARTBEAT_ROUTE:
            return {"path": path, "status": 404, "expectedRefusal": None}
        return {"path": path, "status": status, "expectedRefusal": code}

    monkeypatch.setattr(
        sys, "argv", ["check_machine_routes.py", "--collector-origin", BASE]
    )
    monkeypatch.setattr(routes, "probe", probe)
    assert routes.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert report["expectedRefusalsObserved"] is False
    assert [row["status"] for row in report["checks"]] == [400, 404]
    assert {row["surface"] for row in report["checks"]} == {"collector-contact"}
    assert seen == [routes.COLLECTOR_ROUTE, routes.HEARTBEAT_ROUTE]


def test_combined_probe_labels_shared_paths_without_exposing_origins(
    monkeypatch, capsys
):
    def probe(base, route):
        path, status, code, _ = route
        if (
            base == "https://inventory.example.test"
            and path == routes.COLLECTOR_ROUTE[0]
        ):
            return {"path": path, "status": 404, "expectedRefusal": None}
        result = {"path": path, "status": status, "expectedRefusal": code}
        if code == "AGENT_AUTHENTICATION_REQUIRED":
            result["bearerChallengeMatches"] = True
        return result

    monkeypatch.setattr(routes, "probe", probe)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "check_machine_routes.py",
            "--api-origin",
            "https://private.example.test",
            "--bridge-origin",
            "https://bridge.example.test",
            "--collector-origin",
            BASE,
            "--collector-inventory-origin",
            "https://inventory.example.test",
        ],
    )
    assert routes.main() == 1
    output = capsys.readouterr().out
    assert "example.test" not in output
    report = json.loads(output)
    assert report["expectedRefusalsObserved"] is False
    enrollments = [
        row for row in report["checks"] if row["path"] == routes.COLLECTOR_ROUTE[0]
    ]
    assert [(row["surface"], row["status"]) for row in enrollments] == [
        ("private-api", 400),
        ("collector-contact", 400),
        ("collector-inventory", 404),
    ]
    assert enrollments[-1]["expectedStatus"] == 400
    assert enrollments[-1]["expectedCode"] == "COLLECTOR_INVALID_REQUEST"
    assert enrollments[-1]["expectedRefusal"] is None


@pytest.mark.parametrize(
    ("cause", "diagnostic"),
    [
        (
            ssl.SSLCertVerificationError("private certificate diagnostic"),
            "TLS_VERIFICATION_FAILED",
        ),
        (
            ConnectionRefusedError("private network diagnostic"),
            "CONNECTION_UNAVAILABLE",
        ),
    ],
)
def test_machine_route_reports_fixed_transport_failure(monkeypatch, cause, diagnostic):
    class Opener:
        def open(self, request, timeout):
            assert not request.has_header("Authorization")
            raise URLError(cause)

    monkeypatch.setattr(routes, "_route_opener", Opener)
    assert routes.probe(BASE, routes.COLLECTOR_ROUTE) == {
        "path": "/api/v1/collectors/enroll",
        "status": None,
        "expectedRefusal": None,
        "transportFailure": diagnostic,
    }


@pytest.mark.parametrize(
    ("headers", "ambiguous", "expected"),
    [
        ([routes.MCP_BEARER_CHALLENGE], False, True),
        ([], False, False),
        (['Bearer realm="example"'], False, False),
        ([routes.MCP_BEARER_CHALLENGE] * 2, False, False),
        ([routes.MCP_BEARER_CHALLENGE], True, False),
    ],
)
def test_operator_mcp_requires_code_and_single_exact_challenge(
    monkeypatch, capsys, headers, ambiguous, expected
):
    raw = b'{"error":{"code":"AGENT_AUTHENTICATION_REQUIRED"}}'
    if ambiguous:
        raw = raw.replace(b'{"code":', b'{"code":"WRONG","code":')
    response_headers = Message()
    response_headers["Content-Type"] = "application/json"
    for header in headers:
        response_headers["WWW-Authenticate"] = header
    response = HTTPError(BASE, 401, "Unauthorized", response_headers, BytesIO(raw))
    monkeypatch.setattr(routes, "_open", lambda _opener, _request: response)
    monkeypatch.setattr(
        sys, "argv", ["check_machine_routes.py", "--bridge-origin", BASE]
    )
    assert routes.main() == (0 if expected else 1)
    report = json.loads(capsys.readouterr().out)
    assert report["expectedRefusalsObserved"] is expected
    assert report["checks"][0]["bearerChallengeMatches"] is (
        headers == [routes.MCP_BEARER_CHALLENGE]
    )
    assert report["checks"][0]["expectedRefusal"] == (
        None if ambiguous else "AGENT_AUTHENTICATION_REQUIRED"
    )


@pytest.mark.parametrize(
    ("status", "metadata_issuer", "ambiguous", "passed"),
    [
        (401, ISSUER, False, True),
        (404, ISSUER, False, False),
        (307, ISSUER, False, False),
        (401, BASE + "/", False, False),
        (401, ISSUER, True, False),
    ],
)
def test_chatgpt_probe_requires_challenge_and_metadata(
    status, metadata_issuer, ambiguous, passed
):
    calls = []
    challenge = (
        f'Bearer resource_metadata="{BASE}{routes.CHATGPT_METADATA_PATH}", '
        'scope="openid profile email offline_access"'
    )

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        assert (
            "authorization" not in request.headers and "cookie" not in request.headers
        )
        if request.method == "POST":
            assert json.loads(request.content)["method"] == "initialize"
            headers = {
                "Location": "https://other.example.test/second-request",
                "Set-Cookie": "fixture=sent; Path=/",
            }
            if status == 401:
                headers["WWW-Authenticate"] = challenge
            return httpx.Response(status, headers=headers)
        payload = json.dumps(
            {
                "resource": BASE + routes.CHATGPT_PATH,
                "authorization_servers": [metadata_issuer],
                "scopes_supported": list(routes.CHATGPT_SCOPES),
            }
        ).encode()
        if ambiguous:
            payload = b'{"authorization_servers": [],' + payload[1:]
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            stream=httpx.ByteStream(payload),
        )

    assert routes.probe_chatgpt(
        BASE, ISSUER, transport=httpx.MockTransport(handle)
    ) == {
        "initializeStatus": status,
        "resourceMetadataStatus": 200,
        "challengeMatches": status == 401,
        "resourceMetadataMatches": metadata_issuer == ISSUER and not ambiguous,
        "passed": passed,
    }
    assert calls == [
        ("POST", BASE + routes.CHATGPT_PATH),
        ("GET", BASE + routes.CHATGPT_METADATA_PATH),
    ]
