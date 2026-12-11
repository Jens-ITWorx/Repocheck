"""HTTP adapter checks use transport fixtures and never external network access."""

import gzip
import json
from collections.abc import Iterator
from datetime import UTC, datetime

import httpx
import pytest
import repocheck_api.intelligence.providers as providers
from repocheck_api.intelligence.core import EPSS_MAX_BYTES, IntelligenceError
from repocheck_api.intelligence.providers import fetch_feed

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CVE = "CVE-2026-1234"
BODY = json.dumps(
    {
        "status": "OK",
        "status-code": 200,
        "version": "1.0",
        "total": 1,
        "offset": 0,
        "limit": 100,
        "data": [
            {"cve": CVE, "epss": "0.05", "percentile": "0.9", "date": "2026-10-14"}
        ],
    }
).encode()


class Chunks(httpx.SyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        yield from self.chunks

    def close(self) -> None:
        self.closed = True


def test_fixed_endpoint_bounded_query_and_caller_client_remains_open() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            content=BODY,
            headers={"Content-Type": "application/json; charset=utf-8"},
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        feed = fetch_feed(
            "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
        )
        assert not client.is_closed
    assert feed.records[0].epss == "0.05"
    assert len(requests) == 1
    request = requests[0]
    assert str(request.url).startswith("https://api.first.org/data/v1/epss?")
    assert request.url.params == httpx.QueryParams(
        {"cve": CVE, "limit": "100", "offset": "0"}
    )
    assert request.headers["accept-encoding"] == "identity"
    assert request.extensions["timeout"] == {
        "connect": 5.0,
        "read": 5.0,
        "write": 5.0,
        "pool": 5.0,
    }


@pytest.mark.parametrize("status", [301, 302, 307, 308, 400, 401, 429, 500, 503])
def test_redirects_errors_and_retry_headers_never_cause_followup(status: int) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            status,
            headers={
                "Location": "http://127.0.0.1/private-secret",
                "Retry-After": "3600",
            },
            content=b"private-secret",
        )

    with httpx.Client(
        transport=httpx.MockTransport(handler), follow_redirects=True
    ) as client:
        with pytest.raises(IntelligenceError) as error:
            fetch_feed(
                "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
            )
    assert len(requests) == 1
    assert "private-secret" not in str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"content-type": "text/html"},
        {"content-type": "application/json", "content-length": str(EPSS_MAX_BYTES + 1)},
        {"content-type": "application/json", "content-length": "-1"},
        {"content-type": "application/json", "content-length": "1, 2"},
        {"content-type": "application/json", "content-length": "0"},
        {"content-type": "application/json", "content-length": "10"},
        {"content-type": "application/json", "content-encoding": "gzip"},
    ],
)
def test_unsafe_headers_rejected(headers: dict[str, str]) -> None:
    stream = Chunks([BODY])
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, stream=stream, headers=headers)
        )
    ) as client:
        with pytest.raises(IntelligenceError):
            fetch_feed(
                "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
            )
    assert stream.closed


def test_chunked_response_is_bounded_without_content_length() -> None:
    stream = Chunks([b"x" * (EPSS_MAX_BYTES // 2)] * 3)
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, stream=stream, headers={"content-type": "application/json"}
            )
        )
    ) as client:
        with pytest.raises(IntelligenceError):
            fetch_feed(
                "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
            )
    assert stream.closed


def test_compression_bomb_rejected_before_body_is_read() -> None:
    compressed = gzip.compress(b"x" * (EPSS_MAX_BYTES * 4))

    class UnreadStream(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            pytest.fail("compressed response body must not be read")
            yield compressed

    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                stream=UnreadStream(),
                headers={
                    "content-type": "application/json",
                    "content-encoding": "gzip",
                },
            )
        )
    ) as client:
        with pytest.raises(IntelligenceError):
            fetch_feed(
                "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
            )


def test_transport_failure_is_safe_and_does_not_retry() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        raise httpx.ReadTimeout("private-secret-url", request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(IntelligenceError) as error:
            fetch_feed(
                "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
            )
    assert len(requests) == 1
    assert "private-secret" not in str(error.value)


@pytest.mark.parametrize(
    "provider,requested",
    [("http://localhost", ()), ("first-epss", ()), ("cisa-kev", (CVE,))],
)
def test_invalid_request_does_not_reach_transport(
    provider: str, requested: tuple[str, ...]
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail("invalid request must not perform HTTP")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(IntelligenceError):
            fetch_feed(
                provider, requested_cves=requested, fetched_at=NOW, client=client
            )


def test_owned_client_disables_environment_proxy_and_verifies_tls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_client = httpx.Client
    settings: dict[str, object] = {}
    clients: list[httpx.Client] = []

    def build_client(**kwargs: object) -> httpx.Client:
        settings.update(kwargs)
        client = original_client(
            transport=httpx.MockTransport(
                lambda _: httpx.Response(
                    200, content=BODY, headers={"content-type": "application/json"}
                )
            )
        )
        clients.append(client)
        return client

    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setattr(providers.httpx, "Client", build_client)
    assert (
        fetch_feed("first-epss", requested_cves=(CVE,), fetched_at=NOW).provider
        == "first-epss"
    )
    assert settings["trust_env"] is False
    assert settings["verify"] is True
    assert settings["follow_redirects"] is False
    assert clients[0].is_closed


def test_stream_deadline_rejects_slow_response(monkeypatch: pytest.MonkeyPatch) -> None:
    moments = iter([0.0, 31.0])
    monkeypatch.setattr(providers.time, "monotonic", lambda: next(moments))
    stream = Chunks([BODY])
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, stream=stream, headers={"content-type": "application/json"}
            )
        )
    ) as client:
        with pytest.raises(IntelligenceError):
            fetch_feed(
                "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
            )
    assert stream.closed


def test_sub_buffer_trickle_checks_deadline_before_reading_more(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Trickle(httpx.SyncByteStream):
        consumed = 0
        closed = False

        def __iter__(self):
            for _ in range(100):
                self.consumed += 1
                yield b"x"

        def close(self):
            self.closed = True

    stream = Trickle()
    monkeypatch.setattr(
        providers.time, "monotonic", lambda: 0.0 if stream.consumed == 0 else 31.0
    )
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, stream=stream, headers={"content-type": "application/json"}
            )
        )
    ) as client:
        with pytest.raises(IntelligenceError):
            fetch_feed(
                "first-epss", requested_cves=(CVE,), fetched_at=NOW, client=client
            )
    assert stream.consumed == 1
    assert stream.closed


def test_kev_fixed_endpoint_and_streamed_response() -> None:
    body = json.dumps(
        {
            "catalogVersion": "2026.10.14",
            "dateReleased": "2026-10-14T00:00:00Z",
            "count": 1,
            "vulnerabilities": [{"cveID": CVE, "dateAdded": "2026-01-01"}],
        }
    ).encode()

    def handler(request: httpx.Request) -> httpx.Response:
        assert (
            str(request.url)
            == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        )
        return httpx.Response(
            200,
            stream=Chunks([body[:20], body[20:]]),
            headers={
                "content-type": "application/json",
                "content-length": str(len(body)),
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert (
            fetch_feed("cisa-kev", fetched_at=NOW, client=client)
            .records[0]
            .known_exploited
            is True
        )
