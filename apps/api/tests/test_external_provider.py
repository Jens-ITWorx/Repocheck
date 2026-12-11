from __future__ import annotations

import io
import json
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "apps/assessment/src"))
from repocheck_assessment import provider  # noqa: E402


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/a/b",
        "https://u@github.com/a/b",
        "https://github.com:443/a/b",
        "https://github.com/a/b?q=1",
        "https://github.com/a/b#x",
        "https://github.com/a/b/extra",
        "https://github.com/a/%62",
        "https://github.com/a/..",
        "https://github.com.evil/a/b",
    ],
)
def test_repository_rejects_ambiguous_or_non_github_urls(url):
    with pytest.raises(provider.AssessmentFetchError):
        provider.parse_repository(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/Example/Repo.git",
        "https://github.com/Example/Repo.GIT",
        "https://github.com/Example/REPO",
    ],
)
def test_canonical_repository(url):
    canonical = provider.parse_repository(url).canonical_url
    assert canonical == "https://github.com/example/repo"
    assert provider.parse_repository(canonical).canonical_url == canonical


@pytest.mark.parametrize(
    "name", ["foo.git.git", "foo.git.GIT", "foo.GIT.git", "foo.GIT.GIT"]
)
def test_ambiguous_repeated_git_suffix_rejected(name):
    with pytest.raises(provider.AssessmentFetchError):
        provider.parse_repository(f"https://github.com/acme/{name}")


def fake_transport(monkeypatch, responses):
    seen = []

    @contextmanager
    def opened(url, deadline, cancel):
        seen.append(url)
        status, headers, body = responses.pop(0)

        class Response(io.BytesIO):
            status: int

            def getheader(self, key, default=None):
                return headers.get(key, default)

        response = Response(body)
        response.status = status
        yield response

    monkeypatch.setattr(provider, "_open", opened)
    return seen


def metadata():
    return {
        "id": 42,
        "private": False,
        "archived": False,
        "name": "repo",
        "owner": {"login": "example"},
        "html_url": "https://github.com/example/repo",
        "default_branch": "main",
    }


def test_resolution_pins_provider_identity_and_sha(monkeypatch):
    sha = "a" * 40
    seen = fake_transport(
        monkeypatch,
        [
            (200, {}, json.dumps(metadata()).encode()),
            (200, {}, json.dumps({"object": {"type": "commit", "sha": sha}}).encode()),
            (200, {}, json.dumps({"sha": sha}).encode()),
        ],
    )
    resolved = provider.resolve_repository("https://github.com/example/repo")
    assert resolved.repository_id == 42 and resolved.resolved_sha == sha
    assert "git/ref/heads/main" in seen[1]
    assert seen[-1].endswith(sha)


def test_redirect_cannot_change_provider_origin(monkeypatch):
    fake_transport(monkeypatch, [(302, {"Location": "https://127.0.0.1/private"}, b"")])
    with pytest.raises(provider.AssessmentFetchError):
        provider.resolve_repository("https://github.com/example/repo")


def test_private_repository_metadata_rejected(monkeypatch):
    body = metadata() | {"private": True}
    fake_transport(monkeypatch, [(200, {}, json.dumps(body).encode())])
    with pytest.raises(provider.AssessmentFetchError):
        provider.resolve_repository("https://github.com/example/repo")


def test_dns_mixed_public_private_rejected(monkeypatch):
    monkeypatch.setattr(
        provider.socket,
        "getaddrinfo",
        lambda *a, **k: [
            (2, 1, 6, "", ("8.8.8.8", 443)),
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ],
    )
    with pytest.raises(provider.AssessmentFetchError):
        provider._resolve_public("api.github.com", provider.time.monotonic() + 5, None)


def test_archive_bound_failure_removes_only_created_download(monkeypatch, tmp_path):
    fake_transport(monkeypatch, [(200, {}, b"12345")])
    monkeypatch.setattr(provider, "MAX_ARCHIVE_BYTES", 4)
    resolved = provider.ResolvedRepository(
        42, "example", "repo", "https://github.com/example/repo", None, "a" * 40, "main"
    )
    path = tmp_path / "source.tar.gz"
    with pytest.raises(provider.AssessmentFetchError):
        provider.fetch_archive(resolved, path)
    assert not path.exists()


@pytest.mark.parametrize(
    "address",
    [
        "::1",
        "169.254.169.254",
        "100.64.0.1",
        "2002:7f00:1::",
        "64:ff9b::7f00:1",
        "::ffff:127.0.0.1",
    ],
)
def test_special_destination_ranges_rejected(monkeypatch, address):
    monkeypatch.setattr(
        provider.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (address, 443))]
    )
    with pytest.raises(provider.AssessmentFetchError):
        provider._resolve_public("api.github.com", provider.time.monotonic() + 5, None)


def test_annotated_tag_peels_to_exact_commit(monkeypatch):
    sha, tag = "a" * 40, "b" * 40
    fake_transport(
        monkeypatch,
        [
            (200, {}, json.dumps(metadata()).encode()),
            (200, {}, json.dumps({"object": {"type": "tag", "sha": tag}}).encode()),
            (200, {}, json.dumps({"object": {"type": "commit", "sha": sha}}).encode()),
            (200, {}, json.dumps({"sha": sha}).encode()),
        ],
    )
    assert (
        provider.resolve_repository(
            "https://github.com/example/repo", "tag:v1"
        ).resolved_sha
        == sha
    )


@pytest.mark.parametrize(
    "ref", ["main", "branch:../main", "branch:main?x", "tag:", "A" * 40, "branch:a//b"]
)
def test_ref_is_validated_before_network(monkeypatch, ref):
    monkeypatch.setattr(provider, "_open", lambda *a: pytest.fail("network called"))
    with pytest.raises(provider.AssessmentFetchError):
        provider.resolve_repository("https://github.com/example/repo", ref)


def test_cancelled_download_preserves_preexisting_file(tmp_path):
    event = threading.Event()
    event.set()
    with pytest.raises(provider.AssessmentFetchError, match="CANCELLED"):
        provider.resolve_repository("https://github.com/example/repo", cancel=event)
    path = tmp_path / "existing"
    path.write_bytes(b"keep")
    resolved = provider.ResolvedRepository(
        42, "example", "repo", "https://github.com/example/repo", None, "a" * 40, "main"
    )
    with pytest.raises(FileExistsError):
        provider.fetch_archive(resolved, path)
    assert path.read_bytes() == b"keep"


def test_content_length_mismatch_and_duplicate_json_rejected(monkeypatch):
    fake_transport(monkeypatch, [(200, {"Content-Length": "100"}, b"{}")])
    with pytest.raises(provider.AssessmentFetchError, match="INCOMPLETE"):
        provider.resolve_repository("https://github.com/example/repo")
    fake_transport(monkeypatch, [(200, {}, b'{"id":42,"id":43}')])
    with pytest.raises(provider.AssessmentFetchError):
        provider.resolve_repository("https://github.com/example/repo")


def socket_transport(monkeypatch, *, peer="8.8.8.8", stall=False):
    """Exercise the real pinned transport without a listening network service."""
    stopped = threading.Event()
    observed = {}

    class Socket:
        def getpeername(self):
            return peer, 443

        def shutdown(self, how):
            stopped.set()

        def close(self):
            pass

    sock = Socket()

    class Context:
        def wrap_socket(self, raw, *, server_hostname):
            observed["serverName"] = server_hostname
            return raw

    class Response:
        status = 200

        def getheader(self, key, default=None):
            return default

        def read(self, size):
            if stall:
                assert stopped.wait(2), "deadline watchdog failed to interrupt read"
                raise OSError("interrupted")
            return b""

        def close(self):
            pass

    class Connection:
        def __init__(self, host, **kwargs):
            observed["host"] = host
            self.sock = None

        def request(self, method, path, *, headers):
            observed["headers"] = headers

        def getresponse(self):
            return Response()

        def close(self):
            pass

    def connect(address, *, timeout):
        observed["connected"] = address
        return sock

    monkeypatch.setattr(provider, "_resolve_public", lambda *a: ["8.8.8.8"])
    monkeypatch.setattr(provider.socket, "create_connection", connect)
    monkeypatch.setattr(provider.ssl, "create_default_context", Context)
    monkeypatch.setattr(provider.http.client, "HTTPSConnection", Connection)
    return observed


def test_production_transport_pins_numeric_peer_and_tls_hostname(monkeypatch):
    observed = socket_transport(monkeypatch)
    with provider._open(
        "https://api.github.com/repos/a/b", provider.time.monotonic() + 2, None
    ):
        pass
    assert observed["connected"] == ("8.8.8.8", 443)
    assert observed["serverName"] == "api.github.com"
    assert observed["headers"]["Host"] == "api.github.com"
    assert "Authorization" not in observed["headers"]


def test_production_transport_rejects_peer_change_before_tls(monkeypatch):
    observed = socket_transport(monkeypatch, peer="127.0.0.1")
    with pytest.raises(provider.AssessmentFetchError, match="PEER_REJECTED"):
        with provider._open(
            "https://api.github.com/repos/a/b", provider.time.monotonic() + 2, None
        ):
            pass
    assert "serverName" not in observed


def test_total_deadline_interrupts_stalled_response_read(monkeypatch):
    socket_transport(monkeypatch, stall=True)
    started = provider.time.monotonic()
    with pytest.raises(provider.AssessmentFetchError, match="TIMEOUT"):
        provider._download(
            "https://api.github.com/repos/a/b",
            "api.github.com",
            1024,
            started + 0.05,
            None,
            lambda chunk: None,
        )
    assert provider.time.monotonic() - started < 1
