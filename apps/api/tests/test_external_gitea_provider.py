"""Allow-listed self-hosted Gitea source fetch; no network or Gitea instance is used."""

from __future__ import annotations

import io
import json
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "apps/assessment/src"))
from repocheck_assessment import client, provider  # noqa: E402

ORIGIN = "https://git.example.org:3000"
URL = ORIGIN + "/team/app"
TOKEN = "gitea-read-token-for-tests-0001"
SHA = "c" * 40
REAL_OPEN = provider._open


@pytest.fixture(autouse=True)
def allowlist(monkeypatch):
    monkeypatch.setenv("REPOCHECK_ASSESSMENT_GITEA_ORIGINS", ORIGIN)
    monkeypatch.delenv("REPOCHECK_GITEA_BASE_URL", raising=False)
    monkeypatch.delenv("REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE", raising=False)


def fake_transport(monkeypatch, responses):
    seen = []

    @contextmanager
    def opened(url, deadline, cancel, token=None):
        seen.append((url, token))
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


def meta(**changes):
    value = {
        "id": 7,
        "private": False,
        "name": "App",
        "owner": {"login": "Team"},
        "html_url": "https://git.example.org:3000/Team/App",
        "default_branch": "main",
    }
    value.update(changes)
    return json.dumps(value).encode()


def ok(value):
    return (200, {}, json.dumps(value).encode())


@pytest.mark.parametrize(
    "url",
    [
        "https://Git.Example.org:3000/Team/App.git",
        "https://git.example.org:3000/team/app",
    ],
)
def test_allowlisted_gitea_origin_is_canonical(url):
    repo = provider.parse_repository(url)
    assert (repo.provider, repo.origin, repo.canonical_url) == ("gitea", ORIGIN, URL)


@pytest.mark.parametrize(
    "url",
    [
        "https://git.example.org/team/app",  # different port, not allow-listed
        "https://other.example.org:3000/team/app",
        "http://git.example.org:3000/team/app",
        "https://u:p@git.example.org:3000/team/app",
        "https://git.example.org:3000/team/app/src",
        "https://git.example.org:3000/team/../app",
        "https://git.example.org:3000/team/app?x=1",
        "https://github.com:443/team/app",
    ],
)
def test_unlisted_or_ambiguous_gitea_urls_rejected(url):
    with pytest.raises(provider.AssessmentFetchError):
        provider.parse_repository(url)


def test_invalid_explicit_origin_fails_closed(monkeypatch):
    monkeypatch.setenv(
        "REPOCHECK_ASSESSMENT_GITEA_ORIGINS", ORIGIN + ",http://insecure.example"
    )
    with pytest.raises(provider.AssessmentFetchError, match="CONFIG_INVALID"):
        provider.parse_repository(URL)


def test_gitea_base_url_counts_only_when_https(monkeypatch):
    monkeypatch.setenv("REPOCHECK_ASSESSMENT_GITEA_ORIGINS", "")
    monkeypatch.setenv("REPOCHECK_GITEA_BASE_URL", "http://gitea.local:3000")
    assert provider.gitea_origins() == frozenset()
    monkeypatch.setenv("REPOCHECK_GITEA_BASE_URL", "https://gitea.example.org/")
    assert provider.gitea_origins() == {"https://gitea.example.org"}


def test_branch_resolution_pins_identity_sha_and_sends_no_token(monkeypatch):
    seen = fake_transport(
        monkeypatch,
        [
            (200, {}, meta()),
            ok({"name": "release/1", "commit": {"id": SHA}}),
            ok({"sha": SHA}),
        ],
    )
    resolved = provider.resolve_repository(URL, "branch:release/1")
    assert (resolved.provider, resolved.repository_id, resolved.resolved_sha) == (
        "gitea",
        7,
        SHA,
    )
    assert not resolved.authenticated
    assert [url for url, _ in seen] == [
        ORIGIN + "/api/v1/repos/team/app",
        ORIGIN + "/api/v1/repos/team/app/branches/release/1",
        ORIGIN + "/api/v1/repos/team/app/git/commits/" + SHA,
    ]
    assert all(token is None for _, token in seen)


def test_tag_and_default_branch_resolution(monkeypatch):
    fake_transport(
        monkeypatch,
        [
            (200, {}, meta()),
            ok({"name": "v1", "id": "d" * 40, "commit": {"sha": SHA}}),
            ok({"sha": SHA}),
        ],
    )
    assert provider.resolve_repository(URL, "tag:v1").resolved_sha == SHA
    seen = fake_transport(
        monkeypatch,
        [
            (200, {}, meta()),
            ok({"name": "main", "commit": {"id": SHA}}),
            ok({"sha": SHA}),
        ],
    )
    assert provider.resolve_repository(URL).resolved_sha == SHA
    assert seen[1][0].endswith("/branches/main")


@pytest.mark.parametrize(
    "body",
    [
        meta(private=True),
        meta(html_url="https://elsewhere.example/team/app"),
        meta(owner={"login": "other"}),
        meta(id=0),
        meta(private="false"),
    ],
)
def test_private_or_mismatched_metadata_rejected_without_token(monkeypatch, body):
    fake_transport(monkeypatch, [(200, {}, body)])
    with pytest.raises(provider.AssessmentFetchError, match="MISMATCH"):
        provider.resolve_repository(URL)


@pytest.mark.parametrize(
    "branch",
    [
        {"name": "other", "commit": {"id": SHA}},
        {"name": "main", "commit": {"id": "C" * 40}},
        {"name": "main", "commit": {"sha": SHA}},
        {"name": "main"},
    ],
)
def test_branch_response_must_name_branch_and_exact_sha(monkeypatch, branch):
    fake_transport(monkeypatch, [(200, {}, meta()), ok(branch)])
    with pytest.raises(provider.AssessmentFetchError, match="REF_INVALID"):
        provider.resolve_repository(URL, "branch:main")


def test_commit_mismatch_and_duplicate_keys_rejected(monkeypatch):
    fake_transport(
        monkeypatch,
        [
            (200, {}, meta()),
            ok({"name": "main", "commit": {"id": SHA}}),
            ok({"sha": "e" * 40}),
        ],
    )
    with pytest.raises(provider.AssessmentFetchError, match="COMMIT_MISMATCH"):
        provider.resolve_repository(URL, "branch:main")
    fake_transport(monkeypatch, [(200, {}, b'{"id":7,"id":8}')])
    with pytest.raises(provider.AssessmentFetchError):
        provider.resolve_repository(URL)


def test_redirect_cannot_leave_the_gitea_origin(monkeypatch):
    fake_transport(
        monkeypatch,
        [(302, {"Location": "https://attacker.example/api/v1/repos/team/app"}, b"")],
    )
    with pytest.raises(provider.AssessmentFetchError, match="REDIRECT"):
        provider.resolve_repository(URL)


def test_token_is_read_from_file_and_only_sent_to_gitea(monkeypatch, tmp_path):
    secret = tmp_path / "token"
    secret.write_text(TOKEN + "\n", encoding="ascii")
    monkeypatch.setenv("REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE", str(secret))
    seen = fake_transport(
        monkeypatch,
        [
            (200, {}, meta(private=True)),
            ok({"name": "main", "commit": {"id": SHA}}),
            ok({"sha": SHA}),
        ],
    )
    resolved = provider.resolve_repository(URL, "branch:main")
    assert resolved.authenticated and all(token == TOKEN for _, token in seen)
    fake_transport(monkeypatch, [(200, {}, b"archive-bytes")])
    fetch = provider.fetch_archive(resolved, tmp_path / "source.tar.gz")
    assert fetch["schemaVersion"] == "gitea-fetch-v1"
    assert fetch["authenticated"] is True
    assert TOKEN not in json.dumps(fetch)
    # A Gitea token can never be attached to a GitHub host.
    with pytest.raises(provider.AssessmentFetchError, match="PROVIDER_REJECTED"):
        with REAL_OPEN(
            "https://api.github.com/repos/a/b",
            provider.time.monotonic() + 2,
            None,
            TOKEN,
        ):
            pass


@pytest.mark.parametrize("content", ["", "short", "with space token-0001"])
def test_unusable_token_file_fails_closed(monkeypatch, tmp_path, content):
    secret = tmp_path / "token"
    secret.write_text(content, encoding="ascii")
    monkeypatch.setenv("REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE", str(secret))
    with pytest.raises(provider.AssessmentFetchError, match="CONFIG_INVALID"):
        provider.gitea_token()
    monkeypatch.setenv("REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE", "relative/token")
    with pytest.raises(provider.AssessmentFetchError, match="CONFIG_INVALID"):
        provider.gitea_token()


def test_archive_manifest_binds_origin_and_api_archive_path(monkeypatch, tmp_path):
    seen = fake_transport(monkeypatch, [(200, {}, b"archive-bytes")])
    resolved = provider.ResolvedRepository(
        7, "team", "app", URL, None, SHA, "main", "gitea", ORIGIN, False
    )
    fetch = provider.fetch_archive(resolved, tmp_path / "source.tar.gz")
    assert seen == [(f"{ORIGIN}/api/v1/repos/team/app/archive/{SHA}.tar.gz", None)]
    assert fetch["repository"] == {
        "repositoryId": 7,
        "canonicalUrl": URL,
        "origin": ORIGIN,
        "owner": "team",
        "name": "app",
    }
    assert fetch["providerBinding"] == "gitea-api-commit-and-archive-v1"
    tampered = provider.ResolvedRepository(
        7, "team", "app", URL, None, SHA, "main", "github", ORIGIN, False
    )
    with pytest.raises(provider.AssessmentFetchError):
        provider.fetch_archive(tampered, tmp_path / "other.tar.gz")


def test_archive_budget_applies_to_gitea(monkeypatch, tmp_path):
    fake_transport(monkeypatch, [(200, {}, b"12345")])
    monkeypatch.setattr(provider, "MAX_ARCHIVE_BYTES", 4)
    resolved = provider.ResolvedRepository(
        7, "team", "app", URL, None, SHA, "main", "gitea", ORIGIN, False
    )
    path = tmp_path / "source.tar.gz"
    with pytest.raises(provider.AssessmentFetchError, match="BUDGET"):
        provider.fetch_archive(resolved, path)
    assert not path.exists()


@pytest.mark.parametrize(
    ("address", "allowed"),
    [
        ("192.168.53.150", True),
        ("10.0.0.5", True),
        ("fd00::5", True),
        ("8.8.8.8", True),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("::1", False),
        ("::ffff:192.168.1.1", False),
    ],
)
def test_private_destinations_only_for_allowlisted_gitea(monkeypatch, address, allowed):
    monkeypatch.setattr(
        provider.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (address, 3000))]
    )
    deadline = provider.time.monotonic() + 5
    if allowed:
        assert provider._resolve_public(
            "git.example.org", deadline, None, port=3000, allow_private=True
        ) == [address]
    else:
        with pytest.raises(provider.AssessmentFetchError, match="DNS_REJECTED"):
            provider._resolve_public(
                "git.example.org", deadline, None, port=3000, allow_private=True
            )
    if address != "8.8.8.8":
        # GitHub never reaches private ranges.
        with pytest.raises(provider.AssessmentFetchError, match="DNS_REJECTED"):
            provider._resolve_public("api.github.com", deadline, None)


def test_endpoint_rejects_unlisted_hosts_and_github_ports(monkeypatch):
    for url in (
        "https://other.example.org:3000/api/v1/repos/a/b",
        "https://api.github.com:8443/repos/a/b",
        "https://127.0.0.1/api/v1/repos/a/b",
    ):
        with pytest.raises(provider.AssessmentFetchError, match="PROVIDER_REJECTED"):
            provider._endpoint(provider.urlsplit(url))
    assert provider._endpoint(
        provider.urlsplit(ORIGIN + "/api/v1/repos/a/b/archive/x.tar.gz")
    ) == ("git.example.org", 3000, True, "application/octet-stream")


def test_gitea_source_identity_includes_origin_and_matches_api():
    from repocheck_api.external_assessment import schemas
    from repocheck_api.external_assessment.jobs import source_document

    fetch = {
        "schemaVersion": "gitea-fetch-v1",
        "repository": {
            "repositoryId": 7,
            "canonicalUrl": URL,
            "origin": ORIGIN,
            "owner": "team",
            "name": "app",
        },
        "requestedRef": "branch:main",
        "resolvedSha": SHA,
        "archive": {"sha256": "sha256:" + "b" * 64, "bytes": 12},
        "providerBinding": "gitea-api-commit-and-archive-v1",
        "sourceBinding": "provider_asserted",
        "authenticated": False,
    }
    tree: dict[str, Any] = {
        "schemaVersion": "assessment-tree-v1",
        "files": [],
        "fileCount": 0,
    }
    tree["totalBytes"] = 0
    tree["treeDigest"] = client.digest(tree)
    api = source_document(
        schemas.FETCH.validate_python(fetch), schemas.Tree.model_validate(tree)
    )
    assert client.source_document(fetch, tree) == api
    identity = client.source_identity(fetch, tree["treeDigest"])
    assert identity["provider"] == "gitea" and identity["providerOrigin"] == ORIGIN
    # The same numeric repository ID on GitHub is a different subject.
    github = client.source_identity(
        {**fetch, "schemaVersion": "github-public-fetch-v1"}, tree["treeDigest"]
    )
    assert client.digest(github) != client.digest(identity)
