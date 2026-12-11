"""Bounded GitHub and allow-listed Gitea fetch boundary.

The provider asserts commit/archive binding. Archive hashes identify received
bytes; they do not independently prove a Git SHA. No ambient proxies, Git
transports or caller-supplied headers. GitHub stays credential-free and public
only. A self-hosted Gitea origin is accepted only when the operator lists it in
``REPOCHECK_ASSESSMENT_GITEA_ORIGINS`` (or it is ``REPOCHECK_GITEA_BASE_URL``).
Only such an origin may resolve to RFC 1918/ULA addresses, and only it may
receive the optional read-only token from ``REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE``.
The token is never logged, returned or written to a manifest.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import queue
import re
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024
TIMEOUT_SECONDS = 120
MAX_REDIRECTS = 3
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_OWNER = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?\Z")
_NAME = re.compile(r"[a-zA-Z0-9_.-]{1,100}\Z")
_GITEA_OWNER = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9_.-]{0,38}[a-zA-Z0-9])?\Z")
_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z"
)
_TOKEN = re.compile(r"[\x21-\x7e]{8,512}\Z")
_GITHUB_HOSTS = frozenset({"github.com", "api.github.com", "codeload.github.com"})
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


class AssessmentFetchError(Exception):
    def __init__(self, code: str = "ASSESSMENT_FETCH_INVALID") -> None:
        self.code = code
        super().__init__(code)


def canonical_digest(value: object) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
        ).hexdigest()
    )


@dataclass(frozen=True, slots=True)
class Repository:
    owner: str
    name: str
    canonical_url: str
    provider: str = "github"
    origin: str = "https://github.com"


@dataclass(frozen=True, slots=True)
class ResolvedRepository:
    repository_id: int
    owner: str
    name: str
    canonical_url: str
    requested_ref: str | None
    resolved_sha: str
    default_branch: str
    provider: str = "github"
    origin: str = "https://github.com"
    authenticated: bool = False

    def as_dict(self) -> dict[str, object]:
        return {
            "repositoryId": self.repository_id,
            "owner": self.owner,
            "name": self.name,
            "canonicalUrl": self.canonical_url,
            "requestedRef": self.requested_ref,
            "resolvedSha": self.resolved_sha,
            "defaultBranch": self.default_branch,
            "provider": self.provider,
        }


def gitea_origin(raw: object) -> str | None:
    """Canonical ``https://host[:port]`` for one configured Gitea origin."""
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > 300
        or not raw.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in raw)
    ):
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    host = parsed.hostname
    if (
        parsed.scheme != "https"
        or host is None
        or not _HOST.fullmatch(host)
        or host in _GITHUB_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or "?" in raw
        or "#" in raw
        or port == 0
    ):
        return None
    return f"https://{host}" if port in {None, 443} else f"https://{host}:{port}"


def gitea_origins() -> frozenset[str]:
    """Operator allow-list. An explicit invalid entry fails closed."""
    origins = set()
    base = os.environ.get("REPOCHECK_GITEA_BASE_URL", "").strip()
    # The status integration may use http in development; only https qualifies.
    if base and (origin := gitea_origin(base)) is not None:
        origins.add(origin)
    for entry in os.environ.get("REPOCHECK_ASSESSMENT_GITEA_ORIGINS", "").split(","):
        if not entry.strip():
            continue
        origin = gitea_origin(entry.strip())
        if origin is None:
            raise AssessmentFetchError("ASSESSMENT_PROVIDER_CONFIG_INVALID")
        origins.add(origin)
    return frozenset(origins)


def gitea_token() -> str | None:
    """Optional read-only token, read from a mounted file for each operation."""
    name = os.environ.get("REPOCHECK_ASSESSMENT_GITEA_TOKEN_FILE", "").strip()
    if not name:
        return None
    try:
        path = Path(name)
        if not path.is_absolute():
            raise ValueError
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(4097)
        token = raw.decode("ascii").strip()
        if len(raw) > 4096 or not _TOKEN.fullmatch(token):
            raise ValueError
        return token
    except OSError, ValueError, UnicodeError:
        raise AssessmentFetchError("ASSESSMENT_PROVIDER_CONFIG_INVALID") from None


def _parse_gitea(parsed) -> Repository:
    origin = gitea_origin(f"{parsed.scheme}://{parsed.netloc}")
    if origin is None or origin not in gitea_origins():
        raise AssessmentFetchError("ASSESSMENT_PROVIDER_REJECTED")
    parts = parsed.path.split("/")
    if len(parts) != 3 or not _GITEA_OWNER.fullmatch(parts[1]) or ".." in parts[1]:
        raise AssessmentFetchError()
    name = parts[2][:-4] if parts[2].lower().endswith(".git") else parts[2]
    if (
        not _NAME.fullmatch(name)
        or name in {".", ".."}
        or name.endswith(".")
        or name.lower().endswith(".git")
    ):
        raise AssessmentFetchError()
    owner, name = parts[1].lower(), name.lower()
    return Repository(owner, name, f"{origin}/{owner}/{name}", "gitea", origin)


def parse_repository(url: str) -> Repository:
    if (
        not isinstance(url, str)
        or not url.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in url)
    ):
        raise AssessmentFetchError()
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise AssessmentFetchError() from None
    if (
        parsed.scheme != "https"
        or parsed.query
        or parsed.fragment
        or "?" in url
        or "#" in url
        or "@" in parsed.netloc
    ):
        raise AssessmentFetchError()
    if parsed.netloc != "github.com":
        return _parse_gitea(parsed)
    parts = parsed.path.split("/")
    if len(parts) != 3 or not _OWNER.fullmatch(parts[1]):
        raise AssessmentFetchError()
    name = parts[2][:-4] if parts[2].lower().endswith(".git") else parts[2]
    if (
        not _NAME.fullmatch(name)
        or name in {".", ".."}
        or name.endswith(".")
        or name.lower().endswith(".git")
    ):
        raise AssessmentFetchError()
    owner, name = parts[1].lower(), name.lower()
    return Repository(owner, name, f"https://github.com/{owner}/{name}")


def _check(deadline: float, cancel) -> None:
    if cancel is not None and cancel.is_set():
        raise AssessmentFetchError("ASSESSMENT_CANCELLED")
    if time.monotonic() >= deadline:
        raise AssessmentFetchError("ASSESSMENT_FETCH_TIMEOUT")


def _resolve_public(
    host: str, deadline: float, cancel, *, port: int = 443, allow_private=False
) -> list[str]:
    # getaddrinfo has no timeout: a daemon lookup cannot hold the job past its deadline.
    result: queue.Queue = queue.Queue(maxsize=1)

    def lookup():
        try:
            result.put((True, socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
        except OSError:
            result.put((False, None))

    threading.Thread(target=lookup, daemon=True).start()
    while True:
        _check(deadline, cancel)
        try:
            ok, rows = result.get(
                timeout=min(0.1, max(0.001, deadline - time.monotonic()))
            )
            break
        except queue.Empty:
            continue
    if not ok or not rows:
        raise AssessmentFetchError("ASSESSMENT_DNS_REJECTED")
    addresses = sorted({row[4][0] for row in rows})
    try:
        for address in addresses:
            ip = ipaddress.ip_address(address)
            # Self-hosted Git on RFC 1918/ULA is administrator-allowlisted only;
            # loopback, link-local, metadata and other special ranges never are.
            private = allow_private and any(ip in net for net in _PRIVATE_NETWORKS)
            if (
                not (ip.is_global or private)
                or ip.is_multicast
                or getattr(ip, "ipv4_mapped", None) is not None
                or getattr(ip, "sixtofour", None) is not None
                or getattr(ip, "teredo", None) is not None
                or isinstance(ip, ipaddress.IPv6Address)
                and any(
                    ip in network
                    for network in (
                        ipaddress.ip_network("64:ff9b::/96"),
                        ipaddress.ip_network("64:ff9b:1::/48"),
                    )
                )
            ):
                raise ValueError
    except ValueError:
        raise AssessmentFetchError("ASSESSMENT_DNS_REJECTED") from None
    return addresses


def _endpoint(parsed) -> tuple[str, int, bool, str]:
    """Fixed GitHub hosts or one allow-listed Gitea origin; nothing else."""
    host = parsed.hostname
    try:
        port = parsed.port or 443
    except ValueError:
        raise AssessmentFetchError("ASSESSMENT_PROVIDER_REJECTED") from None
    if host in {"api.github.com", "codeload.github.com"} and port == 443:
        accept = (
            "application/vnd.github+json"
            if host == "api.github.com"
            else "application/octet-stream"
        )
        return host, port, False, accept
    origin = gitea_origin(f"https://{parsed.netloc}")
    if not isinstance(host, str) or origin is None or origin not in gitea_origins():
        raise AssessmentFetchError("ASSESSMENT_PROVIDER_REJECTED")
    accept = (
        "application/octet-stream" if "/archive/" in parsed.path else "application/json"
    )
    return host, port, True, accept


@contextmanager
def _open(url: str, deadline: float, cancel, token: str | None = None):
    parsed = urlsplit(url)
    host, port, gitea, accept = _endpoint(parsed)
    if token is not None and not gitea:
        # A Gitea credential can never reach another provider.
        raise AssessmentFetchError("ASSESSMENT_PROVIDER_REJECTED")
    addresses = (
        _resolve_public(host, deadline, cancel, port=port, allow_private=True)
        if gitea
        else _resolve_public(host, deadline, cancel)
    )
    _check(deadline, cancel)
    context = ssl.create_default_context()
    connection = http.client.HTTPSConnection(
        host,
        port=port,
        timeout=min(5, deadline - time.monotonic()),
        context=context,
    )
    raw = None
    stop = threading.Event()
    tls = None

    def interrupt():
        while not stop.wait(0.05):
            if time.monotonic() >= deadline or cancel is not None and cancel.is_set():
                try:
                    if tls is not None:
                        tls.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return

    try:
        # Connect to a validated numeric address, never resolve the hostname again.
        raw = socket.create_connection(
            (addresses[0], port), timeout=min(5, deadline - time.monotonic())
        )
        if str(ipaddress.ip_address(raw.getpeername()[0])) != str(
            ipaddress.ip_address(addresses[0])
        ):
            raise AssessmentFetchError("ASSESSMENT_PEER_REJECTED")
        connection.sock = context.wrap_socket(raw, server_hostname=host)
        tls = connection.sock
        threading.Thread(target=interrupt, daemon=True).start()
        raw = None
        _check(deadline, cancel)
        headers = {
            "Host": host if port == 443 else f"{host}:{port}",
            "User-Agent": "Repocheck-Public-Assessment/1",
            "Accept": accept,
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if token is not None:
            headers["Authorization"] = "token " + token
        connection.request("GET", parsed.path or "/", headers=headers)
        response = connection.getresponse()
        try:
            yield response
        finally:
            response.close()
    except OSError, ssl.SSLError, http.client.HTTPException, ValueError:
        _check(deadline, cancel)
        raise AssessmentFetchError("ASSESSMENT_FETCH_FAILED") from None
    finally:
        stop.set()
        if raw is not None:
            raw.close()
        connection.close()


def _url(url: str, host: str) -> None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise AssessmentFetchError("ASSESSMENT_REDIRECT_REJECTED") from None
    if (
        not url.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in url)
        or parsed.scheme != "https"
        or parsed.netloc != host
        or parsed.fragment
        or parsed.query
        or not parsed.path.startswith("/")
    ):
        raise AssessmentFetchError("ASSESSMENT_REDIRECT_REJECTED")


def _download(
    url: str,
    host: str,
    maximum: int,
    deadline: float,
    cancel,
    sink,
    token: str | None = None,
) -> int:
    for redirect in range(MAX_REDIRECTS + 1):
        # Redirects stay on the exact approved origin, so a token never leaves it.
        _url(url, host)
        _check(deadline, cancel)
        opened = (
            _open(url, deadline, cancel)
            if token is None
            else _open(url, deadline, cancel, token)
        )
        with opened as response:
            if response.status in {301, 302, 303, 307, 308}:
                location = response.getheader("Location")
                if not isinstance(location, str) or redirect == MAX_REDIRECTS:
                    raise AssessmentFetchError("ASSESSMENT_REDIRECT_REJECTED")
                url = urljoin(url, location)
                continue
            if response.status != 200 or response.getheader(
                "Content-Encoding", "identity"
            ).lower() not in {"", "identity"}:
                raise AssessmentFetchError("ASSESSMENT_PROVIDER_REJECTED")
            length = response.getheader("Content-Length")
            if length is not None and (
                not re.fullmatch(r"[0-9]{1,12}", length) or int(length) > maximum
            ):
                raise AssessmentFetchError("ASSESSMENT_FETCH_BUDGET")
            total = 0
            while True:
                _check(deadline, cancel)
                chunk = response.read(min(65536, maximum - total + 1))
                _check(deadline, cancel)
                if not chunk:
                    break
                total += len(chunk)
                if total > maximum:
                    raise AssessmentFetchError("ASSESSMENT_FETCH_BUDGET")
                sink(chunk)
            if length is not None and total != int(length):
                raise AssessmentFetchError("ASSESSMENT_FETCH_INCOMPLETE")
            return total
    raise AssessmentFetchError("ASSESSMENT_REDIRECT_REJECTED")


def _json(
    path: str,
    deadline: float,
    cancel,
    *,
    origin: str = "https://api.github.com",
    token: str | None = None,
) -> dict:
    chunks: list[bytes] = []
    _download(
        origin + path,
        origin.removeprefix("https://"),
        MAX_JSON_BYTES,
        deadline,
        cancel,
        chunks.append,
        token,
    )
    try:

        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError
                value[key] = item
            return value

        value = json.loads(b"".join(chunks), object_pairs_hook=unique)
        if not isinstance(value, dict):
            raise ValueError
        return value
    except ValueError, UnicodeError, RecursionError:
        raise AssessmentFetchError("ASSESSMENT_PROVIDER_REJECTED") from None


def _ref(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 200
        or not value.isascii()
        or any(c in value for c in "~^:?*[\\")
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
        or ".." in value
        or "@{" in value
        or "//" in value
        or value.startswith(("/", "."))
        or value.endswith(("/", "."))
        or any(p.endswith(".lock") or p.startswith(".") for p in value.split("/"))
    ):
        raise AssessmentFetchError("ASSESSMENT_REF_INVALID")
    return value


def _resolve_gitea(
    repo: Repository, requested_ref: str | None, deadline: float, cancel
) -> ResolvedRepository:
    token = gitea_token()
    base = f"/api/v1/repos/{repo.owner}/{repo.name}"

    def call(path: str) -> dict:
        return _json(path, deadline, cancel, origin=repo.origin, token=token)

    meta = call(base)
    owner = meta.get("owner")
    if (
        type(meta.get("id")) is not int
        or meta["id"] <= 0
        or type(meta.get("private")) is not bool
        # Without a token only public repositories qualify.
        or token is None
        and meta["private"]
        or not isinstance(meta.get("name"), str)
        or meta["name"].lower() != repo.name
        or not isinstance(owner, dict)
        or not isinstance(owner.get("login"), str)
        or owner["login"].lower() != repo.owner
        or not isinstance(meta.get("html_url"), str)
        or meta["html_url"].lower().rstrip("/") != repo.canonical_url
    ):
        raise AssessmentFetchError("ASSESSMENT_REPOSITORY_MISMATCH")
    branch = _ref(meta.get("default_branch"))
    if requested_ref is not None and _SHA.fullmatch(requested_ref):
        sha = requested_ref
    else:
        tag = requested_ref is not None and requested_ref.startswith("tag:")
        ref = branch if requested_ref is None else requested_ref.split(":", 1)[1]
        kind = "tags" if tag else "branches"
        value = call(f"{base}/{kind}/{quote(ref, safe='/')}")
        commit = value.get("commit")
        found = commit.get("sha" if tag else "id") if isinstance(commit, dict) else None
        if (
            value.get("name") != ref
            or not isinstance(found, str)
            or not _SHA.fullmatch(found)
        ):
            raise AssessmentFetchError("ASSESSMENT_REF_INVALID")
        sha = found
    if call(f"{base}/git/commits/{sha}").get("sha") != sha:
        raise AssessmentFetchError("ASSESSMENT_COMMIT_MISMATCH")
    return ResolvedRepository(
        meta["id"],
        repo.owner,
        repo.name,
        repo.canonical_url,
        requested_ref,
        sha,
        branch,
        "gitea",
        repo.origin,
        token is not None,
    )


def resolve_repository(
    url: str, requested_ref: str | None = None, *, cancel=None
) -> ResolvedRepository:
    repo = parse_repository(url)
    if requested_ref is not None and not (
        isinstance(requested_ref, str)
        and (
            _SHA.fullmatch(requested_ref)
            or requested_ref.startswith(("branch:", "tag:"))
        )
    ):
        raise AssessmentFetchError("ASSESSMENT_REF_INVALID")
    if requested_ref is not None and not _SHA.fullmatch(requested_ref):
        _ref(requested_ref.split(":", 1)[1])
    deadline = time.monotonic() + TIMEOUT_SECONDS
    if repo.provider == "gitea":
        return _resolve_gitea(repo, requested_ref, deadline, cancel)
    base = f"/repos/{repo.owner}/{repo.name}"
    meta = _json(base, deadline, cancel)
    if (
        type(meta.get("id")) is not int
        or meta["id"] <= 0
        or meta.get("private") is not False
        or not isinstance(meta.get("name"), str)
        or meta["name"].lower() != repo.name
        or not isinstance(meta.get("owner"), dict)
        or not isinstance(meta["owner"].get("login"), str)
        or meta["owner"]["login"].lower() != repo.owner
        or not isinstance(meta.get("html_url"), str)
        or meta["html_url"].lower() != repo.canonical_url
    ):
        raise AssessmentFetchError("ASSESSMENT_REPOSITORY_MISMATCH")
    branch = _ref(meta.get("default_branch"))
    if requested_ref is not None and _SHA.fullmatch(requested_ref):
        sha = requested_ref
    else:
        kind, ref = (
            ("heads", branch)
            if requested_ref is None
            else (
                "heads" if requested_ref.startswith("branch:") else "tags",
                requested_ref.split(":", 1)[1],
            )
        )
        obj = _json(
            f"{base}/git/ref/{kind}/{quote(ref, safe='/')}", deadline, cancel
        ).get("object")
        for _ in range(6):
            if (
                not isinstance(obj, dict)
                or not isinstance(obj.get("sha"), str)
                or not _SHA.fullmatch(obj["sha"])
            ):
                raise AssessmentFetchError("ASSESSMENT_REF_INVALID")
            if obj.get("type") == "commit":
                break
            if kind != "tags" or obj.get("type") != "tag":
                raise AssessmentFetchError("ASSESSMENT_REF_INVALID")
            obj = _json(f"{base}/git/tags/{obj['sha']}", deadline, cancel).get("object")
        else:
            raise AssessmentFetchError("ASSESSMENT_REF_INVALID")
        sha = obj["sha"]
    commit = _json(f"{base}/commits/{sha}", deadline, cancel)
    if commit.get("sha") != sha:
        raise AssessmentFetchError("ASSESSMENT_COMMIT_MISMATCH")
    return ResolvedRepository(
        meta["id"],
        repo.owner,
        repo.name,
        repo.canonical_url,
        requested_ref,
        sha,
        branch,
    )


def fetch_archive(
    resolved: ResolvedRepository, destination: Path, *, cancel=None
) -> dict[str, object]:
    repo = parse_repository(resolved.canonical_url)
    if (
        repo.owner != resolved.owner
        or repo.name != resolved.name
        or repo.provider != resolved.provider
        or repo.origin != resolved.origin
        or not _SHA.fullmatch(resolved.resolved_sha)
        or type(resolved.repository_id) is not int
        or resolved.repository_id <= 0
    ):
        raise AssessmentFetchError()
    gitea = repo.provider == "gitea"
    token = gitea_token() if gitea and resolved.authenticated else None
    if gitea and resolved.authenticated and token is None:
        raise AssessmentFetchError("ASSESSMENT_PROVIDER_CONFIG_INVALID")
    if gitea:
        url = (
            f"{repo.origin}/api/v1/repos/{repo.owner}/{repo.name}"
            f"/archive/{resolved.resolved_sha}.tar.gz"
        )
        host = repo.origin.removeprefix("https://")
    else:
        url = (
            f"https://codeload.github.com/{repo.owner}/{repo.name}"
            f"/tar.gz/{resolved.resolved_sha}"
        )
        host = "codeload.github.com"
    created = False
    try:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        hasher = hashlib.sha256()
        with os.fdopen(fd, "wb") as output:

            def write(chunk):
                output.write(chunk)
                hasher.update(chunk)

            size = _download(
                url,
                host,
                MAX_ARCHIVE_BYTES,
                time.monotonic() + TIMEOUT_SECONDS,
                cancel,
                write,
                token,
            )
            output.flush()
            os.fsync(output.fileno())
        archive = {"sha256": "sha256:" + hasher.hexdigest(), "bytes": size}
        if gitea:
            return {
                "schemaVersion": "gitea-fetch-v1",
                "repository": {
                    "repositoryId": resolved.repository_id,
                    "canonicalUrl": repo.canonical_url,
                    "origin": repo.origin,
                    "owner": repo.owner,
                    "name": repo.name,
                },
                "requestedRef": resolved.requested_ref,
                "resolvedSha": resolved.resolved_sha,
                "archive": archive,
                "providerBinding": "gitea-api-commit-and-archive-v1",
                "sourceBinding": "provider_asserted",
                "authenticated": resolved.authenticated,
            }
        return {
            "schemaVersion": "github-public-fetch-v1",
            "repository": {
                "repositoryId": resolved.repository_id,
                "canonicalUrl": repo.canonical_url,
                "owner": repo.owner,
                "name": repo.name,
            },
            "requestedRef": resolved.requested_ref,
            "resolvedSha": resolved.resolved_sha,
            "archive": archive,
            "providerBinding": "github-api-commit-and-codeload-v1",
            "sourceBinding": "provider_asserted",
        }
    except BaseException:
        if created:
            destination.unlink(missing_ok=True)
        raise
