"""Metadata-only branch lookup that lets the watch scheduler skip unchanged SHAs.

The worker asks the provider for one branch head and nothing else: no source,
archive or scanner input crosses this path. The host always comes from a URL
that ``sources.provider_for`` accepted (fixed ``api.github.com`` or one
operator-allowlisted Gitea origin); repository owner, name and branch only
form escaped path segments. Redirects, ambient proxies and large or ambiguous
bodies are refused. Any failure returns ``None`` and the scheduler queues the
assessment by branch name instead, so an unavailable lookup never suppresses a
scan. The qualified executor resolves the commit again on its own; the value
returned here is bookkeeping, never source authority.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from urllib.parse import quote, urlsplit

import httpx
from repocheck_api.settings import Settings

from .sources import origin_of, provider_for

MAX_BODY_BYTES = 256 * 1024
_TIMEOUT = httpx.Timeout(5.0, connect=5.0, pool=5.0)
_SHA = re.compile(r"[0-9a-f]{40}\Z")

Resolver = Callable[[str, str, Settings], str | None]


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError
        value[key] = item
    return value


def _request(canonical_url: str, branch: str, settings: Settings):
    provider = provider_for(canonical_url, settings)
    owner, name = urlsplit(canonical_url).path.strip("/").split("/")
    ref = quote(branch, safe="/")
    if provider == "github":
        url = f"https://api.github.com/repos/{owner}/{name}/branches/{ref}"
        headers = {"Accept": "application/vnd.github+json"}
        return provider, url, headers
    url = f"{origin_of(canonical_url)}/api/v1/repos/{owner}/{name}/branches/{ref}"
    headers = {"Accept": "application/json"}
    token = settings.assessment_gitea_token
    if token is not None:
        headers["Authorization"] = "token " + token.get_secret_value()
    return provider, url, headers


def resolve_branch(
    canonical_url: str,
    branch: str,
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None = None,
) -> str | None:
    """Current head SHA of ``branch`` or ``None`` when it cannot be established."""
    try:
        provider, url, headers = _request(canonical_url, branch, settings)
        headers.update(
            {
                "User-Agent": "Repocheck-Repository-Watch/1",
                "Accept-Encoding": "identity",
            }
        )
        with (
            httpx.Client(
                transport=transport,
                timeout=_TIMEOUT,
                follow_redirects=False,
                trust_env=False,
            ) as client,
            client.stream("GET", url, headers=headers) as response,
        ):
            if response.status_code != 200:
                return None
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > MAX_BODY_BYTES:
                    return None
        value = json.loads(bytes(body), object_pairs_hook=_unique)
        commit = value.get("commit") if isinstance(value, dict) else None
        sha = (
            commit.get("sha" if provider == "github" else "id")
            if isinstance(commit, dict)
            else None
        )
        if (
            value.get("name") != branch
            or not isinstance(sha, str)
            or not _SHA.fullmatch(sha)
        ):
            return None
        return sha
    except Exception:
        # Errors can carry URLs or credentials; the caller only sees "unknown".
        return None
