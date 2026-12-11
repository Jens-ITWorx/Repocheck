"""Opt-in bounded HTTPS lookups at fixed public intelligence endpoints."""

from __future__ import annotations

import time
from datetime import datetime

import httpx

from repocheck_api.intelligence.core import (
    EPSS_MAX_BYTES,
    KEV_MAX_BYTES,
    IntelFeed,
    IntelligenceError,
    _requested,
    _utc,
    parse_epss,
    parse_kev,
)

_ENDPOINTS = {
    "cisa-kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "first-epss": "https://api.first.org/data/v1/epss",
}
_TIMEOUT = httpx.Timeout(5.0, connect=5.0, pool=5.0)


def fetch_feed(
    provider: str,
    *,
    requested_cves: tuple[str, ...] = (),
    fetched_at: datetime,
    client: httpx.Client | None = None,
) -> IntelFeed:
    """Fetch once without redirects, retries, proxy inheritance, or feed discovery.

    Injected clients are trusted transports for tests; production callers omit them.
    Compression is refused before decoding, bounding both wire and decoded payloads.
    """
    if provider not in _ENDPOINTS:
        raise IntelligenceError()
    _utc(fetched_at)
    params: dict[str, str] = {}
    if provider == "first-epss":
        requested_cves = _requested(requested_cves)
        params = {"cve": ",".join(requested_cves), "limit": "100", "offset": "0"}
    elif requested_cves != ():
        raise IntelligenceError()
    maximum = KEV_MAX_BYTES if provider == "cisa-kev" else EPSS_MAX_BYTES
    owned = client is None
    if client is None:
        client = httpx.Client(
            trust_env=False,
            verify=True,
            follow_redirects=False,
            timeout=_TIMEOUT,
        )
    try:
        started = time.monotonic()
        with client.stream(
            "GET",
            _ENDPOINTS[provider],
            params=params,
            follow_redirects=False,
            timeout=_TIMEOUT,
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        ) as response:
            if response.status_code != 200:
                raise IntelligenceError()
            media_type = (
                response.headers.get("content-type", "")
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            if media_type != "application/json":
                raise IntelligenceError()
            if (
                response.headers.get("content-encoding", "identity").lower()
                != "identity"
            ):
                raise IntelligenceError()
            length = response.headers.get("content-length")
            if length is not None and (
                not length.isascii()
                or not length.isdigit()
                or len(length) > 10
                or not 1 <= int(length) <= maximum
            ):
                raise IntelligenceError()
            chunks = bytearray()
            # Check each transport chunk immediately. Rechunking can buffer a
            # slow trickle indefinitely before the deadline check gets control.
            for chunk in response.iter_bytes():
                if (
                    len(chunks) + len(chunk) > maximum
                    or time.monotonic() - started > 30
                ):
                    raise IntelligenceError()
                chunks.extend(chunk)
            if length is not None and int(length) != len(chunks):
                raise IntelligenceError()
        data = bytes(chunks)
        if provider == "cisa-kev":
            return parse_kev(data, fetched_at=fetched_at)
        return parse_epss(data, requested_cves=requested_cves, fetched_at=fetched_at)
    except httpx.HTTPError, ValueError, OSError:
        raise IntelligenceError() from None
    finally:
        if owned:
            client.close()
