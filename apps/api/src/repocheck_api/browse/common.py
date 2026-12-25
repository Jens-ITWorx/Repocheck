from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from sqlalchemy import DateTime, String, case, cast, func, literal, type_coerce
from sqlalchemy.orm import Session

_MAX_CURSOR_LENGTH = 4096
_MAX_LIMIT = 250
_MAX_SORT_VALUE_LENGTH = 64
_MAX_ITEM_ID_LENGTH = 36
_MAX_ORGANISATION_ID_LENGTH = 128
_ALLOWED_URI_SCHEMES = frozenset({"http", "https", "ssh", "git"})
_INVALID_QUERY = "The browse query is invalid."
_NOT_FOUND = "The requested resource was not found."
_INTEGRITY_ERROR = "Browse data could not be verified."
_ERROR_MESSAGES = {
    "BROWSE_INVALID_QUERY": (400, _INVALID_QUERY),
    "BROWSE_NOT_FOUND": (404, _NOT_FOUND),
    "BROWSE_INTEGRITY_ERROR": (500, _INTEGRITY_ERROR),
}
_TOKEN_RE = re.compile(r"\A([A-Za-z0-9_-]+)\.([0-9a-f]{64})\Z")
_SEQUENCE_RE = re.compile(r"\A[1-9][0-9]{0,18}\Z")
_RANK_RE = re.compile(r"\A[0-9]\Z")
_ENVELOPE_KEYS = frozenset(
    {
        "schemaVersion",
        "organisationId",
        "resource",
        "filters",
        "limit",
        "sortValue",
        "itemId",
    }
)
# Only a cursor that pages backwards carries a direction, so every cursor
# issued before backward paging existed keeps its exact canonical form.
_BACKWARD = "backward"


class BrowseError(Exception):
    """Safe domain error shared by the browse services and HTTP adapter."""

    def __init__(self, *, status_code: int, code: str, message: str) -> None:
        expected = _ERROR_MESSAGES.get(code)
        if expected is None or status_code != expected[0]:
            raise ValueError("BrowseError requires a recognized browse error code.")
        # Keep messages fixed so callers cannot accidentally expose stored data.
        self.status_code = status_code
        self.code = code
        self.message = expected[1]
        super().__init__(self.message)


@dataclass(frozen=True, slots=True)
class PageRequest:
    limit: int = 50
    cursor: str | None = None

    def __post_init__(self) -> None:
        if type(self.limit) is not int or not 1 <= self.limit <= _MAX_LIMIT:
            raise _invalid_query()
        if self.cursor is not None and (
            type(self.cursor) is not str
            or not self.cursor
            or len(self.cursor) > _MAX_CURSOR_LENGTH
        ):
            raise _invalid_query()


def utc_text(value: datetime) -> str:
    """Return a stable UTC RFC3339 timestamp; naive database values mean UTC."""
    if not isinstance(value, datetime):
        raise _invalid_query()
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    try:
        normalized = value.astimezone(UTC)
    except OverflowError, ValueError:
        raise _invalid_query() from None
    return normalized.isoformat(timespec="microseconds").replace("+00:00", "Z")


def timestamp_order_key(session: Session, column: Any) -> Any:
    """Normalize SQLite's second-precision server defaults for stable paging."""
    if session.get_bind().dialect.name != "sqlite":
        return column

    text_value = cast(column, String)
    normalized = case(
        (func.length(text_value) == 19, text_value + literal(".000000")),
        else_=text_value,
    )
    return type_coerce(normalized, DateTime(timezone=True))


def safe_uri(value: str | None) -> str | None:
    """Return a display-safe URI without credentials, query, or fragment."""
    if value is None:
        return None
    if type(value) is not str or not value or len(value) > 2048:
        return None
    if _has_control(value) or any(char.isspace() for char in value):
        return None
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in _ALLOWED_URI_SCHEMES or not parts.netloc:
            return None
        # Accessing these properties validates malformed ports and bracketed hosts.
        if parts.hostname is None:
            return None
        _ = parts.port
        host_port = parts.netloc.rsplit("@", 1)[-1]
        if not host_port or any(char.isspace() for char in host_port):
            return None
        return urlunsplit((scheme, host_port, parts.path, "", ""))
    except ValueError, UnicodeError:
        return None


def encode_cursor(
    page: PageRequest,
    *,
    organisation_id: str,
    resource: str,
    filters: Mapping[str, object],
    sort_value: str,
    item_id: str,
    backward: bool = False,
) -> str:
    """Encode a bounded, checksummed pagination position (not an authority token).

    A ``backward`` cursor asks for the page that ends just before the position;
    only resources that read it with ``decode_cursor_position`` accept it.
    """
    if not isinstance(page, PageRequest):
        raise _invalid_query()
    normalised_filters = _normalise_filters(filters)
    _validate_scope(organisation_id, resource)
    _validate_position(resource, sort_value, item_id)
    if type(backward) is not bool:
        raise _invalid_query()
    envelope: dict[str, object] = {
        "schemaVersion": 1,
        "organisationId": organisation_id,
        "resource": resource,
        "filters": normalised_filters,
        "limit": page.limit,
        "sortValue": sort_value,
        "itemId": item_id,
    }
    if backward:
        envelope["direction"] = _BACKWARD
    try:
        payload = _canonical_json(envelope)
    except TypeError, ValueError, UnicodeError, RecursionError:
        raise _invalid_query() from None
    encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    checksum = hashlib.sha256(payload).hexdigest()
    cursor = f"{encoded}.{checksum}"
    if len(cursor) > _MAX_CURSOR_LENGTH:
        raise _invalid_query()
    return cursor


@dataclass(frozen=True, slots=True)
class CursorPosition:
    sort_value: str
    item_id: str
    backward: bool


def decode_cursor(
    page: PageRequest,
    *,
    organisation_id: str,
    resource: str,
    filters: Mapping[str, object],
) -> tuple[str, str] | None:
    """Decode a forward-only cursor; a backward cursor is an invalid query here."""
    position = decode_cursor_position(
        page, organisation_id=organisation_id, resource=resource, filters=filters
    )
    if position is None:
        return None
    if position.backward:
        raise _invalid_query()
    return position.sort_value, position.item_id


def decode_cursor_position(
    page: PageRequest,
    *,
    organisation_id: str,
    resource: str,
    filters: Mapping[str, object],
) -> CursorPosition | None:
    if not isinstance(page, PageRequest):
        raise _invalid_query()
    _validate_scope(organisation_id, resource)
    normalised_filters = _normalise_filters(filters)
    if page.cursor is None:
        return None
    if len(page.cursor) > _MAX_CURSOR_LENGTH:
        raise _invalid_query()
    match = _TOKEN_RE.fullmatch(page.cursor)
    if match is None:
        raise _invalid_query()
    encoded, supplied_checksum = match.groups()
    try:
        raw = encoded.encode("ascii")
        payload = base64.b64decode(
            raw + b"=" * ((4 - len(raw) % 4) % 4), altchars=b"-_", validate=True
        )
    except UnicodeError, ValueError, binascii.Error:
        raise _invalid_query() from None
    if base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii") != encoded:
        raise _invalid_query()
    expected_checksum = hashlib.sha256(payload).hexdigest()
    if not hmac.compare_digest(supplied_checksum, expected_checksum):
        raise _invalid_query()
    try:
        envelope = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except UnicodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError:
        raise _invalid_query() from None
    if not isinstance(envelope, dict) or set(envelope) not in (
        _ENVELOPE_KEYS,
        _ENVELOPE_KEYS | {"direction"},
    ):
        raise _invalid_query()
    if "direction" in envelope and envelope["direction"] != _BACKWARD:
        raise _invalid_query()
    decoded_filters = _normalise_filters(envelope["filters"])
    if (
        type(envelope["schemaVersion"]) is not int
        or envelope["schemaVersion"] != 1
        or type(envelope["organisationId"]) is not str
        or type(envelope["resource"]) is not str
        or type(envelope["limit"]) is not int
        or not isinstance(envelope["filters"], dict)
        or type(envelope["sortValue"]) is not str
        or type(envelope["itemId"]) is not str
    ):
        raise _invalid_query()
    _validate_scope(envelope["organisationId"], envelope["resource"])
    _validate_position(envelope["resource"], envelope["sortValue"], envelope["itemId"])
    try:
        canonical_payload = json.dumps(
            envelope,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except TypeError, ValueError, UnicodeError:
        raise _invalid_query() from None
    if canonical_payload != payload:
        raise _invalid_query()
    if (
        envelope["organisationId"] != organisation_id
        or envelope["resource"] != resource
        or _canonical_json(decoded_filters) != _canonical_json(normalised_filters)
        or envelope["limit"] != page.limit
    ):
        raise _invalid_query()
    return CursorPosition(
        sort_value=envelope["sortValue"],
        item_id=envelope["itemId"],
        backward="direction" in envelope,
    )


def _normalise_filters(filters: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(filters, Mapping) or len(filters) > 32:
        raise _invalid_query()
    normalised: dict[str, object] = {}
    for key, value in filters.items():
        if type(key) is not str or not key or len(key) > 80 or _has_control(key):
            raise _invalid_query()
        normalised[key] = _normalise_filter_value(value, depth=0)
    return normalised


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _normalise_filter_value(value: object, *, depth: int) -> object:
    if depth > 2:
        raise _invalid_query()
    if value is None or type(value) in {str, int, bool}:
        if type(value) is str and (len(value) > 1024 or _has_control(value)):
            raise _invalid_query()
        return value
    if isinstance(value, (list, tuple)):
        if len(value) > 32:
            raise _invalid_query()
        return [_normalise_filter_value(item, depth=depth + 1) for item in value]
    if isinstance(value, Mapping):
        if len(value) > 32:
            raise _invalid_query()
        result: dict[str, object] = {}
        for key, item in value.items():
            if type(key) is not str or not key or len(key) > 80 or _has_control(key):
                raise _invalid_query()
            result[key] = _normalise_filter_value(item, depth=depth + 1)
        return result
    raise _invalid_query()


def _validate_scope(organisation_id: str, resource: str) -> None:
    if (
        type(organisation_id) is not str
        or not organisation_id
        or len(organisation_id) > _MAX_ORGANISATION_ID_LENGTH
        or _has_control(organisation_id)
        or type(resource) is not str
        or not re.fullmatch(r"[a-z][a-z0-9._-]{0,79}", resource)
    ):
        raise _invalid_query()


def _validate_position(resource: str, sort_value: str, item_id: str) -> None:
    if (
        type(sort_value) is not str
        or not sort_value
        or len(sort_value) > _MAX_SORT_VALUE_LENGTH
    ):
        raise _invalid_query()
    if type(item_id) is not str or len(item_id) != _MAX_ITEM_ID_LENGTH:
        raise _invalid_query()
    try:
        if str(UUID(item_id)) != item_id:
            raise ValueError
    except ValueError, AttributeError:
        raise _invalid_query() from None
    if "event" in resource.lower():
        if not _SEQUENCE_RE.fullmatch(sort_value):
            raise _invalid_query()
        if int(sort_value) > 9_223_372_036_854_775_807:
            raise _invalid_query()
        return
    if resource.endswith(".severity"):
        # A severity rank (0-4) and the first-seen time that orders within it.
        rank, separator, sort_value = sort_value.partition("|")
        if not separator or not _RANK_RE.fullmatch(rank) or int(rank) > 4:
            raise _invalid_query()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", sort_value):
        raise _invalid_query()
    try:
        parsed = datetime.fromisoformat(sort_value[:-1] + "+00:00")
    except ValueError:
        raise _invalid_query() from None
    if utc_text(parsed) != sort_value:
        raise _invalid_query()


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _has_control(value: str) -> bool:
    return any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value)


def _invalid_query() -> BrowseError:
    return BrowseError(
        status_code=400,
        code="BROWSE_INVALID_QUERY",
        message=_INVALID_QUERY,
    )
