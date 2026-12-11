from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from repocheck_api.browse.common import (
    BrowseError,
    PageRequest,
    decode_cursor,
    encode_cursor,
    safe_uri,
    utc_text,
)


def _signed_payload(payload: bytes) -> str:
    encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    return f"{encoded}.{hashlib.sha256(payload).hexdigest()}"


def _cursor(
    *,
    resource: str = "projects",
    filters: object = None,
    limit: int = 2,
    sort_value: str = "2026-10-02T10:00:00.000000Z",
    item_id: str | None = None,
    organisation_id: str = "org-a",
) -> str:
    envelope = {
        "schemaVersion": 1,
        "organisationId": organisation_id,
        "resource": resource,
        "filters": {} if filters is None else filters,
        "limit": limit,
        "sortValue": sort_value,
        "itemId": item_id or str(uuid4()),
    }
    payload = json.dumps(
        envelope,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return _signed_payload(payload)


@pytest.mark.parametrize("limit", [0, -1, 251, True, False, 1.5, "10"])
def test_page_request_rejects_noncanonical_or_out_of_bounds_limits(
    limit: object,
) -> None:
    with pytest.raises(BrowseError) as error:
        PageRequest(limit=limit)  # type: ignore[arg-type]
    assert error.value.status_code == 400
    assert error.value.code == "BROWSE_INVALID_QUERY"


def test_page_request_bounds_opaque_cursor() -> None:
    with pytest.raises(BrowseError):
        PageRequest(cursor="x" * 4097)


def test_timestamp_cursor_round_trip_and_query_scope_binding() -> None:
    page = PageRequest(limit=2)
    item_id = str(uuid4())
    filters = {"state": "active", "projectId": None}
    cursor = encode_cursor(
        page,
        organisation_id="org-a",
        resource="findings",
        filters=filters,
        sort_value="2026-10-02T10:00:00.000000Z",
        item_id=item_id,
    )
    assert "=" not in cursor.split(".", 1)[0]
    assert decode_cursor(
        PageRequest(limit=2, cursor=cursor),
        organisation_id="org-a",
        resource="findings",
        filters={"projectId": None, "state": "active"},
    ) == ("2026-10-02T10:00:00.000000Z", item_id)

    for kwargs in (
        {"organisation_id": "org-b", "resource": "findings", "filters": filters},
        {"organisation_id": "org-a", "resource": "repositories", "filters": filters},
        {
            "organisation_id": "org-a",
            "resource": "findings",
            "filters": {"state": "resolved"},
        },
    ):
        with pytest.raises(BrowseError):
            decode_cursor(PageRequest(limit=2, cursor=cursor), **kwargs)  # type: ignore[arg-type]
    with pytest.raises(BrowseError):
        decode_cursor(
            PageRequest(limit=3, cursor=cursor),
            organisation_id="org-a",
            resource="findings",
            filters=filters,
        )


@pytest.mark.parametrize(
    ("encoded_filters", "requested_filters"),
    [({"enabled": True}, {"enabled": 1}), ({"enabled": False}, {"enabled": 0})],
)
def test_cursor_filter_binding_preserves_boolean_and_integer_types(
    encoded_filters: dict[str, object], requested_filters: dict[str, object]
) -> None:
    cursor = _cursor(filters=encoded_filters)
    with pytest.raises(BrowseError):
        decode_cursor(
            PageRequest(limit=2, cursor=cursor),
            organisation_id="org-a",
            resource="projects",
            filters=requested_filters,
        )


@pytest.mark.parametrize(
    ("cursor", "resource"),
    [
        ("not-a-cursor", "projects"),
        (_signed_payload(b'{"schemaVersion":1,"schemaVersion":1}'), "projects"),
        (_cursor(sort_value="2026-10-02T10:00:00Z"), "projects"),
        (_cursor(resource="finding-events", sort_value="01"), "finding-events"),
        (_cursor(resource="finding-events", sort_value="0"), "finding-events"),
        (_cursor(item_id="ABCDEF00-0000-4000-8000-000000000000"), "projects"),
    ],
)
def test_cursor_rejects_malformed_or_noncanonical_payloads(
    cursor: str, resource: str
) -> None:
    with pytest.raises(BrowseError):
        decode_cursor(
            PageRequest(limit=2, cursor=cursor),
            organisation_id="org-a",
            resource=resource,
            filters={},
        )


def test_cursor_rejects_tampered_checksum_and_oversized_filter_payload() -> None:
    valid = encode_cursor(
        PageRequest(limit=1),
        organisation_id="org-a",
        resource="projects",
        filters={},
        sort_value="2026-10-02T10:00:00.000000Z",
        item_id=str(uuid4()),
    )
    tampered = valid[:-1] + ("0" if valid[-1] != "0" else "1")
    with pytest.raises(BrowseError):
        decode_cursor(
            PageRequest(limit=1, cursor=tampered),
            organisation_id="org-a",
            resource="projects",
            filters={},
        )

    nested_filters = {"level1": {"level2": {"level3": {"level4": "too deep"}}}}
    malicious = _cursor(filters=nested_filters)
    with pytest.raises(BrowseError):
        decode_cursor(
            PageRequest(limit=2, cursor=malicious),
            organisation_id="org-a",
            resource="projects",
            filters=nested_filters,
        )


def test_cursor_rejects_deep_json_as_invalid_query() -> None:
    item_id = str(uuid4())
    nested = b"[" * 1100 + b"0" + b"]" * 1100
    payload = (
        b'{"filters":{"x":'
        + nested
        + b'},"itemId":"'
        + item_id.encode("ascii")
        + b'","limit":2,"organisationId":"org-a","resource":"projects",'
        + b'"schemaVersion":1,"sortValue":"2026-10-02T10:00:00.000000Z"}'
    )
    cursor = _signed_payload(payload)
    with pytest.raises(BrowseError) as error:
        decode_cursor(
            PageRequest(limit=2, cursor=cursor),
            organisation_id="org-a",
            resource="projects",
            filters={},
        )
    assert error.value.status_code == 400


def test_event_cursor_uses_positive_canonical_decimal_sequence() -> None:
    page = PageRequest(limit=10)
    event_id = str(uuid4())
    token = encode_cursor(
        page,
        organisation_id="org-a",
        resource="finding-events",
        filters={"findingId": event_id},
        sort_value="7",
        item_id=event_id,
    )
    assert decode_cursor(
        PageRequest(limit=10, cursor=token),
        organisation_id="org-a",
        resource="finding-events",
        filters={"findingId": event_id},
    ) == ("7", event_id)


def test_safe_uri_removes_credentials_query_and_fragment_and_rejects_unsafe_input() -> (
    None
):
    assert (
        safe_uri("https://alice:secret@example.test/org/repo?token=x#readme")
        == "https://example.test/org/repo"
    )
    assert safe_uri("ssh://git@example.test/team/repo.git?x=1") == (
        "ssh://example.test/team/repo.git"
    )
    assert safe_uri("javascript:alert(1)") is None
    assert safe_uri("https://example.test/line\nbreak") is None
    assert safe_uri(None) is None


def test_utc_text_uses_utc_and_treats_naive_values_as_utc() -> None:
    naive = datetime(2026, 10, 2, 12, 0, 0, 123456)
    local = datetime(2026, 10, 2, 14, 0, 0, 123456, tzinfo=timezone(timedelta(hours=2)))
    expected = "2026-10-02T12:00:00.123456Z"
    assert utc_text(naive) == expected
    assert utc_text(local) == expected
