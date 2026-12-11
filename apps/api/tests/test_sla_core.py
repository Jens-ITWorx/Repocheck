from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import cast

import pytest
from repocheck_api.sla.core import (
    BANDS,
    SlaError,
    SlaPolicyDefinition,
    project_deadline,
)

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)


def policy(version="operator-v1", days=3):
    return SlaPolicyDefinition(version, "high", dict.fromkeys(BANDS, days))


def project(**kwargs):
    args = dict(
        first_seen_at=NOW - timedelta(days=1),
        assessed_at=NOW,
        operational_state="active",
        scoped=True,
        policy=policy(),
        risk_band="severe",
    )
    args.update(kwargs)
    return project_deadline(**args)


@pytest.mark.parametrize(
    "damage",
    [
        {"extra": True},
        {"schemaVersion": "unknown"},
        {"version": "UPPERCASE"},
        {"version": "a" * 65},
        {"criticality": "inferred"},
        {"bandDays": {}},
        {"bandDays": dict.fromkeys(BANDS, True)},
        {"bandDays": dict.fromkeys(BANDS, 1.0)},
        {"bandDays": dict.fromkeys(BANDS, 0)},
        {"bandDays": dict.fromkeys(BANDS, 3651)},
        {"bandDays": {**dict.fromkeys(BANDS, 1), "unknown": 5}},
        {"bandDays": dict.fromkeys(BANDS, "3")},
    ],
)
def test_policy_rejects_untyped_unknown_or_implicit_values(damage):
    payload = {**policy().as_dict(), **damage}
    with pytest.raises(SlaError) as error:
        SlaPolicyDefinition.from_dict(payload)
    assert error.value.code == "SLA_INVALID_QUERY"


def test_policy_digest_is_exact_and_mapping_is_immutable():
    days = dict.fromkeys(BANDS, 3)
    definition = SlaPolicyDefinition("operator-v1", "high", days)
    digest = definition.content_digest
    days["severe"] = 5
    assert definition.band_days["severe"] == 3
    with pytest.raises(TypeError):
        cast(dict[str, int], definition.band_days)["severe"] = 6
    assert SlaPolicyDefinition.from_dict(definition.as_dict()).content_digest == digest
    assert policy(days=4).content_digest != digest


@pytest.mark.parametrize(
    "remaining,status",
    [
        (timedelta(hours=24, microseconds=1), "on_track"),
        (timedelta(hours=24), "due"),
        (timedelta(microseconds=1), "due"),
        (timedelta(0), "overdue"),
        (timedelta(microseconds=-1), "overdue"),
    ],
)
def test_exact_deadline_and_24hour_boundaries(remaining, status):
    first_seen = NOW + remaining - timedelta(days=3)
    age, deadline, actual = project(first_seen_at=first_seen)
    assert age >= 0 and deadline == first_seen + timedelta(days=3) and actual == status


def test_age_utc_and_future_first_seen():
    age, deadline, status = project(first_seen_at=NOW + timedelta(hours=1))
    assert (
        age == 0
        and deadline == NOW + timedelta(days=3, hours=1)
        and status == "on_track"
    )
    local = NOW.astimezone(timezone(timedelta(hours=2)))
    assert project(assessed_at=local) == project(assessed_at=NOW)
    assert project(first_seen_at=NOW - timedelta(seconds=1, microseconds=500))[0] == 1


@pytest.mark.parametrize(
    "args,status",
    [
        ({"operational_state": "resolved", "policy": None}, "inactive"),
        ({"scoped": False}, "unscoped"),
        ({"policy": None, "risk_band": None}, "not_configured"),
        ({"risk_band": None}, "not_evaluated"),
    ],
)
def test_explicit_unknown_and_inactive_states(args, status):
    age, deadline, actual = project(**args)
    assert age == 86400 and deadline is None and actual == status


@pytest.mark.parametrize(
    "args",
    [
        {"first_seen_at": datetime.max.replace(tzinfo=UTC)},
        {"assessed_at": datetime(2026, 10, 14)},
        {"first_seen_at": "today"},
        {"risk_band": "critical"},
        {"operational_state": "paused"},
    ],
)
def test_invalid_or_overflowing_data_has_fixed_safe_integrity_error(args):
    with pytest.raises(SlaError) as error:
        project(**args)
    assert error.value.code == "SLA_INTEGRITY_ERROR"
