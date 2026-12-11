from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import replace
from decimal import Decimal
from typing import cast

import pytest
from repocheck_api.adapters.sdk import FindingType
from repocheck_api.risk.core import (
    DEFAULT_RISK_MODEL_ID,
    DEFAULT_RISK_MODEL_VERSION,
    EpssThresholdV1,
    RiskContextV1,
    RiskInputV1,
    RiskIntegrityError,
    RiskModelDefinitionV1,
    RiskSeverity,
    evaluate_risk,
    risk_band,
    risk_v1_definition,
)

_ORGANISATION_ID = "00000000-0000-4000-8000-000000000001"
_FINDING_ID = "00000000-0000-4000-8000-000000000002"
_SOURCE_DIGEST = "a" * 64
_METADATA_DIGEST = "b" * 64


def _base_input(**changes: object) -> RiskInputV1:
    values: dict[str, object] = {
        "organisation_id": _ORGANISATION_ID,
        "finding_id": _FINDING_ID,
        "finding_type": "vulnerability",
        "state": "active",
        "operational_state": "active",
        "finding_event_sequence": 1,
        "metadata_digest": _METADATA_DIGEST,
        "scanner_severity": "CRITICAL",
        "reported_fix_available": True,
        "context": RiskContextV1(
            known_exploited=True,
            epss=Decimal("0.20"),
            runtime_contexts=("production_external",),
            asset_criticality="critical",
            data_mode="verified",
            source_digest=_SOURCE_DIGEST,
        ),
        "model_activation_sequence": 0,
    }
    values.update(changes)
    return RiskInputV1(
        organisation_id=cast(str, values["organisation_id"]),
        finding_id=cast(str, values["finding_id"]),
        finding_type=cast(FindingType, values["finding_type"]),
        state=cast(str, values["state"]),
        operational_state=cast(str, values["operational_state"]),
        finding_event_sequence=cast(int, values["finding_event_sequence"]),
        metadata_digest=cast(str, values["metadata_digest"]),
        scanner_severity=cast(RiskSeverity, values["scanner_severity"]),
        reported_fix_available=cast(bool | None, values["reported_fix_available"]),
        context=cast(RiskContextV1, values["context"]),
        model_activation_sequence=cast(int, values["model_activation_sequence"]),
    )


def _mapping(value: object) -> dict[str, object]:
    assert type(value) is dict
    return cast(dict[str, object], value)


def _records(value: object) -> list[dict[str, object]]:
    assert type(value) is list
    return cast(list[dict[str, object]], value)


def _canonical_json(payload: dict[str, object]) -> str:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def test_default_definition_matches_frozen_v1_and_returns_fresh_snapshots() -> None:
    model = risk_v1_definition()
    first = model.as_dict()
    assert DEFAULT_RISK_MODEL_ID == "da10cfa1-7178-5291-a14f-bc4dca9ba4af"
    assert DEFAULT_RISK_MODEL_VERSION == "risk-v1"
    assert model.version == DEFAULT_RISK_MODEL_VERSION
    assert model.definition_digest == (
        "cb5aaa0dfc864a064de932efb861ee81525b405184e651f14727e3366e992dd5"
    )
    assert first["schemaVersion"] == "risk-model-definition-v1"
    assert first["algorithm"] == "additive-bounded-v1"
    assert first["bands"] == [
        {"maximum": 24, "band": "low"},
        {"maximum": 49, "band": "moderate"},
        {"maximum": 69, "band": "high"},
        {"maximum": 84, "band": "severe"},
        {"maximum": 100, "band": "immediate"},
    ]

    _mapping(first["severityWeights"])["CRITICAL"] = 0
    assert _mapping(model.as_dict()["severityWeights"])["CRITICAL"] == 30


def test_definition_parser_is_exact_bounded_and_keeps_decimal_lexemes() -> None:
    model = risk_v1_definition()
    payload = model.as_dict()
    parsed = RiskModelDefinitionV1.from_dict(payload)
    assert parsed.as_dict() == payload
    assert parsed.definition_digest == model.definition_digest
    assert parsed.as_dict()["epssThresholds"] == payload["epssThresholds"]

    thresholds = _records(payload["epssThresholds"])
    thresholds[2]["weight"] = 8
    assert _records(parsed.as_dict()["epssThresholds"])[2]["weight"] == 6

    for invalid in (
        {**model.as_dict(), "extra": True},
        {**model.as_dict(), "schemaVersion": "risk-model-definition-v2"},
        {**model.as_dict(), "scoreCap": True},
    ):
        with pytest.raises(RiskIntegrityError) as raised:
            RiskModelDefinitionV1.from_dict(invalid)
        assert str(raised.value) == "Risk evaluation input is invalid."


@pytest.mark.parametrize(
    "mutate",
    [
        lambda payload: payload.__setitem__("version", "Bad Version"),
        lambda payload: _mapping(payload["severityWeights"]).__setitem__("HIGH", 4),
        lambda payload: _mapping(payload["severityWeights"]).__setitem__(
            "CRITICAL", True
        ),
        lambda payload: _records(payload["epssThresholds"]).__setitem__(
            1,
            {
                "maximum": "0.20",
                "inclusive": True,
                "weight": 3,
            },
        ),
        lambda payload: _records(payload["epssThresholds"])[-1].__setitem__(
            "inclusive", False
        ),
        lambda payload: _mapping(payload["runtimeWeights"]).__setitem__(
            "not_running", 1
        ),
        lambda payload: _mapping(payload["assetCriticalityWeights"]).__setitem__(
            "critical", 0
        ),
        lambda payload: _records(payload["bands"])[0].__setitem__("maximum", 25),
    ],
)
def test_definition_rejects_invalid_new_versions(
    mutate: Callable[[dict[str, object]], object],
) -> None:
    payload = risk_v1_definition().as_dict()
    mutate(payload)
    with pytest.raises(RiskIntegrityError):
        RiskModelDefinitionV1.from_dict(payload)


def test_direct_model_constructor_defensively_freezes_weight_containers() -> None:
    model = risk_v1_definition()
    payload = model.as_dict()
    severity_weights = tuple(
        (key, cast(int, value))
        for key, value in _mapping(payload["severityWeights"]).items()
    )
    runtime_weights = tuple(
        (key, cast(int, value))
        for key, value in _mapping(payload["runtimeWeights"]).items()
    )
    asset_weights = tuple(
        (key, cast(int, value))
        for key, value in _mapping(payload["assetCriticalityWeights"]).items()
    )
    thresholds = model.epss_thresholds
    reconstructed = RiskModelDefinitionV1(
        version=model.version,
        algorithm=model.algorithm,
        severity_weights=severity_weights,
        known_exploited_weight=model.known_exploited_weight,
        epss_thresholds=thresholds,
        runtime_weights=runtime_weights,
        asset_criticality_weights=asset_weights,
        fix_available_weight=model.fix_available_weight,
        score_cap=model.score_cap,
    )
    assert reconstructed.definition_digest == model.definition_digest

    mutable_severity = [[key, value] for key, value in severity_weights]
    mutable_runtime = [[key, value] for key, value in runtime_weights]
    mutable_asset = [[key, value] for key, value in asset_weights]
    mutable_thresholds = [item.as_dict() for item in thresholds]
    detached = RiskModelDefinitionV1(
        version=model.version,
        algorithm=model.algorithm,
        severity_weights=cast(tuple[tuple[str, int], ...], mutable_severity),
        known_exploited_weight=model.known_exploited_weight,
        epss_thresholds=cast(tuple[EpssThresholdV1, ...], mutable_thresholds),
        runtime_weights=cast(tuple[tuple[str, int], ...], mutable_runtime),
        asset_criticality_weights=cast(tuple[tuple[str, int], ...], mutable_asset),
        fix_available_weight=model.fix_available_weight,
        score_cap=model.score_cap,
    )
    mutable_severity[-1][1] = 0
    mutable_thresholds[0]["weight"] = 99
    assert detached.definition_digest == model.definition_digest


def test_unknown_verified_negative_and_synthetic_contexts_are_distinct() -> None:
    unknown = RiskContextV1()
    assert unknown.as_dict() == {
        "schemaVersion": "risk-context-v1",
        "knownExploited": None,
        "epss": None,
        "runtimeContexts": None,
        "assetCriticality": None,
        "dataMode": "unknown",
        "sourceDigest": None,
    }

    runtime = ["production_external", "not_running", "production_external"]
    verified = RiskContextV1(
        known_exploited=False,
        epss=Decimal("0.000"),
        runtime_contexts=cast(tuple[str, ...], runtime),
        asset_criticality="low",
        data_mode="verified",
        source_digest=_SOURCE_DIGEST,
    )
    runtime.append("development_test")
    assert verified.runtime_contexts == ("not_running", "production_external")
    assert verified.as_dict()["epss"] == "0"
    assert verified.as_dict()["runtimeContexts"] == [
        "not_running",
        "production_external",
    ]
    replay = RiskContextV1.from_dict(verified.as_dict())
    assert replay.context_digest == verified.context_digest
    assert replay.as_dict() == verified.as_dict()

    synthetic = RiskContextV1(
        runtime_contexts=(),
        data_mode="synthetic",
        source_digest=_SOURCE_DIGEST,
    )
    assert synthetic.as_dict()["runtimeContexts"] == []
    assert synthetic.context_digest != unknown.context_digest


def test_context_digest_canonicalizes_equivalent_decimal_scales() -> None:
    scaled = RiskContextV1(
        epss=Decimal("0.200000"),
        data_mode="verified",
        source_digest=_SOURCE_DIGEST,
    )
    canonical = RiskContextV1(
        epss=Decimal("0.2"),
        data_mode="verified",
        source_digest=_SOURCE_DIGEST,
    )
    assert scaled.as_dict()["epss"] == "0.2"
    assert scaled.context_digest == canonical.context_digest


def test_input_workflow_state_changes_history_digest_without_zeroing_score() -> None:
    current = _base_input()
    historical = replace(current, state="resolved", operational_state="resolved")
    current_result = evaluate_risk(current)
    historical_result = evaluate_risk(historical)
    assert historical_result.score == current_result.score
    assert historical_result.input_digest != current_result.input_digest
    assert historical_result.evaluation_digest != current_result.evaluation_digest


@pytest.mark.parametrize(
    "payload",
    [
        {"schemaVersion": "risk-context-v2"},
        {
            "schemaVersion": "risk-context-v1",
            "knownExploited": None,
            "epss": None,
            "runtimeContexts": [],
            "assetCriticality": None,
            "dataMode": "unknown",
            "sourceDigest": None,
        },
        {
            "schemaVersion": "risk-context-v1",
            "knownExploited": False,
            "epss": None,
            "runtimeContexts": None,
            "assetCriticality": None,
            "dataMode": "unknown",
            "sourceDigest": None,
        },
        {
            "schemaVersion": "risk-context-v1",
            "knownExploited": None,
            "epss": "0.2",
            "runtimeContexts": None,
            "assetCriticality": None,
            "dataMode": "verified",
            "sourceDigest": "not-a-digest",
        },
    ],
)
def test_context_replay_rejects_inconsistent_or_unrecognized_data(
    payload: object,
) -> None:
    with pytest.raises(RiskIntegrityError) as raised:
        RiskContextV1.from_dict(cast(dict[str, object], payload))
    assert str(raised.value) == "Risk evaluation input is invalid."


def test_context_replay_requires_canonical_runtime_and_decimal_representation() -> None:
    canonical = RiskContextV1(
        epss=Decimal("0.2"),
        runtime_contexts=("not_running", "production_external"),
        data_mode="verified",
        source_digest=_SOURCE_DIGEST,
    ).as_dict()
    for field_name, value in (
        ("runtimeContexts", ["production_external", "not_running"]),
        ("runtimeContexts", ["not_running", "not_running"]),
        ("epss", "0.20"),
    ):
        changed = dict(canonical)
        changed[field_name] = value
        with pytest.raises(RiskIntegrityError):
            RiskContextV1.from_dict(changed)


def test_context_rejects_decimal_bounds_and_malformed_direct_construction() -> None:
    for value in (
        Decimal("NaN"),
        Decimal("Infinity"),
        Decimal("1.0000000000000000001"),
        Decimal("0.1234567890123456789"),
    ):
        with pytest.raises(RiskIntegrityError):
            RiskContextV1(
                epss=value,
                data_mode="verified",
                source_digest=_SOURCE_DIGEST,
            )
    with pytest.raises(RiskIntegrityError):
        RiskContextV1(
            known_exploited=cast(bool | None, 1),
            data_mode="verified",
            source_digest=_SOURCE_DIGEST,
        )


def test_risk_input_uses_only_safe_current_aggregate_facts_and_replays_exactly() -> (
    None
):
    inputs = _base_input()
    payload = inputs.as_dict()
    assert set(payload) == {
        "schemaVersion",
        "organisationId",
        "findingId",
        "findingType",
        "state",
        "operationalState",
        "findingEventSequence",
        "metadataDigest",
        "scannerSeverity",
        "reportedFixAvailable",
        "context",
        "modelActivationSequence",
    }
    assert "title" not in json.dumps(payload)
    assert "description" not in json.dumps(payload)
    assert (
        inputs.input_digest
        == hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()
    )
    replay = RiskInputV1.from_dict(payload)
    assert replay.as_dict() == payload
    assert replay.input_digest == inputs.input_digest


@pytest.mark.parametrize(
    "changes",
    [
        {"organisation_id": "NOT-A-UUID"},
        {"finding_id": "NOT-A-UUID"},
        {"finding_type": "other"},
        {"state": "unknown"},
        {"operational_state": "unknown"},
        {"finding_event_sequence": True},
        {"finding_event_sequence": 0},
        {"metadata_digest": "A" * 64},
        {"scanner_severity": "BLOCKER"},
        {"reported_fix_available": 1},
        {"model_activation_sequence": True},
        {"model_activation_sequence": -1},
    ],
)
def test_risk_input_direct_construction_rejects_invalid_values(
    changes: dict[str, object],
) -> None:
    with pytest.raises(RiskIntegrityError):
        _base_input(**changes)


def test_risk_input_replay_rejects_extra_keys_and_wrong_nested_schema() -> None:
    payload = _base_input().as_dict()
    with pytest.raises(RiskIntegrityError):
        RiskInputV1.from_dict({**payload, "title": "not allowed"})
    payload["context"] = {"schemaVersion": "risk-context-v2"}
    with pytest.raises(RiskIntegrityError):
        RiskInputV1.from_dict(payload)


def test_all_six_contributions_are_bounded_and_explicitly_sourced() -> None:
    result = evaluate_risk(_base_input())
    assert result.score == 91
    assert result.band == "immediate"
    evaluation = result.as_dict()
    assert set(evaluation) == {
        "schemaVersion",
        "modelVersion",
        "modelDefinitionDigest",
        "inputSnapshot",
        "inputDigest",
        "score",
        "band",
        "contributions",
        "evaluationDigest",
    }
    assert evaluation["schemaVersion"] == "risk-evaluation-v1"
    contributions = _records(evaluation["contributions"])
    assert [item["key"] for item in contributions] == [
        "severity",
        "known_exploited",
        "exploit_probability",
        "runtime_exposure",
        "asset_criticality",
        "fix_available",
    ]
    assert [item["value"] for item in contributions] == [30, 25, 6, 15, 10, 5]
    assert [item["source"] for item in contributions] == [
        "scanner",
        "verified_context",
        "verified_context",
        "verified_context",
        "verified_context",
        "scanner",
    ]
    assert [item["status"] for item in contributions] == [
        "reported",
        "confirmed",
        "confirmed",
        "confirmed",
        "confirmed",
        "reported",
    ]
    digest_payload = dict(evaluation)
    digest_payload.pop("evaluationDigest")
    assert (
        result.evaluation_digest
        == hashlib.sha256(_canonical_json(digest_payload).encode("utf-8")).hexdigest()
    )
    returned = result.as_dict()
    _mapping(returned["inputSnapshot"])["state"] = "historical"
    _records(returned["contributions"])[0]["value"] = 0
    assert _mapping(result.as_dict()["inputSnapshot"])["state"] == "active"
    assert _records(result.as_dict()["contributions"])[0]["value"] == 30


def test_unknown_factors_do_not_become_confirmed_negatives() -> None:
    inputs = _base_input(
        scanner_severity="UNKNOWN",
        reported_fix_available=None,
        context=RiskContextV1(),
    )
    result = evaluate_risk(inputs)
    contributions = _records(result.as_dict()["contributions"])
    by_key = {item["key"]: item for item in contributions}
    assert by_key["severity"]["value"] == 5
    assert by_key["severity"]["status"] == "unknown"
    assert by_key["severity"]["source"] == "scanner"
    for key in (
        "known_exploited",
        "exploit_probability",
        "runtime_exposure",
        "asset_criticality",
        "fix_available",
    ):
        assert by_key[key]["value"] == 0
        assert by_key[key]["status"] == "unknown"
        assert by_key[key]["source"] == "unknown"


def test_verified_negative_and_synthetic_inputs_remain_distinguishable() -> None:
    verified = _base_input(
        context=RiskContextV1(
            known_exploited=False,
            epss=Decimal("0"),
            runtime_contexts=(),
            asset_criticality="low",
            data_mode="verified",
            source_digest=_SOURCE_DIGEST,
        )
    )
    synthetic = _base_input(
        context=RiskContextV1(
            known_exploited=False,
            epss=Decimal("0"),
            runtime_contexts=(),
            asset_criticality="low",
            data_mode="synthetic",
            source_digest=_SOURCE_DIGEST,
        )
    )
    verified_result = evaluate_risk(verified).as_dict()
    synthetic_result = evaluate_risk(synthetic).as_dict()
    assert verified_result["score"] == synthetic_result["score"]
    assert verified_result["inputDigest"] != synthetic_result["inputDigest"]
    verified_contributions = _records(verified_result["contributions"])
    synthetic_contributions = _records(synthetic_result["contributions"])
    for key in (
        "known_exploited",
        "exploit_probability",
        "runtime_exposure",
        "asset_criticality",
    ):
        verified_item = next(c for c in verified_contributions if c["key"] == key)
        synthetic_item = next(c for c in synthetic_contributions if c["key"] == key)
        assert verified_item["status"] == "confirmed"
        assert verified_item["source"] == "verified_context"
        assert synthetic_item["status"] == "synthetic"
        assert synthetic_item["source"] == "synthetic_fixture"


def test_runtime_uses_maximum_weight_and_fix_is_only_a_reported_placeholder() -> None:
    inputs = _base_input(
        reported_fix_available=False,
        context=RiskContextV1(
            runtime_contexts=("development_test", "production_external"),
            data_mode="verified",
            source_digest=_SOURCE_DIGEST,
        ),
    )
    contributions = _records(evaluate_risk(inputs).as_dict()["contributions"])
    runtime = next(item for item in contributions if item["key"] == "runtime_exposure")
    fix = next(item for item in contributions if item["key"] == "fix_available")
    assert runtime["value"] == 15
    assert runtime["input"] == ["development_test", "production_external"]
    assert fix == {
        "key": "fix_available",
        "input": False,
        "value": 0,
        "source": "scanner",
        "status": "reported",
    }


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "low"),
        (24, "low"),
        (25, "moderate"),
        (49, "moderate"),
        (50, "high"),
        (69, "high"),
        (70, "severe"),
        (84, "severe"),
        (85, "immediate"),
        (100, "immediate"),
    ],
)
def test_risk_band_has_fixed_documented_boundaries(score: int, expected: str) -> None:
    assert risk_band(score) == expected


@pytest.mark.parametrize("score", [-1, 101, True, 25.0])
def test_risk_band_rejects_noninteger_or_out_of_range_scores(score: object) -> None:
    with pytest.raises(RiskIntegrityError):
        risk_band(cast(int, score))


@pytest.mark.parametrize(
    ("epss", "expected"),
    [
        (Decimal("0"), 0),
        (Decimal("0.009999999999999999"), 0),
        (Decimal("0.01"), 3),
        (Decimal("0.05"), 3),
        (Decimal("0.050000000000000001"), 6),
        (Decimal("0.20"), 6),
        (Decimal("0.50"), 10),
        (Decimal("1"), 15),
    ],
)
def test_epss_threshold_boundaries_are_exact(epss: Decimal, expected: int) -> None:
    inputs = _base_input(
        context=RiskContextV1(
            epss=epss,
            data_mode="verified",
            source_digest=_SOURCE_DIGEST,
        )
    )
    contribution = next(
        item
        for item in _records(evaluate_risk(inputs).as_dict()["contributions"])
        if item["key"] == "exploit_probability"
    )
    assert contribution["value"] == expected


def test_new_model_version_can_tune_weights_and_thresholds_not_bands() -> None:
    payload = risk_v1_definition().as_dict()
    payload["version"] = "risk-v2"
    _mapping(payload["severityWeights"])["CRITICAL"] = 31
    _records(payload["epssThresholds"])[2]["maximum"] = "0.25"
    model = RiskModelDefinitionV1.from_dict(payload)
    assert model.version == "risk-v2"
    assert model.definition_digest != risk_v1_definition().definition_digest
    result = evaluate_risk(_base_input(), model=model)
    assert result.as_dict()["modelVersion"] == "risk-v2"
    assert result.as_dict()["score"] == 92

    _records(payload["bands"])[0]["maximum"] = 25
    with pytest.raises(RiskIntegrityError):
        RiskModelDefinitionV1.from_dict(payload)


def test_evaluation_direct_construction_detects_score_and_digest_tampering() -> None:
    result = evaluate_risk(_base_input())
    with pytest.raises(RiskIntegrityError):
        replace(result, score=90)
    with pytest.raises(RiskIntegrityError):
        replace(result, evaluation_digest="0" * 64)

    changed = replace(result.contributions[0], value=29)
    forged_contributions = (changed, *result.contributions[1:])
    forged_score = result.score - 1
    forged_payload = result.as_dict()
    forged_payload["score"] = forged_score
    forged_payload["contributions"] = [item.as_dict() for item in forged_contributions]
    forged_payload.pop("evaluationDigest")
    forged_digest = hashlib.sha256(
        _canonical_json(forged_payload).encode("utf-8")
    ).hexdigest()
    with pytest.raises(RiskIntegrityError):
        replace(
            result,
            score=forged_score,
            contributions=forged_contributions,
            evaluation_digest=forged_digest,
        )


def test_errors_are_fixed_and_never_reflect_invalid_values() -> None:
    with pytest.raises(RiskIntegrityError) as raised:
        RiskInputV1.from_dict({"scannerSeverity": "DO-NOT-REFLECT-THIS"})
    assert str(raised.value) == "Risk evaluation input is invalid."
    assert "DO-NOT-REFLECT-THIS" not in str(raised.value)
