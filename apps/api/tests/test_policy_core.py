from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from repocheck_api.governance.policy_core import (
    BUILTIN_DEFINITIONS,
    MAX_LISTED_VIOLATIONS,
    PolicyDefinitionError,
    PolicyDefinitionV1,
    PolicyInputV1,
    builtin_id,
    digest,
    evaluate,
    evaluation_digest,
    instant_text,
)

NOW = datetime(2026, 10, 24, 12, 0, tzinfo=UTC)
TARGET = "0199e5a0-0000-7000-8000-000000000001"
BASELINE = "0199e5a0-0000-7000-8000-000000000002"
EXCEPTION = "0199e5a0-0000-7000-8000-0000000000ee"
EVALUATION = "0199e5a0-0000-7000-8000-0000000000aa"
STRICT, OBSERVE = BUILTIN_DEFINITIONS


def _finding(number: int, **changes: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "findingId": f"0199e5a0-0000-7000-8000-{number:012d}",
        "type": "vulnerability",
        "classification": "new",
        "severity": "medium",
        "riskBand": "moderate",
        "riskEvaluationId": EVALUATION,
        "knownExploited": False,
        "exception": None,
    }
    item.update(changes)
    return item


def _input(*findings: dict[str, Any], **changes: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "schemaVersion": "policy-input-v1",
        "asOf": instant_text(NOW),
        "targetScanId": TARGET,
        "baselineScanId": BASELINE,
        "repositoryId": None,
        "targetStatus": "completed",
        "baselineStatus": "completed",
        "targetCompletedAt": instant_text(NOW - timedelta(hours=1)),
        "comparison": {"status": "authoritative", "reasons": []},
        "introduced": sorted(findings, key=lambda item: item["findingId"]),
        "introducedTruncated": False,
    }
    raw.update(changes)
    return raw


def _run(
    raw: dict[str, Any], definition: PolicyDefinitionV1 = STRICT
) -> dict[str, Any]:
    return evaluate(definition, PolicyInputV1.from_dict(raw))


def _rule(result: dict[str, Any], key: str) -> dict[str, Any]:
    return next(rule for rule in result["rules"] if rule["rule"] == key)


def test_builtin_definitions_round_trip_with_stable_ids_and_digests() -> None:
    for definition in BUILTIN_DEFINITIONS:
        assert PolicyDefinitionV1.from_dict(definition.as_dict()) == definition
        assert definition.digest == digest(definition.as_dict())
    assert builtin_id("pull-request-v1") == builtin_id("pull-request-v1")
    assert builtin_id("pull-request-v1") != builtin_id("pull-request-observe-v1")


def test_baseline_debt_never_blocks_and_a_clean_change_passes() -> None:
    # Unchanged or changed baseline Findings are not policy input at all.
    result = _run(_input())
    assert result["decision"] == result["preExceptionDecision"] == "pass"
    assert {rule["outcome"] for rule in result["rules"]} == {"pass"}
    with pytest.raises(PolicyDefinitionError):
        PolicyInputV1.from_dict(_input(_finding(1, classification="unchanged")))


def test_new_critical_blocks_new_high_warns_and_low_passes() -> None:
    assert _run(_input(_finding(1, severity="critical")))["decision"] == "block"
    high = _run(_input(_finding(1, severity="high")))
    assert high["decision"] == "warn"
    assert _rule(high, "newHigh")["violations"][0]["reason"] == "high_severity"
    assert _run(_input(_finding(1, severity="low")))["decision"] == "pass"
    # Severity rules cover misconfigurations too, licenses are not judged.
    assert (
        _run(_input(_finding(1, type="misconfiguration", severity="critical")))[
            "decision"
        ]
        == "block"
    )
    assert (
        _run(_input(_finding(1, type="license", severity="critical")))["decision"]
        == "pass"
    )


def test_regressed_findings_count_as_introduced() -> None:
    result = _run(_input(_finding(1, classification="regressed", severity="critical")))
    assert _rule(result, "newCritical")["outcome"] == "block"


def test_known_exploited_blocks_and_unknown_intelligence_is_not_safety() -> None:
    kev = _run(_input(_finding(1, knownExploited=True)))
    assert _rule(kev, "newKnownExploited")["outcome"] == "block"
    unknown = _run(_input(_finding(1, knownExploited=None)))
    assert unknown["decision"] == "warn"
    assert (
        _rule(unknown, "unknownIntelligence")["violations"][0]["reason"]
        == "kev_unknown"
    )
    unevaluated = _run(
        _input(_finding(1, knownExploited=None, riskBand=None, riskEvaluationId=None))
    )
    assert (
        _rule(unevaluated, "unknownIntelligence")["violations"][0]["reason"]
        == "risk_not_evaluated"
    )
    immediate = _run(_input(_finding(1, riskBand="immediate", type="license")))
    assert _rule(immediate, "newImmediateRisk")["outcome"] == "block"


def test_new_secret_blocks_even_with_a_valid_exception() -> None:
    exception = {
        "exceptionId": EXCEPTION,
        "expiresAt": instant_text(NOW + timedelta(days=5)),
    }
    result = _run(
        _input(_finding(1, type="secret", severity="high", exception=exception))
    )
    secrets = _rule(result, "newSecrets")
    assert secrets["outcome"] == secrets["preExceptionOutcome"] == "block"
    assert secrets["violations"][0]["waivedByExceptionId"] is None
    assert result["decision"] == "block"


def test_valid_exception_waives_but_keeps_the_pre_exception_result() -> None:
    exception = {
        "exceptionId": EXCEPTION,
        "expiresAt": instant_text(NOW + timedelta(days=5)),
    }
    result = _run(_input(_finding(1, severity="critical", exception=exception)))
    critical = _rule(result, "newCritical")
    assert result["preExceptionDecision"] == "block"
    assert result["decision"] == "pass"
    assert critical["preExceptionOutcome"] == "block" and critical["outcome"] == "pass"
    assert critical["violations"][0]["waivedByExceptionId"] == EXCEPTION
    assert critical["waivedCount"] == 1


def test_expiry_is_decided_by_the_recorded_instant() -> None:
    expires = NOW + timedelta(hours=2)
    exception = {"exceptionId": EXCEPTION, "expiresAt": instant_text(expires)}
    before = _input(_finding(1, severity="critical", exception=exception))
    after = copy.deepcopy(before)
    after["asOf"] = instant_text(expires)
    assert _run(before)["decision"] == "pass"
    expired = _run(after)
    assert expired["decision"] == "block"
    assert _rule(expired, "newCritical")["violations"][0]["waivedByExceptionId"] is None
    assert _rule(expired, "expiredException")["violations"] == [
        {
            "findingId": _finding(1)["findingId"],
            "reason": "exception_expired",
            "waivedByExceptionId": None,
        }
    ]


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        (
            {"targetStatus": "failed", "comparison": None, "targetCompletedAt": None},
            "target_scan_not_completed",
        ),
        (
            {"baselineStatus": "processing", "comparison": None},
            "baseline_scan_not_completed",
        ),
        (
            {
                "comparison": {
                    "status": "observed_only",
                    "reasons": ["coverage_not_authoritative"],
                }
            },
            "comparison_not_authoritative",
        ),
        (
            {"targetCompletedAt": instant_text(NOW - timedelta(hours=169))},
            "target_evidence_stale",
        ),
        ({"introducedTruncated": True}, "input_truncated"),
    ],
)
def test_missing_or_stale_evidence_is_an_explicit_decision(
    changes: dict[str, Any], reason: str
) -> None:
    result = _run(_input(**changes))
    evidence = _rule(result, "evidence")
    assert result["decision"] == "block"
    assert [item["reason"] for item in evidence["violations"]] == [reason]
    # The observe-only rollout still warns; evidence can never be switched off.
    assert _run(_input(**changes), OBSERVE)["decision"] == "warn"


def test_evaluation_is_deterministic_and_digest_bound() -> None:
    raw = _input(
        _finding(2, severity="critical"),
        _finding(1, type="secret"),
        _finding(3, knownExploited=None),
    )
    first, second = _run(raw), _run(copy.deepcopy(raw))
    assert first == second
    inputs = PolicyInputV1.from_dict(raw)
    assert inputs.as_dict() == raw
    one = evaluation_digest(STRICT.digest, inputs.digest, first)
    assert one == evaluation_digest(STRICT.digest, inputs.digest, second)
    assert one != evaluation_digest(OBSERVE.digest, inputs.digest, first)
    assert _run(raw, OBSERVE)["decision"] == "warn"


def test_violation_lists_are_bounded_but_counted() -> None:
    findings = [_finding(number, type="secret") for number in range(1, 150)]
    secrets = _rule(_run(_input(*findings)), "newSecrets")
    assert secrets["violationCount"] == 149
    assert len(secrets["violations"]) == MAX_LISTED_VIOLATIONS
    assert secrets["violationsTruncated"] is True


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(extra=1),
        lambda d: d.update(schemaVersion="vulnweave-policy-v2"),
        lambda d: d.update(version="Has Spaces"),
        lambda d: d.update(title=""),
        lambda d: d["rules"].pop("newHigh"),
        lambda d: d["rules"]["newHigh"].update(effect="deny"),
        lambda d: d["rules"]["newHigh"].update(waivable="yes"),
        lambda d: d["rules"]["evidence"].update(effect="off"),
        lambda d: d["rules"]["evidence"].update(maxAgeHours=0),
        lambda d: d["rules"]["evidence"].update(maxAgeHours=True),
    ],
)
def test_definitions_are_exactly_typed(mutate) -> None:
    raw = STRICT.as_dict()
    mutate(raw)
    with pytest.raises(PolicyDefinitionError):
        PolicyDefinitionV1.from_dict(raw)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(asOf="2026-10-24T12:00:00Z"),
        lambda d: d.update(targetScanId=BASELINE),
        lambda d: d.update(comparison=None),
        lambda d: d.update(
            comparison={"status": "authoritative", "reasons": ["order_unproven"]}
        ),
        lambda d: d["introduced"].append(_finding(1)),
        lambda d: d["introduced"][0].update(knownExploited="yes"),
        lambda d: d["introduced"][0].update(riskBand=None),
    ],
)
def test_inputs_are_exactly_typed(mutate) -> None:
    raw = _input(_finding(1))
    mutate(raw)
    with pytest.raises(PolicyDefinitionError):
        PolicyInputV1.from_dict(raw)
