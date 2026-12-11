from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from repocheck_api.governance.estate_core import (
    BUILTIN,
    UNASSESSED,
    EstateDefinitionV1,
    EstateInputV1,
    evaluate_estate,
)
from repocheck_api.governance.policy_core import PolicyDefinitionError, instant_text


def facts():
    now = datetime.now(UTC)
    snapshot = {
        "snapshotId": str(uuid4()),
        "manifestDigest": "sha256:" + "a" * 64,
        "receivedAt": instant_text(now),
        "observedAt": instant_text(now),
        "credentialGeneration": str(uuid4()),
        "complete": True,
    }
    scan = {
        "scanId": str(uuid4()),
        "runId": str(uuid4()),
        "attemptId": str(uuid4()),
        "grantId": str(uuid4()),
        "credentialGeneration": snapshot["credentialGeneration"],
        "inventorySnapshotId": snapshot["snapshotId"],
        "profileDigest": "sha256:" + "b" * 64,
        "manifestDigest": "sha256:" + "c" * 64,
        "provenanceDigest": "sha256:" + "d" * 64,
        "evidenceId": str(uuid4()),
        "completedAt": instant_text(now),
        "vulnerabilityCoverage": "complete",
    }
    finding = {
        "findingId": str(uuid4()),
        "severity": "critical",
        "riskBand": "immediate",
        "riskEvaluationId": str(uuid4()),
        "riskEvaluationDigest": "sha256:" + "e" * 64,
        "riskCurrent": True,
        "knownExploited": True,
        "exception": {
            "exceptionId": str(uuid4()),
            "expiresAt": instant_text(now + timedelta(hours=1)),
        },
    }
    return {
        "schemaVersion": "estate-input-v1",
        "organisationId": str(uuid4()),
        "collectorId": str(uuid4()),
        "runtimeHostId": str(uuid4()),
        "hostIdentity": "host-a",
        "assessedAt": instant_text(now),
        "collector": {
            "status": "healthy",
            "credentialGeneration": snapshot["credentialGeneration"],
            "lastSeenAt": instant_text(now),
        },
        "inventory": {
            "freshness": "fresh",
            "lastComplete": snapshot,
            "lastAttempt": snapshot,
        },
        "configs": [
            {
                "configDigest": "sha256:" + "f" * 64,
                "workloadIds": ["1" * 64],
                "scan": scan,
                "latestAttempt": None,
                "findings": [finding],
            }
        ],
        "unassessed": UNASSESSED,
    }


def test_pure_replay_waiver_boundary_and_no_clean_claim():
    raw = facts()
    parsed = EstateInputV1.from_dict(raw)
    original = evaluate_estate(BUILTIN, parsed)
    assert original == evaluate_estate(BUILTIN, EstateInputV1.from_dict(raw))
    assert original["decision"] == "pass" and original["preExceptionDecision"] == "warn"
    assert (
        original["overallClean"] is None
        and original["assessmentScope"] == "vulnerability_only"
    )
    assert all(action["waived"] for action in original["actions"])
    raw["assessedAt"] = raw["configs"][0]["findings"][0]["exception"]["expiresAt"]
    expired = evaluate_estate(BUILTIN, EstateInputV1.from_dict(raw))
    assert expired["decision"] == "warn"
    assert "exception_expired" in {action["code"] for action in expired["actions"]}
    assert not any(action["waived"] for action in expired["actions"])
    assert evaluate_estate(BUILTIN, parsed) == original


@pytest.mark.parametrize(
    "case,code",
    [
        ("missing", "scan_missing"),
        ("stale", "scan_stale"),
        ("coverage", "vulnerability_coverage_incomplete"),
        ("revoked", "collector_revoked"),
        ("partial", "latest_inventory_incomplete"),
        ("failed", "latest_scan_failed"),
        ("cancelled", "latest_scan_cancelled"),
        ("unknown", "intelligence_unknown"),
    ],
)
def test_unknown_partial_and_failed_inputs_remain_actionable(case, code):
    raw = facts()
    config = raw["configs"][0]
    if case == "missing":
        config["scan"], config["findings"] = None, []
    elif case == "stale":
        config["scan"]["completedAt"] = instant_text(
            datetime.now(UTC) - timedelta(days=8)
        )
    elif case == "coverage":
        config["scan"]["vulnerabilityCoverage"] = "incomplete"
    elif case == "revoked":
        raw["collector"]["status"] = "revoked"
        raw["inventory"]["freshness"] = "stale"
    elif case == "partial":
        raw["inventory"]["lastAttempt"] = {
            **raw["inventory"]["lastAttempt"],
            "snapshotId": str(uuid4()),
            "complete": False,
        }
    elif case == "unknown":
        config["findings"][0]["riskCurrent"] = False
    else:
        config["latestAttempt"] = {
            "jobId": str(uuid4()),
            "createdAt": raw["assessedAt"],
            "scanId": None,
            "status": case,
        }
    result = evaluate_estate(BUILTIN, EstateInputV1.from_dict(raw))
    assert code in {action["code"] for action in result["actions"]}
    assert result["decision"] == "warn" and result["overallClean"] is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda f: f.update({"unexpected": True}),
        lambda f: f.update({"assessedAt": "2026-01-01T00:00:00Z"}),
        lambda f: f["configs"][0].update({"workloadIds": ["1" * 64] * 2}),
        lambda f: f.update({"unassessed": []}),
    ],
)
def test_fact_validation_rejects_noncanonical_or_ambiguous_data(mutate):
    raw = facts()
    mutate(raw)
    with pytest.raises(PolicyDefinitionError):
        EstateInputV1.from_dict(raw)


def test_definition_strictness_and_explicit_block():
    raw = BUILTIN.as_dict()
    raw["rules"]["critical"]["effect"] = "block"
    changed = EstateDefinitionV1.from_dict(raw)
    f = facts()
    f["configs"][0]["findings"][0]["exception"] = None
    assert evaluate_estate(changed, EstateInputV1.from_dict(f))["decision"] == "block"
    invalid = deepcopy(raw)
    invalid["rules"]["expiredException"]["waivable"] = True
    with pytest.raises(PolicyDefinitionError):
        EstateDefinitionV1.from_dict(invalid)
    invalid = deepcopy(raw)
    invalid["rules"]["evidence"]["maxScanAgeHours"] = True
    with pytest.raises(PolicyDefinitionError):
        EstateDefinitionV1.from_dict(invalid)


def test_current_input_cannot_substitute_a_previous_scan_generation():
    raw = facts()
    retained = EstateInputV1.from_dict(raw)
    raw["collector"]["credentialGeneration"] = str(uuid4())
    with pytest.raises(PolicyDefinitionError):
        EstateInputV1.from_dict(raw)
    assert evaluate_estate(BUILTIN, retained)["decision"] == "pass"
