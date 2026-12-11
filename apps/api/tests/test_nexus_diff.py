from __future__ import annotations

import copy
from uuid import uuid4

import pytest
from repocheck_api.nexus.history_core import CaptureError, diff
from test_nexus_captures import BASE
from test_nexus_captures import history as history
from test_runtime_collectors import admin as admin


def test_diff_same_scope_ignores_capture_clock_and_preserves_frozen_before(history):
    first = history.create()
    second = history.create()
    response = history.client.get(
        BASE + "/diff",
        params={"baselineId": first["captureId"], "targetId": second["captureId"]},
    )
    assert response.status_code == 200, response.text
    value = response.json()
    for name in (
        "entitiesAdded",
        "entitiesAbsent",
        "semanticChanges",
        "relationsAdded",
        "relationsAbsent",
        "riskChanges",
    ):
        assert value[name] == []
    assert value["completeness"]["absenceComparable"]


def test_partial_absence_and_model_change_never_become_resolved_or_improved(history):
    original = history.create()["manifest"]
    after = copy.deepcopy(original)
    after["captureId"] = str(uuid4())
    after["coverage"]["complete"] = False
    after["coverage"]["partialReasons"] = ["source_unknown"]
    after["projection"] = {"entities": [], "relations": []}
    result = diff(original, after)
    assert result["entitiesAbsent"] == [] and result["relationsAbsent"] == []
    assert not result["completeness"]["absenceComparable"]
    assert result["unknownReasons"] == ["partial_projection_absence_unknown"]
    risk = {
        "evaluationId": str(uuid4()),
        "modelVersion": "risk-v1",
        "modelDefinitionDigest": "sha256:" + "a" * 64,
        "inputDigest": "sha256:" + "b" * 64,
        "evaluationDigest": "sha256:" + "c" * 64,
        "score": 90,
        "band": "immediate",
        "isCurrentAtCapture": True,
        "evaluatedAt": original["capturedAt"],
    }
    before = copy.deepcopy(original)
    before["projection"]["entities"][0]["risk"] = risk
    newer = copy.deepcopy(before)
    newer["projection"]["entities"][0]["risk"]["modelVersion"] = "risk-v2"
    assert diff(before, newer)["riskChanges"][0]["reason"] == "model_changed"
    assert not diff(before, newer)["riskChanges"][0]["comparable"]


def test_scope_or_version_mismatch_is_not_a_security_delta(history):
    original = history.create()["manifest"]
    for field, value in (
        ("scopeDigest", "sha256:" + "f" * 64),
        ("projectionVersion", "future-version"),
    ):
        changed = {**original, field: value}
        with pytest.raises(CaptureError, match="NEXUS_CAPTURE_SCOPE_MISMATCH"):
            diff(original, changed)
