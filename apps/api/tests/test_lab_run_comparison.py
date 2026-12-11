"""Protocol fixtures only: no native execution or qualification claim."""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

from repocheck_api.agent_lab.comparison import LIMITATIONS
from repocheck_api.agent_lab.router import lab_actor
from repocheck_api.models import LabExecutionResult
from sqlalchemy import select
from test_agent_lab_core import registration
from test_lab_execution_api import BASE
from test_lab_execution_api import admin as admin
from test_lab_execution_api import execution as execution
from test_lab_execution_api import lab as lab

PATH = BASE + "/run-comparison"


def compare(execution, identifiers):
    return execution.client.get(
        PATH, params=[("runId", identifier) for identifier in identifiers]
    )


def submitted(execution):
    response, _ = execution.submit()
    assert response.status_code == 201, response.text
    return response.json()["runId"]


def test_comparison_retains_order_mixed_states_and_independent_incomplete_counts(
    execution,
):
    completed = submitted(execution)
    lease = execution.claim()
    assert execution.report(lease).status_code == 200
    incomplete = submitted(execution)
    lease = execution.claim()
    body = execution.report_body(
        lease, observations=[{"caseId": "functional.health", "outcome": "error"}]
    )
    body["execution"]["outcome"] = "incomplete"
    assert execution.report(lease, body).status_code == 200
    failed = submitted(execution)
    lease = execution.claim()
    failure = execution.client.post(
        BASE + f"/executor/runs/{failed}/fail",
        headers=execution.headers,
        json={
            "schemaVersion": "lab-executor-fail-v1",
            "errorCode": "LAB_EXECUTION_TIMEOUT",
            **{key: lease[key] for key in ("attemptId", "attemptNonce", "leaseToken")},
        },
    )
    assert failure.status_code == 200, failure.text
    cancelled = submitted(execution)
    assert (
        execution.client.post(
            BASE + f"/runs/{cancelled}/cancel",
            json={"schemaVersion": "lab-run-cancel-v1"},
        ).status_code
        == 200
    )
    ids = [cancelled, incomplete, failed, completed]
    response = compare(execution, ids)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result["schemaVersion"] == "lab-run-comparison-v1"
    assert result["authority"] == "descriptive_provided_candidate"
    assert result["limitations"] == list(LIMITATIONS)
    assert len(result["observedAt"]) == 27 and result["observedAt"].endswith("Z")
    assert [run["runId"] for run in result["runs"]] == ids
    assert [run["status"] for run in result["runs"]] == [
        "cancelled",
        "completed",
        "failed",
        "completed",
    ]
    scores = result["runs"][1]["result"]["scores"]
    assert scores["functional"]["errors"] == 1
    assert scores["security"]["notRun"] == 9
    assert scores["functional"]["score"] is scores["security"]["score"] is None
    assert result["runs"][0]["result"] is result["runs"][2]["result"] is None
    assert result["runs"][3]["result"]["scores"]["functional"]["score"] == {
        "numerator": 5,
        "denominator": 5,
    }
    assert "CANDIDATE_NOT_PUBLIC" not in response.text
    leased = submitted(execution)
    execution.claim()
    queued = submitted(execution)
    assert [
        run["status"] for run in compare(execution, [queued, leased]).json()["runs"]
    ] == ["queued", "leased"]


def test_incompatible_challenge_and_tampered_result_fail_whole_comparison(execution):
    first = submitted(execution)
    lease = execution.claim()
    assert execution.report(lease).status_code == 200
    value = registration()
    value["definition"]["version"] = 2
    challenge = execution.client.post(BASE + "/challenges", json=value)
    assert challenge.status_code == 201, challenge.text
    _, body = execution.submit()
    body["requestId"] = str(uuid4())
    body["challengeVersionId"] = challenge.json()["challengeVersionId"]
    other = execution.client.post(BASE + "/runs", json=body)
    assert other.status_code == 201, other.text
    response = compare(execution, [first, other.json()["runId"]])
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "LAB_RUN_COMPARISON_INCOMPATIBLE"
    second = submitted(execution)
    with execution.sessions() as session, session.begin():
        result = session.scalar(
            select(LabExecutionResult).where(LabExecutionResult.run_id == first)
        )
        result.scores = {"fabricated": "score"}
    response = compare(execution, [second, first])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "LAB_EXECUTION_INTEGRITY_ERROR"
    assert "runs" not in response.json()


def test_bounded_exact_selection_rbac_and_missing_tenant_fail_closed(execution):
    first, second = submitted(execution), submitted(execution)
    for pairs in [
        [],
        [("runId", first)],
        [("runId", first)] * 2,
        [("runId", first), ("runId", second), ("extra", "x")],
        [("runId", "bad"), ("runId", second)],
        [("runId", str(uuid4())) for _ in range(5)],
        [("runId", first), ("runId", "a" * 1024)],
    ]:
        response = execution.client.get(PATH, params=pairs)
        assert response.status_code == 400, response.text
    assert compare(execution, [first, str(uuid4())]).status_code == 404
    for actor in [
        replace(execution.actor, role="viewer"),
        replace(execution.actor, actor_type="service", scopes=("agent:read",)),
    ]:
        execution.client.app.dependency_overrides[lab_actor] = lambda current=actor: (
            current
        )
        assert compare(execution, [first, second]).status_code == 403
    foreign = replace(execution.actor, organisation_id=str(uuid4()))
    execution.client.app.dependency_overrides[lab_actor] = lambda: foreign
    response = compare(execution, [first, second])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "LAB_RUN_NOT_FOUND"
