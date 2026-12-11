"""Purpose-separated fixture signatures; never native execution proof."""

from __future__ import annotations

import base64
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from repocheck_api.agent_lab import execution_qualification as qualification
from repocheck_api.agent_lab.core import LabError
from repocheck_api.models import (
    ApiToken,
    LabExecutionQualification,
    LabExecutionQualificationPin,
    ServiceIdentity,
)
from sqlalchemy import func, select
from test_lab_execution_api import (
    BASE,
    Fixture,
)
from test_lab_execution_api import (
    admin as admin,
)
from test_lab_execution_api import (
    execution as execution,
)
from test_lab_execution_api import (
    lab as lab,
)


def test_import_token_once_exact_replay_and_authentic_machine_actor(execution):
    response = execution.client.post(
        BASE + "/execution-qualifications",
        json={
            "schemaVersion": "lab-execution-qualification-import-v1",
            "envelope": execution.envelope,
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["executorCredential"] is None
    assert response.json()["qualification"] == execution.qualification
    assert execution.token.startswith("vwle_") and len(execution.token) == 48
    with execution.sessions() as session:
        row = session.get(
            LabExecutionQualification, execution.qualification["qualificationId"]
        )
        identity = session.get(ServiceIdentity, row.service_identity_id)
        assert (
            identity.organisation_id == execution.actor.organisation_id
            and identity.kind == "integration"
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ApiToken)
                .where(ApiToken.service_identity_id == identity.id)
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).select_from(LabExecutionQualificationPin)
            )
            == 1
        )
        assert row.trusted_public_key == base64.urlsafe_b64encode(
            execution.public
        ).decode().rstrip("=")


def test_disabled_import_and_list_agree_active_false(lab, monkeypatch):
    fixture = Fixture(lab, monkeypatch, dispatch=False)
    assert fixture.qualification["active"] is False
    listed = fixture.client.get(BASE + "/execution-qualifications").json()
    assert listed["items"][0]["active"] is False
    profile = fixture.client.get(BASE + "/execution-profiles").json()["items"][0]
    assert profile["executionStatus"] == "disabled"


@pytest.mark.parametrize(
    "change",
    [
        "wrong-org",
        "wrong-profile",
        "false-check",
        "wrong-purpose-signature",
        "missing-evidence",
        "expired",
    ],
)
def test_signed_qualification_rejects_wrong_binding_or_evidence(execution, change):
    payload = deepcopy(execution.payload)
    payload["qualificationId"] = str(uuid4())
    if change == "wrong-org":
        payload["organisationId"] = str(uuid4())
    elif change == "wrong-profile":
        payload["executorArtifactDigest"] = "sha256:" + "0" * 64
    elif change == "false-check":
        payload["checks"]["separateEvaluator"] = False
    elif change == "missing-evidence":
        payload["evidenceReferences"][0]["evidenceId"] = str(uuid4())
    elif change == "expired":
        from repocheck_api.governance.policy_core import instant_text

        payload["executedAt"] = instant_text(datetime.now(UTC) - timedelta(days=2))
        payload["expiresAt"] = instant_text(datetime.now(UTC) - timedelta(days=1))
    envelope = execution.signed(payload)
    if change == "wrong-purpose-signature":
        from repocheck_api.agent_lab.core import canonical

        envelope["signature"] = (
            base64.urlsafe_b64encode(
                execution.key.sign(
                    b"Repocheck external assessment native qualification v1\x00"
                    + canonical(payload)
                )
            )
            .decode()
            .rstrip("=")
        )
    response = execution.client.post(
        BASE + "/execution-qualifications",
        json={
            "schemaVersion": "lab-execution-qualification-import-v1",
            "envelope": envelope,
        },
    )
    assert response.status_code in {400, 409, 503}, response.text
    with execution.sessions() as session:
        assert (
            session.get(LabExecutionQualification, payload["qualificationId"]) is None
        )


def test_revoke_disables_dedicated_identity_and_new_authority(execution):
    assert execution.revoke().status_code == 200
    assert execution.revoke().json()["active"] is False
    response = execution.client.post(
        BASE + "/executor/connect",
        json={
            "schemaVersion": "lab-executor-connect-v1",
            "profileId": execution.profile["profileId"],
            "manifestDigest": execution.profile["manifestDigest"],
        },
        headers=execution.headers,
    )
    assert response.status_code == 409, response.text
    with execution.sessions() as session:
        row = session.get(
            LabExecutionQualification, execution.qualification["qualificationId"]
        )
        assert (
            session.get(ServiceIdentity, row.service_identity_id).disabled_at
            is not None
        )


def test_protected_trust_missing_configuration_fails_closed():
    from repocheck_api.settings import Settings

    with pytest.raises(LabError, match="LAB_EXECUTOR_UNQUALIFIED"):
        qualification.load_trusted_keys(Settings())
