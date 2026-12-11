from __future__ import annotations

import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.demo.dataset import (
    DEMO_ORGANISATION_ID,
    DEMO_ORGANISATION_SLUG,
    DEMO_VERSION,
    check_public_demo_payload,
    runtime_placeholders,
)
from repocheck_api.identity.auth import hash_service_token
from repocheck_api.models import ApiToken, Organisation, ServiceIdentity

PATH = "/api/v1/demo/metadata"


def _reader(
    client: TestClient,
    *,
    organisation_id: str = DEMO_ORGANISATION_ID,
    mode: str = "demo",
    slug: str = DEMO_ORGANISATION_SLUG,
    scopes: tuple[str, ...] = ("findings:read",),
) -> dict[str, str]:
    app = client.app
    assert isinstance(app, FastAPI)
    token = f"vw_test_demo_{uuid.uuid4().hex}"
    with app.state.session_factory() as session, session.begin():
        session.add(
            Organisation(
                id=organisation_id, slug=slug, name="Northstar Labs", mode=mode
            )
        )
        session.flush()
        identity = ServiceIdentity(
            organisation_id=organisation_id, name="demo-reader", kind="ci"
        )
        session.add(identity)
        session.flush()
        session.add(
            ApiToken(
                service_identity_id=identity.id,
                token_hash=hash_service_token(token),
                scopes=list(scopes),
            )
        )
    return {"Authorization": f"Bearer {token}"}


def test_metadata_requires_authentication(client: TestClient) -> None:
    assert client.get(PATH).status_code == 401


def test_metadata_is_scoped_read_only_synthetic_data(client: TestClient) -> None:
    headers = _reader(client)
    response = client.get(PATH, headers=headers)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    payload = response.json()
    assert payload["version"] == DEMO_VERSION
    assert payload["organisationId"] == DEMO_ORGANISATION_ID
    assert payload["source"] == "synthetic_placeholder"
    assert payload["observed"] is False
    assert payload["runtimePlaceholders"] == runtime_placeholders()
    assert len(payload["definitionDigest"]) == 71
    check_public_demo_payload(payload)
    assert set(payload) == {
        "version",
        "definitionDigest",
        "organisationId",
        "source",
        "observed",
        "runtimePlaceholders",
    }
    assert client.post(PATH, headers=headers).status_code == 405


def test_metadata_denies_unscoped_machine_identity(client: TestClient) -> None:
    response = client.get(PATH, headers=_reader(client, scopes=("scans:ingest",)))
    assert response.status_code == 403


def test_metadata_does_not_disclose_to_other_organisation(client: TestClient) -> None:
    response = client.get(
        PATH, headers=_reader(client, organisation_id=str(uuid.uuid4()))
    )
    assert response.status_code == 404
    assert "Northstar" not in response.text


def test_metadata_refuses_real_mode_even_with_demo_identity(client: TestClient) -> None:
    assert client.get(PATH, headers=_reader(client, mode="real")).status_code == 404


def test_metadata_refuses_wrong_slug(client: TestClient) -> None:
    assert (
        client.get(PATH, headers=_reader(client, slug="not-the-demo")).status_code
        == 404
    )


def test_metadata_refuses_all_query_parameters(client: TestClient) -> None:
    response = client.get(f"{PATH}?organisationId=other", headers=_reader(client))
    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"
