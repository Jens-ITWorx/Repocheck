from __future__ import annotations

import hashlib
import importlib
import inspect
import io
import json
import re
from uuid import NAMESPACE_URL, uuid4, uuid5

import pytest
from pydantic import SecretStr
from repocheck_api.adapters.sdk import AdapterContext
from repocheck_api.adapters.trivy import TrivyJsonAdapter
from repocheck_api.db import Base
from repocheck_api.models import Organisation, Project, ServiceIdentity
from repocheck_api.scans.secret_projection import prepare_secret_projection
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker


def _load_demo_module(name: str):
    module_name = f"repocheck_api.demo.{name}" if name else "repocheck_api.demo"
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError as error:
        if error.name and error.name.startswith("repocheck_api.demo"):
            pytest.fail(
                f"Slice10 demo module is not implemented yet: {error.name}",
                pytrace=False,
            )
        raise


def _load_demo_package():
    return _load_demo_module("")


def test_demo_v1_identity_and_project_catalog_are_stable() -> None:
    dataset = _load_demo_module("dataset")

    assert dataset.DEMO_VERSION == "demo-v1"
    assert dataset.DEMO_ORGANISATION_ID == str(
        uuid5(
            NAMESPACE_URL,
            "https://example.invalid/vulnweave/demo/northstar-labs-demo-v1",
        )
    )
    assert dataset.DEMO_ORGANISATION_SLUG == "northstar-labs-demo-v1"
    assert tuple(project.name for project in dataset.DEMO_PROJECTS) == (
        "Atlas API",
        "Horizon Web",
        "Beacon Gateway",
        "Forge Worker",
    )
    digest = dataset.definition_digest()
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert dataset.definition_digest() == digest


def test_scanner_report_definitions_are_bounded_safe_and_story_complete() -> None:
    dataset = _load_demo_module("dataset")

    assert (
        dataset.DEMO_REPORTS["atlas_positive"]
        == dataset.DEMO_REPORTS["atlas_regression"]
    )
    assert dataset.DEMO_REPORTS["atlas_clean"] != dataset.DEMO_REPORTS["atlas_positive"]
    positive = json.loads(dataset.DEMO_REPORTS["atlas_positive"])
    clean = json.loads(dataset.DEMO_REPORTS["atlas_clean"])
    horizon = json.loads(dataset.DEMO_REPORTS["horizon_secret"])
    assert positive["SchemaVersion"] == clean["SchemaVersion"] == 2
    assert positive["Trivy"]["Version"] == "0.57.1"
    assert clean["Trivy"]["Version"] == "0.57.1"
    assert any(result.get("Vulnerabilities") for result in positive["Results"])
    assert any(result.get("Misconfigurations") for result in positive["Results"])
    assert any(result.get("Licenses") for result in positive["Results"])
    assert all(
        not result.get("Vulnerabilities")
        and not result.get("Misconfigurations")
        and not result.get("Licenses")
        and not result.get("Secrets")
        for result in clean["Results"]
    )
    assert any(result.get("Secrets") for result in horizon["Results"])
    assert dataset.check_public_demo_payload(positive) is None
    assert dataset.check_public_demo_payload(clean) is None
    assert dataset.check_public_demo_payload(horizon, allow_scanner_canary=True) is None


def test_reports_normalize_to_the_declared_canonical_finding_types() -> None:
    dataset = _load_demo_module("dataset")
    subject_identity = "git:sha256:" + "a" * 64
    findings: dict[str, tuple[str, ...]] = {}

    for name in ("atlas_positive", "atlas_clean"):
        payload = dataset.DEMO_REPORTS[name]
        digest = hashlib.sha256(payload).hexdigest()
        context = AdapterContext(
            organisation_id=dataset.DEMO_ORGANISATION_ID,
            scan_id=str(uuid4()),
            evidence_id=str(uuid4()),
            scanner_version="0.57.1",
            subject_type="repository",
            subject_identity=subject_identity,
            report_digest=f"sha256:{digest}",
        )
        parsed = TrivyJsonAdapter().parse(io.BytesIO(payload), context)
        findings[name] = tuple(
            sorted(item.finding_type for item in parsed.observations)
        )

    assert findings["atlas_positive"] == (
        "license",
        "license",
        "misconfiguration",
        "vulnerability",
    )
    assert findings["atlas_clean"] == ()


def test_horizon_scanner_input_normalizes_after_canonical_secret_projection() -> None:
    dataset = _load_demo_module("dataset")
    original = dataset.DEMO_REPORTS["horizon_secret"]
    projection = prepare_secret_projection(
        original,
        organisation_id=dataset.DEMO_ORGANISATION_ID,
        envelope_data={"subject": {"type": "repository", "identity": "synthetic"}},
        hmac_key=bytes.fromhex("ab" * 32),
        key_id="demo-v1-test-key",
    )
    context = AdapterContext(
        organisation_id=dataset.DEMO_ORGANISATION_ID,
        scan_id=str(uuid4()),
        evidence_id=str(uuid4()),
        scanner_version="0.57.1",
        subject_type="repository",
        subject_identity="git:sha256:" + "b" * 64,
        report_digest=f"sha256:{hashlib.sha256(projection.retained_payload).hexdigest()}",
        original_report_digest=f"sha256:{hashlib.sha256(original).hexdigest()}",
        original_report_size_bytes=len(original),
        evidence_transform_version=projection.transform_version,
        secret_projection=projection.records,
    )

    parsed = TrivyJsonAdapter().parse(io.BytesIO(projection.retained_payload), context)

    assert tuple(item.finding_type for item in parsed.observations) == ("secret",)


def test_only_the_exact_dummy_canary_is_allowed_in_raw_scanner_input() -> None:
    dataset = _load_demo_module("dataset")
    safety = _load_demo_package()
    raw_report = dataset.DEMO_REPORTS["horizon_secret"]

    with pytest.raises(safety.DemoDataSafetyError):
        safety.check_public_demo_payload(raw_report)
    assert (
        safety.check_public_demo_payload(raw_report, allow_scanner_canary=True) is None
    )

    other_token_report = raw_report.replace(
        dataset.DEMO_DUMMY_SECRET.encode("utf-8"),
        b"ghp_0123456789abcdefghijklmnopqrstuvwxyzABCD",
    )
    with pytest.raises(safety.DemoDataSafetyError):
        safety.check_public_demo_payload(other_token_report, allow_scanner_canary=True)

    with pytest.raises(safety.DemoDataSafetyError):
        safety.check_public_demo_payload(
            {"public_description": dataset.DEMO_DUMMY_SECRET},
            allow_scanner_canary=True,
        )


def test_canonical_secret_projection_removes_the_raw_demo_canary() -> None:
    dataset = _load_demo_module("dataset")
    package = _load_demo_package()
    report = dataset.DEMO_REPORTS["horizon_secret"]

    projection = prepare_secret_projection(
        report,
        organisation_id=dataset.DEMO_ORGANISATION_ID,
        envelope_data={
            "subject": {
                "type": "repository",
                "identity": "git:sha256:" + "a" * 64,
            }
        },
        hmac_key=bytes.fromhex("ab" * 32),
        key_id="demo-v1-test-key",
    )

    assert dataset.DEMO_DUMMY_SECRET.encode("utf-8") not in projection.retained_payload
    assert dataset.DEMO_DUMMY_SECRET not in repr(projection.records)
    assert package.check_public_demo_payload(projection.retained_payload) is None


@pytest.mark.parametrize(
    "payload",
    (
        "Jens",
        "https://git.itworx.internal/Jens/Repocheck.git",
        "http://192.168.1.17/admin",
        "http://[fd00::17]/",
        "http://169.254.2.3/metadata",
        "http://localhost:8080/",
        "ghp_0123456789abcdefghijklmnopqrstuvwxyzABCD",
        "AKIA0123456789ABCDEF",
    ),
)
def test_public_payload_rejects_private_names_addresses_and_credentials(
    payload: str,
) -> None:
    safety = _load_demo_package()

    with pytest.raises(safety.DemoDataSafetyError):
        safety.check_public_demo_payload({"narrative": payload})


def test_product_label_and_reserved_synthetic_domain_remain_publishable() -> None:
    safety = _load_demo_package()

    assert (
        safety.check_public_demo_payload(
            {
                "product": "Repocheck demo dataset — synthetic security data",
                "repository": "https://example.invalid/northstar/atlas-api",
            }
        )
        is None
    )


def test_runtime_placeholders_are_display_only_host_workload_pairs() -> None:
    dataset = _load_demo_module("dataset")

    placeholders = dataset.runtime_placeholders()
    assert placeholders == [
        {
            "host": "nova-01",
            "workloads": ["atlas-api", "beacon-gateway", "redis", "postgres"],
        },
        {
            "host": "nova-02",
            "workloads": ["forge-worker-1", "forge-worker-2", "reverse-proxy"],
        },
    ]
    assert all(set(item) == {"host", "workloads"} for item in placeholders)
    placeholders[0]["workloads"].append("mutated")
    assert "mutated" not in dataset.runtime_placeholders()[0]["workloads"]
    assert dataset.check_public_demo_payload(dataset.runtime_placeholders()) is None


def test_seed_requires_caller_owned_hmac_configuration() -> None:
    seed = _load_demo_module("seed")

    parameters = inspect.signature(seed.seed_demo).parameters
    assert parameters["secret_hmac_key_hex"].default is inspect.Parameter.empty
    assert parameters["secret_hmac_key_id"].default is inspect.Parameter.empty
    assert parameters["queue"].default is None


def test_seed_refuses_a_non_demo_organisation_without_creating_seed_rows() -> None:
    dataset = _load_demo_module("dataset")
    seed = _load_demo_module("seed")
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        with sessions.begin() as session:
            session.add(
                Organisation(
                    id=dataset.DEMO_ORGANISATION_ID,
                    slug=dataset.DEMO_ORGANISATION_SLUG,
                    name="Northstar Labs",
                    mode="real",
                )
            )

        with pytest.raises(seed.DemoSeedError):
            seed.seed_demo(
                sessions,
                object(),
                secret_hmac_key_hex=SecretStr("ab" * 32),
                secret_hmac_key_id="demo-v1-test-key",
            )

        with sessions() as session:
            assert session.scalar(select(Project.id)) is None
            assert session.scalar(select(ServiceIdentity.id)) is None
    finally:
        engine.dispose()


def test_seed_refuses_any_existing_scoped_rows_for_its_demo_organisation() -> None:
    dataset = _load_demo_module("dataset")
    seed = _load_demo_module("seed")
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        with sessions.begin() as session:
            session.add(
                Organisation(
                    id=dataset.DEMO_ORGANISATION_ID,
                    slug=dataset.DEMO_ORGANISATION_SLUG,
                    name="Northstar Labs",
                    mode="demo",
                )
            )
            session.flush()
            session.add(
                ServiceIdentity(
                    id=str(uuid4()),
                    organisation_id=dataset.DEMO_ORGANISATION_ID,
                    name="unowned-existing-service",
                    kind="integration",
                )
            )

        with pytest.raises(seed.DemoSeedError):
            seed.seed_demo(
                sessions,
                object(),
                secret_hmac_key_hex=SecretStr("ab" * 32),
                secret_hmac_key_id="demo-v1-test-key",
            )

        with sessions() as session:
            assert session.scalar(select(Project.id)) is None
            services = list(session.scalars(select(ServiceIdentity)))
            assert [service.name for service in services] == [
                "unowned-existing-service"
            ]
    finally:
        engine.dispose()
