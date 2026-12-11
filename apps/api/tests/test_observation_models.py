from __future__ import annotations

from collections.abc import Iterator
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from repocheck_api.db import Base
from repocheck_api.models import EvidenceObject, Observation, Organisation, Scan
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session


@pytest.fixture
def db_session() -> Iterator[Session]:
    engine = create_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _enable_foreign_keys(connection, _record) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            yield session
    finally:
        engine.dispose()


def _add_scan(session: Session, *, organisation_id: str | None = None) -> Scan:
    org_id = organisation_id or str(uuid4())
    if organisation_id is None:
        session.add(
            Organisation(
                id=org_id,
                slug=f"observation-{uuid4().hex}",
                name="Observation model test",
                mode="real",
            )
        )
        session.flush()
    digest = sha256(uuid4().bytes).hexdigest()
    evidence = EvidenceObject(
        id=str(uuid4()),
        organisation_id=org_id,
        sha256=digest,
        object_key=f"{org_id}/{digest[:2]}/{digest}",
        content_type="application/json",
        size_bytes=32,
        evidence_class="raw_scan_report",
        source_identity="user:observation-test",
        immutable=True,
    )
    session.add(evidence)
    session.flush()
    scan = Scan(
        id=str(uuid4()),
        organisation_id=org_id,
        evidence_id=evidence.id,
        source_identity="user:observation-test",
        source_kind="trivy",
        scanner_version="0.58.2",
        adapter_hint="trivy-json",
        report_format="trivy-json",
        report_digest=f"sha256:{digest}",
        report_size_bytes=32,
        retained_report_digest=f"sha256:{digest}",
        retained_report_size_bytes=32,
        evidence_transform_version=None,
        secret_manifest=None,
        target_type="repository",
        target_identity=f"git:sha1:{'b' * 40}",
        scope_fingerprint="c" * 64,
        scope_fingerprint_version="scan-scope-v1",
        request_digest="d" * 64,
        request_digest_version="scan-request-v1",
        status="accepted",
    )
    session.add(scan)
    session.flush()
    return scan


def _observation(
    scan: Scan,
    *,
    evidence_id: str | None = None,
    overrides: dict[str, object] | None = None,
) -> Observation:
    values: dict[str, object] = {
        "organisation_id": scan.organisation_id,
        "scan_id": scan.id,
        "evidence_id": evidence_id or scan.evidence_id,
        "finding_type": "vulnerability",
        "rule_id": "CVE-2026-0001",
        "component_identity": "pkg:npm/example@1.2.3",
        "installed_version": "1.2.3",
        "subject_type": scan.target_type,
        "subject_identity": scan.target_identity,
        "scanner_severity": "HIGH",
        "fingerprint_version": "vulnerability-v1",
        "fingerprint": "a" * 64,
        "adapter_id": "trivy-json",
        "adapter_version": "1",
        "evidence_locator": "/Results/0/Vulnerabilities/0",
        "location": {"path": "package.json", "resource": None},
        "normalized_payload": {
            "schemaVersion": "normalized-observation-v1",
            "findingType": "vulnerability",
        },
    }
    if overrides is not None:
        values.update(overrides)
    return Observation(**values)  # type: ignore[arg-type]


def test_observation_model_defaults_uuid7_and_persists_scan_metadata(
    db_session: Session,
) -> None:
    scan = _add_scan(db_session)
    assert scan.adapter_id is None
    assert scan.normalization_metadata is None

    observation = _observation(scan)
    db_session.add(observation)
    db_session.commit()

    assert UUID(observation.id).version == 7
    assert observation.organisation_id == scan.organisation_id
    assert observation.evidence_id == scan.evidence_id
    assert (
        observation.normalized_payload["schemaVersion"] == "normalized-observation-v1"
    )


def test_observation_requires_exact_scan_and_evidence_binding(
    db_session: Session,
) -> None:
    scan = _add_scan(db_session)
    db_session.commit()
    other_digest = sha256(b"other evidence").hexdigest()
    other_evidence = EvidenceObject(
        id=str(uuid4()),
        organisation_id=scan.organisation_id,
        sha256=other_digest,
        object_key=f"{scan.organisation_id}/{other_digest[:2]}/{other_digest}",
        content_type="application/json",
        size_bytes=13,
        evidence_class="raw_scan_report",
        source_identity="user:observation-test",
        immutable=True,
    )
    foreign_org = Organisation(
        id=str(uuid4()),
        slug=f"other-observation-{uuid4().hex}",
        name="Other organisation",
        mode="real",
    )
    db_session.add_all([other_evidence, foreign_org])
    db_session.flush()
    foreign_digest = sha256(b"foreign evidence").hexdigest()
    foreign_evidence = EvidenceObject(
        id=str(uuid4()),
        organisation_id=foreign_org.id,
        sha256=foreign_digest,
        object_key=f"{foreign_org.id}/{foreign_digest[:2]}/{foreign_digest}",
        content_type="application/json",
        size_bytes=15,
        evidence_class="raw_scan_report",
        source_identity="user:observation-test",
        immutable=True,
    )
    db_session.add(foreign_evidence)
    db_session.flush()
    db_session.commit()

    db_session.add(_observation(scan, evidence_id=other_evidence.id))
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    db_session.add(
        _observation(
            scan,
            evidence_id=foreign_evidence.id,
            overrides={"organisation_id": foreign_org.id},
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_observation_identity_unique_per_tenant_scan_and_version(
    db_session: Session,
) -> None:
    scan = _add_scan(db_session)
    db_session.add(_observation(scan))
    db_session.commit()

    db_session.add(_observation(scan))
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    db_session.add(
        _observation(scan, overrides={"fingerprint_version": "vulnerability-v2"})
    )
    db_session.commit()


@pytest.mark.parametrize(
    "overrides",
    [
        {"finding_type": "unknown"},
        {"scanner_severity": "EXTREME"},
        {"rule_id": ""},
        {"rule_id": "r" * 129},
        {"component_identity": ""},
        {"component_identity": "c" * 2049},
        {"installed_version": "v" * 257},
        {"subject_identity": "s" * 257},
        {"fingerprint": "A" * 64},
        {"fingerprint": "g" * 64},
        {"adapter_id": ""},
        {"evidence_locator": "l" * 2049},
    ],
)
def test_observation_database_checks_reject_invalid_values(
    db_session: Session, overrides: dict[str, object]
) -> None:
    scan = _add_scan(db_session)
    db_session.add(_observation(scan, overrides=overrides))
    with pytest.raises(IntegrityError):
        db_session.flush()
