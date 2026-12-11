from __future__ import annotations

from hashlib import sha256
from typing import cast
from uuid import uuid4

import pytest
from repocheck_api.db import Base
from repocheck_api.models import EvidenceObject, Observation, Organisation, Scan
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session


def _scan_values(organisation_id: str, evidence_id: str) -> dict[str, object]:
    digest = sha256(b"projected report").hexdigest()
    return {
        "id": str(uuid4()),
        "organisation_id": organisation_id,
        "evidence_id": evidence_id,
        "source_identity": "service:model-test",
        "source_kind": "trivy",
        "scanner_version": "0.58.2",
        "adapter_hint": "trivy-json",
        "report_format": "trivy-json",
        "report_digest": f"sha256:{digest}",
        "report_size_bytes": len(b"projected report"),
        "retained_report_digest": f"sha256:{digest}",
        "retained_report_size_bytes": len(b"projected report"),
        "evidence_transform_version": None,
        "secret_manifest": None,
        "target_type": "repository",
        "target_identity": f"git:sha1:{'a' * 40}",
        "scope_fingerprint": "b" * 64,
        "scope_fingerprint_version": "scan-scope-v1",
        "request_digest": "c" * 64,
        "request_digest_version": "scan-request-v1",
        "status": "accepted",
    }


def _seed_identity(session: Session) -> tuple[str, str, str]:
    organisation_id = str(uuid4())
    evidence_id = str(uuid4())
    report = b"projected report"
    digest = sha256(report).hexdigest()
    session.add(
        Organisation(
            id=organisation_id,
            slug=f"secret-model-{uuid4().hex}",
            name="Secret projection model test",
            mode="real",
        )
    )
    session.add(
        EvidenceObject(
            id=evidence_id,
            organisation_id=organisation_id,
            sha256=digest,
            object_key=f"{organisation_id}/{digest[:2]}/{digest}",
            content_type="application/json",
            size_bytes=len(report),
            evidence_class="raw_scan_report",
            source_identity="service:model-test",
            immutable=True,
        )
    )
    session.flush()
    return organisation_id, evidence_id, f"sha256:{digest}"


def test_scan_projection_columns_are_explicit_and_nullable_only_for_transform_data() -> (
    None
):
    columns = {column.name: column for column in inspect(Scan).columns}
    assert {
        "report_size_bytes",
        "retained_report_digest",
        "retained_report_size_bytes",
        "evidence_transform_version",
        "secret_manifest",
    } <= columns.keys()
    for name in (
        "report_size_bytes",
        "retained_report_digest",
        "retained_report_size_bytes",
    ):
        assert not columns[name].nullable
        assert columns[name].default is None
        assert columns[name].server_default is None
    assert columns["evidence_transform_version"].nullable
    assert columns["secret_manifest"].nullable
    observation_columns = {
        column.name: column for column in inspect(Observation).columns
    }
    assert observation_columns["secret_key_id"].nullable


def test_untransformed_scan_requires_original_and_retained_metadata_to_match(
    tmp_path,
) -> None:
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'scan-model.db'}")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            organisation_id, evidence_id, _digest = _seed_identity(session)
            session.commit()
            values = _scan_values(organisation_id, evidence_id)
            values["retained_report_size_bytes"] = (
                cast(int, values["report_size_bytes"]) - 1
            )
            session.add(Scan(**values))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()
    finally:
        engine.dispose()


def test_transformed_scan_requires_server_manifest_and_known_transform(
    tmp_path,
) -> None:
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'scan-model.db'}")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            organisation_id, evidence_id, _digest = _seed_identity(session)
            session.commit()
            values = _scan_values(organisation_id, evidence_id)
            values["evidence_transform_version"] = "trivy-secret-projection-v1"
            values["retained_report_digest"] = "sha256:" + "8" * 64
            values["retained_report_size_bytes"] = 10
            session.add(Scan(**values))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            values["id"] = str(uuid4())
            values["secret_manifest"] = {"schemaVersion": "server-secret-manifest-v1"}
            values["evidence_transform_version"] = None
            session.add(Scan(**values))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            values["id"] = str(uuid4())
            values["evidence_transform_version"] = "unreviewed-transform"
            session.add(Scan(**values))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("report_size_bytes", 0),
        ("report_size_bytes", 104_857_601),
        ("retained_report_size_bytes", 0),
        ("retained_report_size_bytes", 104_857_601),
    ],
)
def test_scan_model_rejects_report_sizes_outside_supported_range(
    tmp_path, column: str, value: int
) -> None:
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'scan-size-model.db'}")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            organisation_id, evidence_id, _digest = _seed_identity(session)
            session.commit()
            values = _scan_values(organisation_id, evidence_id)
            values[column] = value
            session.add(Scan(**values))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()
    finally:
        engine.dispose()


def test_secret_observation_requires_key_lineage() -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            organisation_id, evidence_id, _digest = _seed_identity(session)
            scan_values = _scan_values(organisation_id, evidence_id)
            scan = Scan(**scan_values)
            session.add(scan)
            session.commit()

            def observation(
                *, finding_type: str, secret_key_id: str | None
            ) -> Observation:
                return Observation(
                    id=str(uuid4()),
                    organisation_id=organisation_id,
                    scan_id=scan.id,
                    evidence_id=evidence_id,
                    finding_type=finding_type,
                    rule_id="TRIVY-SECRET-1",
                    component_identity=None,
                    installed_version=None,
                    subject_type="repository",
                    subject_identity=f"git:sha1:{'a' * 40}",
                    scanner_severity="HIGH",
                    fingerprint_version="secret-v1",
                    fingerprint="e" * 64,
                    adapter_id="trivy-json",
                    adapter_version="1",
                    evidence_locator="manifest:/records/0",
                    secret_key_id=secret_key_id,
                    location={"path": None, "resource": None},
                    normalized_payload={
                        "schemaVersion": "normalized-observation-v1",
                        "findingType": finding_type,
                    },
                )

            session.add(observation(finding_type="secret", secret_key_id=None))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            session.add(
                observation(finding_type="vulnerability", secret_key_id="key-v1")
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            session.add(observation(finding_type="secret", secret_key_id="key-v1"))
            session.commit()
            row = session.scalar(
                select(Observation).where(Observation.scan_id == scan.id)
            )
            assert row is not None
            assert row.secret_key_id == "key-v1"
    finally:
        engine.dispose()
