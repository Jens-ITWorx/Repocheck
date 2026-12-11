from __future__ import annotations

import hashlib
import json
import os

import pytest
from demo_test_support import DemoServiceContext, managed_demo_database, run_demo_cli
from repocheck_api.db import Base
from repocheck_api.demo.dataset import DEMO_DUMMY_SECRET, DEMO_ORGANISATION_ID
from repocheck_api.models import (
    EvidenceObject,
    Finding,
    FindingEvent,
    FindingRiskContext,
    Organisation,
    Project,
    Repository,
    RiskEvaluation,
    Scan,
    ScanProcessingJob,
)
from repocheck_api.risk.core import RiskInputV1
from sqlalchemy import select, text


def _semantics(context: DemoServiceContext) -> dict[str, object]:
    with context.sessions() as session:
        organisations = list(session.scalars(select(Organisation)))
        assert len(organisations) == 1
        assert organisations[0].id == DEMO_ORGANISATION_ID
        assert organisations[0].mode == "demo"
        projects = list(session.scalars(select(Project).order_by(Project.slug)))
        assert {row.name for row in projects} == {
            "Atlas API",
            "Horizon Web",
            "Beacon Gateway",
            "Forge Worker",
        }
        project_names = {row.id: row.name for row in projects}
        scans = list(session.scalars(select(Scan)))
        jobs = list(session.scalars(select(ScanProcessingJob)))
        assert len(scans) == len(jobs) == 4
        assert all(row.status == "completed" for row in scans)
        assert all(row.status == "completed" for row in jobs)
        repositories = list(session.scalars(select(Repository)))
        repository_projects: dict[str | None, str] = {
            row.id: project_names[row.project_id] for row in repositories
        }
        findings = list(session.scalars(select(Finding)))
        assert all(row.repository_id is not None for row in findings)
        assert {row.finding_type for row in findings} == {
            "vulnerability",
            "license",
            "misconfiguration",
            "secret",
        }
        atlas = next(row for row in findings if row.finding_type == "vulnerability")
        assert repository_projects[atlas.repository_id] == "Atlas API"
        events = list(
            session.scalars(
                select(FindingEvent)
                .where(FindingEvent.finding_id == atlas.id)
                .order_by(FindingEvent.sequence)
            )
        )
        assert [row.event_kind for row in events] == ["new", "resolved", "regressed"]
        assert atlas.state == "active"
        runtime = session.scalar(
            select(FindingRiskContext).where(FindingRiskContext.finding_id == atlas.id)
        )
        assert runtime is not None and runtime.snapshot["dataMode"] == "synthetic"
        evaluations = list(
            session.scalars(
                select(RiskEvaluation).where(RiskEvaluation.finding_id == atlas.id)
            )
        )
        assert evaluations
        # A reset replays the finding events and risk contexts on a new wall clock.
        risk = []
        for evaluation in evaluations:
            inputs = RiskInputV1.from_dict(evaluation.input_snapshot)
            risk.append(
                (
                    inputs.finding_event_sequence,
                    inputs.context.data_mode,
                    evaluation.score,
                    evaluation.band,
                )
            )
        secret = next(row for row in findings if row.finding_type == "secret")
        assert repository_projects[secret.repository_id] == "Horizon Web"
        evidence = list(session.scalars(select(EvidenceObject)))
        assert evidence
        for table in Base.metadata.tables.values():
            for stored_row in session.execute(select(table)).mappings():
                assert DEMO_DUMMY_SECRET not in json.dumps(
                    dict(stored_row), default=str
                )
        for row in evidence:
            assert row.organisation_id == DEMO_ORGANISATION_ID and row.immutable
            response = context.s3.get_object(Bucket=context.bucket, Key=row.object_key)
            with response["Body"] as body:
                content = body.read(1024 * 1024 + 1)
            assert len(content) == row.size_bytes <= 1024 * 1024
            assert hashlib.sha256(content).hexdigest() == row.sha256
            assert DEMO_DUMMY_SECRET.encode() not in content
        return {
            "projects": sorted(project_names.values()),
            "findings": sorted(
                (
                    repository_projects[row.repository_id],
                    row.finding_type,
                    str(row.identity_snapshot["ruleId"]),
                    row.state,
                )
                for row in findings
            ),
            "history": [row.event_kind for row in events],
            "runtime": runtime.snapshot,
            "risk": sorted(risk),
            "scans": len(scans),
        }


def _retained_objects(context: DemoServiceContext) -> dict[str, str]:
    response = context.s3.list_objects_v2(Bucket=context.bucket, MaxKeys=1000)
    assert not response.get("IsTruncated")
    return {row["Key"]: row["ETag"] for row in response.get("Contents", [])}


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="actual managed PostgreSQL/MinIO/Redis required",
)
def test_real_offline_demo_cli_seed_reset_and_refusal_preserve_owned_boundaries() -> (
    None
):
    with managed_demo_database() as context:
        original = _semantics(context)
        retained = _retained_objects(context)
        assert len(retained) > 1
        assert context.redis_client.exists(context.queue_name) == 0

        # A forged DB ownership digest must refuse before any schema or evidence change.
        with context.engine.begin() as connection:
            original_digest: str = connection.execute(
                text(
                    "SELECT marker_sha256 FROM vulnweave_demo_control.ownership WHERE singleton=true"
                )
            ).scalar_one()
            connection.execute(
                text(
                    "UPDATE vulnweave_demo_control.ownership SET marker_sha256=:digest WHERE singleton=true"
                ),
                {"digest": "f" * 64 if original_digest != "f" * 64 else "a" * 64},
            )
        run_demo_cli(
            context.environment,
            "reset",
            expect_success=False,
            expected_error_code="DEMO_OWNERSHIP_MARKER_INVALID",
        )
        assert _semantics(context) == original
        assert _retained_objects(context) == retained
        assert context.redis_client.exists(context.queue_name) == 0
        with context.engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE vulnweave_demo_control.ownership SET marker_sha256=:digest WHERE singleton=true"
                ),
                {"digest": original_digest},
            )

        # Wrong version must refuse before altering either canonical data or evidence.
        run_demo_cli(
            context.environment,
            "reset",
            confirmation="demo-v2",
            expect_success=False,
            expected_error_code="DEMO_VERSION_CONFIRMATION_REQUIRED",
        )
        assert _semantics(context) == original
        assert _retained_objects(context) == retained

        reset = run_demo_cli(context.environment, "reset")
        assert reset["version"] == "demo-v1"
        assert _semantics(context) == original
        after_reset = _retained_objects(context)
        assert all(after_reset.get(key) == etag for key, etag in retained.items())
        assert context.redis_client.exists(context.queue_name) == 0

        # Any real tenant or foreign schema prevents destructive reset.
        with context.sessions() as session, session.begin():
            organisation = session.get(Organisation, DEMO_ORGANISATION_ID)
            assert organisation is not None
            organisation.mode = "real"
        run_demo_cli(
            context.environment,
            "reset",
            expect_success=False,
            expected_error_code="DEMO_ORGANISATION_MODE_INVALID",
        )
        with context.sessions() as session, session.begin():
            organisation = session.get(Organisation, DEMO_ORGANISATION_ID)
            assert organisation is not None and organisation.mode == "real"
            organisation.mode = "demo"
        assert _semantics(context) == original

        with context.engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE TABLE public.must_survive_demo_refusal (value integer NOT NULL)"
                )
            )
            connection.execute(
                text("INSERT INTO public.must_survive_demo_refusal VALUES (42)")
            )
        run_demo_cli(
            context.environment,
            "reset",
            expect_success=False,
            expected_error_code="DEMO_DATABASE_SCHEMA_INVENTORY_INVALID",
        )
        with context.engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT value FROM public.must_survive_demo_refusal")
                ).scalar_one()
                == 42
            )
        assert _semantics(context) == original
        assert _retained_objects(context) == after_reset
