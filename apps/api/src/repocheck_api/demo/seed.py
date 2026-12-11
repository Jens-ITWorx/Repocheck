from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from types import MappingProxyType
from typing import Protocol, cast
from uuid import UUID, uuid5

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.db import Base
from repocheck_api.demo.dataset import (
    DEMO_ESTATE_PROFILE,
    DEMO_EVIDENCE_PROFILE,
    DEMO_ORGANISATION_ID,
    DEMO_ORGANISATION_NAME,
    DEMO_ORGANISATION_SLUG,
    DEMO_PLATFORM_PROFILE,
    DEMO_PROJECTS,
    DEMO_REPORTS,
    DEMO_STORY_PROFILE,
    DEMO_VERSION,
    DemoDataSafetyError,
    DemoProjectDefinition,
    check_public_demo_payload,
    definition_digest,
    estate_story_definition,
    evidence_story_definition,
    platform_story_definition,
    runtime_placeholders,
    story_definition,
)
from repocheck_api.evidence.storage import EvidenceReader, EvidenceStore
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    Finding,
    FindingEvent,
    FindingRiskContext,
    Organisation,
    Project,
    Repository,
    RiskEvaluation,
    Scan,
    ScanProcessingJob,
    ServiceIdentity,
    new_id,
)
from repocheck_api.risk.core import RiskContextV1
from repocheck_api.risk.service import set_finding_risk_context
from repocheck_api.scan_provenance.core import (
    ScanProfileV1,
    TrustedRunReceiptV1,
)
from repocheck_api.scan_provenance.service import (
    accept_scan_run_receipt,
    add_inventory_verifier,
    advance_repository_branch_head,
    create_project,
    create_repository,
    create_repository_branch,
    create_scan_profile,
    create_scan_profile_trust,
    issue_scan_run,
    register_repository_revision,
)
from repocheck_api.scans.jobs import claim_job
from repocheck_api.scans.processing import process_job
from repocheck_api.scans.schemas_v2 import parse_envelope_v2
from repocheck_api.scans.service_v2 import ingest_scan_v2

_ANALYZERS = (
    "vulnerability_os",
    "vulnerability_library",
    "misconfiguration_config",
    "secret_filesystem",
    "license_package",
    "license_file",
)
_HMAC_KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_HEX_64 = re.compile(r"[0-9a-fA-F]{64}\Z")
_REPOSITORY_REPORTS = (
    ("atlas_positive", "atlas-api"),
    ("atlas_clean", "atlas-api"),
    ("atlas_regression", "atlas-api"),
    ("horizon_secret", "horizon-web"),
)


class DemoSeedError(RuntimeError):
    """A fixed-message failure while constructing the canonical demo seed."""


class _DemoEvidenceStore(EvidenceStore, EvidenceReader, Protocol):
    """The immutable evidence store surface required by ingest and processing."""


class _DemoQueue(Protocol):
    def publish(self, job_id: str) -> None: ...

    def consume(self, *, timeout_seconds: int = 1) -> str | None: ...


@dataclass(frozen=True, slots=True)
class DemoSeedResult:
    version: str
    definition_digest: str
    organisation_id: str
    project_ids: Mapping[str, str]
    scan_ids: Mapping[str, str]
    semantic_summary: Mapping[str, object]
    runtime_placeholders: tuple[Mapping[str, object], ...]


@dataclass(frozen=True, slots=True)
class _SeedActors:
    provisioner: Actor
    verifier_id: str
    verifier: Actor
    issuer: Actor
    receipt_producer: Actor
    uploader: Actor


@dataclass(frozen=True, slots=True)
class _RepositoryBinding:
    project: Project
    repository: Repository
    trust_id: str
    branch_head_event_id: str
    revision: str


def _safe_error(message: str) -> DemoSeedError:
    return DemoSeedError(message)


def _validate_secret_configuration(
    secret_hmac_key_hex: SecretStr, secret_hmac_key_id: str
) -> None:
    if not isinstance(secret_hmac_key_hex, SecretStr):
        raise _safe_error("caller-provided demo secret-HMAC configuration is invalid.")
    if (
        not isinstance(secret_hmac_key_id, str)
        or _HMAC_KEY_ID.fullmatch(secret_hmac_key_id) is None
    ):
        raise _safe_error("caller-provided demo secret-HMAC configuration is invalid.")
    try:
        value = secret_hmac_key_hex.get_secret_value()
    except Exception:
        raise _safe_error(
            "caller-provided demo secret-HMAC configuration is invalid."
        ) from None
    if type(value) is not str or _HEX_64.fullmatch(value) is None:
        raise _safe_error("caller-provided demo secret-HMAC configuration is invalid.")


def _organisation_scoped_data_exists(session: Session) -> bool:
    for table in Base.metadata.tables.values():
        column = table.c.get("organisation_id")
        if column is None:
            continue
        if (
            session.execute(
                select(column).where(column == DEMO_ORGANISATION_ID).limit(1)
            ).first()
            is not None
        ):
            return True
    return False


def _preflight_organisation(session: Session) -> Organisation | None:
    organisation = session.scalar(
        select(Organisation).where(Organisation.id == DEMO_ORGANISATION_ID)
    )
    slug_owner = session.scalar(
        select(Organisation).where(Organisation.slug == DEMO_ORGANISATION_SLUG)
    )
    if slug_owner is not None and slug_owner.id != DEMO_ORGANISATION_ID:
        raise _safe_error(
            "demo-v1 organisation slug is already owned by another tenant."
        )
    if organisation is not None and (
        organisation.slug != DEMO_ORGANISATION_SLUG
        or organisation.name != DEMO_ORGANISATION_NAME
        or organisation.mode != "demo"
    ):
        raise _safe_error("demo-v1 seed requires its exact organisation in demo mode.")
    if _organisation_scoped_data_exists(session):
        raise _safe_error(
            "demo-v1 seed refuses existing organisation data; reset its dedicated boundary first."
        )
    return organisation


def _stable_id(name: str) -> str:
    return str(uuid5(UUID(DEMO_ORGANISATION_ID), f"{DEMO_VERSION}:{name}"))


def _create_service(session: Session, name: str, scopes: tuple[str, ...]) -> Actor:
    identity = ServiceIdentity(
        id=_stable_id(f"service:{name}"),
        organisation_id=DEMO_ORGANISATION_ID,
        name=f"demo-v1-{name}",
        kind="integration",
    )
    session.add(identity)
    session.flush()
    return Actor(
        actor_type="service",
        actor_id=identity.id,
        organisation_id=DEMO_ORGANISATION_ID,
        scopes=scopes,
    )


def _create_actors(session: Session) -> _SeedActors:
    provisioner = _create_service(
        session, "provisioner", ("inventory:write", "scan-profiles:write")
    )
    verifier = _create_service(session, "inventory-verifier", ("inventory:write",))
    issuer = _create_service(session, "run-issuer", ("scan-runs:write",))
    receipt_producer = _create_service(
        session, "receipt-producer", ("scan-receipts:write",)
    )
    uploader = _create_service(session, "report-uploader", ("scans:ingest",))
    return _SeedActors(
        provisioner=provisioner,
        verifier_id=verifier.actor_id,
        verifier=verifier,
        issuer=issuer,
        receipt_producer=receipt_producer,
        uploader=uploader,
    )


def _scan_profile() -> ScanProfileV1:
    return ScanProfileV1.model_validate(
        {
            "schemaVersion": "trivy-scan-profile-v1",
            "scannerKind": "trivy",
            "scannerVersion": "0.57.1",
            "scannerArtifactDigest": f"sha256:{'a' * 64}",
            "adapterId": "trivy-json",
            "adapterVersion": "1",
            "normalizerVersion": "scan-normalization-v1",
            "reportFormat": "trivy-json",
            "reportSchema": 2,
            "subjectType": "repository",
            "scopeMode": "whole_subject",
            "enabledAnalyzers": list(_ANALYZERS),
            "filters": {},
            "externalConfigDigest": None,
            "externalConfigMode": "default_full",
        }
    )


def _repository_revision(project: DemoProjectDefinition) -> str:
    return hashlib.sha256(
        f"{DEMO_VERSION}:revision:{project.slug}".encode()
    ).hexdigest()


def _hex_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _create_repository_binding(
    session: Session,
    *,
    project_definition: DemoProjectDefinition,
    actors: _SeedActors,
    profile_id: str,
) -> _RepositoryBinding:
    project = create_project(
        session,
        actors.provisioner,
        slug=project_definition.slug,
        name=project_definition.name,
    )
    repository = create_repository(
        session,
        actors.provisioner,
        project_id=project.id,
        canonical_key=project_definition.canonical_key,
        display_uri=project_definition.display_uri,
    )
    add_inventory_verifier(
        session,
        actors.provisioner,
        repository_id=repository.id,
        service_identity_id=actors.verifier_id,
    )
    revision = _repository_revision(project_definition)
    revision_row = register_repository_revision(
        session,
        actors.verifier,
        repository_id=repository.id,
        object_format="sha256",
        revision=revision,
        verification_source="demo-v1-seed",
        verification_ref=f"{project_definition.slug}-snapshot-v1",
        verification_digest=_hex_digest(
            f"{definition_digest()}:{project_definition.slug}:revision"
        ),
    )
    branch = create_repository_branch(
        session,
        actors.verifier,
        repository_id=repository.id,
        canonical_ref="refs/heads/main",
    )
    branch_head = advance_repository_branch_head(
        session,
        actors.verifier,
        repository_id=repository.id,
        branch_id=branch.id,
        expected_generation=0,
        revision_id=revision_row.id,
        verification_source="demo-v1-seed",
        source_event_ref=f"{project_definition.slug}-initial-head-v1",
        proof_digest=_hex_digest(
            f"{definition_digest()}:{project_definition.slug}:head"
        ),
    )
    trust = create_scan_profile_trust(
        session,
        actors.provisioner,
        scan_profile_id=profile_id,
        repository_id=repository.id,
        scope_subject_type="repository",
        scope_subject_identity=None,
        issuer_service_identity_id=actors.issuer.actor_id,
        report_uploader_service_identity_id=actors.uploader.actor_id,
        receipt_producer_service_identity_id=actors.receipt_producer.actor_id,
    )
    return _RepositoryBinding(
        project=project,
        repository=repository,
        trust_id=trust.id,
        branch_head_event_id=branch_head.id,
        revision=revision,
    )


def _timestamp(value: datetime) -> str:
    normalized = value.astimezone(UTC)
    return normalized.isoformat().replace("+00:00", "Z")


def _issue_receipt_and_envelope(
    sessions: sessionmaker[Session],
    *,
    binding: _RepositoryBinding,
    actors: _SeedActors,
    story_key: str,
    report: bytes,
    previous_completed_at: datetime | None,
):
    report_digest = hashlib.sha256(report).hexdigest()
    with sessions.begin() as session:
        run = issue_scan_run(
            session,
            actors.issuer,
            trust_id=binding.trust_id,
            branch_head_event_id=binding.branch_head_event_id,
        )
        started_at = run.issued_at + timedelta(seconds=1)
        # A synthetic rescan follows the preceding scan even if the clock steps back.
        if previous_completed_at is not None:
            started_at = max(started_at, previous_completed_at)
        completed_at = started_at + timedelta(seconds=2)
        receipt = TrustedRunReceiptV1.model_validate(
            {
                "schemaVersion": "trusted-run-receipt-v1",
                "receiptId": new_id(),
                "organizationId": DEMO_ORGANISATION_ID,
                "runId": run.id,
                "producerId": actors.receipt_producer.actor_id,
                "profileDigest": run.profile_digest,
                "subjectType": run.subject_type,
                "subjectIdentity": run.subject_identity,
                "reportSha256": report_digest,
                "reportSizeBytes": len(report),
                "startedAt": started_at,
                "completedAt": completed_at,
                "outcome": "succeeded",
                "analyzerOutcomes": [
                    {"analyzer": analyzer, "outcome": "complete"}
                    for analyzer in _ANALYZERS
                ],
            }
        )
        accepted_receipt = accept_scan_run_receipt(
            session,
            actors.receipt_producer,
            run_id=run.id,
            receipt=receipt,
        )

    metadata = {
        "schemaVersion": "2",
        "scanRunId": run.id,
        "receiptId": accepted_receipt.id,
        "source": {
            "kind": "trivy",
            "version": "0.57.1",
            "adapterHint": "trivy-json",
        },
        "subject": {
            "type": "repository",
            "projectId": binding.project.id,
            "repositoryId": binding.repository.id,
            "revision": binding.revision,
            "artifactDigest": None,
            "imageReference": None,
            "externalAssessmentId": None,
            "runtimeHostId": None,
        },
        "execution": {
            "runId": f"{DEMO_VERSION}-{story_key}",
            "pipeline": DEMO_VERSION,
            "environment": "development",
            "startedAt": _timestamp(started_at),
            "completedAt": _timestamp(completed_at),
        },
        "report": {
            "format": "trivy-json",
            "sha256": report_digest,
            "size": len(report),
        },
    }
    encoded = json.dumps(
        metadata,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return parse_envelope_v2(encoded)


def _job_id_for_scan(sessions: sessionmaker[Session], scan_id: str) -> str:
    with sessions() as session:
        job_id = session.scalar(
            select(ScanProcessingJob.id).where(
                ScanProcessingJob.organisation_id == DEMO_ORGANISATION_ID,
                ScanProcessingJob.scan_id == scan_id,
            )
        )
    if job_id is None:
        raise _safe_error(
            "demo-v1 canonical scan admission did not create a processing job."
        )
    return job_id


def _claim_and_process(
    sessions: sessionmaker[Session],
    *,
    job_id: str,
    store: _DemoEvidenceStore,
    queue: _DemoQueue | None,
) -> None:
    if queue is not None:
        queue.publish(job_id)
        wakeup = queue.consume(timeout_seconds=1)
        if wakeup != job_id:
            raise _safe_error("demo-v1 owned queue did not return its seeded job.")
    with sessions.begin() as session:
        lease = claim_job(session, job_id=job_id)
    if lease is None:
        raise _safe_error("demo-v1 canonical scan job could not be claimed.")
    process_job(sessions, store, lease)
    with sessions() as session:
        scan = session.scalar(
            select(Scan).where(
                Scan.organisation_id == DEMO_ORGANISATION_ID,
                Scan.id == lease.scan_id,
            )
        )
        job = session.scalar(
            select(ScanProcessingJob).where(
                ScanProcessingJob.organisation_id == DEMO_ORGANISATION_ID,
                ScanProcessingJob.id == job_id,
            )
        )
    if (
        scan is None
        or scan.status != "completed"
        or job is None
        or job.status != "completed"
    ):
        raise _safe_error("demo-v1 canonical scan processing did not complete.")


def _ingest_and_process(
    sessions: sessionmaker[Session],
    *,
    actors: _SeedActors,
    binding: _RepositoryBinding,
    story_key: str,
    report: bytes,
    previous_completed_at: datetime | None,
    store: _DemoEvidenceStore,
    queue: _DemoQueue | None,
    secret_hmac_key_hex: SecretStr,
    secret_hmac_key_id: str,
) -> tuple[str, datetime]:
    envelope = _issue_receipt_and_envelope(
        sessions,
        binding=binding,
        actors=actors,
        story_key=story_key,
        report=report,
        previous_completed_at=previous_completed_at,
    )
    with sessions() as session:
        accepted = ingest_scan_v2(
            session,
            actors.uploader,
            envelope,
            BytesIO(report),
            idempotency_key=f"demo-v1:{story_key}",
            store_factory=lambda: store,
            secret_hmac_key_hex=secret_hmac_key_hex,
            secret_hmac_key_id=secret_hmac_key_id,
        )
        scan_id = accepted.scan.id
    job_id = _job_id_for_scan(sessions, scan_id)
    _claim_and_process(
        sessions,
        job_id=job_id,
        store=store,
        queue=queue,
    )
    return scan_id, envelope.execution.completed_at


def _apply_synthetic_runtime_context(
    sessions: sessionmaker[Session], repository_id: str, content_digest: str
) -> tuple[str, str]:
    with sessions.begin() as session:
        finding = session.scalar(
            select(Finding).where(
                Finding.organisation_id == DEMO_ORGANISATION_ID,
                Finding.repository_id == repository_id,
                Finding.finding_type == "vulnerability",
            )
        )
        if finding is None:
            raise _safe_error("demo-v1 Atlas vulnerability finding was not correlated.")
        finding_id = finding.id
        set_finding_risk_context(
            session,
            organisation_id=DEMO_ORGANISATION_ID,
            finding_id=finding_id,
            context=RiskContextV1(
                runtime_contexts=("production_external",),
                asset_criticality="critical",
                data_mode="synthetic",
                source_digest=content_digest,
            ),
        )
    return finding_id, "synthetic"


def _semantic_summary(
    sessions: sessionmaker[Session],
    *,
    atlas_repository_id: str,
    horizon_repository_id: str,
    scan_ids: Mapping[str, str],
    atlas_finding_id: str,
) -> Mapping[str, object]:
    with sessions() as session:
        atlas_finding = session.scalar(
            select(Finding).where(
                Finding.organisation_id == DEMO_ORGANISATION_ID,
                Finding.id == atlas_finding_id,
                Finding.repository_id == atlas_repository_id,
            )
        )
        events = tuple(
            session.scalars(
                select(FindingEvent)
                .where(
                    FindingEvent.organisation_id == DEMO_ORGANISATION_ID,
                    FindingEvent.finding_id == atlas_finding_id,
                )
                .order_by(FindingEvent.sequence)
            )
        )
        horizon_secret = session.scalar(
            select(Finding).where(
                Finding.organisation_id == DEMO_ORGANISATION_ID,
                Finding.repository_id == horizon_repository_id,
                Finding.finding_type == "secret",
            )
        )
        context = session.scalar(
            select(FindingRiskContext).where(
                FindingRiskContext.organisation_id == DEMO_ORGANISATION_ID,
                FindingRiskContext.finding_id == atlas_finding_id,
            )
        )
        evaluation = session.scalar(
            select(RiskEvaluation).where(
                RiskEvaluation.organisation_id == DEMO_ORGANISATION_ID,
                RiskEvaluation.finding_id == atlas_finding_id,
            )
        )
        completed_scan_ids = tuple(
            session.scalars(
                select(Scan.id).where(
                    Scan.organisation_id == DEMO_ORGANISATION_ID,
                    Scan.id.in_(tuple(scan_ids.values())),
                    Scan.status == "completed",
                )
            )
        )
    event_kinds = tuple(event.event_kind for event in events)
    if (
        atlas_finding is None
        or atlas_finding.state != "active"
        or event_kinds != ("new", "resolved", "regressed")
        or horizon_secret is None
        or horizon_secret.state != "active"
        or context is None
        or cast(dict[str, object], context.snapshot).get("dataMode") != "synthetic"
        or evaluation is None
        or set(completed_scan_ids) != set(scan_ids.values())
    ):
        raise _safe_error(
            "demo-v1 canonical finding, history, risk, or scan state is incomplete."
        )
    return MappingProxyType(
        {
            "atlasVulnerabilityState": atlas_finding.state,
            "atlasVulnerabilityEvents": event_kinds,
            "horizonSecretState": horizon_secret.state,
            "riskDataMode": "synthetic",
            "riskEvaluationPresent": True,
            "completedScanCount": len(completed_scan_ids),
        }
    )


def seed_demo(
    sessions: sessionmaker[Session],
    store: _DemoEvidenceStore,
    queue: _DemoQueue | None = None,
    *,
    secret_hmac_key_hex: SecretStr,
    secret_hmac_key_id: str,
    story_profile: str | None = None,
) -> DemoSeedResult:
    """Create demo-v1 content through canonical provenance and scan services.

    This function never resets or deletes data. The offline reset command must
    first establish an owned empty boundary; a populated or real-mode target is
    rejected before the function creates identities, objects, or scans.
    """
    if story_profile is not None and (
        not isinstance(story_profile, str)
        or story_profile
        not in {
            DEMO_STORY_PROFILE,
            DEMO_ESTATE_PROFILE,
            DEMO_PLATFORM_PROFILE,
            DEMO_EVIDENCE_PROFILE,
        }
    ):
        raise _safe_error("Unknown demo story profile.")
    _validate_secret_configuration(secret_hmac_key_hex, secret_hmac_key_id)
    try:
        check_public_demo_payload(
            {
                "organisation": {
                    "name": DEMO_ORGANISATION_NAME,
                    "slug": DEMO_ORGANISATION_SLUG,
                    "id": DEMO_ORGANISATION_ID,
                },
                "projects": DEMO_PROJECTS,
                "runtime": runtime_placeholders(),
            }
        )
        for key, report in DEMO_REPORTS.items():
            check_public_demo_payload(
                report,
                allow_scanner_canary=(key == "horizon_secret"),
            )
        if story_profile is not None:
            check_public_demo_payload(story_definition())
        if story_profile in {
            DEMO_ESTATE_PROFILE,
            DEMO_PLATFORM_PROFILE,
            DEMO_EVIDENCE_PROFILE,
        }:
            check_public_demo_payload(estate_story_definition())
        if story_profile in {DEMO_PLATFORM_PROFILE, DEMO_EVIDENCE_PROFILE}:
            check_public_demo_payload(platform_story_definition())
        if story_profile == DEMO_EVIDENCE_PROFILE:
            check_public_demo_payload(evidence_story_definition())
    except DemoDataSafetyError:
        raise _safe_error(
            "demo-v1 dataset failed its public-content safety check."
        ) from None

    try:
        with sessions.begin() as session:
            organisation = _preflight_organisation(session)
            if organisation is None:
                session.add(
                    Organisation(
                        id=DEMO_ORGANISATION_ID,
                        slug=DEMO_ORGANISATION_SLUG,
                        name=DEMO_ORGANISATION_NAME,
                        mode="demo",
                    )
                )
                session.flush()
            actors = _create_actors(session)
            profile = create_scan_profile(
                session,
                actors.provisioner,
                profile_key=f"{DEMO_VERSION}-trivy-repository",
                profile_version=1,
                profile=_scan_profile(),
            )
            bindings: dict[str, _RepositoryBinding] = {}
            project_ids: dict[str, str] = {}
            for project_definition in DEMO_PROJECTS:
                binding = _create_repository_binding(
                    session,
                    project_definition=project_definition,
                    actors=actors,
                    profile_id=profile.id,
                )
                bindings[project_definition.slug] = binding
                project_ids[project_definition.slug] = binding.project.id
    except DemoSeedError:
        raise
    except Exception:
        raise _safe_error(
            "demo-v1 provenance setup failed; reset the owned boundary before retrying."
        ) from None

    content_digest = definition_digest()
    scan_ids: dict[str, str] = {}
    scan_completed_at: dict[str, datetime] = {}
    workflow = None
    try:
        for story_key, project_slug in _REPOSITORY_REPORTS:
            binding = bindings[project_slug]
            scan_ids[story_key], scan_completed_at[project_slug] = _ingest_and_process(
                sessions,
                actors=actors,
                binding=binding,
                story_key=story_key,
                report=DEMO_REPORTS[story_key],
                previous_completed_at=scan_completed_at.get(project_slug),
                store=store,
                queue=queue,
                secret_hmac_key_hex=secret_hmac_key_hex,
                secret_hmac_key_id=secret_hmac_key_id,
            )
            if story_profile is not None and story_key == "atlas_positive":
                from .domain_stories import begin_workflow_story

                with sessions.begin() as session:
                    workflow = begin_workflow_story(
                        session,
                        repository_id=binding.repository.id,
                        head_event_id=binding.branch_head_event_id,
                        verifier=actors.verifier,
                    )
                bindings[project_slug] = replace(
                    binding,
                    branch_head_event_id=workflow.head_event_id,
                    revision=workflow.fix_revision,
                )
            elif story_profile is not None and story_key == "atlas_clean":
                from .domain_stories import advance_story_revision, verify_clean_story

                if workflow is None:
                    raise _safe_error("Demo workflow baseline is unavailable.")
                with sessions.begin() as session:
                    verify_clean_story(session, workflow)
                    regression_revision, regression_head = advance_story_revision(
                        session,
                        repository_id=binding.repository.id,
                        head_event_id=binding.branch_head_event_id,
                        verifier=actors.verifier,
                        name="regression",
                    )
                bindings[project_slug] = replace(
                    binding,
                    branch_head_event_id=regression_head,
                    revision=regression_revision,
                )
        atlas_finding_id, _risk_data_mode = _apply_synthetic_runtime_context(
            sessions,
            bindings["atlas-api"].repository.id,
            content_digest,
        )
        semantic_summary = _semantic_summary(
            sessions,
            atlas_repository_id=bindings["atlas-api"].repository.id,
            horizon_repository_id=bindings["horizon-web"].repository.id,
            scan_ids=scan_ids,
            atlas_finding_id=atlas_finding_id,
        )
        if story_profile is not None:
            from .domain_stories import finish_workflow_stories

            if workflow is None:
                raise _safe_error("Demo workflow baseline is unavailable.")
            with sessions.begin() as session:
                stories = finish_workflow_stories(
                    session,
                    workflow,
                    project_id=bindings["atlas-api"].project.id,
                    scan_ids=scan_ids,
                )
            if story_profile in {
                DEMO_ESTATE_PROFILE,
                DEMO_PLATFORM_PROFILE,
                DEMO_EVIDENCE_PROFILE,
            }:
                from .runtime_stories import seed_runtime_stories

                with sessions.begin() as session:
                    stories = seed_runtime_stories(session, stories, store=store)
            if story_profile in {DEMO_PLATFORM_PROFILE, DEMO_EVIDENCE_PROFILE}:
                from .agent_stories import seed_agent_story

                with sessions.begin() as session:
                    stories = seed_agent_story(session, stories)
            if story_profile == DEMO_EVIDENCE_PROFILE:
                from .evidence_stories import seed_evidence_story

                with sessions.begin() as session:
                    stories = seed_evidence_story(session, stories, store=store)
            semantic_summary = MappingProxyType(
                {**semantic_summary, "domainStories": stories}
            )
    except DemoSeedError:
        raise
    except Exception:
        raise _safe_error(
            "demo-v1 canonical scan seeding failed; reset the owned boundary before retrying."
        ) from None

    result = DemoSeedResult(
        version=DEMO_VERSION,
        definition_digest=content_digest,
        organisation_id=DEMO_ORGANISATION_ID,
        project_ids=MappingProxyType(project_ids.copy()),
        scan_ids=MappingProxyType(scan_ids.copy()),
        semantic_summary=semantic_summary,
        runtime_placeholders=tuple(runtime_placeholders()),
    )
    try:
        check_public_demo_payload(result)
    except DemoDataSafetyError:
        raise _safe_error(
            "demo-v1 seed result failed its public-content safety check."
        ) from None
    return result


__all__ = ["DemoSeedError", "DemoSeedResult", "seed_demo"]
