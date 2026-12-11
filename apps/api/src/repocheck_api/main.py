from __future__ import annotations

import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from repocheck_api import __version__
from repocheck_api.agent_lab.comparison_router import router as lab_comparison_router
from repocheck_api.agent_lab.core import LabError
from repocheck_api.agent_lab.execution_router import router as lab_execution_router
from repocheck_api.agent_lab.plan_router import router as lab_plan_router
from repocheck_api.agent_lab.router import is_lab_path, lab_error_handler
from repocheck_api.agent_lab.router import router as lab_router
from repocheck_api.agents.router import (
    AgentApiError,
    agent_error_handler,
    is_agent_path,
)
from repocheck_api.agents.router import router as agent_router
from repocheck_api.bootstrap import bootstrap_local_identity
from repocheck_api.browse.repository_admin import RepositoryAdminError
from repocheck_api.browse.repository_admin_router import (
    is_repository_admin_path,
    repository_admin_error_handler,
)
from repocheck_api.browse.repository_admin_router import (
    router as repository_admin_router,
)
from repocheck_api.browse.router import (
    BrowseApiError,
    browse_error_handler,
    browse_http_exception_handler,
    browse_unhandled_exception_handler,
)
from repocheck_api.browse.router import router as browse_router
from repocheck_api.db import build_engine, build_session_factory
from repocheck_api.demo.router import router as demo_router
from repocheck_api.evidence.router import (
    EvidenceApiError,
    evidence_error_handler,
    evidence_http_exception_handler,
    evidence_unhandled_exception_handler,
)
from repocheck_api.evidence.router import (
    router as evidence_router,
)
from repocheck_api.external_assessment.router import AssessmentError, is_assessment_path
from repocheck_api.external_assessment.router import (
    error_handler as assessment_error_handler,
)
from repocheck_api.external_assessment.router import router as assessment_router
from repocheck_api.external_assessment.watch_router import (
    router as watch_router,
)
from repocheck_api.findings.work_router import (
    WorkApiError,
    is_work_path,
    work_error_handler,
)
from repocheck_api.findings.work_router import router as work_router
from repocheck_api.governance.estate_router import (
    EstateApiError,
    estate_error_handler,
    is_estate_path,
)
from repocheck_api.governance.estate_router import router as estate_router
from repocheck_api.governance.estate_schedule_router import is_estate_schedule_path
from repocheck_api.governance.estate_schedule_router import (
    router as estate_schedule_router,
)
from repocheck_api.governance.policy_router import (
    PolicyApiError,
    is_policy_path,
    policy_error_handler,
)
from repocheck_api.governance.policy_router import router as policy_router
from repocheck_api.governance.router import (
    ExceptionApiError,
    exception_error_handler,
    is_exception_path,
)
from repocheck_api.governance.router import router as exception_router
from repocheck_api.identity.admin_router import (
    AdminApiError,
    admin_error_handler,
    is_admin_path,
)
from repocheck_api.identity.admin_router import router as admin_router
from repocheck_api.identity.human_access import HumanAccessError
from repocheck_api.identity.human_access_router import (
    human_access_error_handler,
    is_human_access_path,
)
from repocheck_api.identity.human_access_router import (
    router as human_access_router,
)
from repocheck_api.identity.oidc_provider import OidcProvider
from repocheck_api.identity.oidc_router import SsoApiError, sso_error_handler
from repocheck_api.identity.oidc_router import router as oidc_router
from repocheck_api.identity.router import router as identity_router
from repocheck_api.integrations.gitea_router import (
    GiteaApiError,
    gitea_error_handler,
    is_gitea_path,
)
from repocheck_api.integrations.gitea_router import router as gitea_router
from repocheck_api.intelligence.management_router import (
    router as intelligence_management_router,
)
from repocheck_api.intelligence.router import router as intelligence_router
from repocheck_api.learning.router import (
    LessonApiError,
    is_lesson_path,
    lesson_error_handler,
)
from repocheck_api.learning.router import router as lesson_router
from repocheck_api.models import Organisation
from repocheck_api.nexus.capture_router import capture_error_handler, is_capture_path
from repocheck_api.nexus.capture_router import router as capture_router
from repocheck_api.nexus.history_core import CaptureError
from repocheck_api.nexus.router import is_nexus_path, nexus_error_handler
from repocheck_api.nexus.router import router as nexus_router
from repocheck_api.nexus.service import NexusError
from repocheck_api.notifications.router import (
    NotificationApiError,
    is_notification_path,
    notification_error_handler,
)
from repocheck_api.notifications.router import router as notification_router
from repocheck_api.passports.router import (
    is_passport_path,
    passport_error_handler,
)
from repocheck_api.passports.router import (
    router as passport_router,
)
from repocheck_api.passports.service import PassportError
from repocheck_api.passports.supplements_router import (
    router as passport_supplements_router,
)
from repocheck_api.readiness import ReadinessProbe
from repocheck_api.remediation.router import (
    RemediationApiError,
    is_remediation_path,
    remediation_error_handler,
)
from repocheck_api.remediation.router import router as remediation_router
from repocheck_api.risk.router import (
    RiskApiError,
    risk_error_handler,
    risk_http_exception_handler,
    risk_unhandled_exception_handler,
)
from repocheck_api.risk.router import router as risk_router
from repocheck_api.runtime.artifact_links_router import (
    router as runtime_artifact_links_router,
)
from repocheck_api.runtime.inventory_history_router import (
    router as inventory_history_router,
)
from repocheck_api.runtime.inventory_router import router as inventory_router
from repocheck_api.runtime.router import (
    collector_error_handler,
    is_collector_path,
)
from repocheck_api.runtime.router import (
    router as collector_router,
)
from repocheck_api.runtime.scan_router import router as runtime_scan_router
from repocheck_api.runtime.service import CollectorError
from repocheck_api.scan_provenance.router import router as provenance_router
from repocheck_api.scans.router import (
    ScanApiError,
    scan_error_handler,
    scan_http_exception_handler,
    scan_unhandled_exception_handler,
)
from repocheck_api.scans.router import router as scan_router
from repocheck_api.scans.router_v2 import router as scan_v2_router
from repocheck_api.settings import Settings
from repocheck_api.sla.router import SlaApiError, is_sla_path, sla_error_handler
from repocheck_api.sla.router import router as sla_router
from repocheck_api.supply_chain.artifact_evidence import ArtifactEvidenceError
from repocheck_api.supply_chain.artifact_evidence_router import (
    artifact_evidence_error_handler,
    is_artifact_evidence_path,
)
from repocheck_api.supply_chain.artifact_evidence_router import (
    router as artifact_evidence_router,
)
from repocheck_api.supply_chain.artifact_evidence_upload_router import (
    router as artifact_evidence_upload_router,
)
from repocheck_api.supply_chain.provenance_router import (
    ProvenanceApiError,
    is_provenance_path,
    provenance_error_handler,
)
from repocheck_api.supply_chain.provenance_router import (
    router as artifact_provenance_router,
)
from repocheck_api.supply_chain.router import (
    SbomApiError,
    is_sbom_path,
    sbom_error_handler,
)
from repocheck_api.supply_chain.router import router as sbom_router


def _is_scan_path(path: str) -> bool:
    return any(
        path == prefix or path.startswith(f"{prefix}/")
        for prefix in ("/api/v1/scans", "/api/v2/scans")
    )


def _is_finding_path(path: str) -> bool:
    return path == "/api/v1/findings" or path.startswith("/api/v1/findings/")


def _is_browse_request(request: Request) -> bool:
    path = request.url.path
    if path == "/api/v1/scan-comparisons":
        return True
    if request.method != "GET":
        return False
    if path == "/api/v1/scans":
        return True
    if path.endswith("/risk"):
        return False
    return any(
        path == prefix or path.startswith(f"{prefix}/")
        for prefix in (
            "/api/v1/projects",
            "/api/v1/repositories",
            "/api/v1/findings",
        )
    )


async def api_http_exception_handler(request: Request, exc: Exception) -> Response:
    if is_repository_admin_path(request.url.path):
        return repository_admin_error_handler(request, exc)
    if is_artifact_evidence_path(request.url.path):
        return artifact_evidence_error_handler(request, exc)
    if is_human_access_path(request.url.path):
        return human_access_error_handler(request, exc)
    if is_lab_path(request.url.path):
        return lab_error_handler(request, exc)
    if is_capture_path(request.url.path):
        return capture_error_handler(request, exc)
    if is_nexus_path(request.url.path):
        return nexus_error_handler(request, exc)
    if is_assessment_path(request.url.path):
        return assessment_error_handler(request, exc)
    if is_estate_path(request.url.path) or is_estate_schedule_path(request.url.path):
        return estate_error_handler(request, exc)
    if is_collector_path(request.url.path):
        return collector_error_handler(request, exc)
    if is_passport_path(request.url.path):
        return passport_error_handler(request, exc)
    if is_admin_path(request.url.path):
        return admin_error_handler(request, exc)
    if is_policy_path(request.url.path):
        return policy_error_handler(request, exc)
    if is_gitea_path(request.url.path):
        return gitea_error_handler(request, exc)
    if is_notification_path(request.url.path):
        return notification_error_handler(request, exc)
    if is_agent_path(request.url.path):
        return agent_error_handler(request, exc)
    if is_lesson_path(request.url.path):
        return lesson_error_handler(request, exc)
    if is_provenance_path(request.url.path):
        return provenance_error_handler(request, exc)
    if is_sbom_path(request.url.path):
        return sbom_error_handler(request, exc)
    if is_remediation_path(request.url.path):
        return remediation_error_handler(request, exc)
    if is_exception_path(request.url.path):
        return exception_error_handler(request, exc)
    if is_work_path(request.url.path):
        return work_error_handler(request, exc)
    if is_sla_path(request.url.path):
        if isinstance(exc, StarletteHTTPException):
            sla_code = (
                "SLA_METHOD_NOT_ALLOWED"
                if exc.status_code == 405
                else "SLA_INVALID_QUERY"
            )
            return sla_error_handler(request, SlaApiError(exc.status_code, sla_code))
        return sla_error_handler(request, exc)
    if request.url.path == "/api/v1/auth" or request.url.path.startswith(
        "/api/v1/auth/"
    ):
        code = exc.status_code if isinstance(exc, StarletteHTTPException) else 500
        return await sso_error_handler(
            request, SsoApiError(code, "INVALID_AUTH_REQUEST")
        )
    if _is_browse_request(request):
        return await browse_http_exception_handler(request, exc)
    if _is_finding_path(request.url.path):
        return await risk_http_exception_handler(request, exc)
    if _is_scan_path(request.url.path):
        return await scan_http_exception_handler(request, exc)
    return await evidence_http_exception_handler(request, exc)


async def api_unhandled_exception_handler(request: Request, exc: Exception) -> Response:
    if is_repository_admin_path(request.url.path):
        return repository_admin_error_handler(request, exc)
    if is_artifact_evidence_path(request.url.path):
        return artifact_evidence_error_handler(request, exc)
    if is_human_access_path(request.url.path):
        return human_access_error_handler(request, exc)
    if is_lab_path(request.url.path):
        return lab_error_handler(request, exc)
    if is_capture_path(request.url.path):
        return capture_error_handler(request, exc)
    if is_nexus_path(request.url.path):
        return nexus_error_handler(request, exc)
    if is_assessment_path(request.url.path):
        return assessment_error_handler(request, exc)
    if is_estate_path(request.url.path) or is_estate_schedule_path(request.url.path):
        return estate_error_handler(request, exc)
    if is_collector_path(request.url.path):
        return collector_error_handler(request, exc)
    if is_passport_path(request.url.path):
        return passport_error_handler(request, exc)
    if is_admin_path(request.url.path):
        return admin_error_handler(request, exc)
    if is_policy_path(request.url.path):
        return policy_error_handler(request, exc)
    if is_gitea_path(request.url.path):
        return gitea_error_handler(request, exc)
    if is_notification_path(request.url.path):
        return notification_error_handler(request, exc)
    if is_agent_path(request.url.path):
        return agent_error_handler(request, exc)
    if is_lesson_path(request.url.path):
        return lesson_error_handler(request, exc)
    if is_provenance_path(request.url.path):
        return provenance_error_handler(request, exc)
    if is_sbom_path(request.url.path):
        return sbom_error_handler(request, exc)
    if is_remediation_path(request.url.path):
        return remediation_error_handler(request, exc)
    if is_exception_path(request.url.path):
        return exception_error_handler(request, exc)
    if is_work_path(request.url.path):
        return work_error_handler(request, exc)
    if is_sla_path(request.url.path):
        return sla_error_handler(request, exc)
    if request.url.path == "/api/v1/auth" or request.url.path.startswith(
        "/api/v1/auth/"
    ):
        return await sso_error_handler(request, exc)
    if _is_browse_request(request):
        return await browse_unhandled_exception_handler(request, exc)
    if _is_finding_path(request.url.path):
        return await risk_unhandled_exception_handler(request, exc)
    if _is_scan_path(request.url.path):
        return await scan_unhandled_exception_handler(request, exc)
    return await evidence_unhandled_exception_handler(request, exc)


def create_app(
    settings: Settings | None = None,
    *,
    engine: Engine | None = None,
    session_factory: sessionmaker[Session] | None = None,
    evidence_store: object | None = None,
) -> FastAPI:
    resolved_settings = settings or Settings.from_env()
    resolved_engine = engine or build_engine(resolved_settings.database_url)
    resolved_session_factory = session_factory or build_session_factory(resolved_engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            with app.state.session_factory() as session:
                bootstrap_local_identity(session, app.state.settings)
                organisation_ids = tuple(
                    session.scalars(select(Organisation.id).order_by(Organisation.id))
                )
            from repocheck_api.governance.policy import ensure_builtin_policies
            from repocheck_api.risk.service import recalculate_organisation_risk

            # Publish deterministic built-ins before parallel workspace reads.
            # In particular, SQLite cannot upgrade competing read transactions
            # into the first policy insert without a database-lock failure.
            with app.state.session_factory() as session, session.begin():
                ensure_builtin_policies(session)

            for organisation_id in organisation_ids:
                with app.state.session_factory() as session, session.begin():
                    recalculate_organisation_risk(
                        session,
                        organisation_id=organisation_id,
                    )
            yield
        finally:
            app.state.readiness_probe.close()
            if app.state.oidc_provider is not None:
                app.state.oidc_provider.close()

    application = FastAPI(
        title="Repocheck API",
        version=__version__,
        description="Adaptive Software Security Intelligence",
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.oidc_config = resolved_settings.oidc
    application.state.oidc_provider = (
        OidcProvider(resolved_settings.oidc)
        if resolved_settings.oidc is not None
        else None
    )
    application.state.engine = resolved_engine
    application.state.session_factory = resolved_session_factory
    application.state.readiness_probe = ReadinessProbe(resolved_engine)
    application.state.evidence_store = evidence_store
    application.state.evidence_store_lock = threading.Lock()

    # Keep anonymous health probes ahead of the domain-router traversal.
    @application.get("/healthz", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "api"}

    @application.get("/readyz", include_in_schema=False)
    async def readiness(request: Request) -> dict[str, str]:
        if not await request.app.state.readiness_probe.check(timeout_seconds=1.0):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database unavailable",
            )

        return {"status": "ready", "service": "api"}

    application.include_router(identity_router)
    application.include_router(admin_router)
    application.include_router(human_access_router)
    application.include_router(oidc_router)
    application.include_router(evidence_router)
    application.include_router(scan_router)
    application.include_router(scan_v2_router)
    application.include_router(provenance_router)
    application.include_router(risk_router)
    application.include_router(intelligence_router)
    application.include_router(browse_router)
    application.include_router(demo_router)
    application.include_router(sla_router)
    application.include_router(work_router)
    application.include_router(exception_router)
    application.include_router(remediation_router)
    application.include_router(sbom_router)
    application.include_router(policy_router)
    application.include_router(estate_router)
    application.include_router(estate_schedule_router)
    application.include_router(intelligence_management_router)
    # Watch routes first: /external-assessments/watches is not a job ID.
    application.include_router(watch_router)
    application.include_router(assessment_router)
    application.include_router(passport_router)
    application.include_router(repository_admin_router)
    application.include_router(passport_supplements_router)
    application.include_router(artifact_evidence_upload_router)
    application.include_router(artifact_evidence_router)
    application.include_router(collector_router)
    application.include_router(inventory_router)
    application.include_router(runtime_artifact_links_router)
    application.include_router(inventory_history_router)
    application.include_router(runtime_scan_router)
    application.include_router(nexus_router)
    application.include_router(capture_router)
    application.include_router(lab_router)
    application.include_router(lab_execution_router)
    application.include_router(lab_comparison_router)
    application.include_router(lab_plan_router)
    application.include_router(gitea_router)
    application.include_router(notification_router)
    application.include_router(agent_router)
    application.include_router(lesson_router)
    application.include_router(artifact_provenance_router)
    application.add_exception_handler(SlaApiError, sla_error_handler)
    application.add_exception_handler(WorkApiError, work_error_handler)
    application.add_exception_handler(ExceptionApiError, exception_error_handler)
    application.add_exception_handler(RemediationApiError, remediation_error_handler)
    application.add_exception_handler(SbomApiError, sbom_error_handler)
    application.add_exception_handler(PolicyApiError, policy_error_handler)
    application.add_exception_handler(EstateApiError, estate_error_handler)
    application.add_exception_handler(AssessmentError, assessment_error_handler)
    application.add_exception_handler(PassportError, passport_error_handler)
    application.add_exception_handler(
        RepositoryAdminError, repository_admin_error_handler
    )
    application.add_exception_handler(
        ArtifactEvidenceError, artifact_evidence_error_handler
    )
    application.add_exception_handler(LabError, lab_error_handler)
    application.add_exception_handler(CaptureError, capture_error_handler)
    application.add_exception_handler(NexusError, nexus_error_handler)
    application.add_exception_handler(CollectorError, collector_error_handler)
    application.add_exception_handler(GiteaApiError, gitea_error_handler)
    application.add_exception_handler(NotificationApiError, notification_error_handler)
    application.add_exception_handler(AgentApiError, agent_error_handler)
    application.add_exception_handler(LessonApiError, lesson_error_handler)
    application.add_exception_handler(AdminApiError, admin_error_handler)
    application.add_exception_handler(HumanAccessError, human_access_error_handler)
    application.add_exception_handler(ProvenanceApiError, provenance_error_handler)
    application.add_exception_handler(EvidenceApiError, evidence_error_handler)
    application.add_exception_handler(SsoApiError, sso_error_handler)
    application.add_exception_handler(ScanApiError, scan_error_handler)
    application.add_exception_handler(RiskApiError, risk_error_handler)
    application.add_exception_handler(BrowseApiError, browse_error_handler)
    application.add_exception_handler(
        StarletteHTTPException,
        api_http_exception_handler,
    )
    application.add_exception_handler(Exception, api_unhandled_exception_handler)

    @application.get("/api/v1/meta", tags=["system"])
    async def metadata() -> dict[str, str]:
        return {
            "name": "Repocheck",
            "version": __version__,
            "phase": "v0.1-slice8",
        }

    return application


app = create_app()
