"""Current-generation runtime observations shared by policy and projections.

Inventory config identities are never registry manifests. Retained scan history
is not modified or promoted across Collector credential generations.
"""

from __future__ import annotations

from typing import Any, cast

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repocheck_api.browse.common import BrowseError
from repocheck_api.browse.comparison import retained_scan_contents
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    Finding,
    FindingObservation,
    RuntimeHost,
    RuntimeInventorySnapshot,
    RuntimeScanGrant,
    RuntimeScanJob,
    Scan,
)
from repocheck_api.scan_provenance.verification import (
    ScanProvenanceIntegrityError,
    verify_scan_provenance,
)

from . import inventory
from .service import CollectorError

MAX_FINDINGS = 1000
OBSERVATION_SCAN_PAGE_SIZE = 10
MAX_OBSERVATION_SCAN_OFFSET = 100_000


def verified_scan_origin(
    session: Session, scan: Scan
) -> tuple[dict[str, str], str | None] | None:
    """Project the original inventory identity from independently verified scan proof."""
    if scan.target_type != "runtime_image" or not isinstance(
        scan.provenance_snapshot, dict
    ):
        return None
    try:
        verify_scan_provenance(session, scan)
    except ScanProvenanceIntegrityError:
        return None
    binding = cast(dict[str, str], scan.provenance_snapshot["runtimeBinding"])
    if binding["configDigest"] != scan.target_identity:
        return None
    row = session.execute(
        select(RuntimeInventorySnapshot.manifest_digest, RuntimeScanJob.id)
        .outerjoin(
            RuntimeScanJob,
            (RuntimeScanJob.organisation_id == scan.organisation_id)
            & (RuntimeScanJob.id == binding["jobId"])
            & (RuntimeScanJob.collector_id == binding["collectorId"])
            & (RuntimeScanJob.host_id == RuntimeInventorySnapshot.host_id)
            & (RuntimeScanJob.snapshot_id == RuntimeInventorySnapshot.id)
            & (RuntimeScanJob.config_digest == scan.target_identity)
            & (RuntimeScanJob.scan_id == scan.id)
            & RuntimeScanJob.source_job_id.is_(None),
        )
        .where(
            RuntimeInventorySnapshot.organisation_id == scan.organisation_id,
            RuntimeInventorySnapshot.id == binding["inventorySnapshotId"],
            RuntimeInventorySnapshot.host_id == binding["runtimeHostId"],
            RuntimeInventorySnapshot.credential_generation
            == binding["credentialGeneration"],
            RuntimeInventorySnapshot.complete.is_(True),
        )
    ).one_or_none()
    if row is None:
        return None
    digest, job_id = row
    return {
        "collectorId": binding["collectorId"],
        "snapshotId": binding["inventorySnapshotId"],
        "configDigest": binding["configDigest"],
        "manifestDigest": "sha256:" + digest,
    }, job_id


def scans_for_observation(
    session: Session,
    actor: Actor,
    collector_id: str,
    snapshot_id: str,
    config_digest: str,
    manifest_digest: str,
    offset: int,
    *,
    focus_scan_id: str | None = None,
) -> dict[str, object]:
    detail = inventory.detail(session, actor, collector_id, snapshot_id)
    if (
        not detail["snapshot"]["complete"]
        or detail["snapshot"]["manifestDigest"] != manifest_digest
        or not any(
            image["configDigest"] == config_digest
            for image in detail["manifest"]["images"]
        )
    ):
        raise CollectorError(404, "COLLECTOR_INVENTORY_NOT_FOUND")
    scope = {
        "collectorId": collector_id,
        "snapshotId": snapshot_id,
        "configDigest": config_digest,
        "manifestDigest": manifest_digest,
    }
    limit = OBSERVATION_SCAN_PAGE_SIZE
    candidates = select(Scan).where(
        Scan.organisation_id == actor.organisation_id,
        Scan.status == "completed",
        Scan.target_type == "runtime_image",
        Scan.target_identity == config_digest,
        Scan.id.in_(
            select(RuntimeScanJob.scan_id).where(
                RuntimeScanJob.organisation_id == actor.organisation_id,
                RuntimeScanJob.collector_id == collector_id,
                RuntimeScanJob.snapshot_id == snapshot_id,
                RuntimeScanJob.config_digest == config_digest,
                RuntimeScanJob.source_job_id.is_(None),
            )
        ),
    )
    order = (Scan.completed_at.desc(), Scan.id.desc())
    if focus_scan_id is None:
        scans = session.scalars(
            candidates.order_by(*order).offset(offset).limit(limit + 1)
        ).all()
    else:
        # Locate and return the page in one statement so a newly committed scan
        # cannot change its rank between finding the anchor and loading the page.
        bounded = (
            candidates.with_only_columns(Scan.id, Scan.completed_at)
            .order_by(*order)
            .limit(MAX_OBSERVATION_SCAN_OFFSET + limit + 1)
            .subquery()
        )
        ranked = select(
            bounded.c.id,
            func.row_number()
            .over(order_by=(bounded.c.completed_at.desc(), bounded.c.id.desc()))
            .label("row_number"),
        ).cte()
        rank = ranked.c.row_number - 1
        focus = (
            select((rank - rank % limit).label("page_offset"))
            .where(ranked.c.id == focus_scan_id)
            .cte()
        )
        page_offset = focus.c.page_offset
        rows = session.execute(
            select(Scan, page_offset.label("page_offset"))
            .join(ranked, ranked.c.id == Scan.id)
            .join(focus, ranked.c.row_number > page_offset)
            .where(
                page_offset <= MAX_OBSERVATION_SCAN_OFFSET,
                ranked.c.row_number <= page_offset + limit + 1,
            )
            .order_by(ranked.c.row_number)
        ).all()
        if not rows:
            raise CollectorError(404, "RUNTIME_OBSERVATION_SCAN_NOT_FOUND")
        offset = rows[0].page_offset
        scans = [row[0] for row in rows]
    items = []
    for scan in scans[:limit]:
        origin = verified_scan_origin(session, scan)
        if (
            scan.completed_at is None
            or origin is None
            or origin[0] != scope
            or origin[1] is None
        ):
            raise integrity()
        items.append(
            {"scanId": scan.id, "completedAt": instant_text(scan.completed_at)}
        )
    return {
        "schemaVersion": "runtime-observation-scans-v1",
        **scope,
        "offset": offset,
        "items": items,
        "nextOffset": offset + limit if len(scans) > limit else None,
        **({"focusScanId": focus_scan_id} if focus_scan_id is not None else {}),
    }


def integrity() -> CollectorError:
    return CollectorError(503, "RUNTIME_READ_INTEGRITY_ERROR")


def ranked(
    session: Session,
    org: str,
    collector: str,
    configs: list[str],
    generation: str | None,
    *,
    completed: bool,
):
    """One latest job per config, without a history-dependent LIMIT cutoff."""
    if len(configs) > 1024:
        raise CollectorError(409, "RUNTIME_FINDINGS_TOO_LARGE")
    if not configs or generation is None:
        return {}
    base = (
        select(
            RuntimeScanJob.id.label("id"),
            func.row_number()
            .over(
                partition_by=RuntimeScanJob.config_digest,
                order_by=(RuntimeScanJob.created_at.desc(), RuntimeScanJob.id.desc()),
            )
            .label("rank"),
        )
        .join(
            RuntimeScanGrant,
            (RuntimeScanGrant.organisation_id == RuntimeScanJob.organisation_id)
            & (RuntimeScanGrant.id == RuntimeScanJob.grant_id),
        )
        .where(
            RuntimeScanGrant.credential_generation == generation,
            RuntimeScanJob.organisation_id == org,
            RuntimeScanJob.collector_id == collector,
            RuntimeScanJob.config_digest.in_(configs),
        )
    )
    if completed:
        base = base.join(
            Scan,
            (Scan.organisation_id == RuntimeScanJob.organisation_id)
            & (Scan.id == RuntimeScanJob.scan_id),
        ).where(Scan.status == "completed")
    rows = base.subquery()
    jobs = session.scalars(
        select(RuntimeScanJob).where(
            RuntimeScanJob.organisation_id == org,
            RuntimeScanJob.collector_id == collector,
            RuntimeScanJob.id.in_(select(rows.c.id).where(rows.c.rank == 1)),
        )
    ).all()
    return {row.config_digest: row for row in jobs}


def latest_attempt(session: Session, job: RuntimeScanJob, host: RuntimeHost):
    from .scan_jobs import _status

    grant = session.get(RuntimeScanGrant, job.grant_id)
    state, scan_id, source = _status(session, job)
    if (
        job.organisation_id != host.organisation_id
        or job.host_id != host.id
        or job.collector_id != host.collector_id
        or source != host.collector_id
        or job.source_job_id is not None
        or grant is None
        or grant.organisation_id != host.organisation_id
        or grant.collector_id != host.collector_id
        or grant.credential_generation != host.credential_generation
    ):
        raise integrity()
    if scan_id is not None:
        scan = session.scalar(
            select(Scan).where(
                Scan.organisation_id == host.organisation_id, Scan.id == scan_id
            )
        )
        if scan is None:
            raise integrity()
        try:
            verify_scan_provenance(session, scan)
            proof = cast(dict[str, Any], scan.provenance_snapshot)
            binding = proof["runtimeBinding"]
            if (
                binding["jobId"] != job.id
                or binding["runtimeHostId"] != host.id
                or binding["collectorId"] != host.collector_id
                or binding["configDigest"] != job.config_digest
                or binding["grantId"] != job.grant_id
                or binding["inventorySnapshotId"] != job.snapshot_id
                or binding["credentialGeneration"] != host.credential_generation
            ):
                raise integrity()
        except (
            ScanProvenanceIntegrityError,
            TypeError,
            KeyError,
            AttributeError,
            ValueError,
        ):
            raise integrity() from None
    return {
        "jobId": job.id,
        "status": state,
        "createdAt": instant_text(job.created_at),
        "scanId": scan_id,
    }


def _completed_scan(session: Session, job: RuntimeScanJob, host: RuntimeHost):
    """Verified own-job proof plus immutable normalized positive observations."""
    if latest_attempt(session, job, host)["status"] != "completed":
        raise integrity()
    scan = session.scalar(
        select(Scan).where(
            Scan.organisation_id == host.organisation_id, Scan.id == job.scan_id
        )
    )
    if (
        scan is None
        or scan.status != "completed"
        or scan.completed_at is None
        or scan.target_type != "runtime_image"
        or scan.target_identity != job.config_digest
    ):
        raise integrity()
    verify_scan_provenance(session, scan)
    proof = scan.provenance_snapshot
    if not isinstance(proof, dict) or scan.provenance_digest is None:
        raise integrity()
    binding = cast(dict[str, Any], proof["runtimeBinding"])
    if (
        binding["collectorId"] != host.collector_id
        or binding["runtimeHostId"] != host.id
        or binding["configDigest"] != job.config_digest
        or binding["jobId"] != job.id
        or binding["grantId"] != job.grant_id
        or binding["inventorySnapshotId"] != job.snapshot_id
        or binding["credentialGeneration"] != host.credential_generation
    ):
        raise integrity()
    # Refuse unique-Finding overflow before loading the bounded canonical
    # observation/normalization verification used by comparisons.
    ids = session.scalars(
        select(FindingObservation.finding_id)
        .where(
            FindingObservation.organisation_id == host.organisation_id,
            FindingObservation.scan_id == scan.id,
        )
        .distinct()
        .limit(MAX_FINDINGS + 1)
    ).all()
    if len(ids) > MAX_FINDINGS:
        raise CollectorError(409, "RUNTIME_FINDINGS_TOO_LARGE")
    retained = cast(
        dict[str, Any],
        retained_scan_contents(
            session, organisation_id=host.organisation_id, scan_id=scan.id
        ),
    )
    if (
        retained["subjectType"] != "runtime_image"
        or retained["subjectIdentity"] != job.config_digest
    ):
        raise integrity()
    if len(retained["findings"]) > MAX_FINDINGS:
        raise CollectorError(409, "RUNTIME_FINDINGS_TOO_LARGE")
    fact = {
        "scanId": scan.id,
        "runId": binding["runId"],
        "attemptId": binding["attemptId"],
        "grantId": binding["grantId"],
        "credentialGeneration": binding["credentialGeneration"],
        "inventorySnapshotId": binding["inventorySnapshotId"],
        "profileDigest": binding["profileDigest"],
        "manifestDigest": binding["manifestDigest"],
        "provenanceDigest": "sha256:" + scan.provenance_digest,
        "evidenceId": scan.evidence_id,
        "completedAt": instant_text(scan.completed_at),
        "vulnerabilityCoverage": retained["coverage"]["vulnerability"],
    }
    return fact, retained


def completed_scan(session: Session, job: RuntimeScanJob, host: RuntimeHost):
    try:
        return _completed_scan(session, job, host)
    except (
        ScanProvenanceIntegrityError,
        BrowseError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
    ):
        raise integrity() from None


def positive_findings(session: Session, org: str, retained: dict[str, Any]):
    """Only scalar public metadata; no scanner private metadata is projected."""
    observed = [f for f in retained["findings"] if f["type"] == "vulnerability"]
    ids = [f["findingId"] for f in observed]
    states = (
        dict(
            session.execute(
                select(Finding.id, Finding.operational_state).where(
                    Finding.organisation_id == org, Finding.id.in_(ids)
                )
            ).all()
        )
        if ids
        else {}
    )
    if set(states) != set(ids):
        raise integrity()
    return [
        {
            "findingId": f["findingId"],
            "type": "vulnerability",
            "severity": f["severity"],
            "operationalState": states[f["findingId"]],
            "riskBand": None,
        }
        for f in observed
    ]
