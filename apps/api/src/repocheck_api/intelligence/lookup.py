"""Bind public-feed reads to the caller's retained, tenant-scoped Finding."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from repocheck_api.browse.findings import get_finding
from repocheck_api.intelligence.core import IntelligenceError, canonical_cve
from repocheck_api.intelligence.service import (
    IntelligenceNotFoundError,
    lookup_intelligence,
)


def get_finding_intelligence(
    session: Session,
    *,
    organisation_id: str,
    finding_id: str,
    now: datetime,
    snapshot_id: str | None = None,
) -> dict[str, object]:
    finding = get_finding(
        session, organisation_id=organisation_id, finding_id=finding_id
    )
    if finding is None:
        raise IntelligenceNotFoundError()
    cve_id: str | None = None
    if finding["type"] == "vulnerability":
        try:
            cve_id = canonical_cve(finding["ruleId"])
        except IntelligenceError:
            pass  # A scanner's non-CVE rule is not an EPSS or KEV identifier.
    if cve_id is not None:
        result = lookup_intelligence(
            session,
            organisation_id=organisation_id,
            cve_id=cve_id,
            now=now,
            snapshot_id=snapshot_id,
        )
    else:
        if snapshot_id is not None:
            raise IntelligenceNotFoundError()
        result = {
            "schemaVersion": "intel-lookup-v1",
            "cveId": None,
            "asOf": now.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "providers": [
                {
                    "provider": provider,
                    "status": "missing",
                    "snapshotId": None,
                    "contentDigest": None,
                    "sourceTime": None,
                    "fetchedAt": None,
                    "lastSuccessfulRefreshAt": None,
                    "nextAttemptAt": None,
                    "knownExploited": None,
                    "epss": None,
                    "percentile": None,
                    "lastErrorCode": None,
                }
                for provider in ("cisa-kev", "first-epss")
            ],
        }
    return {
        **result,
        "findingId": finding["findingId"],
        "organisationId": organisation_id,
    }
