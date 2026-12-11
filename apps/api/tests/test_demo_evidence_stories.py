from __future__ import annotations

import hashlib
import json

from repocheck_api.demo import dataset
from repocheck_api.demo.story_index import DemoEvidenceStoryIndex
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.identity.auth import Actor
from repocheck_api.models import (
    ApiToken,
    ArtifactEvidenceRecord,
    AuditEvent,
    ProvenanceVerification,
    SecurityPassportSupplementEvidencePin,
)
from repocheck_api.passports.service import get_passport
from repocheck_api.passports.supplements import get_supplement
from repocheck_api.runtime.artifact_links import LinkQuery, read_links
from repocheck_api.supply_chain.artifact_evidence import get_record
from sqlalchemy import func, select
from test_demo_agent_stories import client_for
from test_demo_domain_stories import run_seed
from test_demo_domain_stories import story_database as story_database


def _demo_runtime_query() -> LinkQuery:
    def digest(value: bytes) -> str:
        return "sha256:" + hashlib.sha256(value).hexdigest()

    config = b"canonical-estate-v1:config:forge-shared"
    config_digest = digest(config)
    manifest_media = "application/vnd.oci.image.manifest.v1+json"
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": manifest_media,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": len(config),
            },
            "layers": [],
        },
        separators=(",", ":"),
    )
    root = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": manifest_media,
                    "digest": digest(manifest.encode()),
                    "size": len(manifest.encode()),
                }
            ],
        },
        separators=(",", ":"),
    )
    return LinkQuery(
        schemaVersion="runtime-artifact-link-query-v2",
        artifactDigest=digest(root.encode()),
        configDigest=config_digest,
        manifests=[root, manifest],
        limit=25,
        offset=0,
    )


def test_evidence_profile_composes_real_claims_supplement_and_blocked_unsigned_release(
    story_database,
):
    prior = (
        dataset.definition_digest(),
        dataset.story_definition_digest(),
        dataset.estate_story_definition_digest(),
        dataset.platform_story_definition_digest(),
    )
    seeded = run_seed(story_database, dataset.DEMO_EVIDENCE_PROFILE)
    index = DemoEvidenceStoryIndex.model_validate(
        seeded.semantic_summary["domainStories"]
    )
    assert (
        index.definitionDigest == "sha256:" + dataset.evidence_story_definition_digest()
    )
    assert (
        dataset.evidence_story_definition()["platformDefinitionDigest"]
        == "sha256:" + prior[3]
    )
    assert prior == (
        dataset.definition_digest(),
        dataset.story_definition_digest(),
        dataset.estate_story_definition_digest(),
        dataset.platform_story_definition_digest(),
    )
    sessions, _store = story_database
    with sessions() as session:
        evidence = index.evidence
        passport = get_passport(
            session,
            organisation_id=index.organisationId,
            passport_id=evidence.passportId,
        )
        record = get_record(session, index.organisationId, evidence.artifactEvidenceId)
        supplement = get_supplement(
            session,
            organisation_id=index.organisationId,
            passport_id=evidence.passportId,
            supplement_id=evidence.supplementId,
        )
        assert passport["manifest"]["evaluation"]["decision"] == "block"
        trust = passport["manifest"]["evaluation"]["input"]["trust"]
        assert trust["signatureValid"] is False and trust["verificationResult"] is None
        assert trust["provenanceId"] == evidence.provenanceId
        assert (
            record["authority"]
            == supplement["manifest"]["authority"]
            == "authenticated_registration_claim"
        )
        assert record["counts"] == {
            "total": 2,
            "passed": 1,
            "failed": 1,
            "error": 0,
            "skipped": 0,
        }
        assert len(supplement["manifest"]["gaps"]) == 2
        assert (
            session.scalar(
                select(func.count()).select_from(SecurityPassportSupplementEvidencePin)
            )
            == 1
        )
        assert session.scalar(select(func.count()).select_from(ApiToken)) == 0
        assert (
            session.scalar(select(func.count()).select_from(ProvenanceVerification))
            == 0
        )
        old = session.scalar(
            select(AuditEvent).where(AuditEvent.action == "demo.platform.seeded")
        ).payload
        assert old["passport"] == index.passport.model_dump()
        assert old["agents"] == index.agents.model_dump()
        old_passport = get_passport(
            session,
            organisation_id=index.organisationId,
            passport_id=index.passport.passportId,
        )
        assert old_passport["manifestDigest"] == index.passport.manifestDigest
        assert (
            canonical_json(old_passport["manifest"]["sections"]["source"])
            == '{"state":"unknown"}'
        )
        assert (
            session.scalar(select(func.count()).select_from(ArtifactEvidenceRecord))
            == 1
        )
        host = next(
            host for host in index.runtime.hosts if host.hostIdentity == "nova-02"
        )
        actor = Actor(
            "user", index.actors.reviewerUserId, index.organisationId, "administrator"
        )
        query = _demo_runtime_query()
        runtime_links = read_links(
            session, actor, host.collectorId, host.snapshotId, query
        )
        assert runtime_links["observedWorkloadCount"] == 2
        assert len(runtime_links["path"]) == 2
        (sbom,) = runtime_links["sboms"]
        assert sbom["componentCount"] == 1
        leaf = query.model_copy(
            update={
                "artifactDigest": runtime_links["path"][1]["digest"],
                "manifests": query.manifests[1:],
            }
        )
        assert (
            read_links(session, actor, host.collectorId, host.snapshotId, leaf)["sboms"]
            == []
        )
    with client_for(sessions, index.model_dump(mode="json")) as client:
        response = client.get("/api/v1/demo/stories")
        assert response.status_code == 200, response.text
        assert response.json() == index.model_dump(mode="json")
    with sessions() as session, session.begin():
        session.get(
            ArtifactEvidenceRecord, evidence.artifactEvidenceId
        ).statement_digest = "e" * 64
    with client_for(sessions, index.model_dump(mode="json")) as client:
        response = client.get("/api/v1/demo/stories")
        assert (
            response.status_code == 500
            and response.json()["error"]["code"] == "DEMO_UNAVAILABLE"
        )
