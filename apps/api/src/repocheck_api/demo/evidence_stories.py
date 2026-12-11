"""Synthetic attributable evidence via normal services, with explicit failed proof."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from io import BytesIO
from typing import Any, cast
from uuid import UUID, uuid5

from sqlalchemy import select

from repocheck_api.demo.agent_stories import _human
from repocheck_api.demo.dataset import (
    DEMO_EVIDENCE_PROFILE,
    DEMO_ORGANISATION_ID,
    check_public_demo_payload,
    evidence_story_definition,
    evidence_story_definition_digest,
)
from repocheck_api.demo.story_index import (
    DemoEvidenceStoryIndex,
    DemoPlatformStoryIndex,
)
from repocheck_api.evidence.service import ingest_evidence
from repocheck_api.governance import policy, release
from repocheck_api.governance.policy_core import canonical_json
from repocheck_api.governance.release_core import VERIFIED_RELEASE_POLICY
from repocheck_api.models import Finding, Organisation, RepositoryRevision
from repocheck_api.passports.service import issue_passport
from repocheck_api.passports.supplements import create_supplement
from repocheck_api.supply_chain.artifact_evidence import register_record
from repocheck_api.supply_chain.provenance import register_provenance
from repocheck_api.supply_chain.service import register_sbom

# The exact root produced by the web's forge-shared synthetic manifest example.
_RUNTIME_EXAMPLE_ROOT = (
    "sha256:c3ae358ad6916a29a0aba8a2adc22c685da6cec499c81e27a2fec90a763adc0d"
)


def _id(name: str) -> str:
    return str(uuid5(UUID(DEMO_ORGANISATION_ID), DEMO_EVIDENCE_PROFILE + ":" + name))


def seed_evidence_story(
    session, platform_index: dict[str, object], *, store
) -> dict[str, object]:
    platform = DemoPlatformStoryIndex.model_validate(platform_index)
    org = session.get(Organisation, DEMO_ORGANISATION_ID)
    if org is None or org.mode != "demo" or platform.organisationId != org.id:
        raise ValueError("Evidence story requires the isolated demo organisation")
    reviewer = _human(session, platform.actors.reviewerUserId, "administrator")
    finding = session.get(Finding, platform.remediation.findingId)
    revision = (
        session.scalar(
            select(RepositoryRevision).where(
                RepositoryRevision.organisation_id == org.id,
                RepositoryRevision.repository_id == finding.repository_id,
                RepositoryRevision.revision == platform.remediation.fixRevision,
            )
        )
        if finding is not None and finding.organisation_id == org.id
        else None
    )
    if revision is None:
        raise ValueError(
            "Evidence story requires its canonical verified source revision"
        )
    definition = evidence_story_definition()
    check_public_demo_payload(definition)
    contract = cast(dict[str, Any], definition["evidence"])
    artifact = (
        "sha256:"
        + hashlib.sha256(
            (evidence_story_definition_digest() + ":unsigned-artifact").encode()
        ).hexdigest()
    )

    def upload(value, name, kind):
        encoded = canonical_json(value).encode("utf-8")
        evidence, _ = ingest_evidence(
            session,
            store,
            reviewer,
            BytesIO(encoded),
            sha256=hashlib.sha256(encoded).hexdigest(),
            content_type="application/json",
            evidence_class=kind,
            request_id=_id(name),
        )
        return evidence

    raw_provenance = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "synthetic-demo-artifact", "digest": {"sha256": artifact[7:]}}
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://example.invalid/synthetic-build/v1",
                "resolvedDependencies": [],
            },
            "runDetails": {
                "builder": {"id": "https://example.invalid/synthetic-builder"}
            },
        },
    }
    provenance_evidence = upload(raw_provenance, "provenance-evidence", "provenance")
    provenance = register_provenance(
        session,
        organisation_id=org.id,
        actor_type="user",
        actor_id=reviewer.actor_id,
        evidence_id=provenance_evidence.id,
        artifact_digest=artifact,
        reader=store,
        now=datetime.now(UTC),
    )
    provenance_id = str(provenance["provenanceId"])
    available = policy.list_policies(session, organisation_id=org.id, kind="release")
    policy.activate_policy_version(
        session,
        organisation_id=org.id,
        actor_type="user",
        actor_id=reviewer.actor_id,
        actor_role=reviewer.role,
        policy_version_id=policy.builtin_id(VERIFIED_RELEASE_POLICY.version),
        expected_sequence=int(
            cast(dict[str, Any], available["active"])["activationSequence"]
        ),
        request_id=_id("activate-verified-release"),
    )
    evaluation = release.evaluate_release_readiness(
        session,
        organisation_id=org.id,
        actor_type="user",
        actor_id=reviewer.actor_id,
        digest=artifact,
        request_id=_id("unsigned-release-decision"),
    )
    passport = issue_passport(
        session,
        organisation_id=org.id,
        evaluation_id=str(evaluation["evaluationId"]),
        actor_type="user",
        actor_id=reviewer.actor_id,
        request_id=_id("unsigned-passport"),
    )
    claim = {
        "schemaVersion": "artifact-test-evidence-v1",
        "artifactDigest": artifact,
        "repositoryId": revision.repository_id,
        "repositoryRevisionId": revision.id,
        "provenanceId": provenance_id,
        "executionId": _id("synthetic-execution-claim"),
        "startedAt": "2026-01-01T00:00:00Z",
        "finishedAt": "2026-01-01T00:01:00Z",
        "suiteVersionDigest": "sha256:"
        + hashlib.sha256(
            json.dumps(contract["cases"], sort_keys=True).encode()
        ).hexdigest(),
        "cases": contract["cases"],
    }
    claim_evidence = upload(claim, "test-claim-evidence", "attestation")
    record = register_record(
        session,
        reviewer,
        claim_evidence.id,
        provenance_id,
        _id("artifact-record"),
        store,
        _id("artifact-record-audit"),
    )
    supplement = create_supplement(
        session,
        reviewer,
        str(passport["passportId"]),
        str(record["recordId"]),
        _id("supplement"),
        store,
    )
    if (
        evaluation["decision"] != "block"
        or record["counts"]["failed"] != 1
        or supplement["manifest"]["authority"] != contract["authority"]
        or len(supplement["manifest"]["gaps"]) != 2
    ):
        raise ValueError("Evidence story cannot invent a passing release or execution")

    sample_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "bom-ref": "synthetic-forge-utility",
                "name": "synthetic-forge-utility",
                "version": "1.0.0",
                "purl": "pkg:generic/synthetic-forge-utility@1.0.0",
            }
        ],
        "dependencies": [],
    }
    check_public_demo_payload(sample_sbom)
    runtime_sbom_evidence = upload(sample_sbom, "runtime-example-sbom-evidence", "sbom")
    register_sbom(
        session,
        organisation_id=org.id,
        actor_type="user",
        actor_id=reviewer.actor_id,
        evidence_id=runtime_sbom_evidence.id,
        artifact_digest=_RUNTIME_EXAMPLE_ROOT,
        repository_id=None,
        revision=None,
        reader=store,
        request_id=_id("runtime-example-sbom-registration"),
    )

    result = {
        **platform.model_dump(mode="json"),
        "schemaVersion": "demo-story-index-v4",
        "profile": DEMO_EVIDENCE_PROFILE,
        "definitionDigest": "sha256:" + evidence_story_definition_digest(),
        "evidence": {
            "artifactDigest": artifact,
            "provenanceId": provenance_id,
            "releaseEvaluationId": evaluation["evaluationId"],
            "releaseDecision": evaluation["decision"],
            "passportId": passport["passportId"],
            "passportManifestDigest": passport["manifestDigest"],
            "artifactEvidenceId": record["recordId"],
            "artifactEvidenceMetadataDigest": record["metadataDigest"],
            "supplementId": supplement["supplementId"],
            "supplementManifestDigest": supplement["manifestDigest"],
            "authority": contract["authority"],
            "counts": record["counts"],
            "signed": False,
            "independentlyVerified": False,
        },
    }
    result = DemoEvidenceStoryIndex.model_validate(result).model_dump(mode="json")
    check_public_demo_payload(result)
    policy._audit(
        session,
        organisation_id=org.id,
        actor_type="user",
        actor_id=reviewer.actor_id,
        action="demo.evidence.seeded",
        target_type="demo_story_profile",
        target_id=org.id,
        request_id=_id("evidence-index"),
        payload=result,
        now=datetime.now(UTC),
    )
    return result
