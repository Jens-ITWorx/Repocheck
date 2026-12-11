"""Metadata-only issuance; reads never assemble a new historical manifest."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from repocheck_api.evidence import EvidenceError
from repocheck_api.governance.policy import PolicyError, _audit, _lock_organisation
from repocheck_api.governance.policy_core import canonical_json, digest, instant_text
from repocheck_api.governance.release import get_release_evaluation
from repocheck_api.governance.release_core import valid_digest
from repocheck_api.models import (
    EvidenceObject,
    PolicyVersion,
    ProvenanceStatement,
    ProvenanceTrustRoot,
    ProvenanceVerification,
    ReleaseEvaluation,
    Sbom,
    Scan,
    SecurityPassport,
    SecurityPassportEvidencePin,
    new_id,
)


class PassportError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code, self.code = status_code, code
        super().__init__(code)


def _integrity() -> PassportError:
    return PassportError(503, "PASSPORT_INTEGRITY_FAILED")


def _missing() -> PassportError:
    return PassportError(409, "PASSPORT_METADATA_MISSING")


def _require_raw(session, organisation_id, evidence_id):
    from repocheck_api.evidence.blob_retention import require_raw_admission

    try:
        require_raw_admission(session, organisation_id, evidence_id)
    except EvidenceError as exc:
        raise PassportError(exc.status_code, exc.code) from None


def _evaluation(session: Session, org: str, evaluation_id: str) -> dict[str, Any]:
    try:
        return get_release_evaluation(
            session, organisation_id=org, evaluation_id=evaluation_id
        )
    except PolicyError as exc:
        if exc.status_code == 404:
            raise PassportError(404, "PASSPORT_NOT_FOUND") from None
        raise _integrity() from None


def _evidence(session: Session, org: str, evidence_id: str) -> dict[str, Any]:
    row = session.scalar(
        select(EvidenceObject).where(
            EvidenceObject.organisation_id == org, EvidenceObject.id == evidence_id
        )
    )
    if row is None or not row.immutable:
        raise _missing()
    # No object keys, source identities, payloads or scanner-controlled free text.
    return {
        "evidenceId": row.id,
        "digest": f"sha256:{row.sha256}",
        "sizeBytes": row.size_bytes,
        "evidenceClass": row.evidence_class,
    }


def _trust_metadata(session: Session, org: str, trust: dict[str, Any]) -> None:
    identifier = trust["verificationId"]
    if identifier is not None:
        verification = session.scalar(
            select(ProvenanceVerification).where(
                ProvenanceVerification.organisation_id == org,
                ProvenanceVerification.id == identifier,
            )
        )
        if verification is None:
            raise _missing()
        if (
            verification.statement_id != trust["provenanceId"]
            or verification.trust_root_id != trust["trustRootId"]
            or verification.result != trust["verificationResult"]
            or verification.signature_valid != trust["signatureValid"]
            or instant_text(verification.verified_at) != trust["verifiedAt"]
            or verification.verifier_version != trust["verifierVersion"]
            or (
                None if verification.key_id is None else f"sha256:{verification.key_id}"
            )
            != trust["keyId"]
        ):
            raise _integrity()
    if trust["trustRootId"] is not None and trust["rootState"] != "missing":
        root = session.scalar(
            select(ProvenanceTrustRoot).where(
                ProvenanceTrustRoot.organisation_id == org,
                ProvenanceTrustRoot.id == trust["trustRootId"],
            )
        )
        if root is None:
            raise _missing()
        # Revocation/expiry is intentionally not compared to historical state.
        if f"sha256:{root.key_id}" != trust["keyId"] and trust["rootKeyMatches"]:
            raise _integrity()


def _assemble(session: Session, org: str, evaluation: dict[str, Any]) -> dict[str, Any]:
    inputs = evaluation["input"]
    if len(inputs["findings"]) > 1000:
        raise _integrity()
    artifact = evaluation["artifactDigest"]
    refs: dict[str, dict[str, Any]] = {}
    sections: dict[str, Any] = {}
    gaps: list[dict[str, str]] = []

    def unknown(section: str, reason: str) -> None:
        sections[section] = {"state": "unknown"}
        gaps.append({"section": section, "reason": reason})

    def evidence(identifier: str) -> dict[str, Any]:
        ref = _evidence(session, org, identifier)
        refs[identifier] = ref
        return ref

    scan_id = inputs["scanId"]
    if scan_id is None:
        unknown("scans", "no_retained_scan_in_evaluation")
    else:
        scan = session.scalar(
            select(Scan).where(Scan.organisation_id == org, Scan.id == scan_id)
        )
        if (
            scan is None
            or scan.target_type not in ("image", "artifact")
            or scan.target_identity != artifact
        ):
            raise _missing()
        ref = evidence(scan.evidence_id)
        if (
            scan.retained_report_digest != ref["digest"]
            or scan.retained_report_size_bytes != ref["sizeBytes"]
        ):
            raise _integrity()
        sections["scans"] = {
            "state": "retained",
            "scanId": scan.id,
            "artifactDigest": artifact,
            "evidence": ref,
            "coverage": inputs["coverage"],
            "completedAt": inputs["scanCompletedAt"],
        }
        for kind, state in (inputs["coverage"] or {}).items():
            if state != "complete":
                gaps.append({"section": "scans", "reason": f"coverage_{kind}_{state}"})
    sbom_id = inputs["sbomId"]
    if sbom_id is None:
        unknown("sbom", "no_retained_sbom_in_evaluation")
    else:
        sbom = session.scalar(
            select(Sbom).where(Sbom.organisation_id == org, Sbom.id == sbom_id)
        )
        if (
            sbom is None
            or sbom.subject_kind != "artifact"
            or sbom.subject_identity != artifact
        ):
            raise _missing()
        sections["sbom"] = {
            "state": "retained",
            "sbomId": sbom.id,
            "artifactDigest": artifact,
            "evidence": evidence(sbom.evidence_id),
        }
    trust = inputs.get("trust")
    if trust is None:
        unknown("trust", "trust_not_retained_in_evaluation")
        unknown("provenance", "provenance_not_retained_in_evaluation")
    else:
        _trust_metadata(session, org, trust)
        statement = session.scalar(
            select(ProvenanceStatement).where(
                ProvenanceStatement.organisation_id == org,
                ProvenanceStatement.id == trust["provenanceId"],
            )
        )
        if (
            statement is None
            or statement.artifact_digest != artifact
            or statement.evidence_id != trust["evidenceId"]
        ):
            raise _missing()
        ref = evidence(statement.evidence_id)
        if (
            ref["digest"] != trust["evidenceDigest"]
            or f"sha256:{statement.statement_sha256}" != trust["statementDigest"]
        ):
            raise _integrity()
        sections["trust"] = {"state": "retained", "snapshot": trust}
        if trust["verificationId"] is None:
            gaps.append(
                {"section": "trust", "reason": "no_retained_signature_verification"}
            )
        elif trust["verificationResult"] != "trusted":
            gaps.append(
                {"section": "trust", "reason": "retained_signature_not_trusted"}
            )
        sections["provenance"] = {
            "state": "retained",
            "provenanceId": statement.id,
            "artifactDigest": artifact,
            "statementDigest": trust["statementDigest"],
            "evidence": ref,
        }
    # These facts were not part of a retained attributable release input. In
    # particular, today's newest provenance cannot retroactively fill them in.
    for name in ("source", "build", "materials"):
        unknown(name, "not_retained_in_release_input")
    unknown("tests", "no_retained_attributable_test_model")
    sections["exceptions"] = {
        "state": "retained",
        "items": [
            {"findingId": item["findingId"], **item["exception"]}
            for item in inputs["findings"]
            if item["exception"] is not None
        ],
    }
    if inputs["findingsTruncated"]:
        gaps.append({"section": "scans", "reason": "evaluation_findings_truncated"})
    if refs:
        gaps.append(
            {"section": "evidence", "reason": "raw_evidence_availability_not_checked"}
        )
    policy = session.get(PolicyVersion, evaluation["policy"]["policyVersionId"])
    if policy is None:
        raise _missing()
    return {
        "schemaVersion": "security-passport-manifest-v1",
        "organisationId": org,
        "artifactDigest": artifact,
        "evaluation": evaluation,
        "policyDefinition": policy.definition,
        "sections": sections,
        "gaps": gaps,
        "rawEvidenceAvailability": "not_checked",
        "evidenceReferences": [refs[key] for key in sorted(refs)],
    }


def _verified(session: Session, row: SecurityPassport) -> dict[str, Any]:
    try:
        if len(row.manifest_json.encode("utf-8")) > 2 * 1024 * 1024:
            raise _integrity()
        manifest = json.loads(row.manifest_json)
        if (
            canonical_json(manifest) != row.manifest_json
            or hashlib.sha256(row.manifest_json.encode("utf-8")).hexdigest()
            != row.manifest_digest
        ):
            raise _integrity()
        if (
            manifest["schemaVersion"] != "security-passport-manifest-v1"
            or manifest["organisationId"] != row.organisation_id
            or manifest["artifactDigest"] != row.artifact_digest
        ):
            raise _integrity()
        if manifest["evaluation"]["evaluationId"] != row.evaluation_id or manifest[
            "evaluation"
        ] != _evaluation(session, row.organisation_id, row.evaluation_id):
            raise _integrity()
        if manifest["issuance"] != {
            "passportId": row.id,
            "createdAt": instant_text(row.created_at),
            "createdBy": {"actorType": row.actor_type, "actorId": row.actor_id},
        }:
            raise _integrity()
        if (
            f"sha256:{digest(manifest['policyDefinition'])}"
            != manifest["evaluation"]["policy"]["definitionDigest"]
        ):
            raise _integrity()
        for name, model, key in (
            ("scans", Scan, "scanId"),
            ("sbom", Sbom, "sbomId"),
            ("provenance", ProvenanceStatement, "provenanceId"),
        ):
            section = manifest["sections"][name]
            if section["state"] != "retained":
                continue
            source = session.scalar(
                select(model).where(
                    model.organisation_id == row.organisation_id,
                    model.id == section[key],
                )
            )
            if source is None:
                raise _missing()
            if not isinstance(source, (Scan, Sbom, ProvenanceStatement)):
                raise _integrity()
            subject = (
                source.target_identity
                if isinstance(source, Scan)
                else source.subject_identity
                if isinstance(source, Sbom)
                else source.artifact_digest
            )
            if (
                subject != row.artifact_digest
                or source.evidence_id != section["evidence"]["evidenceId"]
            ):
                raise _integrity()
            if (
                isinstance(source, ProvenanceStatement)
                and f"sha256:{source.statement_sha256}" != section["statementDigest"]
            ):
                raise _integrity()
        refs = manifest["evidenceReferences"]
        trust = manifest["evaluation"]["input"].get("trust")
        if trust is not None:
            if manifest["sections"]["trust"].get("snapshot") != trust:
                raise _integrity()
            _trust_metadata(session, row.organisation_id, trust)
        if len(refs) > 3 or manifest["rawEvidenceAvailability"] != "not_checked":
            raise _integrity()
        pins = set(
            session.scalars(
                select(SecurityPassportEvidencePin.evidence_id).where(
                    SecurityPassportEvidencePin.organisation_id == row.organisation_id,
                    SecurityPassportEvidencePin.passport_id == row.id,
                )
            ).all()
        )
        if pins != {ref["evidenceId"] for ref in refs}:
            raise _integrity()
        for ref in refs:
            if _evidence(session, row.organisation_id, ref["evidenceId"]) != ref:
                raise _integrity()
        return manifest
    except ValueError, TypeError, KeyError, RecursionError:
        raise _integrity() from None


def _detail(session: Session, row: SecurityPassport) -> dict[str, Any]:
    manifest = _verified(session, row)
    return {
        "schemaVersion": "security-passport-v1",
        "passportId": row.id,
        "artifactDigest": row.artifact_digest,
        "evaluationId": row.evaluation_id,
        "createdAt": instant_text(row.created_at),
        "createdBy": {"actorType": row.actor_type, "actorId": row.actor_id},
        "manifestDigest": f"sha256:{row.manifest_digest}",
        "manifest": manifest,
    }


def issue_passport(
    session: Session,
    *,
    organisation_id: str,
    evaluation_id: str,
    actor_type: str,
    actor_id: str,
    request_id: str,
) -> dict[str, Any]:
    # Serialize issuance per evaluation on PostgreSQL. A unique constraint is the
    # final duplicate guard, including portable SQLite databases.
    try:
        _lock_organisation(session, organisation_id)
    except PolicyError as exc:
        if exc.status_code != 404:
            raise
        raise PassportError(404, "PASSPORT_NOT_FOUND") from None
    session.scalar(
        select(ReleaseEvaluation)
        .where(
            ReleaseEvaluation.organisation_id == organisation_id,
            ReleaseEvaluation.id == evaluation_id,
        )
        .with_for_update()
    )
    old = session.scalar(
        select(SecurityPassport).where(
            SecurityPassport.organisation_id == organisation_id,
            SecurityPassport.evaluation_id == evaluation_id,
        )
    )
    if old is not None:
        return _detail(session, old)
    evaluation = _evaluation(session, organisation_id, evaluation_id)
    manifest = _assemble(session, organisation_id, evaluation)
    for ref in manifest["evidenceReferences"]:
        _require_raw(session, organisation_id, ref["evidenceId"])
    identifier, now = new_id(), datetime.now(UTC)
    manifest["issuance"] = {
        "passportId": identifier,
        "createdAt": instant_text(now),
        "createdBy": {"actorType": actor_type, "actorId": actor_id},
    }
    encoded = canonical_json(manifest)
    row = SecurityPassport(
        id=identifier,
        organisation_id=organisation_id,
        evaluation_id=evaluation_id,
        artifact_digest=evaluation["artifactDigest"],
        manifest_json=encoded,
        manifest_digest=hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
        actor_type=actor_type,
        actor_id=actor_id,
        created_at=now,
    )
    session.add(row)
    session.flush()
    for ref in manifest["evidenceReferences"]:
        session.add(
            SecurityPassportEvidencePin(
                organisation_id=organisation_id,
                passport_id=row.id,
                evidence_id=ref["evidenceId"],
            )
        )
    _audit(
        session,
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="passport.created",
        target_type="security_passport",
        target_id=row.id,
        request_id=request_id,
        payload={
            "evaluationId": evaluation_id,
            "artifactDigest": row.artifact_digest,
            "manifestDigest": f"sha256:{row.manifest_digest}",
        },
        now=row.created_at,
    )
    session.flush()
    return _detail(session, row)


def get_passport(
    session: Session, *, organisation_id: str, passport_id: str
) -> dict[str, Any]:
    row = session.scalar(
        select(SecurityPassport).where(
            SecurityPassport.organisation_id == organisation_id,
            SecurityPassport.id == passport_id,
        )
    )
    if row is None:
        raise PassportError(404, "PASSPORT_NOT_FOUND")
    return _detail(session, row)


def list_passports(
    session: Session,
    *,
    organisation_id: str,
    artifact_digest: str | None,
    limit: int,
    offset: int,
    evaluation_id: str | None = None,
) -> dict[str, Any]:
    query = select(SecurityPassport).where(
        SecurityPassport.organisation_id == organisation_id
    )
    if artifact_digest is not None:
        if not valid_digest(artifact_digest):
            raise PassportError(400, "PASSPORT_INVALID_REQUEST")
        query = query.where(SecurityPassport.artifact_digest == artifact_digest)
    if evaluation_id is not None:
        query = query.where(SecurityPassport.evaluation_id == evaluation_id)
    rows = session.scalars(
        query.order_by(SecurityPassport.created_at.desc(), SecurityPassport.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    items = []
    for row in rows[:limit]:
        detail = _detail(session, row)
        manifest = detail.pop("manifest")
        detail.pop("createdBy")
        detail.pop("schemaVersion")
        items.append(
            {
                **detail,
                "decision": manifest["evaluation"]["decision"],
                "version": manifest["evaluation"]["policy"]["version"],
                "gapCount": len(manifest["gaps"]),
            }
        )
    return {
        "schemaVersion": "security-passport-list-v1",
        **({"evaluationId": evaluation_id} if evaluation_id is not None else {}),
        "items": items,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }
