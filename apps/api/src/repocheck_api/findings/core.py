"""Pure, versioned canonical Finding identity and metadata functions."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Literal, cast
from uuid import UUID

from repocheck_api.adapters.sdk import (
    FINDING_TYPES,
    FindingType,
    NormalizedObservation,
)

LineageKind = Literal["repository", "immutable"]

_FINGERPRINT_VERSIONS: dict[FindingType, str] = {
    "vulnerability": "canonical-vulnerability-v1",
    "misconfiguration": "canonical-misconfiguration-v1",
    "secret": "canonical-secret-v1",  # repopulse:allow-secret (finding kind)
    "license": "canonical-license-v1",
}
_IDENTITY_KEYS = frozenset(
    {
        "schemaVersion",
        "organisationId",
        "findingType",
        "lineage",
        "ruleId",
        "componentIdentity",
        "installedVersion",
        "location",
        "secretCategory",
        "secretValueHmacSha256",
        "secretKeyId",
        "licensePolicyIdentity",
    }
)
_HEX_40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_SHA256_SUBJECT = re.compile(r"sha256:([0-9a-f]{64})\Z")
_GIT_SUBJECT = re.compile(r"git:sha(1|256):([0-9a-f]+)\Z")
_LICENSE_POLICY_IDENTITY = "scanner-license-observation-v1"
_ERROR_MESSAGE = "Finding correlation input is invalid."


class FindingCorrelationError(ValueError):
    """Fixed safe error for invalid canonical identity inputs."""

    def __init__(self) -> None:
        super().__init__(_ERROR_MESSAGE)


def _invalid() -> FindingCorrelationError:
    return FindingCorrelationError()


def _canonical_json(payload: dict[str, object]) -> str:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _digest(canonical_json: str) -> str:
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _canonical_uuid(value: object) -> str:
    if type(value) is not str:
        raise _invalid()
    try:
        parsed = UUID(value)
    except ValueError, AttributeError:
        raise _invalid() from None
    if str(parsed) != value:
        raise _invalid()
    return value


def _valid_subject(subject_type: object, subject_identity: object) -> bool:
    if type(subject_type) is not str or type(subject_identity) is not str:
        return False
    if subject_type in {
        "image",
        "artifact",
        "sbom",
        "runtime_image",
        "assessment_source",
    }:
        return _SHA256_SUBJECT.fullmatch(subject_identity) is not None
    if subject_type in {"repository", "filesystem"}:
        match = _GIT_SUBJECT.fullmatch(subject_identity)
        if match is None:
            return False
        algorithm, digest = match.groups()
        return (
            _HEX_40.fullmatch(digest) is not None
            if algorithm == "1"
            else _HEX_64.fullmatch(digest) is not None
        )
    return False


def _validate_observation(observation: object) -> NormalizedObservation:
    if type(observation) is not NormalizedObservation:
        raise _invalid()
    try:
        # Re-run the SDK's frozen validation before deriving durable identity.
        # This also catches values rebound through low-level object mutation.
        observation.__post_init__()
    except Exception:
        raise _invalid() from None
    if (
        type(observation.finding_type) is not str
        or observation.finding_type not in FINDING_TYPES
    ):
        raise _invalid()
    return observation


def _identity_payload(
    observation: NormalizedObservation,
    *,
    organisation_id: str,
    repository_id: str | None,
) -> tuple[dict[str, object], LineageKind, str | None, str | None, str | None]:
    kind = cast(FindingType, observation.finding_type)
    source_subject = observation.subject_type in {"repository", "filesystem"}
    if repository_id is not None and not source_subject:
        raise _invalid()

    if repository_id is not None:
        checked_repository_id = _canonical_uuid(repository_id)
        lineage_kind: LineageKind = "repository"
        lineage: dict[str, object] = {
            "kind": "repository",
            "repositoryId": checked_repository_id,
        }
        result_repository_id: str | None = checked_repository_id
        result_subject_type: str | None = None
        result_subject_identity: str | None = None
    else:
        lineage_kind = "immutable"
        lineage = {
            "kind": "immutable",
            "subjectType": observation.subject_type,
            "subjectIdentity": observation.subject_identity,
        }
        result_repository_id = None
        result_subject_type = observation.subject_type
        result_subject_identity = observation.subject_identity

    is_secret = kind == "secret"
    is_misconfiguration = kind == "misconfiguration"
    is_license = kind == "license"
    if is_secret and observation.secret_scope_organisation_id != organisation_id:
        raise _invalid()

    payload: dict[str, object] = {
        "schemaVersion": "finding-identity-v1",
        "organisationId": organisation_id,
        "findingType": kind,
        "lineage": lineage,
        "ruleId": observation.rule_id,
        "componentIdentity": (
            observation.component_identity
            if not is_secret and not is_misconfiguration
            else None
        ),
        "installedVersion": (
            observation.installed_version
            if not is_secret and not is_misconfiguration
            else None
        ),
        "location": observation.location.fingerprint_dict(),
        "secretCategory": observation.secret_category if is_secret else None,
        "secretValueHmacSha256": (
            observation.secret_value_hmac_sha256 if is_secret else None
        ),
        "secretKeyId": observation.secret_key_id if is_secret else None,
        "licensePolicyIdentity": (_LICENSE_POLICY_IDENTITY if is_license else None),
    }
    return (
        payload,
        lineage_kind,
        result_repository_id,
        result_subject_type,
        result_subject_identity,
    )


@dataclass(frozen=True, slots=True)
class FindingIdentityV1:
    """Immutable public identity and canonical snapshot for one Finding v1."""

    finding_type: FindingType
    fingerprint_version: str
    fingerprint: str
    lineage_kind: LineageKind
    repository_id: str | None
    subject_type: str | None
    subject_identity: str | None
    _snapshot_json: str = field(repr=False)

    def __post_init__(self) -> None:
        try:
            expected_version = _FINGERPRINT_VERSIONS[self.finding_type]
            if (
                type(self.fingerprint_version) is not str
                or self.fingerprint_version != expected_version
                or type(self.fingerprint) is not str
                or _HEX_64.fullmatch(self.fingerprint) is None
                or type(self._snapshot_json) is not str
                or type(self.lineage_kind) is not str
                or self.lineage_kind not in {"repository", "immutable"}
            ):
                raise _invalid()
            parsed = cast(object, json.loads(self._snapshot_json))
            if type(parsed) is not dict:
                raise _invalid()
            snapshot = cast(dict[str, object], parsed)
            if (
                set(snapshot) != _IDENTITY_KEYS
                or snapshot.get("schemaVersion") != "finding-identity-v1"
                or snapshot.get("findingType") != self.finding_type
                or _canonical_uuid(snapshot.get("organisationId"))
                != snapshot.get("organisationId")
                or _canonical_json(snapshot) != self._snapshot_json
                or _digest(self._snapshot_json) != self.fingerprint
            ):
                raise _invalid()
            lineage_value = snapshot.get("lineage")
            if type(lineage_value) is not dict:
                raise _invalid()
            lineage = cast(dict[str, object], lineage_value)
            if lineage.get("kind") != self.lineage_kind:
                raise _invalid()
            if self.lineage_kind == "repository":
                if (
                    set(lineage) != {"kind", "repositoryId"}
                    or self.repository_id != lineage.get("repositoryId")
                    or _canonical_uuid(self.repository_id) != self.repository_id
                    or self.subject_type is not None
                    or self.subject_identity is not None
                ):
                    raise _invalid()
            else:
                if (
                    set(lineage) != {"kind", "subjectType", "subjectIdentity"}
                    or self.repository_id is not None
                    or self.subject_type != lineage.get("subjectType")
                    or self.subject_identity != lineage.get("subjectIdentity")
                    or not _valid_subject(self.subject_type, self.subject_identity)
                ):
                    raise _invalid()
        except FindingCorrelationError:
            raise
        except Exception:
            raise _invalid() from None

    def as_dict(self) -> dict[str, object]:
        """Return a fresh mutable copy of the immutable canonical snapshot."""

        try:
            parsed = json.loads(self._snapshot_json)
        except Exception:
            raise _invalid() from None
        if type(parsed) is not dict:
            raise _invalid()
        return cast(dict[str, object], parsed)


def build_finding_identity(
    observation: NormalizedObservation,
    *,
    organisation_id: str,
    repository_id: str | None = None,
) -> FindingIdentityV1:
    """Build a typed canonical identity without scanner metadata or branch state."""

    checked_observation = _validate_observation(observation)
    try:
        checked_organisation_id = _canonical_uuid(organisation_id)
        (
            payload,
            lineage_kind,
            result_repository_id,
            result_subject_type,
            result_subject_identity,
        ) = _identity_payload(
            checked_observation,
            organisation_id=checked_organisation_id,
            repository_id=repository_id,
        )
        canonical = _canonical_json(payload)
        finding_type = cast(FindingType, checked_observation.finding_type)
        return FindingIdentityV1(
            finding_type=finding_type,
            fingerprint_version=_FINGERPRINT_VERSIONS[finding_type],
            fingerprint=_digest(canonical),
            lineage_kind=lineage_kind,
            repository_id=result_repository_id,
            subject_type=result_subject_type,
            subject_identity=result_subject_identity,
            _snapshot_json=canonical,
        )
    except FindingCorrelationError:
        raise
    except Exception:
        raise _invalid() from None


def finding_metadata_snapshot(
    observation: NormalizedObservation,
) -> dict[str, object]:
    """Return the safe, scanner-facing metadata snapshot used by lifecycle events."""

    checked_observation = _validate_observation(observation)
    try:
        return {
            "schemaVersion": "finding-metadata-v1",
            "scannerSeverity": checked_observation.scanner_severity,
            "title": checked_observation.title,
            "description": checked_observation.description,
            "fixedVersions": list(checked_observation.fixed_versions),
            "references": list(checked_observation.references),
            "location": checked_observation.location.as_dict(),
        }
    except Exception:
        raise _invalid() from None


def finding_metadata_digest(observation: NormalizedObservation) -> str:
    """Return the bare SHA-256 digest of the canonical metadata snapshot."""

    try:
        return _digest(_canonical_json(finding_metadata_snapshot(observation)))
    except FindingCorrelationError:
        raise
    except Exception:
        raise _invalid() from None
