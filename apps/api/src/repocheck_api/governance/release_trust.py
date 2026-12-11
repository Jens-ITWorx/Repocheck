"""Bounded retained trust facts for deterministic release policy v2.

The API assembles these facts from tenant-owned E02 records. They are never
accepted as a caller's assertion of trust. Replay reads this snapshot rather
than applying today's key state to an earlier release decision.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import cast

from .policy_core import PolicyDefinitionError, instant_text, parse_instant

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
TRUST_RESULTS = ("trusted", "untrusted", "unverified")
ROOT_STATES = ("active", "key_revoked", "key_expired", "key_not_yet_valid", "missing")


def _invalid() -> PolicyDefinitionError:
    return PolicyDefinitionError("Release trust snapshot is invalid.")


@dataclass(frozen=True, slots=True)
class ReleaseTrustV2:
    provenance_id: str
    evidence_id: str
    statement_digest: str
    evidence_digest: str
    subject_binding: str
    builder_id: str | None
    verification_id: str | None
    verification_result: str | None
    signature_valid: bool
    verified_at: datetime | None
    verifier_version: str | None
    trust_root_id: str | None
    key_id: str | None
    root_state: str | None
    root_builder_allowed: bool
    root_key_matches: bool

    @classmethod
    def from_dict(cls, value: object) -> ReleaseTrustV2:
        keys = {
            "provenanceId",
            "evidenceId",
            "statementDigest",
            "evidenceDigest",
            "subjectBinding",
            "builderId",
            "verificationId",
            "verificationResult",
            "signatureValid",
            "verifiedAt",
            "verifierVersion",
            "trustRootId",
            "keyId",
            "rootState",
            "rootBuilderAllowed",
            "rootKeyMatches",
        }
        if type(value) is not dict or set(value) != keys:
            raise _invalid()
        raw = cast(dict[str, object], value)
        for key in ("provenanceId", "evidenceId", "verificationId", "trustRootId"):
            item = raw[key]
            if item is None and key in ("verificationId", "trustRootId"):
                continue
            if type(item) is not str or not _UUID.fullmatch(item):
                raise _invalid()
        for key in ("statementDigest", "evidenceDigest", "keyId"):
            item = raw[key]
            if item is None and key == "keyId":
                continue
            if type(item) is not str or not _DIGEST.fullmatch(item):
                raise _invalid()
        for key, maximum in (("builderId", 2048), ("verifierVersion", 64)):
            item = raw[key]
            if item is not None and (
                type(item) is not str or not 0 < len(item) <= maximum
            ):
                raise _invalid()
        if raw["subjectBinding"] not in ("statement_subject", "uploader_declared"):
            raise _invalid()
        for key in ("signatureValid", "rootBuilderAllowed", "rootKeyMatches"):
            if type(raw[key]) is not bool:
                raise _invalid()
        verified = raw["verificationId"] is not None
        if verified != (raw["verifiedAt"] is not None) or verified != (
            raw["verifierVersion"] is not None
        ):
            raise _invalid()
        if raw["verificationResult"] not in (TRUST_RESULTS if verified else (None,)):
            raise _invalid()
        if not verified and (
            raw["signatureValid"]
            or raw["trustRootId"] is not None
            or raw["keyId"] is not None
        ):
            raise _invalid()
        if (raw["trustRootId"] is None) != (raw["keyId"] is None):
            raise _invalid()
        if raw["rootState"] not in (
            ROOT_STATES if raw["trustRootId"] is not None else (None,)
        ):
            raise _invalid()
        if raw["trustRootId"] is None and (
            raw["rootBuilderAllowed"] or raw["rootKeyMatches"]
        ):
            raise _invalid()
        if raw["verificationResult"] == "trusted" and (
            not raw["signatureValid"] or raw["trustRootId"] is None
        ):
            raise _invalid()
        return cls(
            provenance_id=cast(str, raw["provenanceId"]),
            evidence_id=cast(str, raw["evidenceId"]),
            statement_digest=cast(str, raw["statementDigest"]),
            evidence_digest=cast(str, raw["evidenceDigest"]),
            subject_binding=cast(str, raw["subjectBinding"]),
            builder_id=cast(str | None, raw["builderId"]),
            verification_id=cast(str | None, raw["verificationId"]),
            verification_result=cast(str | None, raw["verificationResult"]),
            signature_valid=cast(bool, raw["signatureValid"]),
            verified_at=None
            if raw["verifiedAt"] is None
            else parse_instant(raw["verifiedAt"]),
            verifier_version=cast(str | None, raw["verifierVersion"]),
            trust_root_id=cast(str | None, raw["trustRootId"]),
            key_id=cast(str | None, raw["keyId"]),
            root_state=cast(str | None, raw["rootState"]),
            root_builder_allowed=cast(bool, raw["rootBuilderAllowed"]),
            root_key_matches=cast(bool, raw["rootKeyMatches"]),
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "provenanceId": self.provenance_id,
            "evidenceId": self.evidence_id,
            "statementDigest": self.statement_digest,
            "evidenceDigest": self.evidence_digest,
            "subjectBinding": self.subject_binding,
            "builderId": self.builder_id,
            "verificationId": self.verification_id,
            "verificationResult": self.verification_result,
            "signatureValid": self.signature_valid,
            "verifiedAt": None
            if self.verified_at is None
            else instant_text(self.verified_at),
            "verifierVersion": self.verifier_version,
            "trustRootId": self.trust_root_id,
            "keyId": self.key_id,
            "rootState": self.root_state,
            "rootBuilderAllowed": self.root_builder_allowed,
            "rootKeyMatches": self.root_key_matches,
        }

    def signature_failure(self, as_of: datetime) -> str | None:
        if self.subject_binding != "statement_subject":
            return "provenance_subject_unbound"
        if self.verification_id is None:
            return "signature_unverified"
        if self.verified_at is None or self.verified_at > as_of:
            return "verification_in_future"
        if self.verifier_version != "dsse-key-v1":
            return "signature_profile_unsupported"
        if not self.signature_valid:
            return "signature_invalid_or_unknown"
        if self.root_state not in (None, "active"):
            return (
                "trust_root_missing"
                if self.root_state == "missing"
                else self.root_state
            )
        if not self.root_key_matches or self.trust_root_id is None:
            return "trust_root_mismatch"
        if not self.root_builder_allowed:
            return "builder_not_allowed"
        if self.verification_result != "trusted":
            return "signature_untrusted"
        return None
