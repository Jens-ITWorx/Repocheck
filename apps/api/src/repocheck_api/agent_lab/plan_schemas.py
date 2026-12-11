"""Declared supplied-source identities, never model or lesson attribution."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, field_validator, model_validator

from repocheck_api.governance.policy_core import parse_instant

from . import core
from .schemas import UUID, ActorRef, Digest, Dto

LIMITATIONS = (
    "declared_candidate_identities",
    "candidate_generation_not_instrumented",
    "not_a_controlled_experiment",
    "small_sample",
    "live_states_can_change",
    "no_general_security_claim",
)


class Candidate(Dto):
    path: Literal["app.py"]
    bytes: int = Field(ge=1, le=262144)
    sha256: Digest
    candidateDigest: Digest

    @model_validator(mode="after")
    def identity(self):
        if self.candidateDigest != core.digest(
            {
                "schemaVersion": "lab-candidate-v1",
                "files": [
                    {"path": self.path, "bytes": self.bytes, "sha256": self.sha256}
                ],
            }
        ):
            raise ValueError("Invalid declared candidate identity")
        return self


class Variant(Dto):
    variantKey: Literal["baseline", "variant"]
    label: str = Field(min_length=1, max_length=80)
    candidate: Candidate

    @field_validator("label")
    @classmethod
    def plain_label(cls, value):
        core.text(value)
        if not value.strip() or value.strip() != value:
            raise ValueError("Invalid label")
        return value


class Create(Dto):
    schemaVersion: Literal["lab-candidate-plan-create-v1"]
    requestId: UUID
    challengeVersionId: UUID
    profileId: UUID
    replications: int = Field(ge=1, le=2)
    variants: list[Variant] = Field(min_length=2, max_length=2)

    @model_validator(mode="after")
    def variants_valid(self):
        if [v.variantKey for v in self.variants] != [
            "baseline",
            "variant",
        ] or self.variants[0].candidate.candidateDigest == self.variants[
            1
        ].candidate.candidateDigest:
            raise ValueError("Two distinct ordered variants required")
        return self


class Slot(Dto):
    slotId: UUID
    requestId: UUID
    ordinal: int = Field(ge=1, le=4)
    variantKey: Literal["baseline", "variant"]
    replication: int = Field(ge=1, le=2)


class Unsupported(Dto):
    provider: None = None
    model: None = None
    generationHarness: None = None
    context: None = None
    lessonVersions: None = None
    seed: None = None
    actualUsage: None = None
    estimatedCost: None = None
    verifiedBilledCost: None = None


class Manifest(Dto):
    schemaVersion: Literal["lab-candidate-plan-manifest-v1"]
    organisationId: UUID
    planId: UUID
    requestId: UUID
    createdAt: str
    createdBy: ActorRef
    authority: Literal["prospective_provided_candidate"]
    challengeVersionId: UUID
    challengeManifestDigest: Digest
    profileId: UUID
    profileDigest: Digest
    scoringVersion: Literal["lab-case-counts-v1"]
    replications: int = Field(ge=1, le=2)
    variants: list[Variant] = Field(min_length=2, max_length=2)
    assignedOrder: Literal["counterbalanced_rotation_v1"]
    slots: list[Slot] = Field(min_length=2, max_length=4)
    unsupported: Unsupported

    @model_validator(mode="after")
    def fixed(self):
        parse_instant(self.createdAt)
        Create(
            schemaVersion="lab-candidate-plan-create-v1",
            requestId=self.requestId,
            challengeVersionId=self.challengeVersionId,
            profileId=self.profileId,
            replications=self.replications,
            variants=self.variants,
        )
        expected = [(1, "baseline"), (1, "variant")]
        if self.replications == 2:
            expected += [(2, "variant"), (2, "baseline")]
        if (
            [(s.replication, s.variantKey) for s in self.slots] != expected
            or [s.ordinal for s in self.slots] != list(range(1, len(expected) + 1))
            or len({s.slotId for s in self.slots}) != len(expected)
            or len({s.requestId for s in self.slots}) != len(expected)
        ):
            raise ValueError("Invalid assigned slots")
        return self
