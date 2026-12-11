"""Pure host-estate policy: retained facts in, explainable recommendations out."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from .policy_core import PolicyDefinitionError, canonical_json, digest, parse_instant

Id = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")]
Digest = Annotated[StrictStr, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
ContainerId = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]
Effect = Literal["off", "warn", "block"]
RULES = (
    "evidence",
    "knownExploited",
    "critical",
    "immediateRisk",
    "unknownIntelligence",
    "expiredException",
)
UNASSESSED = [
    "production_context",
    "internet_exposure",
    "secret",
    "misconfiguration",
    "license",
    "upgrade_availability",
    "workload_exclusions",
]
MAX_BYTES = 2 * 1024 * 1024


class Dto(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    def as_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @property
    def digest(self) -> str:
        return digest(self.as_dict())


class Rule(Dto):
    effect: Effect
    waivable: StrictBool


class EvidenceRule(Dto):
    effect: Literal["warn", "block"]
    maxScanAgeHours: int = Field(strict=True, ge=1, le=2160)


class Rules(Dto):
    evidence: EvidenceRule
    knownExploited: Rule
    critical: Rule
    immediateRisk: Rule
    unknownIntelligence: Rule
    expiredException: Rule

    @model_validator(mode="after")
    def nonwaivable(self):
        if self.expiredException.waivable or self.unknownIntelligence.waivable:
            raise ValueError("Unknown evidence and expired waivers cannot be waived")
        return self


class EstateDefinitionV1(Dto):
    schemaVersion: Literal["vulnweave-estate-policy-v1"]
    kind: Literal["estate"]
    version: Annotated[StrictStr, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
    title: Annotated[StrictStr, Field(min_length=1, max_length=120)]
    rules: Rules

    @field_validator("title")
    @classmethod
    def title_trimmed(cls, value):
        if value != value.strip():
            raise ValueError("Invalid title")
        return value

    @property
    def evidence_effect(self) -> str:
        return self.rules.evidence.effect

    @classmethod
    def from_dict(cls, value: object):
        try:
            return cls.model_validate(value)
        except ValidationError, ValueError, TypeError:
            raise PolicyDefinitionError(
                "Estate policy definition is invalid."
            ) from None


BUILTIN = EstateDefinitionV1.from_dict(
    {
        "schemaVersion": "vulnweave-estate-policy-v1",
        "kind": "estate",
        "version": "estate-v1",
        "title": "Runtime vulnerability estate policy",
        "rules": {
            "evidence": {"effect": "warn", "maxScanAgeHours": 168},
            **{
                key: {
                    "effect": "warn",
                    "waivable": key in {"knownExploited", "critical", "immediateRisk"},
                }
                for key in RULES[1:]
            },
        },
    }
)


class Timed(Dto):
    @field_validator("*", mode="after", check_fields=False)
    @classmethod
    def timestamp(cls, value, info):
        if info.field_name.endswith("At") and value is not None:
            parse_instant(value)
        return value


class Snapshot(Timed):
    snapshotId: Id
    manifestDigest: Digest
    receivedAt: StrictStr
    observedAt: StrictStr
    credentialGeneration: Id
    complete: StrictBool


class CollectorFacts(Timed):
    status: Literal["healthy", "stale", "offline", "incompatible", "revoked"]
    credentialGeneration: Id | None
    lastSeenAt: StrictStr | None


class InventoryFacts(Dto):
    freshness: Literal["fresh", "stale", "never_received"]
    lastComplete: Snapshot | None
    lastAttempt: Snapshot | None


class Attempt(Timed):
    jobId: Id
    status: Literal[
        "queued", "leased", "processing", "completed", "failed", "cancelled", "expired"
    ]
    createdAt: StrictStr
    scanId: Id | None


class ScanFacts(Timed):
    scanId: Id
    runId: Id
    attemptId: Id
    grantId: Id
    credentialGeneration: Id
    inventorySnapshotId: Id
    profileDigest: Digest
    manifestDigest: Digest
    provenanceDigest: Digest
    evidenceId: Id
    completedAt: StrictStr
    vulnerabilityCoverage: Literal["complete", "unsupported", "incomplete"]


class ExceptionFacts(Timed):
    exceptionId: Id
    expiresAt: StrictStr


class FindingFacts(Dto):
    findingId: Id
    severity: Literal["unknown", "low", "medium", "high", "critical"]
    riskBand: Literal["low", "moderate", "high", "severe", "immediate"] | None
    riskEvaluationId: Id | None
    riskEvaluationDigest: Digest | None
    riskCurrent: StrictBool
    knownExploited: StrictBool | None
    exception: ExceptionFacts | None


class ConfigFacts(Dto):
    configDigest: Digest
    workloadIds: list[ContainerId] = Field(min_length=1, max_length=512)
    scan: ScanFacts | None
    latestAttempt: Attempt | None
    findings: list[FindingFacts] = Field(max_length=1000)

    @model_validator(mode="after")
    def ordered(self):
        if self.workloadIds != sorted(set(self.workloadIds)) or [
            f.findingId for f in self.findings
        ] != sorted({f.findingId for f in self.findings}):
            raise ValueError("Facts must be sorted and unique")
        if self.scan is None and self.findings:
            raise ValueError("Findings require attributable scan")
        return self


class EstateInputV1(Timed):
    schemaVersion: Literal["estate-input-v1"]
    organisationId: Id
    collectorId: Id
    runtimeHostId: Id | None
    hostIdentity: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    assessedAt: StrictStr
    collector: CollectorFacts
    inventory: InventoryFacts
    configs: list[ConfigFacts] = Field(max_length=512)
    unassessed: list[StrictStr]

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.unassessed != UNASSESSED
            or [c.configDigest for c in self.configs]
            != sorted({c.configDigest for c in self.configs})
            or sum(len(c.findings) for c in self.configs) > 1000
        ):
            raise ValueError("Invalid bounded estate facts")
        if self.inventory.lastComplete is None and self.configs:
            raise ValueError("Workloads require retained complete inventory")
        if (
            self.inventory.lastComplete is not None
            and not self.inventory.lastComplete.complete
        ):
            raise ValueError("Complete inventory required")
        if any(
            config.scan is not None
            and config.scan.credentialGeneration != self.collector.credentialGeneration
            for config in self.configs
        ):
            raise ValueError(
                "Scan generation must match the assessed collector generation"
            )
        return self

    @classmethod
    def from_dict(cls, value: object):
        try:
            result = cls.model_validate(value)
            if len(canonical_json(result.as_dict()).encode()) > MAX_BYTES:
                raise ValueError
            return result
        except ValidationError, ValueError, TypeError, RecursionError:
            raise PolicyDefinitionError("Estate input is invalid.") from None

    def evidence_digest(self) -> str:
        value = self.as_dict()
        value.pop("assessedAt")
        return digest(value)


def evaluate_estate(
    definition: EstateDefinitionV1, inputs: EstateInputV1
) -> dict[str, Any]:
    now = parse_instant(inputs.assessedAt)
    actions: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    effects = {"off": 0, "pass": 0, "warn": 1, "block": 2}
    for key in RULES:
        rule = getattr(definition.rules, key)
        violations: list[dict[str, Any]] = []

        def add(
            code,
            recommendation,
            config=None,
            finding=None,
            *,
            _rule=rule,
            _key=key,
            _violations=violations,
        ):
            exception = None if finding is None else finding.exception
            waived = bool(
                exception is not None
                and getattr(_rule, "waivable", False)
                and parse_instant(exception.expiresAt) > now
            )
            item = {
                "ruleId": _key,
                "code": code,
                "effect": _rule.effect,
                "configDigest": None if config is None else config.configDigest,
                "workloadIds": [] if config is None else config.workloadIds,
                "findingId": None if finding is None else finding.findingId,
                "scanId": None
                if config is None or config.scan is None
                else config.scan.scanId,
                "exceptionId": None if exception is None else exception.exceptionId,
                "waived": waived,
                "recommendation": recommendation,
            }
            item["actionId"] = digest(item)
            _violations.append(item)

        if rule.effect != "off":
            if key == "evidence":
                if inputs.collector.status != "healthy":
                    add("collector_" + inputs.collector.status, "refresh_inventory")
                if inputs.inventory.freshness != "fresh":
                    add("inventory_" + inputs.inventory.freshness, "refresh_inventory")
                if (
                    inputs.inventory.lastAttempt is not None
                    and not inputs.inventory.lastAttempt.complete
                ):
                    add("latest_inventory_incomplete", "refresh_inventory")
                for config in inputs.configs:
                    scan = config.scan
                    if scan is None:
                        add("scan_missing", "scan_image", config)
                    else:
                        age = now - parse_instant(scan.completedAt)
                        if age < timedelta(0) or age >= timedelta(
                            hours=definition.rules.evidence.maxScanAgeHours
                        ):
                            add("scan_stale", "scan_image", config)
                        if scan.vulnerabilityCoverage != "complete":
                            add(
                                "vulnerability_coverage_incomplete",
                                "scan_image",
                                config,
                            )
                    latest = config.latestAttempt
                    if (
                        latest is not None
                        and (scan is None or latest.scanId != scan.scanId)
                        and latest.status != "completed"
                    ):
                        add("latest_scan_" + latest.status, "scan_image", config)
            else:
                for config in inputs.configs:
                    for finding in config.findings:
                        applies = {
                            "knownExploited": finding.knownExploited is True
                            and finding.riskCurrent,
                            "critical": finding.severity == "critical",
                            "immediateRisk": finding.riskBand == "immediate"
                            and finding.riskCurrent,
                            "unknownIntelligence": finding.knownExploited is None
                            or not finding.riskCurrent,
                            "expiredException": finding.exception is not None
                            and parse_instant(finding.exception.expiresAt) <= now,
                        }[key]
                        if applies:
                            add(
                                {
                                    "knownExploited": "known_exploited",
                                    "critical": "critical_vulnerability",
                                    "immediateRisk": "immediate_risk",
                                    "unknownIntelligence": "intelligence_unknown",
                                    "expiredException": "exception_expired",
                                }[key],
                                "review_exception"
                                if key == "expiredException"
                                else "refresh_intelligence"
                                if key == "unknownIntelligence"
                                else "review_finding",
                                config,
                                finding,
                            )
        raw = rule.effect if violations else "off" if rule.effect == "off" else "pass"
        effective = (
            rule.effect
            if any(not item["waived"] for item in violations)
            else "off"
            if rule.effect == "off"
            else "pass"
        )
        rules.append(
            {
                "ruleId": key,
                "effect": rule.effect,
                "outcome": effective,
                "preExceptionOutcome": raw,
                "violationCount": len(violations),
                "waivedCount": sum(item["waived"] for item in violations),
            }
        )
        actions.extend(violations)
    if len(actions) > 1000:
        raise PolicyDefinitionError("Estate action budget exceeded.")
    decision = max((r["outcome"] for r in rules), key=lambda x: effects[x])
    pre = max((r["preExceptionOutcome"] for r in rules), key=lambda x: effects[x])
    return {
        "schemaVersion": "estate-result-v1",
        "decision": "pass" if effects[decision] == 0 else decision,
        "preExceptionDecision": "pass" if effects[pre] == 0 else pre,
        "rules": rules,
        "actions": actions,
        "assessmentScope": "vulnerability_only",
        "overallClean": None,
    }
