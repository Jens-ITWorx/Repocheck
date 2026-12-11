"""Typed, versioned policy definitions and a pure, deterministic evaluator (G01).

Nothing here reads the database, the clock or the environment. A decision is a
function of exactly one definition and one recorded input; the same pair always
yields the same result and digest, which is what makes an old decision
reproducible after newer policy versions are activated.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, cast

type Effect = Literal["off", "warn", "block"]
type Outcome = Literal["off", "pass", "warn", "block"]
type Decision = Literal["pass", "warn", "block"]

DEFINITION_SCHEMA = "vulnweave-policy-v1"
INPUT_SCHEMA = "policy-input-v1"
RESULT_SCHEMA = "policy-result-v1"
POLICY_KINDS = ("pull_request",)
DECISIONS: tuple[Decision, ...] = ("pass", "warn", "block")
EFFECTS: tuple[Effect, ...] = ("off", "warn", "block")
FINDING_RULES = (
    "newSecrets",
    "newKnownExploited",
    "newCritical",
    "newHigh",
    "newImmediateRisk",
    "unknownIntelligence",
    "expiredException",
)
RULES = (*FINDING_RULES, "evidence")
# Findings introduced by the target: new since the baseline or regressed.
INTRODUCED = ("new", "regressed")
FINDING_TYPES = ("vulnerability", "misconfiguration", "secret", "license")
SEVERITIES = ("unknown", "low", "medium", "high", "critical")
RISK_BANDS = ("low", "moderate", "high", "severe", "immediate")
EVIDENCE_REASONS = (
    "target_scan_not_completed",
    "baseline_scan_not_completed",
    "comparison_not_authoritative",
    "target_evidence_stale",
    "input_truncated",
)
MAX_INTRODUCED = 1000
MAX_LISTED_VIOLATIONS = 100
MAX_EVIDENCE_AGE_HOURS = 24 * 90
_VERSION = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z")
_BUILTIN_NAMESPACE = uuid.UUID("5c4bd1a3-9f37-5e0b-8d55-6a0b6e1c2f10")


class PolicyDefinitionError(ValueError):
    """A definition or input does not match its exact typed schema."""


def _invalid() -> PolicyDefinitionError:
    return PolicyDefinitionError("Policy definition or input is invalid.")


def canonical_json(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def digest(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def instant_text(value: datetime) -> str:
    if not isinstance(value, datetime):
        raise _invalid()
    utc = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_instant(value: object) -> datetime:
    if type(value) is not str or not _INSTANT.fullmatch(value):
        raise _invalid()
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def _exact(value: object, keys: frozenset[str]) -> dict[str, object]:
    if type(value) is not dict or set(cast(dict[str, object], value)) != keys:
        raise _invalid()
    return cast(dict[str, object], value)


def _choice[T: str](value: object, allowed: tuple[T, ...]) -> T:
    if type(value) is not str or value not in allowed:
        raise _invalid()
    return cast(T, value)


def _uuid(value: object) -> str:
    if type(value) is not str:
        raise _invalid()
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise _invalid() from None
    if str(parsed) != value:
        raise _invalid()
    return value


def _optional_uuid(value: object) -> str | None:
    return None if value is None else _uuid(value)


def _bool(value: object) -> bool:
    if type(value) is not bool:
        raise _invalid()
    return value


@dataclass(frozen=True, slots=True)
class RuleV1:
    effect: Effect
    waivable: bool

    def as_dict(self) -> dict[str, object]:
        return {"effect": self.effect, "waivable": self.waivable}


@dataclass(frozen=True, slots=True)
class PolicyDefinitionV1:
    """One immutable policy version. All rules are explicit; none is implied."""

    kind: str
    version: str
    title: str
    rules: dict[str, RuleV1]
    evidence_effect: Effect
    max_evidence_age_hours: int

    @classmethod
    def from_dict(cls, value: object) -> PolicyDefinitionV1:
        raw = _exact(
            value, frozenset({"schemaVersion", "kind", "version", "title", "rules"})
        )
        if raw["schemaVersion"] != DEFINITION_SCHEMA:
            raise _invalid()
        kind = _choice(raw["kind"], POLICY_KINDS)
        version = raw["version"]
        if type(version) is not str or not _VERSION.fullmatch(version):
            raise _invalid()
        title = raw["title"]
        if (
            type(title) is not str
            or not 1 <= len(title) <= 120
            or title != title.strip()
        ):
            raise _invalid()
        rules = _exact(raw["rules"], frozenset(RULES))
        parsed: dict[str, RuleV1] = {}
        for key in FINDING_RULES:
            rule = _exact(rules[key], frozenset({"effect", "waivable"}))
            parsed[key] = RuleV1(
                effect=_choice(rule["effect"], EFFECTS),
                waivable=_bool(rule["waivable"]),
            )
        evidence = _exact(rules["evidence"], frozenset({"effect", "maxAgeHours"}))
        age = evidence["maxAgeHours"]
        if type(age) is not int or not 1 <= age <= MAX_EVIDENCE_AGE_HOURS:
            raise _invalid()
        # Missing evidence can warn or block; it can never be switched off.
        if evidence["effect"] not in ("warn", "block"):
            raise _invalid()
        return cls(
            kind=kind,
            version=version,
            title=title,
            rules=parsed,
            evidence_effect=cast(Effect, evidence["effect"]),
            max_evidence_age_hours=age,
        )

    def as_dict(self) -> dict[str, object]:
        rules: dict[str, object] = {
            key: self.rules[key].as_dict() for key in FINDING_RULES
        }
        rules["evidence"] = {
            "effect": self.evidence_effect,
            "maxAgeHours": self.max_evidence_age_hours,
        }
        return {
            "schemaVersion": DEFINITION_SCHEMA,
            "kind": self.kind,
            "version": self.version,
            "title": self.title,
            "rules": rules,
        }

    @property
    def digest(self) -> str:
        return digest(self.as_dict())


def _definition(
    version: str,
    title: str,
    effects: dict[str, tuple[Effect, bool]],
    evidence: Effect,
    max_age_hours: int,
) -> PolicyDefinitionV1:
    return PolicyDefinitionV1(
        kind="pull_request",
        version=version,
        title=title,
        rules={key: RuleV1(*effects[key]) for key in FINDING_RULES},
        evidence_effect=evidence,
        max_evidence_age_hours=max_age_hours,
    )


# risk-and-policy-model.md "Baseline PR policy v1": block new secrets, new
# known-exploited, new critical and immediate-risk findings, expired exceptions
# and missing or stale evidence; warn new highs; never block baseline debt.
BUILTIN_DEFINITIONS: tuple[PolicyDefinitionV1, ...] = (
    _definition(
        "pull-request-v1",
        "Baseline pull request policy",
        {
            "newSecrets": ("block", False),
            "newKnownExploited": ("block", True),
            "newCritical": ("block", True),
            "newHigh": ("warn", True),
            "newImmediateRisk": ("block", True),
            "unknownIntelligence": ("warn", True),
            "expiredException": ("block", False),
        },
        "block",
        168,
    ),
    # A rollout profile: the same checks, reported without blocking.
    _definition(
        "pull-request-observe-v1",
        "Baseline pull request policy (observe only)",
        {
            "newSecrets": ("warn", False),
            "newKnownExploited": ("warn", True),
            "newCritical": ("warn", True),
            "newHigh": ("warn", True),
            "newImmediateRisk": ("warn", True),
            "unknownIntelligence": ("off", True),
            "expiredException": ("warn", False),
        },
        "warn",
        168,
    ),
)
DEFAULT_VERSION = "pull-request-v1"


def builtin_id(version: str) -> str:
    return str(uuid.uuid5(_BUILTIN_NAMESPACE, version))


@dataclass(frozen=True, slots=True)
class FindingInputV1:
    finding_id: str
    finding_type: str
    classification: str
    severity: str
    risk_band: str | None
    risk_evaluation_id: str | None
    known_exploited: bool | None
    exception_id: str | None
    exception_expires_at: datetime | None

    @classmethod
    def from_dict(cls, value: object) -> FindingInputV1:
        raw = _exact(
            value,
            frozenset(
                {
                    "findingId",
                    "type",
                    "classification",
                    "severity",
                    "riskBand",
                    "riskEvaluationId",
                    "knownExploited",
                    "exception",
                }
            ),
        )
        band = raw["riskBand"]
        known = raw["knownExploited"]
        evaluation = _optional_uuid(raw["riskEvaluationId"])
        if (band is None) != (evaluation is None) or (
            known is not None and type(known) is not bool
        ):
            raise _invalid()
        exception = raw["exception"]
        exception_id: str | None = None
        expires: datetime | None = None
        if exception is not None:
            item = _exact(exception, frozenset({"exceptionId", "expiresAt"}))
            exception_id = _uuid(item["exceptionId"])
            expires = parse_instant(item["expiresAt"])
        return cls(
            finding_id=_uuid(raw["findingId"]),
            finding_type=_choice(raw["type"], FINDING_TYPES),
            classification=_choice(raw["classification"], INTRODUCED),
            severity=_choice(raw["severity"], SEVERITIES),
            risk_band=None if band is None else _choice(band, RISK_BANDS),
            risk_evaluation_id=evaluation,
            known_exploited=cast(bool | None, known),
            exception_id=exception_id,
            exception_expires_at=expires,
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "findingId": self.finding_id,
            "type": self.finding_type,
            "classification": self.classification,
            "severity": self.severity,
            "riskBand": self.risk_band,
            "riskEvaluationId": self.risk_evaluation_id,
            "knownExploited": self.known_exploited,
            "exception": None
            if self.exception_id is None or self.exception_expires_at is None
            else {
                "exceptionId": self.exception_id,
                "expiresAt": instant_text(self.exception_expires_at),
            },
        }


@dataclass(frozen=True, slots=True)
class PolicyInputV1:
    """Everything a decision may depend on, recorded before evaluation.

    ``introduced`` lists the target's new and regressed Findings in id order;
    baseline debt (unchanged or changed Findings) is not policy input.
    """

    as_of: datetime
    target_scan_id: str
    baseline_scan_id: str
    repository_id: str | None
    target_status: str
    baseline_status: str
    target_completed_at: datetime | None
    comparison_status: str | None
    comparison_reasons: tuple[str, ...]
    introduced: tuple[FindingInputV1, ...]
    introduced_truncated: bool

    @classmethod
    def from_dict(cls, value: object) -> PolicyInputV1:
        raw = _exact(
            value,
            frozenset(
                {
                    "schemaVersion",
                    "asOf",
                    "targetScanId",
                    "baselineScanId",
                    "repositoryId",
                    "targetStatus",
                    "baselineStatus",
                    "targetCompletedAt",
                    "comparison",
                    "introduced",
                    "introducedTruncated",
                }
            ),
        )
        if raw["schemaVersion"] != INPUT_SCHEMA:
            raise _invalid()
        comparison = raw["comparison"]
        status: str | None = None
        reasons: tuple[str, ...] = ()
        if comparison is not None:
            item = _exact(comparison, frozenset({"status", "reasons"}))
            status = _choice(item["status"], ("authoritative", "observed_only"))
            raw_reasons = item["reasons"]
            if type(raw_reasons) is not list or len(raw_reasons) > 16:
                raise _invalid()
            reasons = tuple(
                _choice(
                    reason,
                    (
                        "coverage_not_authoritative",
                        "order_unproven",
                        "scope_mismatch",
                        "target_not_after_baseline",
                    ),
                )
                for reason in raw_reasons
            )
            if (status == "authoritative") != (not reasons):
                raise _invalid()
        introduced = raw["introduced"]
        if type(introduced) is not list or len(introduced) > MAX_INTRODUCED:
            raise _invalid()
        findings = tuple(FindingInputV1.from_dict(item) for item in introduced)
        ids = [item.finding_id for item in findings]
        if ids != sorted(set(ids)):
            raise _invalid()
        completed = raw["targetCompletedAt"]
        result = cls(
            as_of=parse_instant(raw["asOf"]),
            target_scan_id=_uuid(raw["targetScanId"]),
            baseline_scan_id=_uuid(raw["baselineScanId"]),
            repository_id=_optional_uuid(raw["repositoryId"]),
            target_status=_choice(
                raw["targetStatus"], ("accepted", "processing", "completed", "failed")
            ),
            baseline_status=_choice(
                raw["baselineStatus"], ("accepted", "processing", "completed", "failed")
            ),
            target_completed_at=None if completed is None else parse_instant(completed),
            comparison_status=status,
            comparison_reasons=reasons,
            introduced=findings,
            introduced_truncated=_bool(raw["introducedTruncated"]),
        )
        # A comparison exists exactly when both scans completed.
        both = (
            result.target_status == "completed"
            and result.baseline_status == "completed"
        )
        if (comparison is not None) != both or (findings and not both):
            raise _invalid()
        if result.target_scan_id == result.baseline_scan_id:
            raise _invalid()
        return result

    def as_dict(self) -> dict[str, object]:
        return {
            "schemaVersion": INPUT_SCHEMA,
            "asOf": instant_text(self.as_of),
            "targetScanId": self.target_scan_id,
            "baselineScanId": self.baseline_scan_id,
            "repositoryId": self.repository_id,
            "targetStatus": self.target_status,
            "baselineStatus": self.baseline_status,
            "targetCompletedAt": None
            if self.target_completed_at is None
            else instant_text(self.target_completed_at),
            "comparison": None
            if self.comparison_status is None
            else {
                "status": self.comparison_status,
                "reasons": list(self.comparison_reasons),
            },
            "introduced": [item.as_dict() for item in self.introduced],
            "introducedTruncated": self.introduced_truncated,
        }

    @property
    def digest(self) -> str:
        return digest(self.as_dict())


def _strongest(outcomes: list[str]) -> Decision:
    if "block" in outcomes:
        return "block"
    return "warn" if "warn" in outcomes else "pass"


def _finding_reasons(item: FindingInputV1) -> dict[str, str]:
    """Which finding rules ``item`` violates, with a fixed reason code."""
    reasons: dict[str, str] = {}
    if item.finding_type == "secret":
        reasons["newSecrets"] = "new_secret"
    if item.known_exploited is True:
        reasons["newKnownExploited"] = "known_exploited"
    if item.finding_type in ("vulnerability", "misconfiguration"):
        if item.severity == "critical":
            reasons["newCritical"] = "critical_severity"
        elif item.severity == "high":
            reasons["newHigh"] = "high_severity"
    if item.risk_band == "immediate":
        reasons["newImmediateRisk"] = "immediate_risk"
    # Absence of intelligence is never proof of safety.
    if item.finding_type == "vulnerability" and item.known_exploited is None:
        reasons["unknownIntelligence"] = (
            "risk_not_evaluated" if item.risk_evaluation_id is None else "kev_unknown"
        )
    return reasons


def evaluate(
    definition: PolicyDefinitionV1, inputs: PolicyInputV1
) -> dict[str, object]:
    """Evaluate raw rules, then apply only valid in-scope exceptions.

    Both the pre-exception and the final outcome are recorded, so a waiver never
    hides the rule it waived. Exceptions are valid only while ``expiresAt`` is
    after ``asOf``; an expired exception waives nothing.
    """
    violations: dict[str, list[dict[str, object]]] = {key: [] for key in RULES}
    for item in inputs.introduced:
        valid = (
            item.exception_expires_at is not None
            and item.exception_expires_at > inputs.as_of
        )
        if item.exception_id is not None and not valid:
            violations["expiredException"].append(
                {
                    "findingId": item.finding_id,
                    "reason": "exception_expired",
                    "waivedByExceptionId": None,
                }
            )
        for rule, reason in _finding_reasons(item).items():
            waiver = (
                item.exception_id if valid and definition.rules[rule].waivable else None
            )
            violations[rule].append(
                {
                    "findingId": item.finding_id,
                    "reason": reason,
                    "waivedByExceptionId": waiver,
                }
            )
    evidence = violations["evidence"]
    if inputs.target_status != "completed":
        evidence.append(_scan_violation("target_scan_not_completed"))
    if inputs.baseline_status != "completed":
        evidence.append(_scan_violation("baseline_scan_not_completed"))
    if inputs.comparison_status == "observed_only":
        evidence.append(_scan_violation("comparison_not_authoritative"))
    if (
        inputs.target_completed_at is not None
        and inputs.as_of - inputs.target_completed_at
        > timedelta(hours=definition.max_evidence_age_hours)
    ):
        evidence.append(_scan_violation("target_evidence_stale"))
    if inputs.introduced_truncated:
        evidence.append(_scan_violation("input_truncated"))

    rules: list[dict[str, object]] = []
    for key in RULES:
        effect = (
            definition.evidence_effect
            if key == "evidence"
            else definition.rules[key].effect
        )
        found = violations[key]
        if effect == "off":
            pre, post = "off", "off"
        else:
            pre = effect if found else "pass"
            post = (
                effect
                if any(item["waivedByExceptionId"] is None for item in found)
                else "pass"
            )
        found.sort(key=lambda item: (str(item["findingId"] or ""), str(item["reason"])))
        rules.append(
            {
                "rule": key,
                "effect": effect,
                "waivable": False
                if key == "evidence"
                else definition.rules[key].waivable,
                "preExceptionOutcome": pre,
                "outcome": post,
                "violationCount": len(found),
                "waivedCount": sum(1 for item in found if item["waivedByExceptionId"]),
                "violations": found[:MAX_LISTED_VIOLATIONS],
                "violationsTruncated": len(found) > MAX_LISTED_VIOLATIONS,
            }
        )
    return {
        "schemaVersion": RESULT_SCHEMA,
        "preExceptionDecision": _strongest(
            [str(rule["preExceptionOutcome"]) for rule in rules]
        ),
        "decision": _strongest([str(rule["outcome"]) for rule in rules]),
        "rules": rules,
    }


def _scan_violation(reason: str) -> dict[str, object]:
    return {"findingId": None, "reason": reason, "waivedByExceptionId": None}


def evaluation_digest(definition_digest: str, input_digest: str, result: object) -> str:
    if not _HEX.fullmatch(definition_digest) or not _HEX.fullmatch(input_digest):
        raise _invalid()
    return digest(
        {
            "definitionDigest": definition_digest,
            "inputDigest": input_digest,
            "result": result,
        }
    )
