"""Typed release policy and a pure readiness evaluator for one artifact digest (G03).

Like ``policy_core``: no database, clock or environment. A release decision is
a function of one definition and one recorded input; the input carries the
evaluation instant, so exception expiry and evidence age are reproducible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import cast

from .policy_core import (
    EFFECTS,
    FINDING_TYPES,
    MAX_EVIDENCE_AGE_HOURS,
    MAX_LISTED_VIOLATIONS,
    RISK_BANDS,
    SEVERITIES,
    Effect,
    PolicyDefinitionError,
    RuleV1,
    digest,
    instant_text,
    parse_instant,
)
from .release_trust import ReleaseTrustV2

DEFINITION_SCHEMA = "vulnweave-release-policy-v1"
TRUST_DEFINITION_SCHEMA = "vulnweave-release-policy-v2"
INPUT_SCHEMA = "release-input-v1"
TRUST_INPUT_SCHEMA = "release-input-v2"
RESULT_SCHEMA = "release-result-v1"
FINDING_RULES = ("secrets", "knownExploited", "immediateRisk", "expiredException")
RULES = (*FINDING_RULES, "sbom", "evidence", "provenance", "signature")
COVERAGE_CLASSES = ("complete", "unsupported", "incomplete")
# Types whose absence must be proven for a release, where the target supports it.
REQUIRED_COVERAGE = ("vulnerability", "secret")
MAX_FINDINGS = 1000
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


def _invalid() -> PolicyDefinitionError:
    return PolicyDefinitionError("Release policy definition or input is invalid.")


def _exact(value: object, keys: frozenset[str]) -> dict[str, object]:
    if type(value) is not dict or set(cast(dict[str, object], value)) != keys:
        raise _invalid()
    return cast(dict[str, object], value)


def _choice[T: str](value: object, allowed: tuple[T, ...]) -> T:
    if type(value) is not str or value not in allowed:
        raise _invalid()
    return cast(T, value)


def _uuid(value: object) -> str:
    if type(value) is not str or not _UUID.fullmatch(value):
        raise _invalid()
    return value


def _optional_uuid(value: object) -> str | None:
    return None if value is None else _uuid(value)


def valid_digest(value: object) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class ReleaseDefinitionV1:
    """Versioned release policy; v1 retains its original off trust rules."""

    kind: str
    version: str
    title: str
    rules: dict[str, RuleV1]
    sbom_effect: Effect
    evidence_effect: Effect
    max_evidence_age_hours: int
    schema_version: str = DEFINITION_SCHEMA
    provenance_effect: Effect = "off"
    signature_effect: Effect = "off"

    @property
    def input_schema(self) -> str:
        return (
            TRUST_INPUT_SCHEMA
            if self.schema_version == TRUST_DEFINITION_SCHEMA
            else INPUT_SCHEMA
        )

    @classmethod
    def from_dict(cls, value: object) -> ReleaseDefinitionV1:
        raw = _exact(
            value, frozenset({"schemaVersion", "kind", "version", "title", "rules"})
        )
        if (
            raw["schemaVersion"] not in (DEFINITION_SCHEMA, TRUST_DEFINITION_SCHEMA)
            or raw["kind"] != "release"
        ):
            raise _invalid()
        version, title = raw["version"], raw["title"]
        if type(version) is not str or not re.fullmatch(
            r"[a-z0-9][a-z0-9._-]{0,63}", version
        ):
            raise _invalid()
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
            if type(rule["waivable"]) is not bool:
                raise _invalid()
            parsed[key] = RuleV1(_choice(rule["effect"], EFFECTS), rule["waivable"])
        if parsed["secrets"].waivable or parsed["expiredException"].waivable:
            # A secret in a release or an expired waiver is never itself waivable.
            raise _invalid()
        sbom = _exact(rules["sbom"], frozenset({"effect"}))
        evidence = _exact(rules["evidence"], frozenset({"effect", "maxAgeHours"}))
        age = evidence["maxAgeHours"]
        if type(age) is not int or not 1 <= age <= MAX_EVIDENCE_AGE_HOURS:
            raise _invalid()
        if evidence["effect"] not in ("warn", "block"):
            raise _invalid()
        trust_effects = {}
        for key in ("provenance", "signature"):
            effect = _choice(
                _exact(rules[key], frozenset({"effect"}))["effect"], EFFECTS
            )
            if raw["schemaVersion"] == DEFINITION_SCHEMA and effect != "off":
                raise _invalid()
            trust_effects[key] = effect
        return cls(
            kind="release",
            version=version,
            title=title,
            rules=parsed,
            sbom_effect=_choice(sbom["effect"], EFFECTS),
            evidence_effect=cast(Effect, evidence["effect"]),
            max_evidence_age_hours=age,
            schema_version=cast(str, raw["schemaVersion"]),
            provenance_effect=trust_effects["provenance"],
            signature_effect=trust_effects["signature"],
        )

    def as_dict(self) -> dict[str, object]:
        rules: dict[str, object] = {
            key: self.rules[key].as_dict() for key in FINDING_RULES
        }
        rules["sbom"] = {"effect": self.sbom_effect}
        rules["evidence"] = {
            "effect": self.evidence_effect,
            "maxAgeHours": self.max_evidence_age_hours,
        }
        rules["provenance"] = {"effect": self.provenance_effect}
        rules["signature"] = {"effect": self.signature_effect}
        return {
            "schemaVersion": self.schema_version,
            "kind": self.kind,
            "version": self.version,
            "title": self.title,
            "rules": rules,
        }

    @property
    def digest(self) -> str:
        return digest(self.as_dict())


RELEASE_BUILTINS: tuple[ReleaseDefinitionV1, ...] = (
    ReleaseDefinitionV1(
        kind="release",
        version="release-v1",
        title="Production release policy",
        rules={
            "secrets": RuleV1("block", False),
            "knownExploited": RuleV1("block", True),
            "immediateRisk": RuleV1("block", True),
            "expiredException": RuleV1("block", False),
        },
        sbom_effect="block",
        evidence_effect="block",
        max_evidence_age_hours=168,
    ),
    ReleaseDefinitionV1(
        kind="release",
        version="release-observe-v1",
        title="Production release policy (observe only)",
        rules={
            "secrets": RuleV1("warn", False),
            "knownExploited": RuleV1("warn", True),
            "immediateRisk": RuleV1("warn", True),
            "expiredException": RuleV1("warn", False),
        },
        sbom_effect="warn",
        evidence_effect="warn",
        max_evidence_age_hours=168,
    ),
)
DEFAULT_RELEASE_VERSION = "release-v1"

# Opt-in only. Never change either historical built-in's definition or digest.
VERIFIED_RELEASE_POLICY = ReleaseDefinitionV1(
    kind="release",
    version="release-verified-v2",
    title="Release with verified build provenance",
    rules=dict(RELEASE_BUILTINS[0].rules),
    sbom_effect="block",
    evidence_effect="block",
    max_evidence_age_hours=168,
    schema_version=TRUST_DEFINITION_SCHEMA,
    provenance_effect="block",
    signature_effect="block",
)


@dataclass(frozen=True, slots=True)
class ReleaseFindingV1:
    finding_id: str
    finding_type: str
    severity: str
    risk_band: str | None
    risk_evaluation_id: str | None
    known_exploited: bool | None
    exception_id: str | None
    exception_expires_at: datetime | None

    @classmethod
    def from_dict(cls, value: object) -> ReleaseFindingV1:
        raw = _exact(
            value,
            frozenset(
                {
                    "findingId",
                    "type",
                    "severity",
                    "riskBand",
                    "riskEvaluationId",
                    "knownExploited",
                    "exception",
                }
            ),
        )
        band, known = raw["riskBand"], raw["knownExploited"]
        evaluation = _optional_uuid(raw["riskEvaluationId"])
        if (band is None) != (evaluation is None) or (
            known is not None and type(known) is not bool
        ):
            raise _invalid()
        exception = raw["exception"]
        exception_id, expires = None, None
        if exception is not None:
            item = _exact(exception, frozenset({"exceptionId", "expiresAt"}))
            exception_id = _uuid(item["exceptionId"])
            expires = parse_instant(item["expiresAt"])
        return cls(
            finding_id=_uuid(raw["findingId"]),
            finding_type=_choice(raw["type"], FINDING_TYPES),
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
class ReleaseInputV1:
    as_of: datetime
    artifact_digest: str
    scan_id: str | None
    scan_completed_at: datetime | None
    coverage: dict[str, str] | None
    sbom_id: str | None
    findings: tuple[ReleaseFindingV1, ...]
    findings_truncated: bool
    schema_version: str = INPUT_SCHEMA
    trust: ReleaseTrustV2 | None = None

    @classmethod
    def from_dict(cls, value: object) -> ReleaseInputV1:
        v2 = type(value) is dict and value.get("schemaVersion") == TRUST_INPUT_SCHEMA
        raw = _exact(
            value,
            frozenset(
                {
                    "schemaVersion",
                    "asOf",
                    "artifactDigest",
                    "scanId",
                    "scanCompletedAt",
                    "coverage",
                    "sbomId",
                    "findings",
                    "findingsTruncated",
                }
                | ({"trust"} if v2 else set())
            ),
        )
        if raw["schemaVersion"] not in (
            INPUT_SCHEMA,
            TRUST_INPUT_SCHEMA,
        ) or not valid_digest(raw["artifactDigest"]):
            raise _invalid()
        scan_id = _optional_uuid(raw["scanId"])
        completed = raw["scanCompletedAt"]
        coverage = raw["coverage"]
        findings = raw["findings"]
        truncated = raw["findingsTruncated"]
        if type(findings) is not list or len(findings) > MAX_FINDINGS:
            raise _invalid()
        if type(truncated) is not bool:
            raise _invalid()
        parsed_coverage: dict[str, str] | None = None
        if coverage is not None:
            items = _exact(coverage, frozenset(FINDING_TYPES))
            parsed_coverage = {
                kind: _choice(items[kind], COVERAGE_CLASSES) for kind in FINDING_TYPES
            }
        # A scan brings its completion time and coverage; no scan brings neither.
        if (scan_id is None) != (completed is None) or (scan_id is None) != (
            parsed_coverage is None
        ):
            raise _invalid()
        if scan_id is None and (findings or truncated):
            raise _invalid()
        parsed = tuple(ReleaseFindingV1.from_dict(item) for item in findings)
        ids = [item.finding_id for item in parsed]
        if ids != sorted(set(ids)):
            raise _invalid()
        return cls(
            as_of=parse_instant(raw["asOf"]),
            artifact_digest=cast(str, raw["artifactDigest"]),
            scan_id=scan_id,
            scan_completed_at=None if completed is None else parse_instant(completed),
            coverage=parsed_coverage,
            sbom_id=_optional_uuid(raw["sbomId"]),
            findings=parsed,
            findings_truncated=truncated,
            schema_version=cast(str, raw["schemaVersion"]),
            trust=ReleaseTrustV2.from_dict(raw["trust"])
            if v2 and raw["trust"] is not None
            else None,
        )

    def as_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "schemaVersion": self.schema_version,
            "asOf": instant_text(self.as_of),
            "artifactDigest": self.artifact_digest,
            "scanId": self.scan_id,
            "scanCompletedAt": None
            if self.scan_completed_at is None
            else instant_text(self.scan_completed_at),
            "coverage": None if self.coverage is None else dict(self.coverage),
            "sbomId": self.sbom_id,
            "findings": [item.as_dict() for item in self.findings],
            "findingsTruncated": self.findings_truncated,
        }
        if self.schema_version == TRUST_INPUT_SCHEMA:
            payload["trust"] = None if self.trust is None else self.trust.as_dict()
        return payload

    def evidence_digest(self) -> str:
        """Digest of everything except the instant: changes mean new evidence."""
        payload = self.as_dict()
        payload.pop("asOf")
        return digest(payload)

    @property
    def digest(self) -> str:
        return digest(self.as_dict())


def _strongest(outcomes: list[str]) -> str:
    if "block" in outcomes:
        return "block"
    return "warn" if "warn" in outcomes else "pass"


def _violation(
    finding_id: str | None, reason: str, waiver: str | None = None
) -> dict[str, object]:
    return {"findingId": finding_id, "reason": reason, "waivedByExceptionId": waiver}


def evaluate_release(
    definition: ReleaseDefinitionV1, inputs: ReleaseInputV1
) -> dict[str, object]:
    """Raw rules first, then only valid exceptions on waivable rules; both kept."""
    if definition.input_schema != inputs.schema_version:
        raise _invalid()
    found: dict[str, list[dict[str, object]]] = {key: [] for key in RULES}
    for item in inputs.findings:
        valid = (
            item.exception_expires_at is not None
            and item.exception_expires_at > inputs.as_of
        )
        if item.exception_id is not None and not valid:
            found["expiredException"].append(
                _violation(item.finding_id, "exception_expired")
            )
        reasons: dict[str, str] = {}
        if item.finding_type == "secret":
            reasons["secrets"] = "secret_present"
        if item.known_exploited is True:
            reasons["knownExploited"] = "known_exploited"
        if item.risk_band == "immediate":
            reasons["immediateRisk"] = "immediate_risk"
        for rule, reason in reasons.items():
            waiver = (
                item.exception_id if valid and definition.rules[rule].waivable else None
            )
            found[rule].append(_violation(item.finding_id, reason, waiver))
    if inputs.sbom_id is None:
        found["sbom"].append(_violation(None, "sbom_missing"))
    evidence = found["evidence"]
    if inputs.scan_id is None:
        evidence.append(_violation(None, "artifact_scan_missing"))
    else:
        coverage = cast(dict[str, str], inputs.coverage)
        for kind in REQUIRED_COVERAGE:
            if coverage[kind] == "incomplete":
                evidence.append(_violation(None, f"{kind}_coverage_incomplete"))
        completed = cast(datetime, inputs.scan_completed_at)
        if inputs.as_of - completed > timedelta(
            hours=definition.max_evidence_age_hours
        ):
            evidence.append(_violation(None, "artifact_scan_stale"))
    if inputs.findings_truncated:
        evidence.append(_violation(None, "input_truncated"))

    if inputs.schema_version == TRUST_INPUT_SCHEMA:
        trust = inputs.trust
        if trust is None:
            found["provenance"].append(_violation(None, "provenance_missing"))
            found["signature"].append(_violation(None, "provenance_missing"))
        else:
            if trust.subject_binding != "statement_subject":
                found["provenance"].append(
                    _violation(None, "provenance_subject_unbound")
                )
            if trust.builder_id is None:
                found["provenance"].append(
                    _violation(None, "provenance_builder_unknown")
                )
            failure = trust.signature_failure(inputs.as_of)
            if failure is not None:
                found["signature"].append(_violation(None, failure))

    effects: dict[str, str] = {
        key: definition.rules[key].effect for key in FINDING_RULES
    }
    effects.update(
        sbom=definition.sbom_effect,
        evidence=definition.evidence_effect,
        provenance=definition.provenance_effect,
        signature=definition.signature_effect,
    )
    rules: list[dict[str, object]] = []
    for key in RULES:
        effect, items = effects[key], found[key]
        if effect == "off":
            pre = post = "off"
        else:
            pre = effect if items else "pass"
            post = (
                effect
                if any(v["waivedByExceptionId"] is None for v in items)
                else "pass"
            )
        items.sort(key=lambda v: (str(v["findingId"] or ""), str(v["reason"])))
        rules.append(
            {
                "rule": key,
                "effect": effect,
                "waivable": key in FINDING_RULES and definition.rules[key].waivable,
                "preExceptionOutcome": pre,
                "outcome": post,
                "violationCount": len(items),
                "waivedCount": sum(1 for v in items if v["waivedByExceptionId"]),
                "violations": items[:MAX_LISTED_VIOLATIONS],
                "violationsTruncated": len(items) > MAX_LISTED_VIOLATIONS,
                "assessed": key not in ("provenance", "signature")
                or inputs.schema_version == TRUST_INPUT_SCHEMA,
            }
        )
    return {
        "schemaVersion": RESULT_SCHEMA,
        "preExceptionDecision": _strongest(
            [str(r["preExceptionOutcome"]) for r in rules]
        ),
        "decision": _strongest([str(r["outcome"]) for r in rules]),
        "rules": rules,
    }
