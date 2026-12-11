"""Pure, reproducible Risk v1 definitions, inputs, and evaluations."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Literal, cast
from uuid import UUID

from repocheck_api.adapters.sdk import FINDING_TYPES, FindingType

DEFAULT_RISK_MODEL_ID = "da10cfa1-7178-5291-a14f-bc4dca9ba4af"
DEFAULT_RISK_MODEL_VERSION = "risk-v1"

type RiskBand = Literal["low", "moderate", "high", "severe", "immediate"]
type RiskSeverity = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
type RuntimeContext = Literal[
    "not_running",
    "development_test",
    "production_internal",
    "production_external",
]
type AssetCriticality = Literal["low", "normal", "high", "critical"]
type RiskDataMode = Literal["unknown", "verified", "synthetic"]
type ContributionSource = Literal[
    "scanner", "verified_context", "synthetic_fixture", "unknown"
]
type ContributionStatus = Literal["reported", "confirmed", "synthetic", "unknown"]
type ContributionKey = Literal[
    "severity",
    "known_exploited",
    "exploit_probability",
    "runtime_exposure",
    "asset_criticality",
    "fix_available",
]
type ContributionInput = str | bool | None | tuple[str, ...]

_BANDS: tuple[tuple[int, RiskBand], ...] = (
    (24, "low"),
    (49, "moderate"),
    (69, "high"),
    (84, "severe"),
    (100, "immediate"),
)
_BAND_ORDER: tuple[RiskBand, ...] = (
    "low",
    "moderate",
    "high",
    "severe",
    "immediate",
)
_SEVERITIES: tuple[RiskSeverity, ...] = (
    "UNKNOWN",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
)
_RUNTIME_CONTEXTS: tuple[RuntimeContext, ...] = (
    "not_running",
    "development_test",
    "production_internal",
    "production_external",
)
_ASSET_CRITICALITIES: tuple[AssetCriticality, ...] = (
    "low",
    "normal",
    "high",
    "critical",
)
_CONTRIBUTION_KEYS: tuple[ContributionKey, ...] = (
    "severity",
    "known_exploited",
    "exploit_probability",
    "runtime_exposure",
    "asset_criticality",
    "fix_available",
)
_VERSION_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_DECIMAL_TEXT = re.compile(r"(?:0|1)(?:\.[0-9]{1,18})?\Z")
_MAX_JSON_DEPTH = 16
_MAX_JSON_NODES = 10_000
_MAX_JSON_TEXT = 8_192
_MAX_JSON_BYTES = 65_536
_ERROR_MESSAGE = "Risk evaluation input is invalid."

_DEFAULT_RISK_DEFINITION: dict[str, object] = {
    "schemaVersion": "risk-model-definition-v1",
    "version": "risk-v1",
    "algorithm": "additive-bounded-v1",
    "severityWeights": {
        "UNKNOWN": 5,
        "LOW": 5,
        "MEDIUM": 12,
        "HIGH": 22,
        "CRITICAL": 30,
    },
    "knownExploitedWeight": 25,
    "epssThresholds": [
        {"maximum": "0.01", "inclusive": False, "weight": 0},
        {"maximum": "0.05", "inclusive": True, "weight": 3},
        {"maximum": "0.20", "inclusive": True, "weight": 6},
        {"maximum": "0.50", "inclusive": True, "weight": 10},
        {"maximum": "1", "inclusive": True, "weight": 15},
    ],
    "runtimeWeights": {
        "not_running": 0,
        "development_test": 3,
        "production_internal": 7,
        "production_external": 15,
    },
    "assetCriticalityWeights": {"low": 0, "normal": 3, "high": 7, "critical": 10},
    "fixAvailableWeight": 5,
    "scoreCap": 100,
    "bands": [
        {"maximum": 24, "band": "low"},
        {"maximum": 49, "band": "moderate"},
        {"maximum": 69, "band": "high"},
        {"maximum": 84, "band": "severe"},
        {"maximum": 100, "band": "immediate"},
    ],
}


class RiskIntegrityError(ValueError):
    """Fixed, safe error for malformed risk definitions or evaluation inputs."""

    def __init__(self) -> None:
        super().__init__(_ERROR_MESSAGE)


def _invalid() -> RiskIntegrityError:
    return RiskIntegrityError()


def _bounded_json_value(value: object, *, depth: int, count: list[int]) -> None:
    count[0] += 1
    if depth > _MAX_JSON_DEPTH or count[0] > _MAX_JSON_NODES:
        raise _invalid()
    if value is None or type(value) in (bool, int):
        if type(value) is int and not -(2**63) <= value < 2**63:
            raise _invalid()
        return
    if type(value) is str:
        if len(value) > _MAX_JSON_TEXT:
            raise _invalid()
        return
    if type(value) is dict:
        if len(value) > 256:
            raise _invalid()
        for key, item in value.items():
            if type(key) is not str or len(key) > 128:
                raise _invalid()
            _bounded_json_value(item, depth=depth + 1, count=count)
        return
    if type(value) in (list, tuple):
        items = cast(list[object] | tuple[object, ...], value)
        if len(items) > 256:
            raise _invalid()
        for item in items:
            _bounded_json_value(item, depth=depth + 1, count=count)
        return
    raise _invalid()


def _canonical_json(payload: dict[str, object]) -> str:
    try:
        _bounded_json_value(payload, depth=0, count=[0])
        result = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        if len(result.encode("utf-8")) > _MAX_JSON_BYTES:
            raise _invalid()
        return result
    except RiskIntegrityError:
        raise
    except Exception:
        raise _invalid() from None


def _digest(payload: dict[str, object]) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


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


def _sha256(value: object) -> str:
    if type(value) is not str or _HEX_64.fullmatch(value) is None:
        raise _invalid()
    return value


def _strict_int(value: object, *, minimum: int = 0, maximum: int = 100) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _invalid()
    return value


def _strict_bool(value: object) -> bool:
    if type(value) is not bool:
        raise _invalid()
    return value


def _strict_string(value: object, allowed: tuple[str, ...] | frozenset[str]) -> str:
    if type(value) is not str or value not in allowed:
        raise _invalid()
    return value


def _exact_keys(payload: object, expected: frozenset[str]) -> dict[str, object]:
    if type(payload) is not dict:
        raise _invalid()
    result = cast(dict[object, object], payload)
    if set(result) != expected:
        raise _invalid()
    _bounded_json_value(result, depth=0, count=[0])
    return cast(dict[str, object], result)


def _decimal_text(value: Decimal) -> str:
    if type(value) is not Decimal or not value.is_finite() or value.is_signed():
        raise _invalid()
    exponent = value.as_tuple().exponent
    if type(exponent) is not int or exponent > 0 or exponent < -18:
        raise _invalid()
    if value < Decimal(0) or value > Decimal(1):
        raise _invalid()
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if len(text) > 20 or _DECIMAL_TEXT.fullmatch(text) is None:
        raise _invalid()
    return text


def _parse_decimal_text(value: object) -> Decimal:
    if (
        type(value) is not str
        or len(value) > 20
        or _DECIMAL_TEXT.fullmatch(value) is None
    ):
        raise _invalid()
    try:
        return Decimal(value)
    except Exception:
        raise _invalid() from None


def _parse_canonical_context_decimal(value: object) -> Decimal:
    parsed = _parse_decimal_text(value)
    if _decimal_text(parsed) != value:
        raise _invalid()
    return parsed


def _weight_pairs(value: object, keys: tuple[str, ...]) -> tuple[tuple[str, int], ...]:
    if type(value) is dict:
        mapping = cast(dict[object, object], value)
        if any(type(key) is not str for key in mapping) or set(mapping) != set(keys):
            raise _invalid()
        pairs = tuple((key, mapping[key]) for key in keys)
    elif type(value) in (tuple, list):
        raw_pairs = cast(tuple[object, ...] | list[object], value)
        if len(raw_pairs) != len(keys):
            raise _invalid()
        pairs_list: list[tuple[str, object]] = []
        for item in raw_pairs:
            if type(item) not in (tuple, list):
                raise _invalid()
            pair = cast(tuple[object, object] | list[object], item)
            if len(pair) != 2:
                raise _invalid()
            if type(pair[0]) is not str:
                raise _invalid()
            pairs_list.append((cast(str, pair[0]), pair[1]))
        if {key for key, _ in pairs_list} != set(keys):
            raise _invalid()
        by_key = dict(pairs_list)
        pairs = tuple((key, by_key[key]) for key in keys)
    else:
        raise _invalid()
    return tuple((key, _strict_int(weight)) for key, weight in pairs)


def _fixed_bands() -> list[dict[str, object]]:
    return [{"maximum": maximum, "band": band} for maximum, band in _BANDS]


@dataclass(frozen=True, slots=True)
class EpssThresholdV1:
    maximum: str
    inclusive: bool
    weight: int

    def __post_init__(self) -> None:
        try:
            maximum = _parse_decimal_text(self.maximum)
            if type(self.inclusive) is not bool:
                raise _invalid()
            _strict_int(self.weight)
            if maximum < Decimal(0) or maximum > Decimal(1):
                raise _invalid()
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    @property
    def decimal_maximum(self) -> Decimal:
        return _parse_decimal_text(self.maximum)

    def as_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "maximum": self.maximum,
            "inclusive": self.inclusive,
            "weight": self.weight,
        }


def _thresholds(value: object) -> tuple[EpssThresholdV1, ...]:
    if type(value) not in (tuple, list):
        raise _invalid()
    raw = cast(tuple[object, ...] | list[object], value)
    if not 1 <= len(raw) <= 32:
        raise _invalid()
    result: list[EpssThresholdV1] = []
    for item in raw:
        if type(item) is EpssThresholdV1:
            threshold = cast(EpssThresholdV1, item)
            threshold.__post_init__()
        elif type(item) is dict:
            payload = _exact_keys(item, frozenset({"maximum", "inclusive", "weight"}))
            if type(payload["maximum"]) is not str:
                raise _invalid()
            threshold = EpssThresholdV1(
                maximum=cast(str, payload["maximum"]),
                inclusive=_strict_bool(payload["inclusive"]),
                weight=_strict_int(payload["weight"]),
            )
        else:
            raise _invalid()
        result.append(threshold)
    for prior, current in zip(result, result[1:], strict=False):
        if (
            current.decimal_maximum <= prior.decimal_maximum
            or current.weight < prior.weight
        ):
            raise _invalid()
    last = result[-1]
    if last.decimal_maximum != Decimal(1) or not last.inclusive:
        raise _invalid()
    return tuple(result)


@dataclass(frozen=True, slots=True)
class RiskModelDefinitionV1:
    version: str
    algorithm: str
    severity_weights: tuple[tuple[str, int], ...]
    known_exploited_weight: int
    epss_thresholds: tuple[EpssThresholdV1, ...]
    runtime_weights: tuple[tuple[str, int], ...]
    asset_criticality_weights: tuple[tuple[str, int], ...]
    fix_available_weight: int
    score_cap: int = 100
    _definition_json: str = field(init=False, repr=False, compare=True)

    def __post_init__(self) -> None:
        try:
            if (
                type(self.version) is not str
                or _VERSION_PATTERN.fullmatch(self.version) is None
                or type(self.algorithm) is not str
                or self.algorithm != "additive-bounded-v1"
            ):
                raise _invalid()
            severity = _weight_pairs(
                self.severity_weights, cast(tuple[str, ...], _SEVERITIES)
            )
            runtime = _weight_pairs(
                self.runtime_weights, cast(tuple[str, ...], _RUNTIME_CONTEXTS)
            )
            asset = _weight_pairs(
                self.asset_criticality_weights,
                cast(tuple[str, ...], _ASSET_CRITICALITIES),
            )
            if any(
                left[1] > right[1]
                for left, right in zip(severity, severity[1:], strict=False)
            ):
                raise _invalid()
            if runtime[0][1] != 0 or any(
                left[1] > right[1]
                for left, right in zip(runtime, runtime[1:], strict=False)
            ):
                raise _invalid()
            if any(
                left[1] > right[1]
                for left, right in zip(asset, asset[1:], strict=False)
            ):
                raise _invalid()
            thresholds = _thresholds(self.epss_thresholds)
            known_weight = _strict_int(self.known_exploited_weight)
            fix_weight = _strict_int(self.fix_available_weight)
            if _strict_int(self.score_cap) != 100:
                raise _invalid()
            object.__setattr__(self, "severity_weights", severity)
            object.__setattr__(self, "runtime_weights", runtime)
            object.__setattr__(self, "asset_criticality_weights", asset)
            object.__setattr__(self, "epss_thresholds", thresholds)
            object.__setattr__(self, "known_exploited_weight", known_weight)
            object.__setattr__(self, "fix_available_weight", fix_weight)
            payload = self._payload()
            canonical = _canonical_json(payload)
            object.__setattr__(self, "_definition_json", canonical)
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    def _payload(self) -> dict[str, object]:
        return {
            "schemaVersion": "risk-model-definition-v1",
            "version": self.version,
            "algorithm": self.algorithm,
            "severityWeights": dict(self.severity_weights),
            "knownExploitedWeight": self.known_exploited_weight,
            "epssThresholds": [item.as_dict() for item in self.epss_thresholds],
            "runtimeWeights": dict(self.runtime_weights),
            "assetCriticalityWeights": dict(self.asset_criticality_weights),
            "fixAvailableWeight": self.fix_available_weight,
            "scoreCap": self.score_cap,
            "bands": _fixed_bands(),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> RiskModelDefinitionV1:
        try:
            data = _exact_keys(
                payload,
                frozenset(
                    {
                        "schemaVersion",
                        "version",
                        "algorithm",
                        "severityWeights",
                        "knownExploitedWeight",
                        "epssThresholds",
                        "runtimeWeights",
                        "assetCriticalityWeights",
                        "fixAvailableWeight",
                        "scoreCap",
                        "bands",
                    }
                ),
            )
            if (
                data["schemaVersion"] != "risk-model-definition-v1"
                or type(data["version"]) is not str
                or data["algorithm"] != "additive-bounded-v1"
                or data["bands"] != _fixed_bands()
            ):
                raise _invalid()
            return cls(
                version=cast(str, data["version"]),
                algorithm=cast(str, data["algorithm"]),
                severity_weights=_weight_pairs(
                    data["severityWeights"], cast(tuple[str, ...], _SEVERITIES)
                ),
                known_exploited_weight=_strict_int(data["knownExploitedWeight"]),
                epss_thresholds=_thresholds(data["epssThresholds"]),
                runtime_weights=_weight_pairs(
                    data["runtimeWeights"], cast(tuple[str, ...], _RUNTIME_CONTEXTS)
                ),
                asset_criticality_weights=_weight_pairs(
                    data["assetCriticalityWeights"],
                    cast(tuple[str, ...], _ASSET_CRITICALITIES),
                ),
                fix_available_weight=_strict_int(data["fixAvailableWeight"]),
                score_cap=_strict_int(data["scoreCap"]),
            )
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    @property
    def definition_digest(self) -> str:
        self.__post_init__()
        return hashlib.sha256(self._definition_json.encode("utf-8")).hexdigest()

    def as_dict(self) -> dict[str, object]:
        self.__post_init__()
        return cast(dict[str, object], json.loads(self._definition_json))


def risk_v1_definition() -> RiskModelDefinitionV1:
    """Return the frozen default Risk v1 model definition."""

    return RiskModelDefinitionV1.from_dict(_DEFAULT_RISK_DEFINITION)


@dataclass(frozen=True, slots=True)
class RiskContextV1:
    known_exploited: bool | None = None
    epss: Decimal | None = None
    runtime_contexts: tuple[str, ...] | None = None
    asset_criticality: str | None = None
    data_mode: RiskDataMode = "unknown"
    source_digest: str | None = None

    def __post_init__(self) -> None:
        try:
            if (
                self.known_exploited is not None
                and type(self.known_exploited) is not bool
            ):
                raise _invalid()
            epss_text = None
            if self.epss is not None:
                if type(self.epss) is not Decimal:
                    raise _invalid()
                epss_text = _decimal_text(self.epss)
            runtime: tuple[str, ...] | None
            if self.runtime_contexts is None:
                runtime = None
            elif type(self.runtime_contexts) in (tuple, list):
                raw_runtime = cast(
                    tuple[object, ...] | list[object], self.runtime_contexts
                )
                if len(raw_runtime) > len(_RUNTIME_CONTEXTS):
                    raise _invalid()
                values: set[str] = set()
                for item in raw_runtime:
                    values.add(
                        _strict_string(item, cast(tuple[str, ...], _RUNTIME_CONTEXTS))
                    )
                runtime = tuple(sorted(values))
            else:
                raise _invalid()
            asset = None
            if self.asset_criticality is not None:
                asset = _strict_string(
                    self.asset_criticality, cast(tuple[str, ...], _ASSET_CRITICALITIES)
                )
            if type(self.data_mode) is not str or self.data_mode not in (
                "unknown",
                "verified",
                "synthetic",
            ):
                raise _invalid()
            source_digest = (
                None if self.source_digest is None else _sha256(self.source_digest)
            )
            if self.data_mode == "unknown":
                if any(
                    item is not None
                    for item in (
                        self.known_exploited,
                        epss_text,
                        runtime,
                        asset,
                        source_digest,
                    )
                ):
                    raise _invalid()
            elif source_digest is None:
                raise _invalid()
            object.__setattr__(self, "runtime_contexts", runtime)
            object.__setattr__(self, "asset_criticality", asset)
            object.__setattr__(self, "source_digest", source_digest)
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> RiskContextV1:
        try:
            if (
                type(payload) is dict
                and payload.get("schemaVersion") == "risk-context-v2"
            ):
                return RiskContextV2.from_dict(payload)
            data = _exact_keys(
                payload,
                frozenset(
                    {
                        "schemaVersion",
                        "knownExploited",
                        "epss",
                        "runtimeContexts",
                        "assetCriticality",
                        "dataMode",
                        "sourceDigest",
                    }
                ),
            )
            if data["schemaVersion"] != "risk-context-v1":
                raise _invalid()
            known_exploited = data["knownExploited"]
            if known_exploited is not None:
                _strict_bool(known_exploited)
            epss_value = data["epss"]
            epss = (
                None
                if epss_value is None
                else _parse_canonical_context_decimal(epss_value)
            )
            runtime_value = data["runtimeContexts"]
            if runtime_value is None:
                runtime = None
            elif type(runtime_value) is list:
                runtime = cast(tuple[str, ...], tuple(runtime_value))
            else:
                raise _invalid()
            asset_value = data["assetCriticality"]
            if asset_value is not None:
                _strict_string(asset_value, cast(tuple[str, ...], _ASSET_CRITICALITIES))
            mode = _strict_string(
                data["dataMode"], frozenset({"unknown", "verified", "synthetic"})
            )
            source_digest_value = data["sourceDigest"]
            if source_digest_value is not None:
                _sha256(source_digest_value)
            result = cls(
                known_exploited=cast(bool | None, known_exploited),
                epss=epss,
                runtime_contexts=runtime,
                asset_criticality=cast(str | None, asset_value),
                data_mode=cast(RiskDataMode, mode),
                source_digest=cast(str | None, source_digest_value),
            )
            if result.as_dict() != data:
                raise _invalid()
            return result
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    @property
    def context_digest(self) -> str:
        return _digest(self.as_dict())

    def as_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "schemaVersion": "risk-context-v1",
            "knownExploited": self.known_exploited,
            "epss": None if self.epss is None else _decimal_text(self.epss),
            "runtimeContexts": (
                None if self.runtime_contexts is None else list(self.runtime_contexts)
            ),
            "assetCriticality": self.asset_criticality,
            "dataMode": self.data_mode,
            "sourceDigest": self.source_digest,
        }


@dataclass(frozen=True, slots=True)
class RiskContextV2(RiskContextV1):
    """Typed factors bound to one immutable server-owned intelligence context."""

    intelligence_context_id: str = ""

    def __post_init__(self) -> None:
        RiskContextV1.__post_init__(self)
        _canonical_uuid(self.intelligence_context_id)
        if self.data_mode != "verified" or self.source_digest is None:
            raise _invalid()

    def as_dict(self) -> dict[str, object]:
        payload = RiskContextV1.as_dict(self)
        payload["schemaVersion"] = "risk-context-v2"
        payload["intelligenceContextId"] = self.intelligence_context_id
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> RiskContextV2:
        data = _exact_keys(
            payload,
            frozenset(
                {
                    "schemaVersion",
                    "knownExploited",
                    "epss",
                    "runtimeContexts",
                    "assetCriticality",
                    "dataMode",
                    "sourceDigest",
                    "intelligenceContextId",
                }
            ),
        )
        if data["schemaVersion"] != "risk-context-v2":
            raise _invalid()
        legacy = dict(data)
        context_id = _canonical_uuid(legacy.pop("intelligenceContextId"))
        legacy["schemaVersion"] = "risk-context-v1"
        base = RiskContextV1.from_dict(legacy)
        result = cls(
            known_exploited=base.known_exploited,
            epss=base.epss,
            runtime_contexts=base.runtime_contexts,
            asset_criticality=base.asset_criticality,
            data_mode=base.data_mode,
            source_digest=base.source_digest,
            intelligence_context_id=context_id,
        )
        if result.as_dict() != data:
            raise _invalid()
        return result


@dataclass(frozen=True, slots=True)
class RiskInputV1:
    organisation_id: str
    finding_id: str
    finding_type: FindingType
    state: str
    operational_state: str
    finding_event_sequence: int
    metadata_digest: str
    scanner_severity: RiskSeverity
    reported_fix_available: bool | None
    context: RiskContextV1 = field(default_factory=RiskContextV1)
    model_activation_sequence: int = 0

    def __post_init__(self) -> None:
        try:
            _canonical_uuid(self.organisation_id)
            _canonical_uuid(self.finding_id)
            if (
                type(self.finding_type) is not str
                or self.finding_type not in FINDING_TYPES
            ):
                raise _invalid()
            if type(self.state) is not str or self.state not in (
                "active",
                "resolved",
                "historical",
            ):
                raise _invalid()
            if type(
                self.operational_state
            ) is not str or self.operational_state not in (
                "active",
                "resolved",
                "untracked",
                "historical",
            ):
                raise _invalid()
            _strict_int(self.finding_event_sequence, minimum=1, maximum=2**63 - 1)
            _sha256(self.metadata_digest)
            _strict_string(self.scanner_severity, cast(tuple[str, ...], _SEVERITIES))
            if (
                self.reported_fix_available is not None
                and type(self.reported_fix_available) is not bool
            ):
                raise _invalid()
            if type(self.context) not in (RiskContextV1, RiskContextV2):
                raise _invalid()
            self.context.__post_init__()
            _strict_int(self.model_activation_sequence, minimum=0, maximum=2**63 - 1)
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> RiskInputV1:
        try:
            data = _exact_keys(
                payload,
                frozenset(
                    {
                        "schemaVersion",
                        "organisationId",
                        "findingId",
                        "findingType",
                        "state",
                        "operationalState",
                        "findingEventSequence",
                        "metadataDigest",
                        "scannerSeverity",
                        "reportedFixAvailable",
                        "context",
                        "modelActivationSequence",
                    }
                ),
            )
            if data["schemaVersion"] != "risk-input-v1":
                raise _invalid()
            context_payload = data["context"]
            context = RiskContextV1.from_dict(cast(dict[str, object], context_payload))
            reported_fix = data["reportedFixAvailable"]
            if reported_fix is not None:
                _strict_bool(reported_fix)
            result = cls(
                organisation_id=cast(str, data["organisationId"]),
                finding_id=cast(str, data["findingId"]),
                finding_type=cast(FindingType, data["findingType"]),
                state=cast(str, data["state"]),
                operational_state=cast(str, data["operationalState"]),
                finding_event_sequence=_strict_int(
                    data["findingEventSequence"], minimum=1, maximum=2**63 - 1
                ),
                metadata_digest=cast(str, data["metadataDigest"]),
                scanner_severity=cast(RiskSeverity, data["scannerSeverity"]),
                reported_fix_available=cast(bool | None, reported_fix),
                context=context,
                model_activation_sequence=_strict_int(
                    data["modelActivationSequence"], minimum=0, maximum=2**63 - 1
                ),
            )
            if result.as_dict() != data:
                raise _invalid()
            return result
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    @property
    def input_digest(self) -> str:
        return _digest(self.as_dict())

    def as_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "schemaVersion": "risk-input-v1",
            "organisationId": self.organisation_id,
            "findingId": self.finding_id,
            "findingType": self.finding_type,
            "state": self.state,
            "operationalState": self.operational_state,
            "findingEventSequence": self.finding_event_sequence,
            "metadataDigest": self.metadata_digest,
            "scannerSeverity": self.scanner_severity,
            "reportedFixAvailable": self.reported_fix_available,
            "context": self.context.as_dict(),
            "modelActivationSequence": self.model_activation_sequence,
        }


def _context_source(
    context: RiskContextV1, value_present: bool
) -> tuple[ContributionSource, ContributionStatus]:
    if not value_present or context.data_mode == "unknown":
        return "unknown", "unknown"
    if context.data_mode == "verified":
        return "verified_context", "confirmed"
    return "synthetic_fixture", "synthetic"


@dataclass(frozen=True, slots=True)
class RiskContributionV1:
    key: ContributionKey
    input: ContributionInput
    value: int
    source: ContributionSource
    status: ContributionStatus

    def __post_init__(self) -> None:
        try:
            _strict_string(self.key, cast(tuple[str, ...], _CONTRIBUTION_KEYS))
            _strict_int(self.value)
            _strict_string(
                self.source,
                frozenset(
                    {"scanner", "verified_context", "synthetic_fixture", "unknown"}
                ),
            )
            _strict_string(
                self.status,
                frozenset({"reported", "confirmed", "synthetic", "unknown"}),
            )
            checked_input: ContributionInput
            if self.key == "runtime_exposure":
                if self.input is None:
                    checked_input = None
                elif type(self.input) in (tuple, list):
                    raw = cast(tuple[object, ...] | list[object], self.input)
                    if len(raw) > len(_RUNTIME_CONTEXTS):
                        raise _invalid()
                    values = {
                        _strict_string(item, cast(tuple[str, ...], _RUNTIME_CONTEXTS))
                        for item in raw
                    }
                    checked_input = tuple(sorted(values))
                else:
                    raise _invalid()
            elif self.key in {"known_exploited", "fix_available"}:
                if self.input is not None and type(self.input) is not bool:
                    raise _invalid()
                checked_input = cast(bool | None, self.input)
            elif self.key == "exploit_probability":
                if self.input is None:
                    checked_input = None
                else:
                    _parse_canonical_context_decimal(self.input)
                    checked_input = cast(str, self.input)
            elif self.key == "asset_criticality":
                if self.input is None:
                    checked_input = None
                else:
                    checked_input = _strict_string(
                        self.input, cast(tuple[str, ...], _ASSET_CRITICALITIES)
                    )
            else:
                checked_input = _strict_string(
                    self.input, cast(tuple[str, ...], _SEVERITIES)
                )
            object.__setattr__(self, "input", checked_input)
            self._validate_source_status()
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    def _validate_source_status(self) -> None:
        value = self.input
        if self.key == "severity":
            expected_status = "unknown" if value == "UNKNOWN" else "reported"
            if self.source != "scanner" or self.status != expected_status:
                raise _invalid()
            return
        if self.key == "fix_available":
            if value is None:
                if (
                    self.source != "unknown"
                    or self.status != "unknown"
                    or self.value != 0
                ):
                    raise _invalid()
            elif self.source != "scanner" or self.status != "reported":
                raise _invalid()
            elif value is False and self.value != 0:
                raise _invalid()
            return
        if value is None:
            if self.source != "unknown" or self.status != "unknown" or self.value != 0:
                raise _invalid()
            return
        if (self.source, self.status) not in (
            ("verified_context", "confirmed"),
            ("synthetic_fixture", "synthetic"),
        ):
            raise _invalid()
        if self.key == "known_exploited" and value is False and self.value != 0:
            raise _invalid()

    def as_dict(self) -> dict[str, object]:
        self.__post_init__()
        value: object = list(self.input) if type(self.input) is tuple else self.input
        return {
            "key": self.key,
            "input": value,
            "value": self.value,
            "source": self.source,
            "status": self.status,
        }


def _expected_contribution_input_source_status(
    inputs: RiskInputV1,
) -> tuple[tuple[object, ContributionSource, ContributionStatus], ...]:
    context = inputs.context
    known = context.known_exploited
    epss = None if context.epss is None else _decimal_text(context.epss)
    runtime = context.runtime_contexts
    asset = context.asset_criticality
    context_items: tuple[tuple[object, bool], ...] = (
        (known, known is not None),
        (epss, epss is not None),
        (runtime, runtime is not None),
        (asset, asset is not None),
    )
    expected: list[tuple[object, ContributionSource, ContributionStatus]] = [
        (
            inputs.scanner_severity,
            "scanner",
            "unknown" if inputs.scanner_severity == "UNKNOWN" else "reported",
        )
    ]
    for value, present in context_items:
        source, status = _context_source(context, present)
        expected.append((value, source, status))
    fix_source: ContributionSource = (
        "scanner" if inputs.reported_fix_available is not None else "unknown"
    )
    fix_status: ContributionStatus = (
        "reported" if inputs.reported_fix_available is not None else "unknown"
    )
    expected.append((inputs.reported_fix_available, fix_source, fix_status))
    return tuple(expected)


@dataclass(frozen=True, slots=True)
class RiskResultV1:
    model_version: str
    model_definition_digest: str
    input: RiskInputV1
    score: int
    band: RiskBand
    contributions: tuple[RiskContributionV1, ...]
    evaluation_digest: str
    _model_definition: RiskModelDefinitionV1 = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        try:
            if (
                type(self.model_version) is not str
                or _VERSION_PATTERN.fullmatch(self.model_version) is None
            ):
                raise _invalid()
            _sha256(self.model_definition_digest)
            _sha256(self.evaluation_digest)
            if type(self._model_definition) is not RiskModelDefinitionV1:
                raise _invalid()
            self._model_definition.__post_init__()
            if (
                self.model_version != self._model_definition.version
                or self.model_definition_digest
                != self._model_definition.definition_digest
            ):
                raise _invalid()
            if type(self.input) is not RiskInputV1:
                raise _invalid()
            self.input.__post_init__()
            _strict_int(self.score)
            if type(self.contributions) not in (tuple, list):
                raise _invalid()
            checked: list[RiskContributionV1] = []
            for item in cast(tuple[object, ...] | list[object], self.contributions):
                if type(item) is not RiskContributionV1:
                    raise _invalid()
                contribution = cast(RiskContributionV1, item)
                contribution.__post_init__()
                checked.append(contribution)
            if (
                len(checked) != len(_CONTRIBUTION_KEYS)
                or tuple(item.key for item in checked) != _CONTRIBUTION_KEYS
            ):
                raise _invalid()
            object.__setattr__(self, "contributions", tuple(checked))
            if tuple(checked) != _build_contributions(
                self.input, self._model_definition
            ):
                raise _invalid()
            expected_values = _expected_contribution_input_source_status(self.input)
            for contribution, (expected_input, expected_source, expected_status) in zip(
                checked, expected_values, strict=True
            ):
                if (
                    contribution.input != expected_input
                    or contribution.source != expected_source
                    or contribution.status != expected_status
                ):
                    raise _invalid()
            expected_score = min(100, sum(item.value for item in checked))
            if (
                self.score != expected_score
                or type(self.band) is not str
                or self.band != risk_band(self.score)
            ):
                raise _invalid()
            if (
                _digest(self._payload(include_evaluation_digest=False))
                != self.evaluation_digest
            ):
                raise _invalid()
        except RiskIntegrityError:
            raise
        except Exception:
            raise _invalid() from None

    def _payload(self, *, include_evaluation_digest: bool) -> dict[str, object]:
        payload: dict[str, object] = {
            "schemaVersion": "risk-evaluation-v1",
            "modelVersion": self.model_version,
            "modelDefinitionDigest": self.model_definition_digest,
            "inputSnapshot": self.input.as_dict(),
            "inputDigest": self.input.input_digest,
            "score": self.score,
            "band": self.band,
            "contributions": [item.as_dict() for item in self.contributions],
        }
        if include_evaluation_digest:
            payload["evaluationDigest"] = self.evaluation_digest
        return payload

    @property
    def input_digest(self) -> str:
        return self.input.input_digest

    @property
    def input_snapshot(self) -> dict[str, object]:
        return self.input.as_dict()

    def as_dict(self) -> dict[str, object]:
        self.__post_init__()
        return self._payload(include_evaluation_digest=True)


def risk_band(score: int, *, model: RiskModelDefinitionV1 | None = None) -> RiskBand:
    """Return the fixed Risk v1 band for a valid capped score."""

    try:
        _strict_int(score)
        if model is not None:
            if type(model) is not RiskModelDefinitionV1:
                raise _invalid()
            model.__post_init__()
        for maximum, band in _BANDS:
            if score <= maximum:
                return band
        raise _invalid()
    except RiskIntegrityError:
        raise
    except Exception:
        raise _invalid() from None


def _epss_weight(value: Decimal, model: RiskModelDefinitionV1) -> int:
    text = _decimal_text(value)
    checked = _parse_decimal_text(text)
    for threshold in model.epss_thresholds:
        maximum = threshold.decimal_maximum
        if checked < maximum or (checked == maximum and threshold.inclusive):
            return threshold.weight
    raise _invalid()


def _contribution(
    *,
    key: ContributionKey,
    input_value: ContributionInput,
    value: int,
    source: ContributionSource,
    status: ContributionStatus,
) -> RiskContributionV1:
    return RiskContributionV1(
        key=key,
        input=input_value,
        value=value,
        source=source,
        status=status,
    )


def _build_contributions(
    inputs: RiskInputV1, model: RiskModelDefinitionV1
) -> tuple[RiskContributionV1, ...]:
    severity_weights = dict(model.severity_weights)
    runtime_weights = dict(model.runtime_weights)
    asset_weights = dict(model.asset_criticality_weights)
    context = inputs.context
    items: list[RiskContributionV1] = []

    severity_unknown = inputs.scanner_severity == "UNKNOWN"
    items.append(
        _contribution(
            key="severity",
            input_value=inputs.scanner_severity,
            value=severity_weights[inputs.scanner_severity],
            source="scanner",
            status="unknown" if severity_unknown else "reported",
        )
    )

    known = context.known_exploited
    known_source, known_status = _context_source(context, known is not None)
    items.append(
        _contribution(
            key="known_exploited",
            input_value=known,
            value=(model.known_exploited_weight if known is True else 0),
            source=known_source,
            status=known_status,
        )
    )

    epss = context.epss
    epss_input = None if epss is None else _decimal_text(epss)
    epss_source, epss_status = _context_source(context, epss is not None)
    items.append(
        _contribution(
            key="exploit_probability",
            input_value=epss_input,
            value=0 if epss is None else _epss_weight(epss, model),
            source=epss_source,
            status=epss_status,
        )
    )

    runtime = context.runtime_contexts
    runtime_source, runtime_status = _context_source(context, runtime is not None)
    runtime_value = (
        0
        if runtime is None
        else max((runtime_weights[item] for item in runtime), default=0)
    )
    items.append(
        _contribution(
            key="runtime_exposure",
            input_value=runtime,
            value=runtime_value,
            source=runtime_source,
            status=runtime_status,
        )
    )

    asset = context.asset_criticality
    asset_source, asset_status = _context_source(context, asset is not None)
    items.append(
        _contribution(
            key="asset_criticality",
            input_value=asset,
            value=0 if asset is None else asset_weights[asset],
            source=asset_source,
            status=asset_status,
        )
    )

    fix = inputs.reported_fix_available
    items.append(
        _contribution(
            key="fix_available",
            input_value=fix,
            value=(model.fix_available_weight if fix is True else 0),
            source="scanner" if fix is not None else "unknown",
            status="reported" if fix is not None else "unknown",
        )
    )
    return tuple(items)


def evaluate_risk(
    inputs: RiskInputV1, *, model: RiskModelDefinitionV1 | None = None
) -> RiskResultV1:
    """Evaluate current canonical Finding facts without external side effects."""

    try:
        if type(inputs) is not RiskInputV1:
            raise _invalid()
        inputs.__post_init__()
        definition = risk_v1_definition() if model is None else model
        if type(definition) is not RiskModelDefinitionV1:
            raise _invalid()
        definition.__post_init__()
        contributions = _build_contributions(inputs, definition)
        score = min(definition.score_cap, sum(item.value for item in contributions))
        band = risk_band(score, model=definition)
        evaluation_payload: dict[str, object] = {
            "schemaVersion": "risk-evaluation-v1",
            "modelVersion": definition.version,
            "modelDefinitionDigest": definition.definition_digest,
            "inputSnapshot": inputs.as_dict(),
            "inputDigest": inputs.input_digest,
            "score": score,
            "band": band,
            "contributions": [item.as_dict() for item in contributions],
        }
        evaluation_digest = _digest(evaluation_payload)
        return RiskResultV1(
            model_version=definition.version,
            model_definition_digest=definition.definition_digest,
            input=inputs,
            score=score,
            band=band,
            contributions=contributions,
            evaluation_digest=evaluation_digest,
            _model_definition=definition,
        )
    except RiskIntegrityError:
        raise
    except Exception:
        raise _invalid() from None
