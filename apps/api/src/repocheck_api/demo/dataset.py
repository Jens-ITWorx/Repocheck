from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, fields, is_dataclass
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, UUID, uuid5

DEMO_VERSION = "demo-v1"
DEMO_ORGANISATION_ID = str(
    uuid5(
        NAMESPACE_URL,
        "https://example.invalid/vulnweave/demo/northstar-labs-demo-v1",
    )
)
DEMO_ORGANISATION_SLUG = "northstar-labs-demo-v1"
DEMO_ORGANISATION_NAME = "Northstar Labs"
DEMO_DUMMY_SECRET = "VW_FAKE_ONLY_NOT_A_REAL_SECRET_001"  # noqa: S105


class DemoDataSafetyError(ValueError):
    """A public demo payload contains a private identifier or credential."""

    def __init__(self) -> None:
        super().__init__("demo payload contains disallowed content")


@dataclass(frozen=True, slots=True)
class DemoProjectDefinition:
    slug: str
    name: str
    canonical_key: str
    display_uri: str


DEMO_PROJECTS = (
    DemoProjectDefinition(
        slug="atlas-api",
        name="Atlas API",
        canonical_key="northstar-labs-demo-v1/atlas-api",
        display_uri="https://example.invalid/northstar-labs-demo-v1/atlas-api",
    ),
    DemoProjectDefinition(
        slug="horizon-web",
        name="Horizon Web",
        canonical_key="northstar-labs-demo-v1/horizon-web",
        display_uri="https://example.invalid/northstar-labs-demo-v1/horizon-web",
    ),
    DemoProjectDefinition(
        slug="beacon-gateway",
        name="Beacon Gateway",
        canonical_key="northstar-labs-demo-v1/beacon-gateway",
        display_uri="https://example.invalid/northstar-labs-demo-v1/beacon-gateway",
    ),
    DemoProjectDefinition(
        slug="forge-worker",
        name="Forge Worker",
        canonical_key="northstar-labs-demo-v1/forge-worker",
        display_uri="https://example.invalid/northstar-labs-demo-v1/forge-worker",
    ),
)


def runtime_placeholders() -> list[dict[str, object]]:
    """Return only the stable placeholder host/workload structure.

    These are display-only definitions. Observation status and source metadata
    are supplied explicitly by the authenticated API representation.
    """
    return [
        {
            "host": "nova-01",
            "workloads": ["atlas-api", "beacon-gateway", "redis", "postgres"],
        },
        {
            "host": "nova-02",
            "workloads": ["forge-worker-1", "forge-worker-2", "reverse-proxy"],
        },
    ]


def _result_shell(target: str, result_class: str, result_type: str) -> dict[str, str]:
    return {"Target": target, "Class": result_class, "Type": result_type}


_ATLAS_RESULTS: list[dict[str, Any]] = [
    {
        **_result_shell("requirements-demo.lock", "lang-pkgs", "python"),
        "Vulnerabilities": [
            {
                "VulnerabilityID": "DEMO-VULN-0001",
                "PkgName": "demo-widget",
                "InstalledVersion": "1.0.0",
                "FixedVersion": "1.0.1",
                "Severity": "CRITICAL",
                "Title": "Synthetic demo dependency vulnerability",
                "PrimaryURL": "https://example.invalid/advisories/DEMO-VULN-0001",
            }
        ],
        "Licenses": [
            {
                "Name": "DEMO-RESTRICTED-LICENSE",
                "PkgName": "demo-widget",
                "Severity": "MEDIUM",
                "Link": "https://example.invalid/licenses/demo-restricted",
            }
        ],
    },
    {
        **_result_shell("Containerfile", "config", "dockerfile"),
        "Misconfigurations": [
            {
                "ID": "DEMO-CONFIG-0001",
                "Status": "FAIL",
                "Severity": "HIGH",
                "Title": "Synthetic container configuration finding",
                "Description": "A demo-only rule identifies an unpinned base image.",
                "CauseMetadata": {
                    "Resource": "Containerfile",
                    "StartLine": 1,
                    "EndLine": 1,
                },
            }
        ],
    },
    {
        **_result_shell("src/demo-secret.env", "secret", "text"),
    },
    {
        **_result_shell("licenses/demo-license.txt", "license-file", "license"),
        "Licenses": [
            {
                "Name": "DEMO-FILE-LICENSE",
                "FilePath": "licenses/demo-license.txt",
                "Severity": "LOW",
                "Link": "https://example.invalid/licenses/demo-file",
            }
        ],
    },
]

_HORIZON_RESULTS: list[dict[str, Any]] = [
    _result_shell("requirements-demo.lock", "lang-pkgs", "python"),
    _result_shell("Containerfile", "config", "dockerfile"),
    {
        **_result_shell("src/config/demo.env", "secret", "text"),
        "Secrets": [
            {
                "RuleID": "generic-api-key",
                "Category": "api-key",
                "Severity": "HIGH",
                "Title": "Synthetic nonfunctional demo credential",
                "StartLine": 3,
                "EndLine": 3,
                "Code": {
                    "Lines": [
                        {
                            "Number": 3,
                            "Content": f"TOKEN={DEMO_DUMMY_SECRET}",
                            "IsCause": True,
                            "Annotation": "synthetic nonfunctional demo input",
                            "Truncated": False,
                            "FirstCause": True,
                            "LastCause": True,
                        }
                    ]
                },
                "Match": DEMO_DUMMY_SECRET,
            }
        ],
    },
    _result_shell("licenses/demo-license.txt", "license-file", "license"),
]


def _report(artifact_name: str, results: list[dict[str, Any]]) -> bytes:
    document = {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.57.1"},
        "ArtifactName": artifact_name,
        "ArtifactType": "repository",
        "Results": results,
    }
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


_ATLAS_POSITIVE = _report("atlas-api", _ATLAS_RESULTS)
_ATLAS_CLEAN = _report(
    "atlas-api",
    [
        _result_shell("requirements-demo.lock", "lang-pkgs", "python"),
        _result_shell("Containerfile", "config", "dockerfile"),
        _result_shell("src/demo-secret.env", "secret", "text"),
        _result_shell("licenses/demo-license.txt", "license-file", "license"),
    ],
)
_HORIZON_SECRET = _report("horizon-web", _HORIZON_RESULTS)
DEMO_REPORTS: Mapping[str, bytes] = MappingProxyType(
    {
        "atlas_positive": _ATLAS_POSITIVE,
        "atlas_clean": _ATLAS_CLEAN,
        "atlas_regression": _ATLAS_POSITIVE,
        "horizon_secret": _HORIZON_SECRET,
    }
)

_PRIVATE_WORD = re.compile(r"(?i)(?<![a-z0-9])(?:itworx|jens)(?![a-z0-9])")
_HOSTNAME = re.compile(
    r"(?i)(?<![a-z0-9-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}(?![a-z0-9-])"
)
_IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_IPV6 = re.compile(
    r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])"
)
_URL_OR_GIT_PATH = re.compile(
    r"(?i)(?:https?|ssh|git)://[^\s\"'<>]+|git@[^\s:]+:[^\s\"'<>]+"
)
_CREDENTIAL_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"(?i)\b(?:gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,})\b",
        r"(?i)\bglpat-[a-z0-9_-]{20,}\b",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        r"\bxox[baprs]-[a-z0-9-]{10,}\b",
        r"\bsk-[a-zA-Z0-9]{20,}\b",
        r"(?i)\bbearer\s+[a-z0-9._~+/-]{24,}",
        r"(?i)\b(?:api[_-]?key|client[_-]?secret|password|token)\s*[:=]\s*"
        r"['\"]?[a-z0-9_./+=-]{24,}",
    )
)
_INTERNAL_SUFFIXES = {
    ".corp",
    ".home",
    ".internal",
    ".intranet",
    ".lan",
    ".local",
    ".localhost",
    ".test",
}


def _pairs_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DemoDataSafetyError()
        result[key] = value
    return result


def _payload_value(payload: object, *, scanner_input: bool) -> object:
    if isinstance(payload, bytes):
        try:
            text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise DemoDataSafetyError() from None
        try:
            return json.loads(text, object_pairs_hook=_pairs_without_duplicates)
        except ValueError, TypeError:
            if scanner_input:
                raise DemoDataSafetyError() from None
            return text
    if isinstance(payload, str):
        if scanner_input:
            try:
                return json.loads(payload, object_pairs_hook=_pairs_without_duplicates)
            except ValueError, TypeError:
                raise DemoDataSafetyError() from None
        return payload
    return payload


def _iter_text(value: object, path: tuple[str | int, ...] = ()):
    if isinstance(value, str):
        yield value, path
        return
    if isinstance(value, UUID):
        yield str(value), path
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise DemoDataSafetyError()
            yield key, path + (key,)
            yield from _iter_text(item, path + (key,))
        return
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for index, item in enumerate(value):
            yield from _iter_text(item, path + (index,))
        return
    if is_dataclass(value) and not isinstance(value, type):
        for field in fields(value):
            key = field.name
            yield key, path + (key,)
            yield from _iter_text(getattr(value, key), path + (key,))
        return
    if value is None or type(value) in {bool, int, float}:
        return
    raise DemoDataSafetyError()


def _canary_path_allowed(path: tuple[str | int, ...], text: str) -> bool:
    if (
        len(path) == 5
        and path[0] == "Results"
        and type(path[1]) is int
        and path[2] == "Secrets"
        and type(path[3]) is int
        and path[4] == "Match"
    ):
        return text == DEMO_DUMMY_SECRET
    if (
        len(path) == 8
        and path[0] == "Results"
        and type(path[1]) is int
        and path[2] == "Secrets"
        and type(path[3]) is int
        and path[4] == "Code"
        and path[5] == "Lines"
        and type(path[6]) is int
        and path[7] == "Content"
    ):
        return text == f"TOKEN={DEMO_DUMMY_SECRET}"
    return False


def _has_private_address(text: str) -> bool:
    for match in _IPV4.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        if (
            address.is_private
            or address.is_link_local
            or address.is_loopback
            or address.is_unspecified
            or address.is_multicast
        ):
            return True
    for match in _IPV6.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        if (
            address.is_private
            or address.is_link_local
            or address.is_loopback
            or address.is_unspecified
            or address.is_multicast
        ):
            return True
    return False


def _has_private_domain(text: str) -> bool:
    for match in _HOSTNAME.finditer(text):
        hostname = match.group(0).casefold().rstrip(".")
        if any(hostname.endswith(suffix) for suffix in _INTERNAL_SUFFIXES):
            return True
        if "itworx" in hostname.split("."):
            return True
    try:
        parts = urlsplit(text)
    except ValueError:
        return False
    hostname = (parts.hostname or "").casefold().rstrip(".")
    if hostname == "localhost" or hostname.endswith(".localhost"):
        return True
    return False


def _has_private_repository_id(text: str) -> bool:
    for match in _URL_OR_GIT_PATH.finditer(text):
        value = match.group(0)
        if value.startswith("git@"):
            path = value.partition(":")[2]
        else:
            try:
                path = urlsplit(value).path
            except ValueError:
                continue
        if any(
            part.casefold().removesuffix(".git") == "vulnweave"
            for part in path.split("/")
        ):
            return True
    return False


def check_public_demo_payload(
    payload: object, *, allow_scanner_canary: bool = False
) -> None:
    """Reject private identifiers and credential-shaped values before exposure.

    The one synthetic canary is permitted only in a parsed Trivy secret Match
    and its corresponding Code line, and only when explicitly checking raw
    scanner input. No other field or credential format is exempted.
    """
    if type(allow_scanner_canary) is not bool:
        raise DemoDataSafetyError()
    value = _payload_value(payload, scanner_input=allow_scanner_canary)
    for text, path in _iter_text(value):
        scan_text = text
        if DEMO_DUMMY_SECRET in text:
            if not allow_scanner_canary or not _canary_path_allowed(path, text):
                raise DemoDataSafetyError()
            scan_text = text.replace(DEMO_DUMMY_SECRET, "")
        if _PRIVATE_WORD.search(scan_text):
            raise DemoDataSafetyError()
        if _has_private_address(scan_text):
            raise DemoDataSafetyError()
        if _has_private_domain(scan_text):
            raise DemoDataSafetyError()
        if _has_private_repository_id(scan_text):
            raise DemoDataSafetyError()
        if any(pattern.search(scan_text) for pattern in _CREDENTIAL_PATTERNS):
            raise DemoDataSafetyError()


def definition_digest() -> str:
    """Return the stable content digest for the versioned demo definitions."""
    definition = {
        "version": DEMO_VERSION,
        "organisation": {
            "id": DEMO_ORGANISATION_ID,
            "slug": DEMO_ORGANISATION_SLUG,
            "name": DEMO_ORGANISATION_NAME,
        },
        "projects": [asdict(project) for project in DEMO_PROJECTS],
        "runtimePlaceholders": runtime_placeholders(),
        "runtimeSource": "synthetic_placeholder",
        "runtimeObserved": False,
        "reports": {name: json.loads(report) for name, report in DEMO_REPORTS.items()},
    }
    canonical = json.dumps(
        definition,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


DEMO_STORY_PROFILE = "canonical-workflows-v1"


def story_definition() -> dict[str, object]:
    """A separate opt-in contract; never changes demo-v1's definition digest."""
    return {
        "schemaVersion": "demo-domain-stories-v1",
        "profile": DEMO_STORY_PROFILE,
        "baseDefinitionDigest": definition_digest(),
        "remediation": "atlas-positive -> verified-fix-revision -> clean -> verified -> regression",
        "learning": ["DEMO-DEPENDENCY-REVIEW", "DEMO-REVIEW-PENDING"],
        "review": "distinct credentialless demo human author and reviewer",
        "policy": ["clean-versus-positive", "regression-versus-clean"],
        "passport": "synthetic artifact identity with canonical missing-evidence gaps",
        "executionAuthority": "none",
    }


def story_definition_digest() -> str:
    return hashlib.sha256(
        json.dumps(
            story_definition(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


DEMO_ESTATE_PROFILE = "canonical-estate-v1"


def estate_story_definition() -> dict[str, object]:
    """Inventory-only fixtures; config digests are not manifest/artifact identities."""

    def config(name: str) -> str:
        return (
            "sha256:"
            + hashlib.sha256(
                f"{DEMO_ESTATE_PROFILE}:config:{name}".encode()
            ).hexdigest()
        )

    def workload(name: str, image: str, state: str = "running") -> dict[str, object]:
        return {
            "containerId": hashlib.sha256(
                f"{DEMO_ESTATE_PROFILE}:container:{name}".encode()
            ).hexdigest(),
            "name": name,
            "imageConfigDigest": config(image),
            "state": state,
            "createdAt": None,
            "ports": [],
            "compose": {"project": "northstar-demo", "service": name},
            "networkNames": ["demo-net"],
        }

    def snapshot(workloads: list[dict[str, object]]) -> dict[str, object]:
        ordered = sorted(workloads, key=lambda w: str(w["containerId"]))
        images: list[dict[str, object]] = [
            {
                "configDigest": digest,
                "repoTags": [],
                "repoDigests": [],
                "createdAt": None,
            }
            for digest in sorted({str(w["imageConfigDigest"]) for w in ordered})
        ]
        return {"workloads": ordered, "images": images}

    return {
        "schemaVersion": "demo-estate-definition-v1",
        "profile": DEMO_ESTATE_PROFILE,
        "workflowDefinitionDigest": "sha256:" + story_definition_digest(),
        "history": {
            "sceneType": "runtime_constellation",
            "selector": "nova-01 Collector only",
            "capturePoints": [
                "after first inventory before second inventory",
                "after second inventory",
            ],
            "source": "server canonical capture with verified manifest evidence and source pins",
            "comparison": "captured projection only; partial absence remains unknown",
        },
        "assessmentScope": "inventory_only",
        "overallClean": None,
        "hosts": [
            {
                "hostIdentity": "nova-01",
                "snapshots": [
                    snapshot(
                        [
                            workload("atlas-api", "atlas-before"),
                            workload("telemetry-agent", "telemetry", "exited"),
                        ]
                    ),
                    snapshot(
                        [
                            workload("atlas-api", "atlas-after"),
                            workload("beacon-gateway", "beacon"),
                        ]
                    ),
                ],
            },
            {
                "hostIdentity": "nova-02",
                "snapshots": [
                    snapshot(
                        [
                            workload("forge-worker-1", "forge-shared"),
                            workload("forge-worker-2", "forge-shared"),
                        ]
                    )
                ],
            },
        ],
    }


def estate_story_definition_digest() -> str:
    return hashlib.sha256(
        json.dumps(
            estate_story_definition(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


DEMO_PLATFORM_PROFILE = "canonical-platform-v1"


def platform_story_definition() -> dict[str, object]:
    """Additive credentialless prepared-task story; earlier hashes stay fixed."""
    return {
        "schemaVersion": "demo-platform-definition-v1",
        "profile": DEMO_PLATFORM_PROFILE,
        "estateDefinitionDigest": "sha256:" + estate_story_definition_digest(),
        "agents": {
            "identityKind": "agent",
            "credentialIssued": False,
            "scopes": ["agent:read", "agent:remediate"],
            "capabilities": ["read_repository"],
            "lessonTags": ["dependency", "review"],
            "ttlHours": 24,
            "idempotencyKey": "demo-platform-prepared-task",
            "contextSchemaVersion": "agent-task-context-v1",
            "status": "prepared",
            "attribution": None,
            "branchOrPullRequestCreated": False,
            "outcome": {
                "result": "inconclusive",
                "reason": "pull_request_not_linked",
                "verifier": "independent_demo_reviewer",
            },
            "execution": {
                "source": "synthetic",
                "providerInvoked": False,
                "modelInvoked": False,
                "externalConsumerVerified": False,
            },
        },
    }


def platform_story_definition_digest() -> str:
    return hashlib.sha256(
        json.dumps(
            platform_story_definition(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


DEMO_EVIDENCE_PROFILE = "canonical-evidence-v1"


def evidence_story_definition() -> dict[str, object]:
    """Additive attributed evidence; preceding profile definitions stay unchanged."""
    return {
        "schemaVersion": "demo-evidence-definition-v1",
        "profile": DEMO_EVIDENCE_PROFILE,
        "platformDefinitionDigest": "sha256:" + platform_story_definition_digest(),
        "evidence": {
            "source": "synthetic",
            "authority": "authenticated_registration_claim",
            "releasePolicy": "release-verified-v2",
            "releaseDecision": "block",
            "signed": False,
            "independentlyVerified": False,
            "cases": [
                {"caseId": "functional.health", "outcome": "passed"},
                {"caseId": "security.path", "outcome": "failed"},
            ],
        },
    }


def evidence_story_definition_digest() -> str:
    return hashlib.sha256(
        json.dumps(
            evidence_story_definition(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


__all__ = [
    "DEMO_EVIDENCE_PROFILE",
    "evidence_story_definition",
    "evidence_story_definition_digest",
    "DEMO_PLATFORM_PROFILE",
    "platform_story_definition",
    "platform_story_definition_digest",
    "DEMO_ESTATE_PROFILE",
    "estate_story_definition",
    "estate_story_definition_digest",
    "DEMO_STORY_PROFILE",
    "story_definition",
    "story_definition_digest",
    "DEMO_DUMMY_SECRET",
    "DEMO_ORGANISATION_ID",
    "DEMO_ORGANISATION_NAME",
    "DEMO_ORGANISATION_SLUG",
    "DEMO_PROJECTS",
    "DEMO_REPORTS",
    "DEMO_VERSION",
    "DemoDataSafetyError",
    "DemoProjectDefinition",
    "check_public_demo_payload",
    "definition_digest",
    "runtime_placeholders",
]
