"""Pure native FULL v2 wire guards. They perform no I/O and grant no authority.

Root independently proves source, engine, resources and entropy generation.
Credential validation checks format/length only; it cannot establish RNG use.
"""

from __future__ import annotations

import copy

# Wire semantics adapted from the qualification helper with SHA256
# 81983656b16873b5ad80f6d320d0c968246e36f91f28e8ec1333c017a7f3bf9f.
# JSON values remain dynamic until exact wire checks narrow them.
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from uuid import RFC_4122, UUID

PROVIDER = "itworx.native-source-qualification/v2"
REPOSITORY = "jens/vulnweave"
REPOSITORY_ID = 81
PULL_REQUEST_NUMBER = 62
RESOURCE_ENVIRONMENT_DOMAIN = b"vulnweave-native-resource-environment/v2\x00"
MAX_CONTEXT_BYTES = 16384
COMMANDS = (
    ("repository-full", ("python", "scripts/validate.py", "full")),
    ("browser", ("python", "scripts/browser_acceptance.py")),
    ("oidc", ("python", "scripts/oidc_browser_acceptance.py")),
    ("worker", ("python", "scripts/worker_runtime_acceptance.py")),
    ("demo", ("python", "scripts/demo_browser_acceptance.py")),
    ("dogfood-release", ("python", "scripts/dogfood_acceptance.py", "--release-gate")),
)
CONTEXT_KEYS = frozenset(
    {
        "schemaVersion",
        "repositoryRef",
        "repositoryId",
        "pullRequestNumber",
        "sourceRevision",
        "sourceTree",
        "sourcePackSha256",
        "qualificationId",
        "phase",
        "executorSourceRevision",
        "executorSha256",
        "contractSha256",
        "commandSetSha256",
        "controllerArtifactSha256",
        "probeImageId",
        "probeContainerId",
        "fixtureImageIds",
        "fixtureContainerIds",
        "networkId",
        "composeProject",
        "resourcePolicySha256",
        "resourceEnvironmentSha256",
        "artifactBundleSha256",
    }
)
TEST_ENV = frozenset(
    {
        "REPOCHECK_TEST_SERVICES",
        "REPOCHECK_TEST_COMPOSE_PROJECT",
        "REPOCHECK_TEST_DATABASE_URL",
        "REPOCHECK_TEST_S3_ENDPOINT",
        "REPOCHECK_TEST_S3_BUCKET",
        "REPOCHECK_TEST_S3_ACCESS_KEY",
        "REPOCHECK_TEST_S3_SECRET_KEY",
        "REPOCHECK_TEST_S3_REGION",
        "REPOCHECK_TEST_REDIS_URL",
    }
)
RESOURCE_ENV_KEYS = TEST_ENV | {
    "REPOCHECK_TEST_NETWORK_ID",
    "REPOCHECK_TEST_JOB_CONTAINER_ID",
}
_FIXTURES = frozenset({"postgres", "minio", "redis"})
_SHA40 = re.compile("[0-9a-f]{40}\\Z")
_SHA64 = re.compile("[0-9a-f]{64}\\Z")
_IMAGE = re.compile("sha256:[0-9a-f]{64}\\Z")
_CREDENTIAL = re.compile("[0-9a-f]{48,128}\\Z")


class ContractError(ValueError):
    """Fixed codes only: never include a rejected value or credential."""


def _need(condition: Any, code: Any) -> Any:
    if not condition:
        raise ContractError(code)


def _json_tree(value: Any, depth: Any = 0) -> Any:
    _need(depth <= 16, "native_v2_json_invalid")
    if type(value) is dict:
        _need(all(type(key) is str for key in value), "native_v2_json_invalid")
        for child in value.values():
            _json_tree(child, depth + 1)
    elif type(value) is list:
        for child in value:
            _json_tree(child, depth + 1)
    else:
        _need(type(value) in {str, int, bool, type(None)}, "native_v2_json_invalid")


def canonical_json(value: Any) -> Any:
    """Canonical UTF-8 JSON for this integer/string-only wire vocabulary."""
    _json_tree(value)
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except ValueError, TypeError, UnicodeError, RecursionError:
        raise ContractError("native_v2_json_invalid") from None


def _unique(pairs: Any) -> Any:
    result = {}
    for key, value in pairs:
        _need(key not in result, "native_v2_json_invalid")
        result[key] = value
    return result


def parse_json(raw: Any) -> Any:
    _need(
        type(raw) is bytes and 0 < len(raw) <= MAX_CONTEXT_BYTES,
        "native_v2_json_invalid",
    )

    def invalid_constant(_value: Any) -> Any:
        raise ContractError("native_v2_json_invalid")

    try:
        result = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=invalid_constant,
        )
        canonical_json(result)
        return result
    except ValueError, TypeError, UnicodeError, RecursionError:
        raise ContractError("native_v2_json_invalid") from None


def command_set_wire() -> Any:
    return [{"name": name, "argv": list(argv)} for name, argv in COMMANDS]


def validate_command_set(value: Any) -> Any:
    _need(type(value) is list and len(value) == 6, "native_v2_commands_invalid")
    for actual, expected in zip(value, command_set_wire(), strict=True):
        _need(
            type(actual) is dict
            and set(actual) == {"name", "argv"}
            and (type(actual["name"]) is str)
            and (type(actual["argv"]) is list)
            and all(type(argument) is str for argument in actual["argv"])
            and (actual == expected),
            "native_v2_commands_invalid",
        )
    return copy.deepcopy(value)


def command_set_sha256() -> Any:
    return hashlib.sha256(canonical_json(command_set_wire())).hexdigest()


COMMAND_SET_SHA256 = command_set_sha256()


def _text(value: Any, pattern: Any, code: Any = "native_v2_context_invalid") -> Any:
    _need(type(value) is str and pattern.fullmatch(value) is not None, code)
    return value


def validate_context(value: Any) -> Any:
    _need(
        type(value) is dict and set(value) == CONTEXT_KEYS, "native_v2_context_invalid"
    )
    canonical_json(value)
    _need(
        type(value["repositoryId"]) is int
        and value["repositoryId"] == REPOSITORY_ID
        and (type(value["pullRequestNumber"]) is int)
        and (value["pullRequestNumber"] == PULL_REQUEST_NUMBER)
        and (type(value["schemaVersion"]) is str)
        and (value["schemaVersion"] == PROVIDER)
        and (type(value["repositoryRef"]) is str)
        and (value["repositoryRef"] == REPOSITORY)
        and (type(value["phase"]) is str)
        and (value["phase"] == "full"),
        "native_v2_context_invalid",
    )
    for key in ("sourceRevision", "sourceTree", "executorSourceRevision"):
        _text(value[key], _SHA40)
    for key in (
        "sourcePackSha256",
        "executorSha256",
        "contractSha256",
        "commandSetSha256",
        "controllerArtifactSha256",
        "resourcePolicySha256",
        "resourceEnvironmentSha256",
        "artifactBundleSha256",
    ):
        _text(value[key], _SHA64)
    _need(value["commandSetSha256"] == COMMAND_SET_SHA256, "native_v2_context_invalid")
    identity = value["qualificationId"]
    _need(type(identity) is str, "native_v2_context_invalid")
    try:
        session = UUID(identity)
    except ValueError, TypeError, AttributeError:
        raise ContractError("native_v2_context_invalid") from None
    _need(
        str(session) == identity
        and session.version == 4
        and (session.variant == RFC_4122)
        and (type(value["composeProject"]) is str)
        and (value["composeProject"] == "vwqualification-" + session.hex),
        "native_v2_context_invalid",
    )
    for key, pattern in (("fixtureImageIds", _IMAGE), ("fixtureContainerIds", _SHA64)):
        _need(
            type(value[key]) is dict and set(value[key]) == _FIXTURES,
            "native_v2_context_invalid",
        )
        for item in value[key].values():
            _text(item, pattern)
        _need(len(set(value[key].values())) == 3, "native_v2_context_invalid")
    _text(value["probeImageId"], _IMAGE)
    _need(
        value["probeImageId"] not in value["fixtureImageIds"].values(),
        "native_v2_context_invalid",
    )
    _text(value["probeContainerId"], _SHA64)
    _text(value["networkId"], _SHA64)
    identities = [
        value["probeContainerId"],
        value["networkId"],
        *value["fixtureContainerIds"].values(),
    ]
    _need(len(set(identities)) == 5, "native_v2_context_invalid")
    return copy.deepcopy(value)


def parse_context(raw: Any) -> Any:
    return validate_context(parse_json(raw))


def _resource_map(value: Any) -> Any:
    _need(
        isinstance(value, Mapping) and set(value) == RESOURCE_ENV_KEYS,
        "native_v2_environment_invalid",
    )
    result = dict(value)
    _need(
        all(
            (
                type(key) is str
                and type(item) is str
                and (0 < len(item) <= 4096)
                and item.isascii()
                and all((33 <= ord(character) <= 126 for character in item))
                for key, item in result.items()
            )
        ),
        "native_v2_environment_invalid",
    )
    return result


def resource_environment_sha256(used_map: Any) -> Any:
    return hashlib.sha256(
        RESOURCE_ENVIRONMENT_DOMAIN + canonical_json(_resource_map(used_map))
    ).hexdigest()


def validate_credential(value: Any) -> Any:
    """At least 192-bit lowercase hex; Root must separately prove secure RNG use."""
    return _text(value, _CREDENTIAL, "native_v2_environment_invalid")


def _endpoints(resource: Any) -> Any:
    code = "native_v2_environment_invalid"
    try:
        database = urlsplit(resource["REPOCHECK_TEST_DATABASE_URL"])
        user, password = (database.username, database.password)
        _need(
            type(user) is str
            and re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", user)
            and (database.scheme == "postgresql+psycopg")
            and (database.hostname == "postgres")
            and (database.port == 5432)
            and (database.netloc == f"{user}:{password}@postgres:5432")
            and re.fullmatch("/[a-z0-9_]{1,63}", database.path)
            and database.path.endswith("_test")
            and (not database.fragment),
            code,
        )
        validate_credential(password)
        query = parse_qsl(database.query, keep_blank_values=True, strict_parsing=True)
        _need(
            not query
            or (
                len(query) == 1
                and query[0][0] == "connect_timeout"
                and (query[0][1] in {"2", "3", "4", "5"})
            ),
            code,
        )
        _need(
            resource["REPOCHECK_TEST_S3_ENDPOINT"] == "http://minio:9000"
            and resource["REPOCHECK_TEST_S3_REGION"] == "us-east-1",
            code,
        )
        bucket = resource["REPOCHECK_TEST_S3_BUCKET"]
        _need(
            re.fullmatch("[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
            and "test" in bucket
            and (not any(part in bucket for part in ("..", ".-", "-."))),
            code,
        )
        access = validate_credential(resource["REPOCHECK_TEST_S3_ACCESS_KEY"])
        secret = validate_credential(resource["REPOCHECK_TEST_S3_SECRET_KEY"])
        redis = urlsplit(resource["REPOCHECK_TEST_REDIS_URL"])
        redis_password = validate_credential(redis.password)
        _need(
            redis.scheme == "redis"
            and redis.hostname == "redis"
            and (redis.port == 6379)
            and (redis.username in {"", "default"})
            and (redis.netloc == f"{redis.username}:{redis_password}@redis:6379")
            and (redis.path == "/0")
            and (not redis.query)
            and (not redis.fragment),
            code,
        )
        _need(len({password, access, secret, redis_password}) == 4, code)
    except ValueError, TypeError, UnicodeError:
        raise ContractError(code) from None


def validate_environment(process_env: Any, used_map: Any, context: Any) -> Any:
    """Validate both process and actual passed mapping; return only the bound map."""
    context = validate_context(context)
    resource = _resource_map(used_map)
    _need(
        isinstance(process_env, Mapping)
        and all(
            (
                type(key) is str and type(value) is str
                for key, value in process_env.items()
            )
        ),
        "native_v2_environment_invalid",
    )
    _need(
        process_env.get("REPOCHECK_QUALIFICATION_PROVIDER") == PROVIDER
        and process_env.get("REQUESTED_PROFILE") == "full",
        "native_v2_environment_invalid",
    )
    allowed = RESOURCE_ENV_KEYS | {"REPOCHECK_QUALIFICATION_PROVIDER"}
    for key in process_env:
        upper = key.upper()
        _need(
            not (
                upper == "GITEA_ACTIONS"
                or upper.startswith("DOCKER_")
                or upper.endswith("_PROXY")
                or (upper.startswith("REPOCHECK_") and key not in allowed)
            ),
            "native_v2_environment_invalid",
        )
    _need(
        {key: process_env.get(key) for key in RESOURCE_ENV_KEYS} == resource
        and resource["REPOCHECK_TEST_SERVICES"] == "1"
        and (resource["REPOCHECK_TEST_COMPOSE_PROJECT"] == context["composeProject"])
        and (resource["REPOCHECK_TEST_NETWORK_ID"] == context["networkId"])
        and (resource["REPOCHECK_TEST_JOB_CONTAINER_ID"] == context["probeContainerId"])
        and (
            resource_environment_sha256(resource)
            == context["resourceEnvironmentSha256"]
        ),
        "native_v2_environment_invalid",
    )
    _endpoints(resource)
    return resource
