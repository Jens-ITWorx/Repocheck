"""Strict native artifact byte boundaries; these checks do not grant authority.

The Root producer establishes execution provenance. This module rejects changed
source/context and unsafe bundle bytes before pure artifact validators run.
The native entrypoint validates real retained image/inspect/report bytes without
Docker access. Its observations do not replace Root's externally sealed result.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePath, PurePosixPath
from typing import TYPE_CHECKING, Any, cast
from uuid import UUID

if TYPE_CHECKING:
    from dogfood_scanner import PreparedDogfoodScan
    from managed_backup_smoke import NativePostgresToolchain
    from managed_release_artifacts import ReleaseArtifactResult, _ArchiveEvidence
    from qualification_context import NativeQualificationContext

SCHEMA = "itworx.vulnweave-native-artifacts/v2"
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_FILES = 4096
MAX_TOTAL_BYTES = 6 * 1024**3
BUNDLE_ROOT = Path("/run/itworx/qualification/artifacts")
MANIFEST_PATH = BUNDLE_ROOT / "manifest.json"
PG_TOOLCHAIN_ROOT = Path("/opt/itworx/pg18")
_MOUNTINFO = Path("/proc/self/mountinfo")
TOP_KEYS = frozenset(
    {
        "schemaVersion",
        "source",
        "sessionId",
        "policySha256",
        "baseLockSha256",
        "engineId",
        "platform",
        "probeImageId",
        "scannerPreparation",
        "images",
        "files",
        "toolchains",
        "execution",
        "cleanup",
    }
)
IMAGE_NAMES = ("api", "worker", "web", "minio", "postgres", "redis")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_PATH = re.compile(r"[A-Za-z0-9._/+@=\[\]-]{1,512}\Z")


class NativeArtifactError(ValueError):
    """Fixed refusal, never containing rejected bytes or credentials."""

    def __init__(self) -> None:
        super().__init__("Native release artifact evidence is invalid or unavailable.")


@dataclass(frozen=True, slots=True)
class NativeArtifactBundle:
    """Context-bound review data, requiring external fixed-mount verification.

    Construction is not evidence of Root provenance or successful image checks.
    Only the fixed-mount loader may supply this to a release entrypoint.
    """

    root: Path
    manifest: Mapping[str, Any]

    def file_descriptor(self, path: str) -> dict[str, Any]:
        relative = _path(path)
        files = self.manifest["files"]
        _need(type(files) is dict and relative in files)
        record = _object(files[relative], {"sha256", "sizeBytes"})
        return _file_descriptor({"path": relative, **record})

    def read(self, descriptor: Mapping[str, object], *, maximum: int) -> bytes:
        record = _file_descriptor(dict(descriptor))
        _need(record == self.file_descriptor(record["path"]))
        return read_verified_file(self.root, record, maximum=maximum)

    def path(self, descriptor: Mapping[str, object], *, maximum: int) -> Path:
        record = _file_descriptor(dict(descriptor))
        _need(record == self.file_descriptor(record["path"]))
        return verify_file(self.root, record, maximum=maximum)

    def native_postgres_toolchain(self) -> NativePostgresToolchain:
        """Verify real readonly mounted tool bytes before enabling libpq transport."""
        from managed_backup_smoke import NativePostgresToolchain
        from qualification_context import context_to_wire, require_native_context

        _need(self.root == BUNDLE_ROOT)
        _readonly_bundle_mount(BUNDLE_ROOT)
        context = require_native_context()
        raw = canonical_json(dict(self.manifest))
        validate_manifest(raw, context=context_to_wire(context))
        _readonly_bundle_mount(PG_TOOLCHAIN_ROOT)
        postgres = self.manifest["toolchains"]["postgres"]
        for name, command in (("pgDump", "pg_dump"), ("pgRestore", "pg_restore")):
            tool = postgres[name]
            _need(
                re.fullmatch(
                    command + r" \(PostgreSQL\) 18(?:\.[0-9]+)+(?: .*)?",
                    tool["version"],
                )
                is not None
            )
            for key, relative in (
                ("wrapper", "bin/" + command),
                ("binary", "real/" + command),
            ):
                record = tool[key]
                _need(record["path"] == "toolchains/postgres/" + relative)
                self.path(record, maximum=32 * 1024**2)
                verify_file(
                    PG_TOOLCHAIN_ROOT,
                    {**record, "path": relative},
                    maximum=32 * 1024**2,
                )
        for record in postgres["libraries"]:
            _need(record["path"].startswith("toolchains/postgres/lib/"))
            relative = record["path"].removeprefix("toolchains/postgres/")
            _need(relative.startswith("lib/") and "/" not in relative[4:])
            self.path(record, maximum=64 * 1024**2)
            verify_file(
                PG_TOOLCHAIN_ROOT, {**record, "path": relative}, maximum=64 * 1024**2
            )
        _readonly_bundle_mount(BUNDLE_ROOT)
        _readonly_bundle_mount(PG_TOOLCHAIN_ROOT)
        _need(require_native_context() == context)
        _need(canonical_json(dict(self.manifest)) == raw)
        return NativePostgresToolchain(
            probe_image_id=context.probe_image_id,
            pg_dump_sha256=postgres["pgDump"]["wrapper"]["sha256"],
            pg_restore_sha256=postgres["pgRestore"]["wrapper"]["sha256"],
            pg_dump_version=postgres["pgDump"]["version"],
            pg_restore_version=postgres["pgRestore"]["version"],
        )


def _need(condition: object) -> None:
    if not condition:
        raise NativeArtifactError()


def _object(value: object, keys: set[str] | frozenset[str]) -> dict[str, Any]:
    _need(type(value) is dict and set(value) == keys)
    return value  # type: ignore[return-value]


def _hash(value: object) -> str:
    _need(type(value) is str and _HASH.fullmatch(value) is not None)
    return str(value)


def _path(value: object) -> str:
    _need(type(value) is str and _PATH.fullmatch(value) is not None)
    path = PurePosixPath(str(value))
    _need(
        not path.is_absolute()
        and str(path) == value
        and all(part not in {".", ".."} for part in path.parts)
        and len(path.parts) <= 16
    )
    return str(path)


def _file_descriptor(value: object) -> dict[str, Any]:
    descriptor = _object(value, {"path", "sha256", "sizeBytes"})
    _path(descriptor["path"])
    _hash(descriptor["sha256"])
    _need(
        type(descriptor["sizeBytes"]) is int
        and 0 < descriptor["sizeBytes"] <= MAX_TOTAL_BYTES
    )
    return descriptor


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        _need(name not in result)
        result[name] = value
    return result


def _json_tree(value: object, depth: int = 0) -> None:
    _need(depth <= 16)
    if type(value) is dict:
        for child in value.values():
            _json_tree(child, depth + 1)
    elif type(value) is list:
        for child in value:
            _json_tree(child, depth + 1)
    else:
        _need(type(value) in {str, int, bool, type(None)})


def canonical_json(value: object) -> bytes:
    _json_tree(value)
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except ValueError, TypeError, UnicodeError, RecursionError:
        raise NativeArtifactError() from None


def validate_manifest(raw: bytes, *, context: Mapping[str, object]) -> dict[str, Any]:
    """Validate canonical bytes, session/source binding and indexed descriptors.

    This returns an inspected manifest, never a release PASS. Raw archive/report
    validation and Root evidence remain separate mandatory gates.
    """
    try:
        _need(type(raw) is bytes and 0 < len(raw) <= MAX_MANIFEST_BYTES)
        value = json.loads(raw, object_pairs_hook=_unique)
        manifest = _object(value, TOP_KEYS)
        _need(canonical_json(manifest) == raw)
        _need(context.get("schemaVersion") == "itworx.native-source-qualification/v2")
        _need(hashlib.sha256(raw).hexdigest() == context.get("artifactBundleSha256"))
        _need(manifest["schemaVersion"] == SCHEMA)
        source = _object(
            manifest["source"],
            {"repository", "head", "tree", "packSha256", "archiveSha256"},
        )
        for manifest_key, context_key in (
            ("repository", "repositoryRef"),
            ("head", "sourceRevision"),
            ("tree", "sourceTree"),
            ("packSha256", "sourcePackSha256"),
        ):
            _need(source[manifest_key] == context.get(context_key))
        _hash(source["archiveSha256"])
        _need(manifest["sessionId"] == context.get("qualificationId"))
        _need(manifest["probeImageId"] == context.get("probeImageId"))
        for field in ("policySha256", "baseLockSha256"):
            _hash(manifest[field])
        _need(manifest["platform"] in {"linux/amd64", "linux/arm64"})
        _hash(manifest["engineId"])
        inventory = manifest["files"]
        _need(type(inventory) is dict and 0 < len(inventory) <= MAX_FILES)
        total = 0
        for name, item in inventory.items():
            _path(name)
            entry = _object(item, {"sha256", "sizeBytes"})
            _file_descriptor({"path": name, **entry})
            total += entry["sizeBytes"]
        _need(total <= MAX_TOTAL_BYTES)

        def descriptor(item: object) -> None:
            record = _file_descriptor(item)
            _need(
                inventory.get(record["path"])
                == {"sha256": record["sha256"], "sizeBytes": record["sizeBytes"]}
            )

        images = manifest["images"]
        _need(type(images) is list and len(images) == 6)
        for name, raw_image in zip(IMAGE_NAMES, images, strict=True):
            image = _object(
                raw_image,
                {
                    "name",
                    "imageId",
                    "configDigest",
                    "platform",
                    "provenance",
                    "archive",
                    "reports",
                },
            )
            _need(image["name"] == name and image["platform"] == manifest["platform"])
            _need(
                type(image["imageId"]) is str
                and _IMAGE.fullmatch(image["imageId"]) is not None
            )
            _hash(image["configDigest"])
            _need("sha256:" + image["configDigest"] == image["imageId"])
            expected_provenance = {
                "io.vulnweave.source-revision": source["head"],
                "io.vulnweave.source-tree": source["tree"],
                "io.vulnweave.source-archive-sha256": source["archiveSha256"],
            }
            _need(
                type(image["provenance"]) is dict
                and image["provenance"] == expected_provenance
            )
            descriptor(image["archive"])
            reports = _object(
                image["reports"], {"image", "imageConfig", "sbom", "sbomScan"}
            )
            for kind, report in reports.items():
                record = _object(report, {"file", "coverage", "counts"})
                descriptor(record["file"])
                _validate_report_record(kind, record, image=image)
        scanner = _object(
            manifest["scannerPreparation"],
            {
                "version",
                "releaseArchiveSha256",
                "checksumsSha256",
                "binarySha256",
                "configurationSha256",
                "databases",
            },
        )
        for name in (
            "releaseArchiveSha256",
            "checksumsSha256",
            "binarySha256",
            "configurationSha256",
        ):
            _hash(scanner[name])
        databases = _object(scanner["databases"], {"vulnerability", "java"})
        for database in databases.values():
            pair = _object(database, {"db", "metadata"})
            descriptor(pair["db"])
            descriptor(pair["metadata"])
        tools = _object(manifest["toolchains"], {"postgres"})
        postgres = _object(
            tools["postgres"],
            {"major", "serverImageId", "pgDump", "pgRestore", "libraries"},
        )
        _need(type(postgres["major"]) is int and postgres["major"] == 18)
        fixture_images = context.get("fixtureImageIds")
        _need(
            type(fixture_images) is dict
            and postgres["serverImageId"] == fixture_images.get("postgres")
        )
        for name in ("pgDump", "pgRestore"):
            tool = _object(postgres[name], {"version", "wrapper", "binary"})
            _need(type(tool["version"]) is str and 0 < len(tool["version"]) <= 128)
            descriptor(tool["wrapper"])
            descriptor(tool["binary"])
        _need(
            type(postgres["libraries"]) is list
            and 0 < len(postgres["libraries"]) <= 256
        )
        for library in postgres["libraries"]:
            descriptor(library)
        execution = _object(
            manifest["execution"], {"producerSha256", "startedAt", "finishedAt"}
        )
        _hash(execution["producerSha256"])
        started, finished = (
            _timestamp(execution[name]) for name in ("startedAt", "finishedAt")
        )
        _need(0 <= (finished - started).total_seconds() <= 3600)
        cleanup = _object(
            manifest["cleanup"],
            {"ownedTagsRemoved", "engineUnchanged", "sourceUnchanged"},
        )
        _need(all(value is True for value in cleanup.values()))
        return manifest
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        UnicodeError,
        RecursionError,
    ):
        raise NativeArtifactError() from None


def _timestamp(value: object) -> datetime:
    _need(type(value) is str and value.endswith("Z"))
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise NativeArtifactError() from None
    _need(result.tzinfo is not None)
    return result


def _mount_path(value: str) -> str:
    _need(re.search(r"\\(?!040|011|012|134)", value) is None)
    return re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), value)


def _readonly_bundle_mount(root: PurePath) -> None:
    """Require a dedicated readonly mount, and no writable descendant mount."""
    try:
        with _MOUNTINFO.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        _need(len(raw) <= 1024 * 1024)
        exact = False
        for line in raw.decode("utf-8").splitlines():
            left, right = line.split(" - ", 1)
            fields = left.split()
            _need(len(fields) >= 6 and len(right.split()) >= 3)
            point = _mount_path(fields[4])
            _need(point.startswith("/"))
            if point == str(root) or point.startswith(str(root) + "/"):
                options = fields[5].split(",")
                _need("ro" in options and "rw" not in options)
                exact = exact or point == str(root)
        _need(exact)
    except OSError, ValueError, UnicodeError:
        raise NativeArtifactError() from None


def load_native_bundle(
    context: NativeQualificationContext | None = None,
) -> NativeArtifactBundle:
    """Read fixed immutable bundle bytes; this does not establish release PASS."""
    from qualification_context import context_to_wire, require_native_context

    try:
        _need(sys.platform == "linux")
        actual = require_native_context()
        _need(context is None or context == actual)
        wire = context_to_wire(actual)
        _need(wire["schemaVersion"] == "itworx.native-source-qualification/v2")
        _readonly_bundle_mount(BUNDLE_ROOT)
        for parent in (BUNDLE_ROOT, *BUNDLE_ROOT.parents):
            info = parent.lstat()
            _need(stat.S_ISDIR(info.st_mode))
            if parent == BUNDLE_ROOT:
                _need(info.st_uid == 0 and not info.st_mode & 0o222)
        fd = os.open(
            MANIFEST_PATH,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            _need(
                stat.S_ISREG(before.st_mode)
                and before.st_uid == 0
                and before.st_nlink == 1
                and not before.st_mode & 0o222
            )
            _need(0 < before.st_size <= MAX_MANIFEST_BYTES)
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
            after = os.fstat(stream.fileno())
        _need(
            _stat_identity(before) == _stat_identity(after)
            and len(raw) == before.st_size
        )
        manifest = validate_manifest(raw, context=wire)
        _readonly_bundle_mount(BUNDLE_ROOT)
        _need(require_native_context() == actual)
        return NativeArtifactBundle(BUNDLE_ROOT, manifest)
    except OSError, ValueError, TypeError, KeyError:
        raise NativeArtifactError() from None


def _stat_identity(item: os.stat_result) -> tuple[int, ...]:
    return (
        item.st_dev,
        item.st_ino,
        item.st_size,
        item.st_mode,
        item.st_uid,
        item.st_nlink,
        item.st_mtime_ns,
        item.st_ctime_ns,
    )


def _validate_report_record(
    kind: str, record: Mapping[str, Any], *, image: Mapping[str, Any]
) -> None:
    coverage_keys = {"format", "imageId", "inputSha256", "scanners"}
    coverage_keys.add("componentsPresent" if kind == "sbom" else "classes")
    if kind in {"image", "imageConfig"}:
        coverage_keys.add("imageConfigScanners")
    coverage = _object(record["coverage"], coverage_keys)
    counts_keys = {
        "high",
        "critical",
        "secrets",
        "misconfigurationHighCritical",
        "items",
        "components",
    }
    counts = _object(record["counts"], counts_keys)
    _need(
        all(type(count) is int and 0 <= count <= 1000000 for count in counts.values())
    )
    _need(
        all(
            counts[name] == 0
            for name in ("high", "critical", "secrets", "misconfigurationHighCritical")
        )
    )
    _need(coverage["imageId"] == image["imageId"])
    expected_input = (
        image["reports"]["sbom"]["file"]["sha256"]
        if kind == "sbomScan"
        else image["archive"]["sha256"]
    )
    _need(coverage["inputSha256"] == expected_input)
    expected_scanners = {
        "image": ["vuln", "misconfig", "secret", "license"],
        "imageConfig": ["misconfig", "secret"],
        "sbom": ["vuln"],
        "sbomScan": ["vuln"],
    }
    _need(coverage["scanners"] == expected_scanners[kind])
    if kind == "sbom":
        _need(
            coverage["format"] == "cyclonedx"
            and coverage["componentsPresent"] is True
            and counts["components"] > 0
        )
    else:
        _need(counts["components"] == 0)
        classes = coverage["classes"]
        _need(
            coverage["format"] == "json"
            and type(classes) is list
            and classes
            and all(type(item) is str for item in classes)
        )
        _need(
            classes == sorted(set(classes))
            and set(classes)
            <= {
                "os-pkgs",
                "lang-pkgs",
                "config",
                "secret",
                "license",
                "license-file",
                "custom",
            }
        )
        if kind == "image":
            _need(bool(set(classes) & {"os-pkgs", "lang-pkgs"}))
        if kind == "imageConfig":
            _need("config" in classes)
    if kind in {"image", "imageConfig"}:
        _need(coverage["imageConfigScanners"] == ["misconfig", "secret"])


def _inspect_identity(raw: bytes, *, record: Mapping[str, Any], image_tag: str) -> Any:
    """Parse actual retained Docker inspect bytes, never synthesize an inspect."""
    import managed_release_artifacts as managed

    rows = managed._strict_json(raw)
    _need(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict)
    row = cast(list[dict[str, Any]], rows)[0]
    config: Any = row.get("Config")
    _need(type(config) is dict)
    values = [
        row.get("Id"),
        row.get("Os"),
        row.get("Architecture"),
        row.get("Variant", ""),
    ]
    _need(all(type(item) is str for item in values))
    fields = [
        *values,
        json.dumps(row.get("RepoTags"), ensure_ascii=True),
        json.dumps(row.get("RepoDigests"), ensure_ascii=True),
        json.dumps(config.get("Labels"), ensure_ascii=True),
    ]
    identity = managed._parse_image_identity("|".join(fields))
    _need(
        identity.image_id == record["imageId"]
        and identity.platform == record["platform"]
        and image_tag in identity.repo_tags
    )
    _need(
        all(
            identity.labels.get(key) == value
            for key, value in record["provenance"].items()
        )
    )
    return identity


def _raw_report_observations(
    raw: bytes,
    *,
    kind: str,
    image_id: str,
    image_tag: str,
    input_sha256: str,
    limit: int,
    archive_evidence: _ArchiveEvidence | None = None,
) -> tuple[dict[str, object], dict[str, int]]:
    """Recompute security counts from actual bounded bytes, not manifest claims."""
    import managed_release_artifacts as managed

    if archive_evidence is not None:
        managed._validate_archive_report_binding(
            archive_evidence,
            image_id=image_id,
            image_tag=image_tag,
            limits=managed.load_config().limits,
        )
    parsed = managed._strict_json(raw)
    _need(type(parsed) is dict)
    value = cast(dict[str, Any], parsed)
    counts = {
        "high": 0,
        "critical": 0,
        "secrets": 0,
        "misconfigurationHighCritical": 0,
        "items": 0,
        "components": 0,
    }
    coverage: dict[str, object] = {
        "format": "cyclonedx" if kind == "sbom" else "json",
        "imageId": image_id,
        "inputSha256": input_sha256,
    }
    scanners = {
        "image": ["vuln", "misconfig", "secret", "license"],
        "imageConfig": ["misconfig", "secret"],
        "sbom": ["vuln"],
        "sbomScan": ["vuln"],
    }
    coverage["scanners"] = scanners[kind]
    if kind == "sbom":
        _need(
            value.get("bomFormat") == "CycloneDX" and value.get("specVersion") == "1.7"
        )
        bom_metadata: Any = value.get("metadata")
        _need(
            type(bom_metadata) is dict and type(bom_metadata.get("component")) is dict
        )
        properties = bom_metadata["component"].get("properties")
        _need(type(properties) is list and len(properties) <= limit)
        image_ids = []
        repo_tags = []
        for item in properties:
            _need(
                type(item) is dict
                and managed._bounded_ascii(item.get("name"), 256)
                and managed._bounded_ascii(item.get("value"), 4096)
            )
            if item["name"] == "aquasecurity:trivy:ImageID":
                image_ids.append(item["value"])
            elif item["name"] == "aquasecurity:trivy:RepoTag":
                repo_tags.append(item["value"])
        _need(image_ids == [image_id] and len(repo_tags) == len(set(repo_tags)))
        if repo_tags:
            _need(image_tag in repo_tags)
            if archive_evidence is not None:
                _need(set(repo_tags) <= set(archive_evidence.repo_tags))
        else:
            _need(archive_evidence is not None)
        components: Any = value.get("components")
        _need(type(components) is list and 0 < len(components) <= limit)
        counts["components"] = len(components)
        vulnerabilities = value.get("vulnerabilities", [])
        _need(type(vulnerabilities) is list and len(vulnerabilities) <= limit)
        counts["items"] = len(vulnerabilities)
        for item in vulnerabilities:
            _need(type(item) is dict)
            ratings = item.get("ratings", [])
            _need(type(ratings) is list and len(ratings) <= limit)
            for rating in ratings:
                _need(type(rating) is dict and type(rating.get("severity")) is str)
                severity = rating["severity"].upper()
                _need(
                    severity in {"UNKNOWN", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
                )
                counts["high"] += int(severity == "HIGH")
                counts["critical"] += int(severity == "CRITICAL")
        coverage["componentsPresent"] = True
    else:
        _need(type(value.get("SchemaVersion")) is int and value["SchemaVersion"] == 2)
        results: Any = value.get("Results")
        _need(type(results) is list and 0 < len(results) <= limit)
        metadata: Any = value.get("Metadata")
        if kind in {"image", "imageConfig"}:
            _need(
                type(metadata) is dict
                and value.get("ArtifactType") == "container_image"
                and metadata.get("ImageID") == image_id
            )
            managed._validate_report_tags(
                metadata,
                image_id=image_id,
                image_tag=image_tag,
                limits=managed.load_config().limits,
                archive_evidence=archive_evidence,
            )
        classes: set[str] = set()
        for row in results:
            _need(
                type(row) is dict
                and type(row.get("Target")) is str
                and 0 < len(row["Target"]) <= 4096
            )
            report_class = row.get("Class")
            _need(
                type(report_class) is str
                and report_class
                in {
                    "os-pkgs",
                    "lang-pkgs",
                    "config",
                    "secret",
                    "license",
                    "license-file",
                    "custom",
                }
            )
            classes.add(report_class)
            if kind in {"image", "imageConfig"} and report_class == "os-pkgs":
                operating_system = metadata.get("OS")
                _need(
                    type(operating_system) is dict
                    and all(
                        type(operating_system.get(key)) is str and operating_system[key]
                        for key in ("Family", "Name")
                    )
                )
            if kind in {"image", "imageConfig"} and report_class == "config":
                image_config = metadata.get("ImageConfig")
                _need(
                    type(image_config) is dict
                    and image_config.get("os") == "linux"
                    and image_config.get("architecture") in {"amd64", "arm64"}
                    and type(image_config.get("config")) is dict
                )
            for field in (
                "Vulnerabilities",
                "Misconfigurations",
                "Secrets",
                "Licenses",
            ):
                items = row.get(field)
                if items is None:
                    items = []
                _need(type(items) is list)
                counts["items"] += len(items)
                _need(counts["items"] <= limit)
                for item in items:
                    _need(type(item) is dict and type(item.get("Severity")) is str)
                    severity = item["Severity"].upper()
                    _need(severity in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
                    if field == "Secrets":
                        counts["secrets"] += 1
                    elif field == "Vulnerabilities":
                        counts["high"] += int(severity == "HIGH")
                        counts["critical"] += int(severity == "CRITICAL")
                    elif (
                        field == "Misconfigurations"
                        and item.get("Status", "FAIL") == "FAIL"
                    ):
                        counts["misconfigurationHighCritical"] += int(
                            severity in {"HIGH", "CRITICAL"}
                        )
        coverage["classes"] = sorted(classes)
        if kind == "image":
            _need(bool(classes & {"os-pkgs", "lang-pkgs"}))
        elif kind == "imageConfig":
            _need("config" in classes)
    if kind in {"image", "imageConfig"}:
        coverage["imageConfigScanners"] = ["misconfig", "secret"]
    _need(
        all(
            counts[key] == 0
            for key in ("high", "critical", "secrets", "misconfigurationHighCritical")
        )
    )
    return coverage, counts


def _bind_preparation(
    bundle: NativeArtifactBundle, preparation: PreparedDogfoodScan
) -> None:
    import dogfood_scanner

    _need(
        type(preparation) is dogfood_scanner.PreparedDogfoodScan
        and not preparation._closed
        and preparation._scan_started
    )
    manifest = bundle.manifest
    source = manifest["source"]
    scanner = manifest["scannerPreparation"]
    _need(
        preparation.source_revision == source["head"]
        and preparation.source_tree == source["tree"]
        and preparation.source_archive_sha256 == source["archiveSha256"]
    )
    _need(
        preparation.scanner_version
        == scanner["version"]
        == dogfood_scanner.TRIVY_VERSION
    )
    _need(
        preparation.scanner_artifact_digest == "sha256:" + scanner["binarySha256"]
        and preparation.external_config_digest
        == "sha256:" + scanner["configurationSha256"]
    )
    _need(
        preparation._config.release_archive_sha256 == scanner["releaseArchiveSha256"]
        and preparation._config.checksums_sha256 == scanner["checksumsSha256"]
    )
    for name, metadata in (
        ("vulnerability", preparation._vulnerability_database),
        ("java", preparation._java_database),
    ):
        pair = scanner["databases"][name]
        _need(
            "sha256:" + pair["db"]["sha256"] == metadata.database_sha256
            and pair["db"]["sizeBytes"] == metadata.database_size_bytes
            and "sha256:" + pair["metadata"]["sha256"] == metadata.metadata_sha256
        )
        bundle.path(pair["db"], maximum=preparation._config.database_maximum_bytes)
        bundle.path(
            pair["metadata"], maximum=preparation._config.metadata_maximum_bytes
        )
    _need(dogfood_scanner._database_pair_unchanged(preparation))


def run_native_release_artifact_checks(
    preparation: PreparedDogfoodScan,
) -> ReleaseArtifactResult:
    """Validate six real archives/inspect/scanner bytes; perform no Docker effects."""
    import managed_release_artifacts as managed
    from qualification_context import _git, require_native_context

    try:
        context = require_native_context()
        bundle = load_native_bundle(context)
        _bind_preparation(bundle, preparation)
        config = managed.load_config()
        _need(bundle.manifest["platform"] in config.supported_platforms)
        _need(
            hashlib.sha256(
                _git("show", "HEAD:deploy/release/artifact-scan.json")
            ).hexdigest()
            == bundle.manifest["policySha256"]
        )
        _need(
            hashlib.sha256(
                _git("show", "HEAD:deploy/release/base-images.json")
            ).hexdigest()
            == bundle.manifest["baseLockSha256"]
        )
        prepared_source, source_report = managed._validate_prepared_source(
            preparation, workspace=Path(preparation._workspace.name), config=config
        )
        base_images = managed._load_base_image_lock()
        managed._validate_redis_source_inputs(prepared_source, base_images)
        total = 0
        records: list[dict[str, object]] = []
        for spec, record in zip(config.images, bundle.manifest["images"], strict=True):
            _need(spec.name == record["name"])
            image_tag = f"vulnweave-qualification-artifact/{UUID(context.qualification_id).hex}-{spec.name}:qualification"
            inspect_descriptor = bundle.file_descriptor(
                f"images/{spec.name}.inspect.json"
            )
            identity = _inspect_identity(
                bundle.read(inspect_descriptor, maximum=1024**2),
                record=record,
                image_tag=image_tag,
            )
            if spec.name in {"postgres", "minio", "redis"}:
                _need(identity.image_id == context.fixture_image_ids[spec.name])
            archive_path = bundle.path(
                record["archive"], maximum=config.limits.maximum_image_archive_bytes
            )
            archive = managed._validate_image_archive(
                archive_path,
                identity=identity,
                image_tag=image_tag,
                expected_platform=bundle.manifest["platform"],
                spec=spec,
                preparation=preparation,
                limits=config.limits,
            )
            _need(
                archive.config_sha256 == record["configDigest"]
                and archive.sha256 == record["archive"]["sha256"]
                and archive.size_bytes == record["archive"]["sizeBytes"]
            )
            total += archive.size_bytes
            _need(total <= config.limits.maximum_total_image_archive_bytes)
            for kind, report in record["reports"].items():
                # Bundle ownership/readonly/hash guards supply one immutable
                # payload to both validators; never chmod Root's retained files.
                payload = bundle.read(
                    report["file"], maximum=config.limits.maximum_report_bytes
                )
                if kind in {"image", "imageConfig"}:
                    managed._parse_image_report_bytes(
                        payload,
                        image_id=identity.image_id,
                        image_tag=image_tag,
                        limits=config.limits,
                        archive_evidence=archive,
                    )
                elif kind == "sbom":
                    managed._parse_cyclonedx_bytes(
                        payload,
                        image_id=identity.image_id,
                        image_tag=image_tag,
                        limits=config.limits,
                        archive_evidence=archive,
                    )
                expected_input = (
                    record["reports"]["sbom"]["file"]["sha256"]
                    if kind == "sbomScan"
                    else archive.sha256
                )
                coverage, counts = _raw_report_observations(
                    payload,
                    kind=kind,
                    image_id=identity.image_id,
                    image_tag=image_tag,
                    input_sha256=expected_input,
                    limit=config.limits.maximum_report_items,
                    archive_evidence=archive,
                )
                _need(coverage == report["coverage"] and counts == report["counts"])
            records.append(
                {
                    "name": spec.name,
                    "imageId": identity.image_id,
                    "configDigest": archive.config_sha256,
                    "archiveSha256": archive.sha256,
                    "archiveSizeBytes": archive.size_bytes,
                    "reports": {
                        name: {
                            "sha256": report["file"]["sha256"],
                            "counts": report["counts"],
                        }
                        for name, report in record["reports"].items()
                    },
                }
            )
        _bind_preparation(bundle, preparation)
        final = load_native_bundle(context)
        _need(
            canonical_json(dict(final.manifest))
            == canonical_json(dict(bundle.manifest))
        )
        return managed.ReleaseArtifactResult(
            public_manifest={
                "schemaVersion": SCHEMA,
                "sourceRevision": context.source_revision,
                "sourceTree": context.source_tree,
                "qualificationId": context.qualification_id,
                "artifactBundleSha256": context.artifact_bundle_sha256,
                "sourceScanReport": source_report,
                "images": records,
                "securityApproved": False,
                "registryPublished": False,
                "productionDeployed": False,
            }
        )
    except Exception:
        raise managed.ReleaseArtifactError("ARTIFACT_CHECK_FAILED") from None


def read_verified_file(
    root: Path, descriptor: Mapping[str, object], *, maximum: int
) -> bytes:
    """Read one immutable Root-owned regular leaf, rejecting unsafe aliases.

    Caller must independently prove the fixed Root readonly bundle mount before
    calling this helper. No caller-selected directory is a trusted bundle.
    """
    path = verify_file(root, descriptor, maximum=maximum)
    # Large archive callers use verify_file/path, never allocate archive size.
    _need(maximum <= 128 * 1024**2)
    try:
        with path.open("rb") as stream:
            payload = stream.read(maximum + 1)
        _need(len(payload) == descriptor["sizeBytes"])
        _need(hashlib.sha256(payload).hexdigest() == descriptor["sha256"])
        return payload
    except OSError, ValueError, TypeError:
        raise NativeArtifactError() from None


def verify_file(root: Path, descriptor: Mapping[str, object], *, maximum: int) -> Path:
    """Stream-verify immutable leaf bytes without loading an archive into RAM."""
    try:
        record = _file_descriptor(dict(descriptor))
        _need(type(maximum) is int and 0 < maximum <= MAX_TOTAL_BYTES)
        _need(record["sizeBytes"] <= maximum and root.is_absolute())
        for ancestor in root.parents:
            _need(stat.S_ISDIR(ancestor.lstat().st_mode))
        path = root / _path(record["path"])
        for parent in (root, *path.relative_to(root).parents):
            check = parent if parent == root else root / parent
            info = check.lstat()
            _need(
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == 0
                and not info.st_mode & 0o222
            )
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            _need(
                stat.S_ISREG(before.st_mode)
                and before.st_nlink == 1
                and before.st_uid == 0
                and not before.st_mode & 0o222
            )
            _need(before.st_size == record["sizeBytes"])
            digest = hashlib.sha256()
            size = 0
            while chunk := stream.read(min(1024 * 1024, maximum - size + 1)):
                size += len(chunk)
                _need(size <= maximum)
                digest.update(chunk)
            after = os.fstat(stream.fileno())

        def identity(item: os.stat_result) -> tuple[int, ...]:
            return (
                item.st_dev,
                item.st_ino,
                item.st_size,
                item.st_mode,
                item.st_uid,
                item.st_nlink,
                item.st_mtime_ns,
                item.st_ctime_ns,
            )

        _need(identity(before) == identity(after) and size == record["sizeBytes"])
        _need(digest.hexdigest() == record["sha256"])
        return path
    except OSError, ValueError, TypeError:
        raise NativeArtifactError() from None
