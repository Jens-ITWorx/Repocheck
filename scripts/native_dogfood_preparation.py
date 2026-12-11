"""Offline native scanner preparation from the verified readonly artifact bundle."""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dogfood_scanner import PreparedDogfoodScan
    from native_release_artifacts import NativeArtifactBundle
    from qualification_context import NativeQualificationContext


def _copy(
    bundle: NativeArtifactBundle, relative: str, target: Path, maximum: int
) -> str:
    import dogfood_scanner as scanner

    descriptor = bundle.file_descriptor(relative)
    origin = bundle.path(descriptor, maximum=maximum)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(
        target,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(fd, "wb") as destination, origin.open("rb") as source:
        while chunk := source.read(64 * 1024):
            total += len(chunk)
            if total > maximum or total > descriptor["sizeBytes"]:
                raise scanner.ScannerInputError
            digest.update(chunk)
            destination.write(chunk)
    if total != descriptor["sizeBytes"] or digest.hexdigest() != descriptor["sha256"]:
        raise scanner.ScannerInputError
    bundle.path(descriptor, maximum=maximum)
    return digest.hexdigest()


def _source_digest(directory: Path, maximum: int) -> str:
    import dogfood_scanner as scanner

    digest = hashlib.sha256()
    total = 0
    for path in sorted(directory.rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode):
            raise scanner.ScannerInputError
        total += info.st_size
        if total > maximum:
            raise scanner.ScannerInputError
        relative = path.relative_to(directory).as_posix().encode()
        digest.update(len(relative).to_bytes(4, "big") + relative)
        digest.update(bytes([bool(info.st_mode & 0o111)]))
        digest.update(
            bytes.fromhex(
                scanner._hash_regular_file(
                    path, maximum_bytes=maximum, error_type=scanner.ScannerInputError
                )
            )
            if info.st_size
            else hashlib.sha256(b"").digest()
        )
    return digest.hexdigest()


def _identity(
    bundle: NativeArtifactBundle, context: NativeQualificationContext
) -> None:
    import dogfood_scanner as scanner

    source = bundle.manifest["source"]
    preparation = bundle.manifest["scannerPreparation"]
    config_digest = scanner._hash_regular_file(
        scanner.config_path(),
        maximum_bytes=32 * 1024,
        error_type=scanner.ScannerConfigurationError,
    )
    if (
        context.schema_version != "itworx.native-source-qualification/v2"
        or source["head"] != context.source_revision
        or source["tree"] != context.source_tree
        or source["packSha256"] != context.source_pack_sha256
        or bundle.manifest["sessionId"] != context.qualification_id
        or preparation["version"] != scanner.TRIVY_VERSION
        or preparation["releaseArchiveSha256"] != scanner.TRIVY_ARCHIVE_SHA256
        or preparation["checksumsSha256"] != scanner.CHECKSUMS_SHA256
        or preparation["configurationSha256"] != config_digest
    ):
        raise scanner.ScannerInputError


def native_source_identity() -> tuple[str, str]:
    """Bind the real detached HEAD to the immutable native context, not a branch."""
    import dogfood_scanner as scanner
    from qualification_context import _git, require_native_context

    context = require_native_context()
    if (
        context.schema_version != "itworx.native-source-qualification/v2"
        or _git("rev-parse", "--verify", "HEAD")
        != context.source_revision.encode("ascii") + b"\n"
        or _git("rev-parse", "--verify", "HEAD^{tree}")
        != context.source_tree.encode("ascii") + b"\n"
        or _git("symbolic-ref", "-q", "HEAD", expected_returncode=1) != b""
        or require_native_context() != context
    ):
        raise scanner.ScannerInputError
    return context.source_revision, "HEAD"


def _native_tracked_blob_paths() -> set[bytes]:
    import dogfood_scanner as scanner
    from qualification_context import _git, require_native_context

    context = require_native_context()
    if context.schema_version != "itworx.native-source-qualification/v2":
        raise scanner.ScannerInputError
    output = _git("ls-tree", "-r", "-z", "--full-tree", "HEAD")
    if not output.endswith(b"\0"):
        raise scanner.ScannerInputError
    paths = scanner._parse_tracked_blob_paths(output)
    if require_native_context() != context:
        raise scanner.ScannerInputError
    return paths


def prepare_native_scan(
    repository: Path, expected_revision: str, *, source_ref: str
) -> PreparedDogfoodScan:
    import dogfood_scanner as scanner
    from native_release_artifacts import load_native_bundle
    from qualification_context import ROOT, require_native_context

    context = require_native_context()
    if (
        expected_revision != context.source_revision
        or repository.is_symlink()
        or repository.resolve() != ROOT
    ):
        raise scanner.ScannerInputError
    bundle = load_native_bundle(context)
    _identity(bundle, context)
    config = scanner.load_config()
    if source_ref != "HEAD" or native_source_identity() != (expected_revision, "HEAD"):
        raise scanner.ScannerInputError
    canonical_ref = "HEAD"
    workspace = tempfile.TemporaryDirectory(
        prefix="vulnweave-native-scanner-", dir="/tmp"
    )
    work = Path(workspace.name)
    try:
        work.chmod(0o700)
        scanner._make_directories(work)
        environment = scanner.scanner_environment(work_directory=work)
        source_tar = work / "source.tar"
        source_hash = _copy(
            bundle, "source.tar", source_tar, config.maximum_source_archive_bytes
        )
        if source_hash != bundle.manifest["source"]["archiveSha256"]:
            raise scanner.ScannerArchiveError
        source_directory = work / "source"
        source_directory.mkdir(mode=0o700)
        scanner._extract_source_archive(
            source_tar,
            source_directory,
            expected_paths=_native_tracked_blob_paths(),
            config=config,
        )
        archive = work / config.release_archive_name
        checksums = work / config.checksums_name
        if (
            _copy(
                bundle,
                "scanner/" + config.release_archive_name,
                archive,
                config.release_archive_size,
            )
            != config.release_archive_sha256
            or _copy(
                bundle,
                "scanner/" + config.checksums_name,
                checksums,
                config.checksums_size,
            )
            != config.checksums_sha256
        ):
            raise scanner.ScannerDownloadError
        scanner.verify_checksum_asset(
            checksums.read_bytes(), expected_asset_sha256=config.checksums_sha256
        )
        scanner.verify_release_checksum_line(
            checksums.read_text(encoding="ascii"),
            expected_archive_sha256=config.release_archive_sha256,
        )
        scanner_directory = work / "scanner"
        scanner_directory.mkdir(mode=0o700)
        binary = scanner.extract_trivy_binary(
            archive,
            scanner_directory,
            maximum_expanded_bytes=config.maximum_expanded_archive_bytes,
        )
        binary_digest = scanner._hash_regular_file(
            binary,
            maximum_bytes=config.maximum_expanded_archive_bytes,
            error_type=scanner.ScannerArchiveError,
        )
        binary_descriptor = bundle.file_descriptor("scanner/trivy")
        bundle.path(binary_descriptor, maximum=config.maximum_expanded_archive_bytes)
        if (
            binary_digest != binary_descriptor["sha256"]
            or binary_digest != bundle.manifest["scannerPreparation"]["binarySha256"]
        ):
            raise scanner.ScannerArchiveError
        scanner._run_version(
            binary, work_directory=work, environment=environment, config=config
        )
        for name, folder, filename in (
            ("vulnerability", "db", "trivy.db"),
            ("java", "java-db", "trivy-java.db"),
        ):
            for field, leaf, maximum in (
                ("db", filename, config.database_maximum_bytes),
                ("metadata", "metadata.json", config.metadata_maximum_bytes),
            ):
                relative = f"scanner/cache/{folder}/{leaf}"
                if (
                    bundle.file_descriptor(relative)
                    != bundle.manifest["scannerPreparation"]["databases"][name][field]
                ):
                    raise scanner.ScannerDatabaseError
                _copy(bundle, relative, work / "cache" / folder / leaf, maximum)
        vulnerability = scanner.read_database_metadata(
            work / "cache/db",
            metadata_maximum_bytes=config.metadata_maximum_bytes,
            database_maximum_bytes=config.database_maximum_bytes,
        )
        java = scanner.read_database_metadata(
            work / "cache/java-db",
            database_filename="trivy-java.db",
            metadata_maximum_bytes=config.metadata_maximum_bytes,
            database_maximum_bytes=config.database_maximum_bytes,
        )
        config_digest = (
            "sha256:" + bundle.manifest["scannerPreparation"]["configurationSha256"]
        )
        public = scanner._public_preparation_manifest(
            source_revision=context.source_revision,
            source_tree=context.source_tree,
            source_archive_sha256=source_hash,
            source_ref=canonical_ref,
            config=config,
            config_digest=config_digest,
            scanner_artifact_digest="sha256:" + binary_digest,
            vulnerability_database=vulnerability,
            java_database=java,
        )
        prepared = scanner.PreparedDogfoodScan(
            source_revision=context.source_revision,
            source_tree=context.source_tree,
            source_archive_sha256=source_hash,
            source_ref=canonical_ref,
            scanner_version=config.scanner_version,
            scanner_artifact_digest="sha256:" + binary_digest,
            enabled_analyzers=config.enabled_analyzers,
            external_config_digest=config_digest,
            external_config_mode=config.external_config_mode,
            public_manifest=public,
            _workspace=workspace,
            _scanner_binary=binary,
            _source_directory=source_directory,
            _cache_directory=work / "cache",
            _environment=environment,
            _config=config,
            _vulnerability_database=vulnerability,
            _java_database=java,
            _native_binding=(
                context.qualification_id,
                context.artifact_bundle_sha256 or "",
                _source_digest(source_directory, config.maximum_expanded_archive_bytes),
            ),
        )
        verify_native_preparation(prepared)
        return prepared
    except BaseException:
        workspace.cleanup()
        raise


def verify_native_preparation(prepared: PreparedDogfoodScan) -> None:
    import dogfood_scanner as scanner
    from native_release_artifacts import load_native_bundle
    from qualification_context import require_native_context

    context = require_native_context()
    bundle = load_native_bundle(context)
    _identity(bundle, context)
    config = scanner.load_config()
    if prepared._native_binding != (
        context.qualification_id,
        context.artifact_bundle_sha256,
        _source_digest(
            prepared._source_directory, config.maximum_expanded_archive_bytes
        ),
    ):
        raise scanner.ScannerInputError
    if native_source_identity() != (prepared.source_revision, prepared.source_ref):
        raise scanner.ScannerInputError
    evidence = bundle.manifest["scannerPreparation"]
    if (
        prepared.source_revision != context.source_revision
        or prepared.source_tree != context.source_tree
        or prepared.source_archive_sha256 != bundle.manifest["source"]["archiveSha256"]
        or prepared.scanner_version != config.scanner_version
        or prepared.scanner_artifact_digest != "sha256:" + evidence["binarySha256"]
        or prepared.external_config_digest
        != "sha256:" + evidence["configurationSha256"]
        or prepared.enabled_analyzers != config.enabled_analyzers
        or prepared.external_config_mode != config.external_config_mode
        or prepared._config != config
        or prepared._environment
        != scanner.scanner_environment(work_directory=Path(prepared._workspace.name))
        or scanner._hash_regular_file(
            prepared._scanner_binary,
            maximum_bytes=config.maximum_expanded_archive_bytes,
            error_type=scanner.ScannerInputError,
        )
        != evidence["binarySha256"]
        or not scanner._database_pair_unchanged(prepared)
    ):
        raise scanner.ScannerInputError
    for name, metadata in (
        ("vulnerability", prepared._vulnerability_database),
        ("java", prepared._java_database),
    ):
        pair = evidence["databases"][name]
        if (
            metadata.database_sha256 != "sha256:" + pair["db"]["sha256"]
            or metadata.database_size_bytes != pair["db"]["sizeBytes"]
            or metadata.metadata_sha256 != "sha256:" + pair["metadata"]["sha256"]
        ):
            raise scanner.ScannerDatabaseError
    expected_public = scanner._public_preparation_manifest(
        source_revision=prepared.source_revision,
        source_tree=prepared.source_tree,
        source_archive_sha256=prepared.source_archive_sha256,
        source_ref=prepared.source_ref,
        config=config,
        config_digest=prepared.external_config_digest,
        scanner_artifact_digest=prepared.scanner_artifact_digest,
        vulnerability_database=prepared._vulnerability_database,
        java_database=prepared._java_database,
    )
    if prepared.public_manifest != expected_public:
        raise scanner.ScannerInputError
