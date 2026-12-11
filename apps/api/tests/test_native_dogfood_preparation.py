"""Native scanner preparation checks exact bytes, not a producer PASS label."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import dogfood_scanner as scanner  # noqa: E402
import native_dogfood_preparation as native  # noqa: E402


def test_native_identity_binds_actual_detached_git_head_and_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import qualification_context as guard

    git = shutil.which("git")
    assert git is not None
    environment = {"PATH": str(Path(git).parent) + os.pathsep + os.defpath}
    if "SystemRoot" in os.environ:
        environment["SystemRoot"] = os.environ["SystemRoot"]
    environment.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_AUTHOR_NAME="Native fixture",
        GIT_AUTHOR_EMAIL="native@example.invalid",
        GIT_COMMITTER_NAME="Native fixture",
        GIT_COMMITTER_EMAIL="native@example.invalid",
    )

    def run(*arguments):
        return subprocess.run(  # noqa: S603 — fixed owned Git fixture, no shell
            [git, *arguments],
            cwd=tmp_path,
            env=environment,
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout

    run("init", "-q")
    (tmp_path / "app.py").write_bytes(b"print('native')\n")
    run("add", "app.py")
    run("-c", "commit.gpgsign=false", "commit", "-qm", "Native fixture")
    revision = run("rev-parse", "HEAD").decode().strip()
    tree = run("rev-parse", "HEAD^{tree}").decode().strip()
    context = SimpleNamespace(
        schema_version="itworx.native-source-qualification/v2",
        source_revision=revision,
        source_tree=tree,
    )
    monkeypatch.setattr(guard, "ROOT", tmp_path)
    monkeypatch.setattr(guard.os, "defpath", environment["PATH"])
    monkeypatch.setattr(guard, "require_native_context", lambda: context)
    # An attached branch may never masquerade as the sentinel HEAD.
    with pytest.raises(guard.QualificationContextError):
        native.native_source_identity()
    run("checkout", "--detach", "-q")
    assert native.native_source_identity() == (revision, "HEAD")
    assert native._native_tracked_blob_paths() == {b"app.py"}
    for field in ("source_revision", "source_tree", "schema_version"):
        original = getattr(context, field)
        setattr(context, field, "f" * 40)
        with pytest.raises(scanner.ScannerInputError):
            native.native_source_identity()
        setattr(context, field, original)
    changed = SimpleNamespace(**{**vars(context), "source_tree": "e" * 40})
    contexts = iter((context, changed))
    monkeypatch.setattr(guard, "require_native_context", lambda: next(contexts))
    with pytest.raises(scanner.ScannerInputError):
        native.native_source_identity()


def test_managed_source_ref_rules_still_reject_detached_sentinel() -> None:
    with pytest.raises(scanner.ScannerInputError):
        scanner._source_ref("HEAD")


@pytest.mark.parametrize(
    "change", [None, "mode", "duplicate", "unterminated", "empty", "budget", "context"]
)
def test_native_tree_uses_hardened_git_and_preserves_parser_budgets(
    monkeypatch: pytest.MonkeyPatch, change: str | None
) -> None:
    import qualification_context as guard

    context = SimpleNamespace(schema_version="itworx.native-source-qualification/v2")
    monkeypatch.setattr(guard, "require_native_context", lambda: context)
    record = b"100644 blob " + b"a" * 40 + b"\tapp.py\0"
    output = record
    if change == "mode":
        output = record.replace(b"100644", b"120000")
    elif change == "duplicate":
        output = record + record
    elif change == "unterminated":
        output = record[:-1]
    elif change == "empty":
        output = b""
    elif change == "budget":
        monkeypatch.setattr(scanner, "_MAX_GIT_TREE_OUTPUT_BYTES", len(record) - 1)
    elif change == "context":
        contexts = iter((context, SimpleNamespace(schema_version="changed")))
        monkeypatch.setattr(guard, "require_native_context", lambda: next(contexts))

    def hardened_tree(*arguments):
        assert arguments == ("ls-tree", "-r", "-z", "--full-tree", "HEAD")
        return output

    monkeypatch.setattr(guard, "_git", hardened_tree)
    if change is None:
        assert native._native_tracked_blob_paths() == {b"app.py"}
    else:
        with pytest.raises(scanner.ScannerInputError):
            native._native_tracked_blob_paths()


class ByteBundle:
    """Untrusted test reader: native copy must still check size and digest."""

    def __init__(self, path: Path, expected: bytes):
        self.origin = path
        self.descriptor = {
            "path": "source.tar",
            "sha256": hashlib.sha256(expected).hexdigest(),
            "sizeBytes": len(expected),
        }

    def file_descriptor(self, path: str) -> dict[str, Any]:
        assert path == "source.tar"
        return self.descriptor

    def path(self, descriptor, *, maximum: int) -> Path:
        return self.origin


def test_private_copy_verifies_actual_bundle_bytes(tmp_path: Path) -> None:
    origin = tmp_path / "origin"
    origin.write_bytes(b"verified archive bytes")
    destination = tmp_path / "private/source.tar"
    bundle = ByteBundle(origin, origin.read_bytes())
    digest = native._copy(bundle, "source.tar", destination, 128)  # type: ignore[arg-type]
    assert destination.read_bytes() == origin.read_bytes()
    assert digest == hashlib.sha256(origin.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    "changed",
    [b"same-size-but-tampered", b"oversized archive contents beyond expected"],
)
def test_private_copy_refuses_tampered_bytes(tmp_path: Path, changed: bytes) -> None:
    origin = tmp_path / "origin"
    origin.write_bytes(changed)
    bundle = ByteBundle(origin, b"verified archive bytes")
    with pytest.raises(scanner.ScannerInputError):
        native._copy(bundle, "source.tar", tmp_path / "private/source.tar", 128)  # type: ignore[arg-type]


def test_source_snapshot_changes_on_byte_or_path_tamper(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    member = source / "app.py"
    member.write_bytes(b"print('one')")
    before = native._source_digest(source, 1024)
    member.write_bytes(b"print('two')")
    assert native._source_digest(source, 1024) != before
    member.write_bytes(b"print('one')")
    member.rename(source / "other.py")
    assert native._source_digest(source, 1024) != before


def test_database_metadata_tamper_is_not_same_preparation(tmp_path: Path) -> None:
    database = tmp_path / "db"
    database.mkdir()
    (database / "trivy.db").write_bytes(b"actual database bytes")
    value = {
        "Version": 2,
        "NextUpdate": "2026-10-31T18:00:00Z",
        "UpdatedAt": "2026-10-31T06:00:00Z",
        "DownloadedAt": "2026-10-31T07:00:00Z",
    }
    metadata = database / "metadata.json"
    metadata.write_text(json.dumps(value))
    before = scanner.read_database_metadata(database)
    value["DownloadedAt"] = "2026-10-31T08:00:00Z"
    metadata.write_text(json.dumps(value))
    assert scanner.read_database_metadata(database) != before
    (database / "trivy.db").write_bytes(b"changed database bytes")
    assert (
        scanner.read_database_metadata(database).database_sha256
        != before.database_sha256
    )


def test_prepared_session_replay_refused_before_scanner_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import native_release_artifacts
    import qualification_context

    source = tmp_path / "source"
    source.mkdir()
    (source / "app").write_bytes(b"actual source")
    current = SimpleNamespace(
        qualification_id="current-session", artifact_bundle_sha256="b" * 64
    )
    monkeypatch.setattr(
        qualification_context, "require_native_context", lambda: current
    )
    monkeypatch.setattr(
        native_release_artifacts, "load_native_bundle", lambda context: object()
    )
    monkeypatch.setattr(native, "_identity", lambda bundle, context: None)
    prepared = SimpleNamespace(
        _native_binding=("old-session", "a" * 64, native._source_digest(source, 1024)),
        _source_directory=source,
    )
    with pytest.raises(scanner.ScannerInputError):
        native.verify_native_preparation(prepared)  # type: ignore[arg-type]


def test_unknown_native_provider_never_falls_back_to_download(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", "unknown")
    monkeypatch.setattr(
        scanner,
        "_download_asset",
        lambda *args, **kwargs: pytest.fail("native must not download"),
    )
    with pytest.raises(scanner.ScannerInputError):
        scanner.prepare_dogfood_scan(Path.cwd(), "a" * 40, source_ref="refs/heads/test")


def test_complete_native_preparation_offline_and_pair_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import tarfile
    import tempfile
    from dataclasses import replace

    import native_release_artifacts
    import qualification_context

    files: dict[str, bytes] = {}
    source_bytes = io.BytesIO()
    with tarfile.open(fileobj=source_bytes, mode="w") as archive:
        member = tarfile.TarInfo("app.py")
        payload = b"print('source')\n"
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    files["source.tar"] = source_bytes.getvalue()
    binary = b"bounded test scanner binary bytes"
    scanner_bytes = io.BytesIO()
    with tarfile.open(fileobj=scanner_bytes, mode="w:gz") as archive:
        member = tarfile.TarInfo("trivy")
        member.size = len(binary)
        member.mode = 0o700
        archive.addfile(member, io.BytesIO(binary))
    release_hash = hashlib.sha256(scanner_bytes.getvalue()).hexdigest()
    checksums = f"{release_hash}  {scanner.TRIVY_ARCHIVE_NAME}\n".encode()
    checksums_hash = hashlib.sha256(checksums).hexdigest()
    files["scanner/" + scanner.TRIVY_ARCHIVE_NAME] = scanner_bytes.getvalue()
    files["scanner/" + scanner.CHECKSUMS_NAME] = checksums
    files["scanner/trivy"] = binary
    metadata = json.dumps(
        {
            "Version": 2,
            "NextUpdate": "2026-10-31T18:00:00Z",
            "UpdatedAt": "2026-10-31T06:00:00Z",
            "DownloadedAt": "2026-10-31T07:00:00Z",
        }
    ).encode()
    for folder, leaf in (("db", "trivy.db"), ("java-db", "trivy-java.db")):
        files[f"scanner/cache/{folder}/{leaf}"] = (
            b"actual test database bytes " + folder.encode()
        )
        files[f"scanner/cache/{folder}/metadata.json"] = metadata
    descriptors = {
        name: {
            "path": name,
            "sha256": hashlib.sha256(value).hexdigest(),
            "sizeBytes": len(value),
        }
        for name, value in files.items()
    }
    bundle_root = tmp_path / "bundle"
    bundle_root.mkdir()
    for name, value in files.items():
        path = bundle_root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
    config = replace(
        scanner.load_config(),
        release_archive_size=len(scanner_bytes.getvalue()),
        release_archive_sha256=release_hash,
        checksums_size=len(checksums),
        checksums_sha256=checksums_hash,
    )
    config_hash = hashlib.sha256(scanner.config_path().read_bytes()).hexdigest()
    context = SimpleNamespace(
        schema_version="itworx.native-source-qualification/v2",
        source_revision="a" * 40,
        source_tree="b" * 40,
        source_pack_sha256="c" * 64,
        qualification_id="current-session",
        artifact_bundle_sha256="d" * 64,
    )
    manifest = {
        "source": {
            "head": context.source_revision,
            "tree": context.source_tree,
            "packSha256": context.source_pack_sha256,
            "archiveSha256": descriptors["source.tar"]["sha256"],
        },
        "sessionId": context.qualification_id,
        "scannerPreparation": {
            "version": scanner.TRIVY_VERSION,
            "releaseArchiveSha256": release_hash,
            "checksumsSha256": checksums_hash,
            "binarySha256": descriptors["scanner/trivy"]["sha256"],
            "configurationSha256": config_hash,
            "databases": {
                "vulnerability": {
                    "db": descriptors["scanner/cache/db/trivy.db"],
                    "metadata": descriptors["scanner/cache/db/metadata.json"],
                },
                "java": {
                    "db": descriptors["scanner/cache/java-db/trivy-java.db"],
                    "metadata": descriptors["scanner/cache/java-db/metadata.json"],
                },
            },
        },
    }
    bundle = SimpleNamespace(
        manifest=manifest,
        file_descriptor=lambda name: descriptors[name],
        path=lambda descriptor, **kwargs: bundle_root / descriptor["path"],
    )
    original_temporary = tempfile.TemporaryDirectory
    monkeypatch.setattr(
        native.tempfile,
        "TemporaryDirectory",
        lambda **kwargs: original_temporary(prefix=kwargs["prefix"], dir=tmp_path),
    )
    monkeypatch.setattr(
        qualification_context, "require_native_context", lambda: context
    )
    monkeypatch.setattr(qualification_context, "ROOT", tmp_path)
    monkeypatch.setattr(
        native, "native_source_identity", lambda: (context.source_revision, "HEAD")
    )
    monkeypatch.setattr(
        native_release_artifacts, "load_native_bundle", lambda context: bundle
    )
    monkeypatch.setattr(scanner, "TRIVY_ARCHIVE_SHA256", release_hash)
    monkeypatch.setattr(scanner, "CHECKSUMS_SHA256", checksums_hash)
    monkeypatch.setattr(scanner, "CHECKSUMS_SIZE", len(checksums))
    monkeypatch.setattr(scanner, "load_config", lambda: config)
    monkeypatch.setattr(
        scanner,
        "_tracked_blob_paths",
        lambda *args, **kwargs: pytest.fail(
            "native must not use generic Git on the Root-owned snapshot"
        ),
    )

    def hardened_tree(*arguments, **kwargs):
        assert arguments == ("ls-tree", "-r", "-z", "--full-tree", "HEAD")
        return b"100644 blob " + b"a" * 40 + b"\tapp.py\0"

    monkeypatch.setattr(qualification_context, "_git", hardened_tree)
    versions = []
    monkeypatch.setattr(
        scanner,
        "_run_version",
        lambda binary, **kwargs: versions.append(binary.read_bytes()),
    )
    monkeypatch.setattr(
        scanner,
        "_download_asset",
        lambda *args, **kwargs: pytest.fail("native must stay offline"),
    )
    monkeypatch.setattr(
        scanner,
        "_run_database_update",
        lambda *args, **kwargs: pytest.fail("native must not update databases"),
    )
    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", context.schema_version)
    with scanner.prepare_dogfood_scan(
        tmp_path, context.source_revision, source_ref="HEAD"
    ) as prepared:
        assert versions == [binary]
        assert prepared._source_directory.joinpath("app.py").read_bytes() == payload
        native.verify_native_preparation(prepared)
        prepared._cache_directory.joinpath("db/trivy.db").write_bytes(b"tampered")
        with pytest.raises(scanner.ScannerInputError):
            native.verify_native_preparation(prepared)
