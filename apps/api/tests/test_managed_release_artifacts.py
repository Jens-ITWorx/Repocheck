from __future__ import annotations

import gzip
import hashlib
import io
import json
import selectors
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, TypedDict, cast, get_type_hints

import pytest

_SCRIPTS_DIRECTORY = Path(__file__).resolve().parents[3] / "scripts"
sys.path.insert(0, str(_SCRIPTS_DIRECTORY))

import dogfood_scanner  # noqa: E402
import managed_release_artifacts as artifacts  # noqa: E402

_LAYER_PAYLOAD = b"private-layer-placeholder"


class _MockedRunnerState(TypedDict):
    removedTags: list[str]
    dockerCommands: list[list[str]]
    scannerArchives: dict[str, list[Path]]


def _write_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=True, separators=(",", ":")),
        encoding="utf-8",
    )


def _minimal_report(image_id: str, image_tag: str) -> dict[str, object]:
    return {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": image_id, "RepoTags": [image_tag]},
        "Results": [
            {
                "Vulnerabilities": [{"Description": "private-report-sentinel"}],
                "Misconfigurations": None,
                "Secrets": [],
                "Licenses": None,
            }
        ],
    }


def _minimal_bom(image_id: str, image_tag: str) -> dict[str, object]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:8e4a4a62-5def-49a5-a08a-a8cdaaf35886",
        "version": 1,
        "metadata": {
            "component": {
                "type": "container",
                "name": "private-local-alias",
                "bom-ref": "urn:uuid:document-id-is-not-subject-id",
                "properties": [
                    {"name": "aquasecurity:trivy:ImageID", "value": image_id},
                    {"name": "aquasecurity:trivy:RepoTag", "value": image_tag},
                ],
            }
        },
        "components": [
            {
                "type": "library",
                "name": "safe-example",
                "bom-ref": "pkg:pypi/safe-example@1.0.0",
            }
        ],
    }


def _image_config(
    *,
    architecture: str = "amd64",
    variant: str = "",
    labels: dict[str, str] | None = None,
    layer_payload: bytes = _LAYER_PAYLOAD,
) -> bytes:
    return _image_config_for_layers(
        (layer_payload,), architecture=architecture, variant=variant, labels=labels
    )


def _image_config_for_layers(
    layer_payloads: Sequence[bytes],
    *,
    architecture: str = "amd64",
    variant: str = "",
    labels: dict[str, str] | None = None,
) -> bytes:
    return json.dumps(
        {
            "architecture": architecture,
            "os": "linux",
            "variant": variant,
            "config": {"Labels": labels or {}},
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    "sha256:" + hashlib.sha256(payload).hexdigest()
                    for payload in layer_payloads
                ],
            },
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def _write_image_archive(
    path: Path,
    *,
    config_bytes: bytes,
    image_tag: str,
    extra_tags: tuple[str, ...] = (),
    layer_payload: bytes = _LAYER_PAYLOAD,
    manifest_fields: dict[str, object] | None = None,
) -> str:
    config_name = f"{hashlib.sha256(config_bytes).hexdigest()}.json"
    manifest_item: dict[str, object] = {
        "Config": config_name,
        "RepoTags": [image_tag, *extra_tags],
        "Layers": ["layer/layer.tar"],
    }
    if manifest_fields is not None:
        manifest_item.update(manifest_fields)
    manifest = json.dumps([manifest_item], separators=(",", ":")).encode("ascii")
    with tarfile.open(path, mode="w:") as archive:
        for name, payload in (
            ("manifest.json", manifest),
            (config_name, config_bytes),
            ("layer/layer.tar", layer_payload),
        ):
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return f"sha256:{hashlib.sha256(config_bytes).hexdigest()}"


def _write_oci_image_archive(
    path: Path,
    *,
    image_tag: str,
    layer_payloads: Sequence[bytes] = (_LAYER_PAYLOAD,),
    extra_tags: tuple[str, ...] = (),
    stored_layer_payloads: Sequence[bytes] | None = None,
) -> str:
    config_bytes = _image_config_for_layers(layer_payloads)
    config_digest = hashlib.sha256(config_bytes).hexdigest()
    config_name = f"blobs/sha256/{config_digest}"
    compressed_layers = tuple(
        gzip.compress(payload, mtime=0) for payload in layer_payloads
    )
    stored_layers = (
        compressed_layers
        if stored_layer_payloads is None
        else tuple(stored_layer_payloads)
    )
    layer_names = tuple(
        f"blobs/sha256/{hashlib.sha256(payload).hexdigest()}"
        for payload in compressed_layers
    )
    layer_descriptors = [
        {
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
        }
        for payload in compressed_layers
    ]
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": "sha256:" + config_digest,
            "size": len(config_bytes),
        },
        "layers": layer_descriptors,
    }
    manifest_bytes = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode(
        "ascii"
    )
    manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
    manifest_name = f"blobs/sha256/{manifest_digest}"
    index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:" + manifest_digest,
                "size": len(manifest_bytes),
            }
        ],
    }
    docker_manifest = [
        {
            "Config": config_name,
            "RepoTags": [image_tag, *extra_tags],
            "Layers": list(layer_names),
        }
    ]
    entries = [
        (
            "manifest.json",
            json.dumps(docker_manifest, separators=(",", ":")).encode("ascii"),
        ),
        ("index.json", json.dumps(index, separators=(",", ":")).encode("ascii")),
        ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
        (manifest_name, manifest_bytes),
        (config_name, config_bytes),
        *zip(layer_names, stored_layers, strict=True),
    ]
    with tarfile.open(path, mode="w:") as archive:
        for name, payload in entries:
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return f"sha256:{config_digest}"


def _write_nested_oci_image_archive(
    path: Path,
    *,
    image_tag: str,
    nested_index_depth: int = 2,
    include_target_manifest: bool = True,
    include_wrong_same_platform_manifest: bool = False,
    additional_matching_manifests: int = 0,
    root_reference_count: int = 1,
    include_missing_foreign_manifest: bool = False,
) -> str:
    target_config = _image_config()
    config_digest = hashlib.sha256(target_config).hexdigest()
    target_config_name = f"blobs/sha256/{config_digest}"
    target_layer = gzip.compress(_LAYER_PAYLOAD, mtime=0)
    target_layer_digest = hashlib.sha256(target_layer).hexdigest()
    target_layer_name = f"blobs/sha256/{target_layer_digest}"
    layer_descriptor = {
        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
        "digest": f"sha256:{target_layer_digest}",
        "size": len(target_layer),
    }
    blobs: dict[str, bytes] = {
        target_config_name: target_config,
        target_layer_name: target_layer,
    }

    def descriptor(
        payload: bytes, media_type: str, *, platform: dict[str, str] | None = None
    ) -> dict[str, object]:
        digest = hashlib.sha256(payload).hexdigest()
        name = f"blobs/sha256/{digest}"
        blobs[name] = payload
        value: dict[str, object] = {
            "mediaType": media_type,
            "digest": f"sha256:{digest}",
            "size": len(payload),
        }
        if platform is not None:
            value["platform"] = platform
        return value

    def image_manifest(
        config_name: str,
        config_payload: bytes,
        *,
        annotation: str | None = None,
    ) -> dict[str, object]:
        value: dict[str, object] = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + hashlib.sha256(config_payload).hexdigest(),
                "size": len(config_payload),
            },
            "layers": [layer_descriptor],
        }
        if annotation is not None:
            value["annotations"] = {"org.example.variant": annotation}
        return descriptor(
            json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii"),
            "application/vnd.oci.image.manifest.v1+json",
            platform={"os": "linux", "architecture": "amd64"},
        )

    leaves: list[dict[str, object]] = []
    if include_target_manifest:
        leaves.append(image_manifest(target_config_name, target_config))
    for index in range(additional_matching_manifests):
        leaves.append(
            image_manifest(
                target_config_name, target_config, annotation=f"alternate-{index}"
            )
        )
    if include_wrong_same_platform_manifest:
        wrong_config = _image_config(labels={"fixture": "different-config"})
        wrong_config_digest = hashlib.sha256(wrong_config).hexdigest()
        wrong_config_name = f"blobs/sha256/{wrong_config_digest}"
        blobs[wrong_config_name] = wrong_config
        leaves.append(image_manifest(wrong_config_name, wrong_config))
    if include_missing_foreign_manifest:
        missing_payload = b"foreign manifest intentionally omitted"
        leaves.append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:" + hashlib.sha256(missing_payload).hexdigest(),
                "size": len(missing_payload),
                "platform": {"os": "linux", "architecture": "arm64"},
            }
        )

    children = leaves
    for _ in range(nested_index_depth):
        index_payload = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": children,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        children = [
            descriptor(index_payload, "application/vnd.oci.image.index.v1+json")
        ]
    root_descriptors = children * root_reference_count
    root_index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": root_descriptors,
    }
    docker_manifest = [
        {
            "Config": target_config_name,
            "RepoTags": [image_tag],
            "Layers": [target_layer_name],
        }
    ]
    with tarfile.open(path, mode="w:") as archive:
        entries = {
            "manifest.json": json.dumps(docker_manifest, separators=(",", ":")).encode(
                "ascii"
            ),
            "index.json": json.dumps(
                root_index, separators=(",", ":"), sort_keys=True
            ).encode("ascii"),
            "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
            **blobs,
        }
        for name, payload in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return f"sha256:{config_digest}"


def _prepared_scan(
    tmp_path: Path,
) -> tuple[dogfood_scanner.PreparedDogfoodScan, tempfile.TemporaryDirectory[str]]:
    workspace = tempfile.TemporaryDirectory(
        prefix="release-artifact-test-", dir=tmp_path
    )
    workspace_path = Path(workspace.name)
    if workspace_path.stat().st_mode & 0o777 != 0o700:
        workspace_path.chmod(0o700)
    source_directory = workspace_path / "source"
    source_directory.mkdir(mode=0o700)
    files = {
        "apps/api/Dockerfile": b"FROM python:3.14.7-alpine3.23\n",
        "services/worker/Dockerfile": b"FROM python:3.14.7-alpine3.23\n",
        "apps/web/Dockerfile": b"FROM node:24.21.0-alpine\n",
        "deploy/minio/Dockerfile": b"FROM scratch\n",
        "deploy/postgres/Dockerfile": b"FROM postgres:18-alpine\n",
        "deploy/redis/Dockerfile": (
            Path(__file__).resolve().parents[3] / "deploy/redis/Dockerfile"
        ).read_bytes(),
    }
    for relative, payload in files.items():
        path = source_directory / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(payload)
        path.chmod(0o600)
    source_archive = workspace_path / "source.tar"
    with tarfile.open(source_archive, mode="w:") as archive:
        for relative, payload in files.items():
            member = tarfile.TarInfo(relative)
            member.size = len(payload)
            member.mode = 0o600
            archive.addfile(member, io.BytesIO(payload))
    scanner_directory = workspace_path / "scanner"
    scanner_directory.mkdir(mode=0o700)
    scanner_binary = scanner_directory / "trivy"
    scanner_binary.write_bytes(b"private-frozen-scanner-binary")
    scanner_binary.chmod(0o700)
    scanner_config = dogfood_scanner.load_config()
    config_digest = dogfood_scanner._hash_regular_file(
        dogfood_scanner.CONFIG_PATH,
        maximum_bytes=32 * 1024,
        error_type=dogfood_scanner.ScannerConfigurationError,
    )
    source_report = workspace_path / "trivy-report.json"
    _write_json(source_report, {"SchemaVersion": 2, "Results": []})

    def digest(payload: bytes) -> str:
        return hashlib.sha256(payload).hexdigest()

    vulnerability_database = dogfood_scanner.DatabaseMetadata(
        version=1,
        next_update="2026-10-10T00:00:00Z",
        updated_at="2026-10-09T00:00:00Z",
        downloaded_at="2026-10-09T00:00:00Z",
        database_sha256=digest(b"vulnerability-db"),
        database_size_bytes=16,
        metadata_sha256=digest(b"vulnerability-metadata"),
    )
    java_database = dogfood_scanner.DatabaseMetadata(
        version=1,
        next_update="2026-10-10T00:00:00Z",
        updated_at="2026-10-09T00:00:00Z",
        downloaded_at="2026-10-09T00:00:00Z",
        database_sha256=digest(b"java-db"),
        database_size_bytes=7,
        metadata_sha256=digest(b"java-metadata"),
    )
    preparation = dogfood_scanner.PreparedDogfoodScan(
        source_revision="a" * 40,
        source_tree="b" * 40,
        source_archive_sha256=digest(source_archive.read_bytes()),
        source_ref="refs/heads/validation/release-fixture",
        scanner_version=dogfood_scanner.TRIVY_VERSION,
        scanner_artifact_digest=f"sha256:{digest(scanner_binary.read_bytes())}",
        enabled_analyzers=dogfood_scanner.ENABLED_ANALYZERS,
        external_config_digest=f"sha256:{config_digest}",
        external_config_mode="default_full",
        public_manifest={},
        _workspace=workspace,
        _scanner_binary=scanner_binary,
        _source_directory=source_directory,
        _cache_directory=workspace_path / "cache",
        _environment={"PATH": "/bin:/usr/bin"},
        _config=scanner_config,
        _vulnerability_database=vulnerability_database,
        _java_database=java_database,
        _scan_started=True,
    )
    return preparation, workspace


@pytest.fixture
def limits() -> artifacts._Limits:
    return artifacts.load_config().limits


def test_source_tree_accepts_next_route_segments_and_empty_placeholders(
    tmp_path: Path,
) -> None:
    route = tmp_path / "apps/web/app/api/auth/[...path]/route.ts"
    route.parent.mkdir(parents=True)
    route.write_bytes(b"export {};\n")
    placeholder = tmp_path / "apps/web/public/.gitkeep"
    placeholder.parent.mkdir(parents=True)
    placeholder.touch()
    files = artifacts._source_tree_files(
        tmp_path, maximum_files=10, maximum_total_bytes=1024
    )
    assert sorted(files) == [
        "apps/web/app/api/auth/[...path]/route.ts",
        "apps/web/public/.gitkeep",
    ]
    assert files["apps/web/public/.gitkeep"] == (0, False, hashlib.sha256().hexdigest())
    assert artifacts._safe_tar_name("apps/web/app/findings/[findingId]/page.tsx")
    for unsafe in ("../outside", "apps/web/route ts", "apps/web/r~.ts", "/abs/path"):
        assert not artifacts._safe_tar_name(unsafe)


def test_job_container_validation_uses_actual_inspect_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limits: artifacts._Limits,
) -> None:
    managed = artifacts._ManagedRun("vwevidence-1-1", "a" * 64, "b" * 64)
    monkeypatch.setattr(artifacts.socket, "gethostname", lambda: "runner-host")
    monkeypatch.setattr(
        artifacts,
        "_docker_text",
        lambda *_args, **_kwargs: f"{'b' * 64}|runner-host|running|{'a' * 64},",
    )
    artifacts._validate_job_container(
        Path("docker"),
        managed=managed,
        cwd=tmp_path,
        environment={},
        limits=limits,
    )


@pytest.mark.parametrize(
    "inspect_value",
    [
        f"{'c' * 64}|runner-host|running|{'a' * 64},",
        f"{'b' * 64}|stale-runner|running|{'a' * 64},",
        f"{'b' * 64}|runner-host|exited|{'a' * 64},",
        f"{'b' * 64}|runner-host|running|{'d' * 64},",
    ],
)
def test_job_container_validation_refuses_wrong_or_stale_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limits: artifacts._Limits,
    inspect_value: str,
) -> None:
    managed = artifacts._ManagedRun("vwevidence-1-1", "a" * 64, "b" * 64)
    monkeypatch.setattr(artifacts.socket, "gethostname", lambda: "runner-host")
    monkeypatch.setattr(
        artifacts, "_docker_text", lambda *_args, **_kwargs: inspect_value
    )
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_job_container(
            Path("docker"),
            managed=managed,
            cwd=tmp_path,
            environment={},
            limits=limits,
        )
    assert error.value.code == "SERVICE_OWNERSHIP_FAILED"


def _install_mocked_image_save(
    monkeypatch: pytest.MonkeyPatch,
    *,
    chunks: Sequence[bytes],
    selector_mode: str = "ready",
) -> tuple[list[str], Any]:
    events: list[str] = []
    pending_chunks = list(chunks)

    class FakePipe:
        def fileno(self) -> int:
            return 97

        def close(self) -> None:
            events.append("pipe-close")

    class FakeProcess:
        pid = 4123
        returncode: int | None = None

        def __init__(self) -> None:
            self.stdout: FakePipe | None = FakePipe()

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            events.append("wait")
            self.returncode = 0
            return 0

    class FakeSelector:
        def register(self, _fileobj: object, _events: int) -> None:
            return

        def select(self, _timeout: float | None = None) -> list[object]:
            events.append("select")
            if selector_mode == "cancel":
                raise KeyboardInterrupt
            if selector_mode == "timeout":
                return []
            return [(object(), selectors.EVENT_READ)]

        def close(self) -> None:
            events.append("selector-close")

    process = FakeProcess()

    def fake_popen(*args: object, **kwargs: object) -> FakeProcess:
        argv = cast(Sequence[object], args[0])
        assert "--output" not in argv
        assert kwargs["start_new_session"] is True
        assert kwargs["stderr"] == subprocess.DEVNULL
        events.append("popen")
        return process

    def fake_process_has_exited(
        _process: object, *, isolated_process_group: bool
    ) -> bool:
        assert isolated_process_group is True
        events.append("waitid")
        return selector_mode not in {"timeout", "cancel"}

    def fake_stop_owned_process(
        stopped_process: Any, *, isolated_process_group: bool
    ) -> bool:
        assert isolated_process_group is True
        assert stopped_process.returncode is None
        events.append("killpg")
        events.append("wait")
        stopped_process.returncode = 0
        return True

    def fake_read(_fd: int, size: int) -> bytes:
        if not pending_chunks:
            return b""
        chunk = pending_chunks.pop(0)
        if len(chunk) <= size:
            return chunk
        pending_chunks.insert(0, chunk[size:])
        return chunk[:size]

    monkeypatch.setattr(artifacts.sys, "platform", "linux")
    monkeypatch.setattr(artifacts.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(artifacts.selectors, "DefaultSelector", FakeSelector)
    monkeypatch.setattr(artifacts.os, "set_blocking", lambda *_args: None)
    monkeypatch.setattr(
        artifacts.os,
        "fchmod",
        lambda _fd, mode: events.append(f"chmod-{mode}"),
    )
    monkeypatch.setattr(artifacts.os, "read", fake_read)
    monkeypatch.setattr(dogfood_scanner, "_process_has_exited", fake_process_has_exited)
    monkeypatch.setattr(dogfood_scanner, "_stop_owned_process", fake_stop_owned_process)
    if selector_mode == "timeout":
        ticks = iter((0.0, 0.0, 2.0))
        monkeypatch.setattr(artifacts.time, "monotonic", lambda: next(ticks, 2.0))
    return events, process


def test_bounded_image_save_allows_exact_file_cap_and_uses_private_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events, process = _install_mocked_image_save(monkeypatch, chunks=(b"12345",))
    archive_path = tmp_path / "exact-cap.tar"
    size = artifacts._save_image_archive(
        Path("docker"),
        image_tag="vulnweave-release:test",
        path=archive_path,
        cwd=tmp_path,
        environment={},
        maximum_bytes=5,
        timeout_seconds=1,
    )
    assert size == 5
    assert archive_path.read_bytes() == b"12345"
    assert "chmod-384" in events
    assert process.returncode == 0
    assert events.index("waitid") < events.index("killpg") < events.index("wait")


@pytest.mark.parametrize("as_symlink", [False, True])
def test_bounded_image_save_preserves_unowned_existing_destination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    as_symlink: bool,
) -> None:
    events, _process = _install_mocked_image_save(monkeypatch, chunks=())
    archive_path = tmp_path / "pre-existing.tar"
    target_path = tmp_path / "sentinel.txt"
    target_path.write_bytes(b"unowned-sentinel")
    if as_symlink:
        try:
            archive_path.symlink_to(target_path)
        except OSError:
            pytest.skip("symlink creation is not available on this host")
    else:
        archive_path.write_bytes(b"unowned-sentinel")

    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._save_image_archive(
            Path("docker"),
            image_tag="vulnweave-release:test",
            path=archive_path,
            cwd=tmp_path,
            environment={},
            maximum_bytes=5,
            timeout_seconds=1,
        )
    assert error.value.code == "DOCKER_FAILED"
    assert archive_path.exists()
    assert target_path.read_bytes() == b"unowned-sentinel"
    assert "popen" not in events
    assert "killpg" not in events


def test_bounded_image_save_overflow_kills_group_before_reaping_and_unlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events, _process = _install_mocked_image_save(monkeypatch, chunks=(b"123456",))
    archive_path = tmp_path / "overflow.tar"
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._save_image_archive(
            Path("docker"),
            image_tag="vulnweave-release:test",
            path=archive_path,
            cwd=tmp_path,
            environment={},
            maximum_bytes=5,
            timeout_seconds=1,
        )
    assert error.value.code == "IMAGE_INVALID"
    assert events.index("killpg") < events.index("wait")
    assert not archive_path.exists()


def test_bounded_image_save_timeout_and_cancellation_reap_private_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    timeout_events, _timeout_process = _install_mocked_image_save(
        monkeypatch, chunks=(), selector_mode="timeout"
    )
    timeout_path = tmp_path / "timeout.tar"
    with pytest.raises(artifacts.ReleaseArtifactError) as timeout_error:
        artifacts._save_image_archive(
            Path("docker"),
            image_tag="vulnweave-release:test",
            path=timeout_path,
            cwd=tmp_path,
            environment={},
            maximum_bytes=5,
            timeout_seconds=1,
        )
    assert timeout_error.value.code == "DOCKER_FAILED"
    assert timeout_events.index("killpg") < timeout_events.index("wait")
    assert not timeout_path.exists()

    cancel_events, _cancel_process = _install_mocked_image_save(
        monkeypatch, chunks=(), selector_mode="cancel"
    )
    cancel_path = tmp_path / "cancel.tar"
    with pytest.raises(KeyboardInterrupt):
        artifacts._save_image_archive(
            Path("docker"),
            image_tag="vulnweave-release:test",
            path=cancel_path,
            cwd=tmp_path,
            environment={},
            maximum_bytes=5,
            timeout_seconds=1,
        )
    assert cancel_events.index("killpg") < cancel_events.index("wait")
    assert not cancel_path.exists()


def test_owned_tag_registration_refuses_existing_random_name(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limits: artifacts._Limits,
) -> None:
    image_tag = "vulnweave-release:collision"
    monkeypatch.setattr(
        artifacts,
        "_list_image_tag_ids",
        lambda *_args, **_kwargs: ("sha256:" + "a" * 64,),
    )
    owned_tags: list[artifacts._OwnedTag] = []
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._register_owned_tag(
            image_tag,
            binary=Path("docker"),
            cwd=tmp_path,
            environment={},
            limits=limits,
            owned_tags=owned_tags,
        )
    assert error.value.code == "DOCKER_FAILED"
    assert owned_tags == []


def test_tag_cleanup_accepts_absence_after_failed_remove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:cleanup-race"
    image_id = "sha256:" + "a" * 64
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    lookup_results = iter(((image_id,), ()))
    monkeypatch.setattr(
        artifacts,
        "_list_image_tag_ids",
        lambda *_args, **_kwargs: next(lookup_results),
    )
    monkeypatch.setattr(artifacts, "_inspect_image", lambda *_args, **_kwargs: identity)

    def remove_after_effect(*_args: object, **_kwargs: object) -> bytes:
        raise artifacts.ReleaseArtifactError("DOCKER_FAILED")

    monkeypatch.setattr(artifacts, "_docker_output", remove_after_effect)
    assert artifacts._cleanup_tags(
        Path("docker"),
        [artifacts._OwnedTag(image_tag=image_tag, image_id=image_id)],
        cwd=tmp_path,
        environment={},
        limits=limits,
    )


def test_config_freezes_six_runtime_images_and_bounded_scanners() -> None:
    config = artifacts.load_config()
    assert [image.name for image in config.images] == [
        "api",
        "worker",
        "web",
        "minio",
        "postgres",
        "redis",
    ]
    assert config.image_scanners == ("vuln", "misconfig", "secret", "license")
    assert config.image_config_scanners == ("misconfig", "secret")
    assert config.sbom_scanners == ("vuln",)
    assert config.limits.maximum_total_image_archive_bytes <= 3 * 1024**3


def test_config_rejects_duplicate_keys_and_boolean_integer(tmp_path: Path) -> None:
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"schemaVersion":"x","schemaVersion":"y"}', encoding="utf-8")
    with pytest.raises(artifacts.ReleaseArtifactError) as duplicate_error:
        artifacts.load_config(duplicate)
    assert duplicate_error.value.code == "INVALID_CONFIGURATION"

    value = json.loads(artifacts.CONFIG_PATH.read_text(encoding="utf-8"))
    value["limits"]["maximumReportItems"] = True
    malformed = tmp_path / "boolean-limit.json"
    _write_json(malformed, value)
    with pytest.raises(artifacts.ReleaseArtifactError) as boolean_error:
        artifacts.load_config(malformed)
    assert boolean_error.value.code == "INVALID_CONFIGURATION"


def test_acceptance_entry_import_uses_its_top_level_scanner_module() -> None:
    hints = get_type_hints(artifacts.run_release_artifact_checks)
    assert artifacts.__package__ == ""
    assert vars(artifacts)["dogfood_scanner"] is dogfood_scanner
    assert hints["preparation"] is dogfood_scanner.PreparedDogfoodScan


@pytest.mark.parametrize(
    ("repo_digests", "expected"),
    [
        (["postgres@sha256:" + "a" * 64], True),
        (["docker.io/library/postgres@sha256:" + "a" * 64], True),
        (["registry-1.docker.io/library/postgres@sha256:" + "a" * 64], True),
        (["redis@sha256:" + "a" * 64], False),
        (["postgres@sha256:" + "b" * 64], False),
    ],
)
def test_service_pin_matches_repo_digest_without_treating_config_id_as_registry_digest(
    repo_digests: list[str], expected: bool
) -> None:
    assert (
        artifacts._matches_locked_repo_digest(
            repo_digests,
            locked_reference="postgres:18-alpine",
            locked_digest="sha256:" + "a" * 64,
        )
        is expected
    )


def test_docker_archive_binds_actual_config_bytes_tag_and_platform(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:redis-test"
    config_bytes = _image_config()
    image_id = _write_image_archive(
        tmp_path / "image.tar", config_bytes=config_bytes, image_tag=image_tag
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=("postgres@sha256:" + "c" * 64,),
        labels={},
    )
    evidence = artifacts._validate_image_archive(
        tmp_path / "image.tar",
        identity=identity,
        image_tag=image_tag,
        expected_platform="linux/amd64",
        spec=artifacts._ImageSpec(
            "upstream-test",
            "managed-service",
            "upstream-test",
            base_image_lock_name="redis",
        ),
        preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
        limits=limits,
    )
    assert evidence.config_sha256 == image_id.removeprefix("sha256:")
    assert (
        evidence.sha256
        == hashlib.sha256((tmp_path / "image.tar").read_bytes()).hexdigest()
    )
    assert evidence.size_bytes == (tmp_path / "image.tar").stat().st_size

    with pytest.raises(artifacts.ReleaseArtifactError) as mismatch:
        artifacts._validate_image_archive(
            tmp_path / "image.tar",
            identity=identity,
            image_tag="vulnweave-release:foreign-tag",
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=limits,
        )
    assert mismatch.value.code == "IMAGE_INVALID"


def test_docker_archive_accepts_bounded_moby_metadata_and_tag_aliases(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:redis-test"
    alias_tag = "vulnweave-release:postgres-alias"
    config_bytes = _image_config()
    image_id = _write_image_archive(
        tmp_path / "image-with-metadata.tar",
        config_bytes=config_bytes,
        image_tag=image_tag,
        extra_tags=(alias_tag,),
        manifest_fields={
            "Parent": "sha256:" + "c" * 64,
            "LayerSources": {
                "sha256:" + hashlib.sha256(_LAYER_PAYLOAD).hexdigest(): {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": "sha256:" + "d" * 64,
                    "size": len(_LAYER_PAYLOAD),
                    "urls": ["https://example.invalid/layer"],
                    "annotations": {"org.example.source": "foreign"},
                    "platform": {"architecture": "amd64", "os": "linux"},
                }
            },
        },
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag, alias_tag),
        repo_digests=(),
        labels={},
    )
    evidence = artifacts._validate_image_archive(
        tmp_path / "image-with-metadata.tar",
        identity=identity,
        image_tag=image_tag,
        expected_platform="linux/amd64",
        spec=artifacts._ImageSpec(
            "upstream-test",
            "managed-service",
            "upstream-test",
            base_image_lock_name="redis",
        ),
        preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
        limits=limits,
    )
    assert evidence.config_sha256 == image_id.removeprefix("sha256:")


def test_docker_archive_binds_layer_bytes_to_config_diff_id(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:redis-test"
    config_bytes = _image_config()
    image_id = _write_image_archive(
        tmp_path / "tampered-layer.tar",
        config_bytes=config_bytes,
        image_tag=image_tag,
        layer_payload=b"tampered-layer-bytes",
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_image_archive(
            tmp_path / "tampered-layer.tar",
            identity=identity,
            image_tag=image_tag,
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=limits,
        )
    assert error.value.code == "IMAGE_INVALID"


def test_containerd_oci_archive_binds_compressed_blob_and_uncompressed_diff_id(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:postgres-oci-test"
    image_id = _write_oci_image_archive(tmp_path / "oci-image.tar", image_tag=image_tag)
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    evidence = artifacts._validate_image_archive(
        tmp_path / "oci-image.tar",
        identity=identity,
        image_tag=image_tag,
        expected_platform="linux/amd64",
        spec=artifacts._ImageSpec(
            "upstream-test",
            "managed-service",
            "upstream-test",
            base_image_lock_name="redis",
        ),
        preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
        limits=limits,
    )
    assert evidence.config_sha256 == image_id.removeprefix("sha256:")

    tampered_path = tmp_path / "oci-tampered-compressed-layer.tar"
    tampered_id = _write_oci_image_archive(
        tampered_path,
        image_tag=image_tag,
        stored_layer_payloads=(b"tampered-compressed-blob",),
    )
    tampered_identity = replace(identity, image_id=tampered_id)
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_image_archive(
            tampered_path,
            identity=tampered_identity,
            image_tag=image_tag,
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=limits,
        )
    assert error.value.code == "IMAGE_INVALID"


def test_containerd_oci_archive_accepts_bounded_nested_platform_index(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:nested-oci-test"
    archive_path = tmp_path / "nested-oci-image.tar"
    image_id = _write_nested_oci_image_archive(
        archive_path,
        image_tag=image_tag,
        include_missing_foreign_manifest=True,
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    evidence = artifacts._validate_image_archive(
        archive_path,
        identity=identity,
        image_tag=image_tag,
        expected_platform="linux/amd64",
        spec=artifacts._ImageSpec(
            "upstream-test",
            "managed-service",
            "upstream-test",
            base_image_lock_name="redis",
        ),
        preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
        limits=limits,
    )
    assert evidence.config_sha256 == image_id.removeprefix("sha256:")


def test_containerd_oci_archive_rejects_nested_same_platform_wrong_config(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:nested-oci-wrong-config"
    archive_path = tmp_path / "nested-oci-wrong-config.tar"
    image_id = _write_nested_oci_image_archive(
        archive_path,
        image_tag=image_tag,
        include_target_manifest=False,
        include_wrong_same_platform_manifest=True,
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_image_archive(
            archive_path,
            identity=identity,
            image_tag=image_tag,
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=limits,
        )
    assert error.value.code == "IMAGE_INVALID"


def test_containerd_oci_archive_rejects_ambiguous_nested_target_manifests(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_tag = "vulnweave-release:nested-oci-ambiguous"
    archive_path = tmp_path / "nested-oci-ambiguous.tar"
    image_id = _write_nested_oci_image_archive(
        archive_path,
        image_tag=image_tag,
        additional_matching_manifests=1,
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_image_archive(
            archive_path,
            identity=identity,
            image_tag=image_tag,
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=limits,
        )
    assert error.value.code == "IMAGE_INVALID"


@pytest.mark.parametrize(
    ("nested_index_depth", "root_reference_count", "maximum_config_bytes"),
    [
        (artifacts._OCI_MAX_INDEX_DEPTH + 1, 1, None),
        (0, artifacts._OCI_MAX_DESCRIPTOR_COUNT + 1, None),
        (2, 1, 512),
    ],
)
def test_containerd_oci_archive_bounds_nested_index_traversal(
    tmp_path: Path,
    limits: artifacts._Limits,
    nested_index_depth: int,
    root_reference_count: int,
    maximum_config_bytes: int | None,
) -> None:
    image_tag = "vulnweave-release:nested-oci-bounded"
    archive_path = tmp_path / "nested-oci-bounded.tar"
    image_id = _write_nested_oci_image_archive(
        archive_path,
        image_tag=image_tag,
        nested_index_depth=nested_index_depth,
        root_reference_count=root_reference_count,
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    bounded_limits = (
        limits
        if maximum_config_bytes is None
        else replace(limits, maximum_config_bytes=maximum_config_bytes)
    )
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_image_archive(
            archive_path,
            identity=identity,
            image_tag=image_tag,
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=bounded_limits,
        )
    assert error.value.code == "IMAGE_INVALID"


@pytest.mark.parametrize(
    "layer_payloads",
    [
        (b"0" * (40 * 1024),),
        (b"0" * (20 * 1024), b"1" * (20 * 1024)),
    ],
)
def test_oci_archive_bounds_per_layer_and_aggregate_expansion(
    tmp_path: Path,
    limits: artifacts._Limits,
    layer_payloads: Sequence[bytes],
) -> None:
    image_tag = "vulnweave-release:postgres-expanded-test"
    archive_path = tmp_path / "oci-expanded.tar"
    image_id = _write_oci_image_archive(
        archive_path,
        image_tag=image_tag,
        layer_payloads=layer_payloads,
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    bounded_limits = replace(limits, maximum_image_archive_bytes=32 * 1024)
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_image_archive(
            archive_path,
            identity=identity,
            image_tag=image_tag,
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=bounded_limits,
        )
    assert error.value.code == "IMAGE_INVALID"


@pytest.mark.parametrize(
    "manifest_fields",
    [
        {"Parent": "not-an-image-id"},
        {
            "LayerSources": {
                "sha256:" + hashlib.sha256(_LAYER_PAYLOAD).hexdigest(): {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": "sha256:" + "d" * 64,
                    "size": len(_LAYER_PAYLOAD),
                    "unreviewedField": True,
                }
            }
        },
        {
            "LayerSources": {
                "sha256:" + "0" * 64: {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": "sha256:" + "d" * 64,
                    "size": len(_LAYER_PAYLOAD),
                }
            }
        },
    ],
)
def test_docker_archive_rejects_malformed_optional_metadata(
    tmp_path: Path,
    limits: artifacts._Limits,
    manifest_fields: dict[str, object],
) -> None:
    image_tag = "vulnweave-release:redis-test"
    config_bytes = _image_config()
    image_id = _write_image_archive(
        tmp_path / "malformed-metadata.tar",
        config_bytes=config_bytes,
        image_tag=image_tag,
        manifest_fields=manifest_fields,
    )
    identity = artifacts._ImageIdentity(
        image_id=image_id,
        os="linux",
        architecture="amd64",
        variant="",
        repo_tags=(image_tag,),
        repo_digests=(),
        labels={},
    )
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._validate_image_archive(
            tmp_path / "malformed-metadata.tar",
            identity=identity,
            image_tag=image_tag,
            expected_platform="linux/amd64",
            spec=artifacts._ImageSpec(
                "upstream-test",
                "managed-service",
                "upstream-test",
                base_image_lock_name="redis",
            ),
            preparation=cast(dogfood_scanner.PreparedDogfoodScan, object()),
            limits=limits,
        )
    assert error.value.code == "IMAGE_INVALID"


def test_json_report_counts_only_and_enforces_image_binding(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_id = "sha256:" + "d" * 64
    image_tag = "vulnweave-release:api-test"
    report_path = tmp_path / "report.json"
    _write_json(report_path, _minimal_report(image_id, image_tag))
    digest, size, counts = artifacts._parse_image_report(
        report_path, image_id=image_id, image_tag=image_tag, limits=limits
    )
    assert digest == hashlib.sha256(report_path.read_bytes()).hexdigest()
    assert size == report_path.stat().st_size
    assert counts == {
        "vulnerability": 1,
        "misconfiguration": 0,
        "secret": 0,
        "license": 0,
    }
    assert "private-report-sentinel" not in json.dumps(counts)

    report = _minimal_report("sha256:" + "e" * 64, image_tag)
    _write_json(report_path, report)
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._parse_image_report(
            report_path, image_id=image_id, image_tag=image_tag, limits=limits
        )
    assert error.value.code == "REPORT_INVALID"
    assert "private-report-sentinel" not in str(error.value)


def test_json_report_accepts_alias_repo_tags_but_requires_expected_tag(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_id = "sha256:" + "3" * 64
    image_tag = "vulnweave-release:api-test"
    report = _minimal_report(image_id, image_tag)
    metadata = cast(dict[str, object], report["Metadata"])
    metadata["RepoTags"] = ["vulnweave-release:api-alias", image_tag]
    report_path = tmp_path / "report-with-alias.json"
    _write_json(report_path, report)
    artifacts._parse_image_report(
        report_path, image_id=image_id, image_tag=image_tag, limits=limits
    )

    metadata["RepoTags"] = ["vulnweave-release:api-alias"]
    _write_json(report_path, report)
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._parse_image_report(
            report_path, image_id=image_id, image_tag=image_tag, limits=limits
        )
    assert error.value.code == "REPORT_INVALID"


def test_cyclonedx_binds_supported_image_properties_not_document_bom_ref(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    image_id = "sha256:" + "f" * 64
    image_tag = "vulnweave-release:web-test"
    sbom_path = tmp_path / "sbom.json"
    _write_json(sbom_path, _minimal_bom(image_id, image_tag))
    digest, size, component_count = artifacts._parse_cyclonedx(
        sbom_path, image_id=image_id, image_tag=image_tag, limits=limits
    )
    assert digest == hashlib.sha256(sbom_path.read_bytes()).hexdigest()
    assert size == sbom_path.stat().st_size
    assert component_count == 1

    bom = _minimal_bom(image_id, image_tag)
    metadata = cast(dict[str, object], bom["metadata"])
    component = cast(dict[str, object], metadata["component"])
    properties = cast(list[object], component["properties"])
    properties.append(
        {"name": "aquasecurity:trivy:RepoTag", "value": "vulnweave-release:web-alias"}
    )
    _write_json(sbom_path, bom)
    artifacts._parse_cyclonedx(
        sbom_path, image_id=image_id, image_tag=image_tag, limits=limits
    )

    properties.pop(1)
    _write_json(sbom_path, bom)
    with pytest.raises(artifacts.ReleaseArtifactError) as missing_tag:
        artifacts._parse_cyclonedx(
            sbom_path, image_id=image_id, image_tag=image_tag, limits=limits
        )
    assert missing_tag.value.code == "REPORT_INVALID"

    bom = _minimal_bom("sha256:" + "0" * 64, image_tag)
    _write_json(sbom_path, bom)
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._parse_cyclonedx(
            sbom_path, image_id=image_id, image_tag=image_tag, limits=limits
        )
    assert error.value.code == "REPORT_INVALID"


@pytest.mark.parametrize("invalid_field", ["specVersion", "components"])
def test_cyclonedx_rejects_unpinned_or_malformed_component_data(
    tmp_path: Path,
    limits: artifacts._Limits,
    invalid_field: str,
) -> None:
    image_id = "sha256:" + "1" * 64
    image_tag = "vulnweave-release:api-cyclonedx-test"
    bom = _minimal_bom(image_id, image_tag)
    if invalid_field == "specVersion":
        bom["specVersion"] = "not-a-version"
    else:
        bom["components"] = [{}]
    sbom_path = tmp_path / f"malformed-{invalid_field}.json"
    _write_json(sbom_path, bom)
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._parse_cyclonedx(
            sbom_path, image_id=image_id, image_tag=image_tag, limits=limits
        )
    assert error.value.code == "REPORT_INVALID"


def test_bad_private_json_is_rejected_without_echoing_report_content(
    tmp_path: Path, limits: artifacts._Limits
) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(
        '{"SchemaVersion":2,"ArtifactType":"container_image",'
        '"Metadata":{"ImageID":"private-report-sentinel"},'
        '"Metadata":{},"Results":[]}',
        encoding="utf-8",
    )
    with pytest.raises(artifacts.ReleaseArtifactError) as error:
        artifacts._parse_image_report(
            report_path,
            image_id="sha256:" + "1" * 64,
            image_tag="vulnweave-release:api-test",
            limits=limits,
        )
    assert error.value.code == "REPORT_INVALID"
    assert "private-report-sentinel" not in str(error.value)


def _install_mocked_runner(
    monkeypatch: pytest.MonkeyPatch,
    preparation: dogfood_scanner.PreparedDogfoodScan,
    *,
    corrupt_sbom_binding: bool = False,
    fail_after_build_side_effect: bool = False,
    fail_after_tag_side_effect: bool = False,
) -> _MockedRunnerState:
    # These managed-runner doubles must exercise the managed branch even when
    # the surrounding real test suite is itself running in a native probe.
    monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    image_configs: dict[str, bytes] = {}
    identities_by_tag: dict[str, artifacts._ImageIdentity] = {}
    identities_by_id: dict[str, artifacts._ImageIdentity] = {}
    archive_subjects: dict[Path, tuple[str, str]] = {}
    scanner_archive_paths: dict[str, list[Path]] = {}
    removed_tags: list[str] = []
    docker_commands: list[list[str]] = []
    policy = artifacts.load_config()
    base_images = artifacts._load_base_image_lock()
    for name in ("redis",):
        reference, digest = base_images[name]
        config_bytes = _image_config(labels={"io.vulnweave.test-name": name})
        image_id = f"sha256:{hashlib.sha256(config_bytes).hexdigest()}"
        identity = artifacts._ImageIdentity(
            image_id=image_id,
            os="linux",
            architecture="amd64",
            variant="",
            repo_tags=(reference,),
            repo_digests=(f"{name}@{digest}",),
            labels={"io.vulnweave.test-name": name},
        )
        image_configs[image_id] = config_bytes
        identities_by_id[image_id] = identity

    def fake_docker_output(
        _binary: Path,
        arguments: Sequence[str | Path],
        *,
        cwd: Path,
        environment: Mapping[str, str],
        limits: artifacts._Limits,
        timeout_seconds: int | None = None,
    ) -> bytes:
        del cwd, environment, limits, timeout_seconds
        args = [str(item) for item in arguments]
        docker_commands.append(args)
        if args[:2] == ["image", "ls"]:
            filter_value = args[args.index("--filter") + 1]
            image_tag = filter_value.removeprefix("reference=")
            identity = identities_by_tag.get(image_tag)
            return (
                b"" if identity is None else identity.image_id.encode("ascii") + b"\n"
            )
        if args[:2] == ["image", "rm"]:
            image_tag = args[-1]
            removed_tags.append(image_tag)
            identities_by_tag.pop(image_tag, None)
            return b""
        if args[0] == "build":
            tag = args[args.index("--tag") + 1]
            name = tag.rsplit(":", maxsplit=1)[1].rsplit("-", maxsplit=1)[0]
            labels: dict[str, str] = {}
            for index, value in enumerate(args[:-1]):
                if value == "--label":
                    key, label_value = args[index + 1].split("=", maxsplit=1)
                    labels[key] = label_value
            if name == "minio":
                spec = next(image for image in policy.images if image.name == "minio")
                assert spec.preserved_upstream_revision is not None
                assert spec.preserved_upstream_archive_sha256 is not None
                labels["org.opencontainers.image.revision"] = (
                    spec.preserved_upstream_revision
                )
                labels["io.vulnweave.minio.source-archive-sha256"] = (
                    spec.preserved_upstream_archive_sha256
                )
            labels["io.vulnweave.test-name"] = name
            config_bytes = _image_config(labels=labels)
            image_id = f"sha256:{hashlib.sha256(config_bytes).hexdigest()}"
            identity = artifacts._ImageIdentity(
                image_id=image_id,
                os="linux",
                architecture="amd64",
                variant="",
                repo_tags=(tag,),
                repo_digests=(),
                labels=labels,
            )
            image_configs[image_id] = config_bytes
            identities_by_id[image_id] = identity
            identities_by_tag[tag] = identity
            iid_file = Path(args[args.index("--iidfile") + 1])
            iid_file.write_text(image_id, encoding="ascii")
            if fail_after_build_side_effect:
                raise artifacts.ReleaseArtifactError("DOCKER_FAILED")
            return b""
        if args[:2] == ["image", "tag"]:
            image_id, tag = args[2], args[3]
            identity = identities_by_id[image_id]
            identities_by_tag[tag] = artifacts._ImageIdentity(
                image_id=identity.image_id,
                os=identity.os,
                architecture=identity.architecture,
                variant=identity.variant,
                repo_tags=(*identity.repo_tags, tag),
                repo_digests=identity.repo_digests,
                labels=identity.labels,
            )
            if fail_after_tag_side_effect:
                raise artifacts.ReleaseArtifactError("DOCKER_FAILED")
            return b""
        raise AssertionError(f"Unexpected Docker command: {args[0]}")

    def fake_save_image_archive(
        _binary: Path,
        *,
        image_tag: str,
        path: Path,
        cwd: Path,
        environment: Mapping[str, str],
        maximum_bytes: int,
        timeout_seconds: int,
    ) -> int:
        del cwd, environment, maximum_bytes, timeout_seconds
        docker_commands.append(["image", "save", image_tag])
        identity = identities_by_tag[image_tag]
        config_bytes = image_configs[identity.image_id]
        _write_image_archive(path, config_bytes=config_bytes, image_tag=image_tag)
        archive_subjects[path] = (identity.image_id, image_tag)
        return path.stat().st_size

    def fake_inspect_image(
        image_reference: str,
        *,
        binary: Path,
        cwd: Path,
        environment: Mapping[str, str],
        limits: artifacts._Limits,
    ) -> artifacts._ImageIdentity:
        del binary, cwd, environment, limits
        return identities_by_tag[image_reference]

    def fake_resolve_service(
        spec: artifacts._ImageSpec,
        **_kwargs: object,
    ) -> str:
        return identities_by_id[
            next(
                identity.image_id
                for identity in identities_by_id.values()
                if any(tag.startswith(f"{spec.name}:") for tag in identity.repo_tags)
            )
        ].image_id

    def fake_process(
        argv: Sequence[str | Path],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_seconds: int,
        maximum_output_bytes: int,
    ) -> SimpleNamespace:
        del cwd, env, timeout_seconds, maximum_output_bytes
        args = [str(item) for item in argv]
        if args[:3] == ["docker", "image", "rm"] or (
            len(args) >= 4 and args[1:3] == ["image", "rm"]
        ):
            removed_tags.append(args[-1])
            identities_by_tag.pop(args[-1], None)
            return SimpleNamespace(returncode=0, output_overflow=False, stdout=b"")
        if len(args) < 3 or args[1] != "image":
            raise AssertionError("Unexpected scanner invocation")
        format_name = args[args.index("--format") + 1]
        output_path = Path(args[args.index("--output") + 1])
        archive_path = Path(args[args.index("--input") + 1])
        image_id, image_tag = archive_subjects[archive_path]
        scanner_archive_paths.setdefault(format_name, []).append(archive_path)
        if format_name == "json":
            _write_json(output_path, _minimal_report(image_id, image_tag))
        elif format_name == "cyclonedx":
            bom = _minimal_bom(image_id, image_tag)
            if corrupt_sbom_binding and len(removed_tags) == 0:
                metadata = cast(dict[str, object], bom["metadata"])
                component = cast(dict[str, object], metadata["component"])
                properties = cast(list[object], component["properties"])
                first_property = cast(dict[str, object], properties[0])
                first_property["value"] = "sha256:" + "0" * 64
            _write_json(output_path, bom)
        else:
            raise AssertionError("Unexpected scanner output format")
        return SimpleNamespace(
            returncode=0,
            output_overflow=False,
            stdout=b"",
            stderr=b"private-scanner-log-sentinel",
            started_at="2026-10-09T12:00:00Z",
            completed_at="2026-10-09T12:00:01Z",
        )

    monkeypatch.setattr(
        artifacts,
        "_managed_run",
        lambda: artifacts._ManagedRun("vwevidence-1-1", "a" * 64, "b" * 64),
    )
    monkeypatch.setattr(artifacts, "_host_platform", lambda: "linux/amd64")
    monkeypatch.setattr(artifacts, "_docker_environment", lambda _workspace: {})
    monkeypatch.setattr(artifacts, "_docker_binary", lambda: Path("docker"))
    monkeypatch.setattr(artifacts, "_validate_network", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        artifacts, "_validate_job_container", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(artifacts, "_resolve_service_image", fake_resolve_service)
    monkeypatch.setattr(artifacts, "_docker_output", fake_docker_output)
    monkeypatch.setattr(artifacts, "_save_image_archive", fake_save_image_archive)
    monkeypatch.setattr(artifacts, "_inspect_image", fake_inspect_image)
    monkeypatch.setattr(dogfood_scanner, "_database_pair_unchanged", lambda _prep: True)
    monkeypatch.setattr(dogfood_scanner, "_capture_process", fake_process)
    return {
        "removedTags": removed_tags,
        "dockerCommands": docker_commands,
        "scannerArchives": scanner_archive_paths,
    }


@pytest.mark.parametrize(
    "ambient_provider", [None, "itworx.native-source-qualification/v2"]
)
def test_managed_run_scans_all_six_exact_archives_and_cleans_temporary_tags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ambient_provider: str | None
) -> None:
    if ambient_provider is None:
        monkeypatch.delenv("REPOCHECK_QUALIFICATION_PROVIDER", raising=False)
    else:
        monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", ambient_provider)
    preparation, workspace = _prepared_scan(tmp_path)
    state = _install_mocked_runner(monkeypatch, preparation)
    try:
        result = artifacts.run_release_artifact_checks(preparation)
    finally:
        workspace.cleanup()

    manifest = result.public_manifest
    images = cast(list[dict[str, object]], manifest["images"])
    assert [entry["name"] for entry in images] == [
        "api",
        "worker",
        "web",
        "minio",
        "postgres",
        "redis",
    ]
    assert len({entry["imageId"] for entry in images}) == 6
    assert all(
        entry["configDigest"] == cast(str, entry["imageId"])[7:] for entry in images
    )
    assert all(entry["platform"] == "linux/amd64" for entry in images)
    assert all(
        cast(dict[str, object], entry["findingCounts"])["vulnerability"] == 1
        for entry in images
    )
    assert all(
        cast(dict[str, object], entry["scannerCoverage"])["cycloneDx"] == ["vuln"]
        for entry in images
    )
    assert all(
        cast(dict[str, object], entry["scannerCoverage"])["imageConfig"]
        == ["misconfig", "secret"]
        for entry in images
    )
    assert manifest["securityApproved"] is False
    assert manifest["registryPublished"] is False
    assert manifest["productionDeployed"] is False
    source_scan_report = cast(dict[str, object], manifest["sourceScanReport"])
    assert len(cast(str, source_scan_report["sha256"])) == 64
    serialized = json.dumps(manifest)
    assert "private-report-sentinel" not in serialized
    assert "private-scanner-log-sentinel" not in serialized
    assert "vulnweave-release:" not in serialized
    assert len(serialized.encode("utf-8")) < 32 * 1024
    assert len(state["removedTags"]) == 6
    archive_sets = state["scannerArchives"]
    assert len(archive_sets["json"]) == len(archive_sets["cyclonedx"]) == 6
    assert archive_sets["json"] == archive_sets["cyclonedx"]
    assert sum(1 for command in state["dockerCommands"] if command[0] == "build") == 6
    assert all(
        "--pull=false" in command
        for command in state["dockerCommands"]
        if command[0] == "build"
    )


def test_build_tag_is_cleaned_when_build_fails_after_creating_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preparation, workspace = _prepared_scan(tmp_path)
    state = _install_mocked_runner(
        monkeypatch, preparation, fail_after_build_side_effect=True
    )
    recorded_tags: list[artifacts._OwnedTag] = []
    cleanup_tags = artifacts._cleanup_tags

    def record_cleanup_tags(
        binary: Path,
        tags: Sequence[artifacts._OwnedTag],
        *,
        cwd: Path,
        environment: Mapping[str, str],
        limits: artifacts._Limits,
    ) -> bool:
        recorded_tags.extend(tags)
        return cleanup_tags(
            binary, tags, cwd=cwd, environment=environment, limits=limits
        )

    monkeypatch.setattr(artifacts, "_cleanup_tags", record_cleanup_tags)
    try:
        with pytest.raises(artifacts.ReleaseArtifactError) as error:
            artifacts.run_release_artifact_checks(preparation)
    finally:
        workspace.cleanup()
    assert error.value.code == "DOCKER_FAILED"
    assert len(state["removedTags"]) == 1
    assert state["removedTags"][0].startswith("vulnweave-release:api-")
    assert len(recorded_tags) == 1
    assert recorded_tags[0].image_id is not None
    assert artifacts._IMAGE_ID.fullmatch(recorded_tags[0].image_id)


def test_service_tag_is_cleaned_when_tag_command_fails_after_side_effect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Exercise the retained generic managed-service helper, independently of the
    # release policy whose six production targets are now all source-built.
    config = artifacts.load_config()
    managed_redis = replace(
        config.images[-1],
        kind="managed-service",
        context=None,
        dockerfile=None,
        base_image_lock_name="redis",
    )
    monkeypatch.setattr(
        artifacts,
        "load_config",
        lambda: replace(config, images=(*config.images[:-1], managed_redis)),
    )
    preparation, workspace = _prepared_scan(tmp_path)
    state = _install_mocked_runner(
        monkeypatch, preparation, fail_after_tag_side_effect=True
    )
    recorded_tags: list[artifacts._OwnedTag] = []
    cleanup_tags = artifacts._cleanup_tags

    def record_cleanup_tags(
        binary: Path,
        tags: Sequence[artifacts._OwnedTag],
        *,
        cwd: Path,
        environment: Mapping[str, str],
        limits: artifacts._Limits,
    ) -> bool:
        recorded_tags.extend(tags)
        return cleanup_tags(
            binary, tags, cwd=cwd, environment=environment, limits=limits
        )

    monkeypatch.setattr(artifacts, "_cleanup_tags", record_cleanup_tags)
    try:
        with pytest.raises(artifacts.ReleaseArtifactError) as error:
            artifacts.run_release_artifact_checks(preparation)
    finally:
        workspace.cleanup()
    assert error.value.code == "DOCKER_FAILED"
    assert len(state["removedTags"]) == 6
    assert any(
        tag.startswith("vulnweave-release:redis-") for tag in state["removedTags"]
    )
    assert len(recorded_tags) == 6
    assert recorded_tags[-1].image_id is not None
    assert artifacts._IMAGE_ID.fullmatch(recorded_tags[-1].image_id)


def test_sbom_binding_failure_cleans_run_owned_candidate_tags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preparation, workspace = _prepared_scan(tmp_path)
    state = _install_mocked_runner(monkeypatch, preparation, corrupt_sbom_binding=True)
    try:
        with pytest.raises(artifacts.ReleaseArtifactError) as error:
            artifacts.run_release_artifact_checks(preparation)
    finally:
        workspace.cleanup()
    assert error.value.code == "REPORT_INVALID"
    assert "private-scanner-log-sentinel" not in str(error.value)
    assert len(state["removedTags"]) == 1


def test_scan_started_flag_alone_does_not_replace_actual_source_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preparation, workspace = _prepared_scan(tmp_path)
    monkeypatch.setattr(dogfood_scanner, "_database_pair_unchanged", lambda _prep: True)
    try:
        (Path(workspace.name) / "trivy-report.json").unlink()
        with pytest.raises(artifacts.ReleaseArtifactError) as error:
            artifacts._validate_prepared_source(
                preparation,
                workspace=Path(workspace.name),
                config=artifacts.load_config(),
            )
        assert error.value.code == "INVALID_PREPARATION"
    finally:
        workspace.cleanup()


def test_scanner_commands_use_the_same_saved_archive_and_private_output_paths(
    tmp_path: Path,
) -> None:
    preparation, workspace = _prepared_scan(tmp_path)
    try:
        config = artifacts.load_config()
        archive = Path(workspace.name) / "candidate.tar"
        report = Path(workspace.name) / "candidate.json"
        json_args = artifacts._build_scan_command(
            preparation,
            archive=archive,
            report=report,
            format_name="json",
            config=config,
        )
        bom_args = artifacts._build_scan_command(
            preparation,
            archive=archive,
            report=report,
            format_name="cyclonedx",
            config=config,
        )
        assert json_args[json_args.index("--input") + 1] == archive
        assert bom_args[bom_args.index("--input") + 1] == archive
        assert (
            json_args[json_args.index("--scanners") + 1]
            == "vuln,misconfig,secret,license"
        )
        assert (
            json_args[json_args.index("--image-config-scanners") + 1]
            == "misconfig,secret"
        )
        assert bom_args[bom_args.index("--scanners") + 1] == "vuln"
        assert "--image-config-scanners" not in bom_args
        assert "--skip-db-update" in json_args and "--skip-java-db-update" in bom_args
        assert (
            "--exit-code" in json_args
            and json_args[json_args.index("--exit-code") + 1] == "0"
        )
    finally:
        workspace.cleanup()


@pytest.mark.parametrize(
    "parser", [artifacts._parse_image_report_bytes, artifacts._parse_cyclonedx_bytes]
)
@pytest.mark.parametrize("payload", [b"", bytearray(b"{}"), b"x" * 64])
def test_pure_report_byte_parsers_enforce_explicit_bounds_without_file_io(
    parser, payload, limits, monkeypatch
):
    monkeypatch.setattr(
        artifacts,
        "_read_regular_bytes",
        lambda *args, **kwargs: pytest.fail("pure parser must not read private files"),
    )
    bounded = replace(limits, maximum_report_bytes=32)
    with pytest.raises(artifacts.ReleaseArtifactError):
        parser(
            payload,
            image_id="sha256:" + "0" * 64,
            image_tag="example:tag",
            limits=bounded,
        )
