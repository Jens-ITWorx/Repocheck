from __future__ import annotations

import copy
import hashlib
import json
import sys
import tarfile
from dataclasses import replace
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any, cast

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import native_release_artifacts as native


@pytest.fixture
def native_artifact_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import managed_release_artifacts as managed
    import qualification_context
    import test_managed_release_artifacts as fixtures

    preparation, workspace = fixtures._prepared_scan(tmp_path)
    root = tmp_path / "bundle"
    root.mkdir()
    manifest, wire = _fixture()
    manifest["files"] = {}

    def put(path: str, payload: bytes) -> dict:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        record = {
            "path": path,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "sizeBytes": len(payload),
        }
        manifest["files"][path] = {
            name: record[name] for name in ("sha256", "sizeBytes")
        }
        return record

    context = SimpleNamespace(
        qualification_id="12345678-1234-4234-8234-123456789abc",
        source_revision=preparation.source_revision,
        source_tree=preparation.source_tree,
        probe_image_id="sha256:" + "8" * 64,
        artifact_bundle_sha256="",
        fixture_image_ids={"postgres": "sha256:" + "7" * 64},
    )
    manifest["source"].update(
        head=preparation.source_revision,
        tree=preparation.source_tree,
        archiveSha256=preparation.source_archive_sha256,
    )
    manifest["probeImageId"] = context.probe_image_id
    manifest["policySha256"] = hashlib.sha256(
        qualification_context._git("show", "HEAD:deploy/release/artifact-scan.json")
    ).hexdigest()
    manifest["baseLockSha256"] = hashlib.sha256(
        qualification_context._git("show", "HEAD:deploy/release/base-images.json")
    ).hexdigest()
    put("source.tar", (Path(workspace.name) / "source.tar").read_bytes())
    scanner = manifest["scannerPreparation"]
    scanner.update(
        version=preparation.scanner_version,
        binarySha256=preparation.scanner_artifact_digest.removeprefix("sha256:"),
        configurationSha256=preparation.external_config_digest.removeprefix("sha256:"),
        releaseArchiveSha256=preparation._config.release_archive_sha256,
        checksumsSha256=preparation._config.checksums_sha256,
    )
    for name, folder, filename, version in (
        ("vulnerability", "db", "trivy.db", 2),
        ("java", "java-db", "trivy-java.db", 1),
    ):
        cache = preparation._cache_directory / folder
        cache.mkdir(parents=True, exist_ok=True)
        db = b"SQLite format 3\0" + name.encode()
        metadata = json.dumps(
            {
                "Version": version,
                "NextUpdate": "2026-11-01T00:00:00Z",
                "UpdatedAt": "2026-10-31T00:00:00Z",
                "DownloadedAt": "2026-10-31T00:00:00Z",
            }
        ).encode()
        (cache / filename).write_bytes(db)
        (cache / "metadata.json").write_bytes(metadata)
        observed = managed.dogfood_scanner.read_database_metadata(
            cache, database_filename=filename
        )
        if name == "vulnerability":
            preparation._vulnerability_database = observed
        else:
            preparation._java_database = observed
        assert observed.database_sha256 == "sha256:" + hashlib.sha256(db).hexdigest()
        assert (
            observed.metadata_sha256 == "sha256:" + hashlib.sha256(metadata).hexdigest()
        )
        scanner["databases"][name] = {
            "db": put(f"scanner/{name}.db", db),
            "metadata": put(f"scanner/{name}.json", metadata),
        }
    dummy = put("tools/dummy", b"test-tool")
    manifest["toolchains"]["postgres"] = {
        "major": 18,
        "serverImageId": context.fixture_image_ids["postgres"],
        "pgDump": {"version": "18.4", "wrapper": dummy, "binary": dummy},
        "pgRestore": {"version": "18.4", "wrapper": dummy, "binary": dummy},
        "libraries": [dummy],
    }
    records = []
    for spec in managed.load_config().images:
        tag = f"vulnweave-qualification-artifact/12345678123442348234123456789abc-{spec.name}:qualification"
        labels = (
            {
                "io.vulnweave.source-revision": preparation.source_revision,
                "io.vulnweave.source-tree": preparation.source_tree,
                "io.vulnweave.source-archive-sha256": preparation.source_archive_sha256,
            }
            if spec.kind == "source-built"
            else {}
        )
        config_labels = dict(labels)
        if spec.name == "minio":
            assert isinstance(spec.preserved_upstream_revision, str)
            assert isinstance(spec.preserved_upstream_archive_sha256, str)
            config_labels.update(
                {
                    "org.opencontainers.image.revision": spec.preserved_upstream_revision,
                    "io.vulnweave.minio.source-archive-sha256": spec.preserved_upstream_archive_sha256,
                }
            )
        config_bytes = fixtures._image_config(labels=config_labels)
        archive_path = root / f"images/{spec.name}.tar"
        archive_path.parent.mkdir(exist_ok=True)
        image_id = fixtures._write_image_archive(
            archive_path, config_bytes=config_bytes, image_tag=tag
        )
        archive = put(f"images/{spec.name}.tar", archive_path.read_bytes())
        repo_digests: list[str] = []
        if spec.name in {"postgres", "minio", "redis"}:
            context.fixture_image_ids[spec.name] = image_id
        inspect = [
            {
                "Id": image_id,
                "Os": "linux",
                "Architecture": "amd64",
                "RepoTags": [tag],
                "RepoDigests": repo_digests,
                "Config": {"Labels": config_labels},
            }
        ]
        put(f"images/{spec.name}.inspect.json", native.canonical_json(inspect))
        report_records: dict[str, Any] = {}
        for kind in ("image", "imageConfig", "sbom", "sbomScan"):
            if kind == "sbom":
                report = fixtures._minimal_bom(image_id, tag)
            else:
                report = {
                    "SchemaVersion": 2,
                    "ArtifactType": "container_image",
                    "Metadata": {
                        "ImageID": image_id,
                        "RepoTags": [tag],
                        "OS": {"Family": "alpine", "Name": "3.23"},
                        "ImageConfig": {
                            "os": "linux",
                            "architecture": "amd64",
                            "config": {},
                        },
                    },
                    "Results": [
                        {
                            "Target": spec.name,
                            "Class": "config" if kind == "imageConfig" else "os-pkgs",
                            "Vulnerabilities": [],
                        }
                    ],
                }
            payload = native.canonical_json(report)
            descriptor = put(f"images/{spec.name}.{kind}.json", payload)
            input_sha = (
                report_records["sbom"]["file"]["sha256"]
                if kind == "sbomScan"
                else archive["sha256"]
            )
            coverage, counts = native._raw_report_observations(
                payload,
                kind=kind,
                image_id=image_id,
                image_tag=tag,
                input_sha256=input_sha,
                limit=1000000,
            )
            report_records[kind] = {
                "file": descriptor,
                "coverage": coverage,
                "counts": counts,
            }
        records.append(
            {
                "name": spec.name,
                "imageId": image_id,
                "configDigest": image_id.removeprefix("sha256:"),
                "platform": "linux/amd64",
                "provenance": labels,
                "archive": archive,
                "reports": report_records,
            }
        )
    manifest["images"] = records
    manifest["toolchains"]["postgres"]["serverImageId"] = context.fixture_image_ids[
        "postgres"
    ]
    wire.update(
        sourceRevision=context.source_revision,
        sourceTree=context.source_tree,
        probeImageId=context.probe_image_id,
        fixtureImageIds=context.fixture_image_ids,
    )

    def rebind() -> None:
        raw = native.canonical_json(manifest)
        wire["artifactBundleSha256"] = hashlib.sha256(raw).hexdigest()
        context.artifact_bundle_sha256 = wire["artifactBundleSha256"]
        native.validate_manifest(raw, context=wire)

    rebind()

    class PortableBundle(native.NativeArtifactBundle):
        # Only Linux ownership/mount I/O is replaced; real byte digests and all
        # archive/report validators run. Runtime mount guards have separate tests.
        def path(self, descriptor, *, maximum):
            path = self.root / descriptor["path"]
            payload = path.read_bytes()
            if (
                len(payload) > maximum
                or len(payload) != descriptor["sizeBytes"]
                or hashlib.sha256(payload).hexdigest() != descriptor["sha256"]
            ):
                raise native.NativeArtifactError()
            return path

        def read(self, descriptor, *, maximum):
            return self.path(descriptor, maximum=maximum).read_bytes()

    bundle = PortableBundle(root, manifest)
    monkeypatch.setattr(native, "load_native_bundle", lambda *args, **kwargs: bundle)
    monkeypatch.setattr(
        qualification_context, "require_native_context", lambda: context
    )
    yield preparation, bundle, rebind
    preparation.close()


def test_native_end_acceptance_validates_six_actual_archives_and_reports(
    native_artifact_fixture,
) -> None:
    preparation, bundle, _ = native_artifact_fixture
    result = native.run_native_release_artifact_checks(preparation)
    images = result.public_manifest["images"]
    assert isinstance(images, list) and len(images) == 6
    assert result.public_manifest["productionDeployed"] is False


@pytest.mark.parametrize(
    "mutation",
    [
        None,
        "empty",
        "no-package-class",
        "os-without-metadata",
        "high",
        "critical",
        "secret",
    ],
)
def test_scratch_go_image_requires_real_package_scan_coverage(
    native_artifact_fixture, mutation: str | None
) -> None:
    import managed_release_artifacts as managed

    preparation, bundle, rebind = native_artifact_fixture
    record = next(item for item in bundle.manifest["images"] if item["name"] == "minio")
    report = record["reports"]["image"]
    descriptor = report["file"]
    path = bundle.root / descriptor["path"]
    payload = json.loads(path.read_bytes())
    payload["Metadata"].pop("OS")
    # Trivy's gobinary result for a scratch image: actual language inventory,
    # with no invented distribution metadata or OS-package result.
    payload["Results"] = [
        {
            "Target": "/usr/bin/minio",
            "Class": "lang-pkgs",
            "Type": "gobinary",
            "Packages": [
                {
                    "ID": "github.com/minio/minio@v0.0.0",
                    "Name": "github.com/minio/minio",
                    "Version": "v0.0.0",
                }
            ],
            "Vulnerabilities": [],
        }
    ]
    report["coverage"]["classes"] = ["lang-pkgs"]
    if mutation == "empty":
        payload["Results"] = []
    elif mutation == "no-package-class":
        payload["Results"][0]["Class"] = "secret"
    elif mutation == "os-without-metadata":
        payload["Results"][0]["Class"] = "os-pkgs"
        report["coverage"]["classes"] = ["os-pkgs"]
    elif mutation in {"high", "critical"}:
        payload["Results"][0]["Vulnerabilities"] = [{"Severity": mutation.upper()}]
    elif mutation == "secret":
        payload["Results"][0]["Secrets"] = [{"Severity": "LOW"}]
    raw = native.canonical_json(payload)
    path.write_bytes(raw)
    descriptor.update(sha256=hashlib.sha256(raw).hexdigest(), sizeBytes=len(raw))
    bundle.manifest["files"][descriptor["path"]] = {
        "sha256": descriptor["sha256"],
        "sizeBytes": descriptor["sizeBytes"],
    }
    rebind()
    if mutation is None:
        result = native.run_native_release_artifact_checks(preparation)
        images = result.public_manifest["images"]
        assert isinstance(images, list) and len(images) == 6
        assert "OS" not in json.loads(path.read_bytes())["Metadata"]
        assert report["coverage"]["classes"] == ["lang-pkgs"]
    else:
        with pytest.raises(managed.ReleaseArtifactError):
            native.run_native_release_artifact_checks(preparation)


@pytest.mark.parametrize(
    "finding",
    [
        None,
        "high",
        "critical",
        "secret",
        "config",
        "unknown-class",
        "no-package-coverage",
    ],
)
def test_license_file_inventory_preserves_separate_security_denials(
    native_artifact_fixture, finding: str | None
) -> None:
    import managed_release_artifacts as managed

    preparation, bundle, rebind = native_artifact_fixture
    record = bundle.manifest["images"][0]
    report = record["reports"]["image"]
    descriptor = report["file"]
    path = bundle.root / descriptor["path"]
    payload = json.loads(path.read_bytes())
    row = {
        "Target": "usr/share/licenses/runtime/LICENSE",
        "Class": "license-file",
        "Licenses": [
            {"Name": "fixture-license", "Severity": severity}
            for severity in ("HIGH", "LOW", "MEDIUM", "UNKNOWN")
        ],
    }
    payload["Results"].append(row)
    if finding in {"high", "critical"}:
        row["Vulnerabilities"] = [{"Severity": finding.upper()}]
    elif finding == "secret":
        row["Secrets"] = [{"Severity": "LOW"}]
    elif finding == "config":
        row["Misconfigurations"] = [{"Severity": "HIGH", "Status": "FAIL"}]
    elif finding == "unknown-class":
        row["Class"] = "license-file-unknown"
    elif finding == "no-package-coverage":
        payload["Results"] = [row]
    raw = native.canonical_json(payload)
    path.write_bytes(raw)
    descriptor.update(sha256=hashlib.sha256(raw).hexdigest(), sizeBytes=len(raw))
    bundle.manifest["files"][descriptor["path"]] = {
        "sha256": descriptor["sha256"],
        "sizeBytes": descriptor["sizeBytes"],
    }
    report["coverage"]["classes"] = ["license-file", "os-pkgs"]
    report["counts"]["items"] = 4
    rebind()
    if finding is None:
        result = native.run_native_release_artifact_checks(preparation)
        images = result.public_manifest["images"]
        assert isinstance(images, list) and len(images) == 6
        assert images[0]["reports"]["image"]["counts"]["items"] == 4
        assert images[0]["reports"]["image"]["counts"]["high"] == 0
    else:
        with pytest.raises(managed.ReleaseArtifactError):
            native.run_native_release_artifact_checks(preparation)


def test_native_database_binding_uses_real_reader_digest_convention(
    native_artifact_fixture,
) -> None:
    preparation, bundle, _ = native_artifact_fixture
    native._bind_preparation(bundle, preparation)
    metadata = preparation._vulnerability_database
    assert metadata.database_sha256.startswith("sha256:")
    assert metadata.metadata_sha256.startswith("sha256:")
    preparation._vulnerability_database = replace(
        metadata, database_sha256=metadata.database_sha256.removeprefix("sha256:")
    )
    with pytest.raises(native.NativeArtifactError):
        native._bind_preparation(bundle, preparation)


@pytest.mark.parametrize(
    "mutation",
    ["inspect", "archive", "report", "source", "provenance", "redis-fixture"],
)
def test_native_end_acceptance_rejects_tampered_real_bytes(
    native_artifact_fixture, mutation: str
) -> None:
    import managed_release_artifacts as managed

    preparation, bundle, rebind = native_artifact_fixture
    name = "images/api.inspect.json"
    if mutation == "archive":
        name = "images/api.tar"
    elif mutation == "report":
        name = "images/api.image.json"
    elif mutation == "source":
        preparation.source_tree = "0" * 40
    elif mutation == "provenance":
        bundle.manifest["images"][0]["provenance"]["io.vulnweave.source-tree"] = (
            "0" * 40
        )
    elif mutation == "redis-fixture":
        name = "images/redis.inspect.json"
    if mutation in {"inspect", "archive", "report"}:
        (bundle.root / name).write_bytes(b"tampered")
    elif mutation == "redis-fixture":
        row = __import__("json").loads((bundle.root / name).read_bytes())
        row[0]["Id"] = "sha256:" + "0" * 64
        payload = native.canonical_json(row)
        (bundle.root / name).write_bytes(payload)
        bundle.manifest["files"][name] = {
            "sha256": hashlib.sha256(payload).hexdigest(),
            "sizeBytes": len(payload),
        }
    with pytest.raises(managed.ReleaseArtifactError):
        native.run_native_release_artifact_checks(preparation)


@pytest.mark.parametrize(
    "mutation", ["layer", "high-finding", "old-sbom", "inspect-id"]
)
def test_semantic_tamper_is_rejected_even_when_outer_checksums_are_rebound(
    native_artifact_fixture, mutation: str
) -> None:
    import managed_release_artifacts as managed
    import test_managed_release_artifacts as fixtures

    preparation, bundle, _ = native_artifact_fixture
    record = bundle.manifest["images"][0]
    if mutation == "layer":
        descriptor = record["archive"]
        path = bundle.root / descriptor["path"]
        with tarfile.open(path, "r:") as archive:
            manifest_stream = archive.extractfile("manifest.json")
            assert manifest_stream is not None
            with manifest_stream:
                row = json.loads(manifest_stream.read())[0]
            config_stream = archive.extractfile(row["Config"])
            assert config_stream is not None
            with config_stream:
                config = config_stream.read()
        tag = "vulnweave-qualification-artifact/12345678123442348234123456789abc-api:qualification"
        fixtures._write_image_archive(
            path, config_bytes=config, image_tag=tag, layer_payload=b"changed-layer"
        )
    elif mutation == "inspect-id":
        descriptor = bundle.file_descriptor("images/api.inspect.json")
        path = bundle.root / descriptor["path"]
        rows = json.loads(path.read_bytes())
        rows[0]["Id"] = "sha256:" + "0" * 64
        path.write_bytes(native.canonical_json(rows))
    else:
        kind = "sbom" if mutation == "old-sbom" else "image"
        descriptor = record["reports"][kind]["file"]
        path = bundle.root / descriptor["path"]
        report = json.loads(path.read_bytes())
        if mutation == "old-sbom":
            report["specVersion"] = "1.6"
        else:
            report["Results"][0]["Vulnerabilities"] = [{"Severity": "HIGH"}]
        path.write_bytes(native.canonical_json(report))
    payload = path.read_bytes()
    descriptor.update(
        sha256=hashlib.sha256(payload).hexdigest(), sizeBytes=len(payload)
    )
    bundle.manifest["files"][descriptor["path"]] = {
        key: descriptor[key] for key in ("sha256", "sizeBytes")
    }
    if mutation == "layer":
        for kind in ("image", "imageConfig", "sbom"):
            record["reports"][kind]["coverage"]["inputSha256"] = descriptor["sha256"]
    elif mutation == "old-sbom":
        record["reports"]["sbomScan"]["coverage"]["inputSha256"] = descriptor["sha256"]
    # Linux mount/context admission is isolated by the fixture. Pure parsers
    # must still refuse tampered semantic bytes, even with matching outer hashes.
    with pytest.raises(managed.ReleaseArtifactError):
        native.run_native_release_artifact_checks(preparation)


@pytest.mark.parametrize(
    "provider", ["", "unknown", "itworx.native-source-qualification/v1"]
)
def test_native_provider_never_falls_back_to_managed_effects(
    provider: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import managed_release_artifacts as managed

    monkeypatch.setenv("REPOCHECK_QUALIFICATION_PROVIDER", provider)

    def legacy_must_not_run():
        raise AssertionError("Legacy managed effects must not run.")

    monkeypatch.setattr(managed, "_managed_run", legacy_must_not_run)
    preparation: Any = object()
    with pytest.raises(managed.ReleaseArtifactError):
        managed.run_release_artifact_checks(preparation)


@pytest.fixture
def toolchain_adapter(monkeypatch: pytest.MonkeyPatch):
    import qualification_context

    context = SimpleNamespace(probe_image_id="sha256:" + "a" * 64)
    monkeypatch.setattr(
        qualification_context, "require_native_context", lambda: context
    )
    monkeypatch.setattr(qualification_context, "context_to_wire", lambda context: {})
    monkeypatch.setattr(native, "validate_manifest", lambda raw, **kwargs: {})
    monkeypatch.setattr(native, "_readonly_bundle_mount", lambda root: None)
    monkeypatch.setattr(
        native.NativeArtifactBundle,
        "path",
        lambda self, descriptor, **kwargs: Path("unused"),
    )
    monkeypatch.setattr(native, "verify_file", lambda *args, **kwargs: Path("unused"))

    def descriptor(path: str) -> dict:
        return {
            "path": "toolchains/postgres/" + path,
            "sha256": "b" * 64,
            "sizeBytes": 1,
        }

    postgres = {
        "pgDump": {
            "version": "pg_dump (PostgreSQL) 18.4 (Debian 18.4-1)",
            "wrapper": descriptor("bin/pg_dump"),
            "binary": descriptor("real/pg_dump"),
        },
        "pgRestore": {
            "version": "pg_restore (PostgreSQL) 18.4 (Debian 18.4-1)",
            "wrapper": descriptor("bin/pg_restore"),
            "binary": descriptor("real/pg_restore"),
        },
        "libraries": [descriptor("lib/libpq.so.5")],
    }
    return native.NativeArtifactBundle(
        native.BUNDLE_ROOT, {"toolchains": {"postgres": postgres}}
    ), context


def test_toolchain_passes_exact_versions_to_native_transport(toolchain_adapter) -> None:
    bundle, context = toolchain_adapter
    result = bundle.native_postgres_toolchain()
    assert result.probe_image_id == context.probe_image_id
    assert result.pg_dump_version == "pg_dump (PostgreSQL) 18.4 (Debian 18.4-1)"
    assert result.pg_restore_version == "pg_restore (PostgreSQL) 18.4 (Debian 18.4-1)"


def test_toolchain_context_drift_after_hashing_is_refused(
    toolchain_adapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    import qualification_context

    bundle, context = toolchain_adapter
    contexts = iter((context, SimpleNamespace(probe_image_id="changed")))
    monkeypatch.setattr(
        qualification_context, "require_native_context", lambda: next(contexts)
    )
    with pytest.raises(native.NativeArtifactError):
        bundle.native_postgres_toolchain()


def test_toolchain_mount_drift_after_hashing_is_refused(
    toolchain_adapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle, _ = toolchain_adapter
    calls = []

    def mount(root):
        calls.append(root)
        if len(calls) == 3:
            raise native.NativeArtifactError()

    monkeypatch.setattr(native, "_readonly_bundle_mount", mount)
    with pytest.raises(native.NativeArtifactError):
        bundle.native_postgres_toolchain()
    assert len(calls) == 3


def _fixture() -> tuple[dict, dict]:
    descriptor = {"path": "data/evidence.bin", "sha256": "a" * 64, "sizeBytes": 1}
    image_id = "sha256:" + "b" * 64

    def report(kind: str) -> dict:
        coverage: dict[str, object] = {
            "format": "cyclonedx" if kind == "sbom" else "json",
            "imageId": image_id,
            "inputSha256": "a" * 64,
            "scanners": {
                "image": ["vuln", "misconfig", "secret", "license"],
                "imageConfig": ["misconfig", "secret"],
                "sbom": ["vuln"],
                "sbomScan": ["vuln"],
            }[kind],
        }
        counts = {
            "high": 0,
            "critical": 0,
            "secrets": 0,
            "misconfigurationHighCritical": 0,
            "items": 0,
            "components": 0,
        }
        if kind == "sbom":
            coverage["componentsPresent"] = True
            counts["components"] = 1
        else:
            coverage["classes"] = ["config" if kind == "imageConfig" else "os-pkgs"]
        if kind in {"image", "imageConfig"}:
            coverage["imageConfigScanners"] = ["misconfig", "secret"]
        return {"file": descriptor, "coverage": coverage, "counts": counts}

    manifest = {
        "schemaVersion": native.SCHEMA,
        "source": {
            "repository": "jens/vulnweave",
            "head": "c" * 40,
            "tree": "d" * 40,
            "packSha256": "e" * 64,
            "archiveSha256": "f" * 64,
        },
        "sessionId": "12345678-1234-4234-8234-123456789abc",
        "policySha256": "a" * 64,
        "baseLockSha256": "b" * 64,
        "engineId": "9" * 64,
        "platform": "linux/amd64",
        "probeImageId": image_id,
        "scannerPreparation": {
            "version": "test",
            "releaseArchiveSha256": "a" * 64,
            "checksumsSha256": "b" * 64,
            "binarySha256": "c" * 64,
            "configurationSha256": "d" * 64,
            "databases": {
                name: {"db": descriptor, "metadata": descriptor}
                for name in ("vulnerability", "java")
            },
        },
        "images": [
            {
                "name": name,
                "imageId": image_id,
                "configDigest": "b" * 64,
                "platform": "linux/amd64",
                "provenance": {
                    "io.vulnweave.source-revision": "c" * 40,
                    "io.vulnweave.source-tree": "d" * 40,
                    "io.vulnweave.source-archive-sha256": "f" * 64,
                },
                "archive": descriptor,
                "reports": {
                    name: report(name)
                    for name in ("image", "imageConfig", "sbom", "sbomScan")
                },
            }
            for name in native.IMAGE_NAMES
        ],
        "files": {"data/evidence.bin": {"sha256": "a" * 64, "sizeBytes": 1}},
        "toolchains": {
            "postgres": {
                "major": 18,
                "serverImageId": image_id,
                "pgDump": {
                    "version": "18.4",
                    "wrapper": descriptor,
                    "binary": descriptor,
                },
                "pgRestore": {
                    "version": "18.4",
                    "wrapper": descriptor,
                    "binary": descriptor,
                },
                "libraries": [descriptor],
            }
        },
        "execution": {
            "producerSha256": "a" * 64,
            "startedAt": "2026-10-31T00:00:00Z",
            "finishedAt": "2026-10-31T00:01:00Z",
        },
        "cleanup": {
            "ownedTagsRemoved": True,
            "engineUnchanged": True,
            "sourceUnchanged": True,
        },
    }
    context = {
        "schemaVersion": "itworx.native-source-qualification/v2",
        "repositoryRef": "jens/vulnweave",
        "sourceRevision": "c" * 40,
        "sourceTree": "d" * 40,
        "sourcePackSha256": "e" * 64,
        "qualificationId": manifest["sessionId"],
        "probeImageId": image_id,
        "fixtureImageIds": {"postgres": image_id},
    }
    context["artifactBundleSha256"] = hashlib.sha256(
        native.canonical_json(manifest)
    ).hexdigest()
    return manifest, context


def test_structural_manifest_preserves_the_exact_index_and_source() -> None:
    manifest, context = _fixture()
    result = native.validate_manifest(native.canonical_json(manifest), context=context)
    assert result == manifest


@pytest.mark.parametrize(
    "field",
    [
        "sourceRevision",
        "sourceTree",
        "sourcePackSha256",
        "qualificationId",
        "probeImageId",
        "artifactBundleSha256",
    ],
)
def test_source_session_or_bundle_replay_is_rejected(field: str) -> None:
    manifest, context = _fixture()
    context[field] = "changed"
    with pytest.raises(native.NativeArtifactError):
        native.validate_manifest(native.canonical_json(manifest), context=context)


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "../secret",
        "data/../secret",
        "data//file",
        "./file",
        "C:/file",
        "data\\file",
        "a/./b",
    ],
)
def test_unsafe_bundle_paths_are_rejected(path: str) -> None:
    with pytest.raises(native.NativeArtifactError):
        native._file_descriptor({"path": path, "sha256": "a" * 64, "sizeBytes": 1})


@pytest.mark.parametrize(
    "mutation",
    [
        "unknown",
        "missing-image",
        "duplicate-image",
        "digest",
        "unindexed",
        "cleanup",
        "boolean-size",
        "toolchain-major",
    ],
)
def test_manifest_cannot_bypass_required_inventory_or_identity(mutation: str) -> None:
    manifest, context = _fixture()
    manifest = copy.deepcopy(manifest)
    if mutation == "unknown":
        manifest["extra"] = True
    elif mutation == "missing-image":
        manifest["images"].pop()
    elif mutation == "duplicate-image":
        manifest["images"][-1]["name"] = "api"
    elif mutation == "digest":
        manifest["images"][0]["configDigest"] = "sha256:" + "9" * 64
    elif mutation == "unindexed":
        manifest["files"] = {"another": {"sha256": "a" * 64, "sizeBytes": 1}}
    elif mutation == "cleanup":
        manifest["cleanup"]["engineUnchanged"] = False
    elif mutation == "boolean-size":
        manifest["files"]["data/evidence.bin"]["sizeBytes"] = True
    else:
        manifest["toolchains"]["postgres"]["major"] = 17
    raw = native.canonical_json(manifest)
    context["artifactBundleSha256"] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(native.NativeArtifactError):
        native.validate_manifest(raw, context=context)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schemaVersion":"a","schemaVersion":"b"}',
        b'{"value":NaN}',
        b'{"value":1.2}',
        b"{}\n",
    ],
)
def test_noncanonical_or_ambiguous_json_refused(raw: bytes) -> None:
    with pytest.raises(native.NativeArtifactError):
        native.validate_manifest(raw, context={})


def test_writable_local_file_is_not_immutable_root_bundle(tmp_path: Path) -> None:
    payload = b"evidence"
    (tmp_path / "data.bin").write_bytes(payload)
    descriptor = {
        "path": "data.bin",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "sizeBytes": len(payload),
    }
    with pytest.raises(native.NativeArtifactError):
        native.read_verified_file(tmp_path, descriptor, maximum=32)


def test_fixed_bundle_mount_must_be_dedicated_readonly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        "10 1 0:1 / /run/itworx/qualification/artifacts ro,relatime - tmpfs tmpfs rw\n"
    )
    monkeypatch.setattr(native, "_MOUNTINFO", mountinfo)
    native._readonly_bundle_mount(PurePosixPath("/run/itworx/qualification/artifacts"))


@pytest.mark.parametrize(
    "records",
    [
        "10 1 0:1 / /run/itworx/qualification ro - tmpfs tmpfs ro\n",
        "10 1 0:1 / /run/itworx/qualification/artifacts rw - tmpfs tmpfs rw\n",
        "10 1 0:1 / /run/itworx/qualification/artifacts ro - tmpfs tmpfs ro\n11 10 0:2 / /run/itworx/qualification/artifacts/images rw - tmpfs tmpfs rw\n",
        "10 1 0:1 / /run/itworx/qualification/artifacts ro,rw - tmpfs tmpfs rw\n",
        "malformed\n",
    ],
)
def test_writable_shadow_or_missing_dedicated_mount_refused(
    records: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(records)
    monkeypatch.setattr(native, "_MOUNTINFO", mountinfo)
    with pytest.raises(native.NativeArtifactError):
        native._readonly_bundle_mount(
            PurePosixPath("/run/itworx/qualification/artifacts")
        )


def test_loader_refuses_before_file_access_on_nonlinux(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(native.sys, "platform", "win32")
    with pytest.raises(native.NativeArtifactError):
        native.load_native_bundle()


@pytest.mark.parametrize(
    "mutation",
    [
        "high",
        "critical",
        "secrets",
        "misconfigurationHighCritical",
        "bool-count",
        "coverage",
        "input",
        "provenance",
        "timestamp",
        "unknown-report-field",
        "database-descriptor",
    ],
)
def test_report_policy_and_preparation_subrecords_are_fail_closed(
    mutation: str,
) -> None:
    manifest, context = _fixture()
    manifest = copy.deepcopy(manifest)
    native.validate_manifest(native.canonical_json(manifest), context=context)
    report = manifest["images"][0]["reports"]["image"]
    if mutation in {"high", "critical", "secrets", "misconfigurationHighCritical"}:
        report["counts"][mutation] = 1
    elif mutation == "bool-count":
        report["counts"]["items"] = False
    elif mutation == "coverage":
        report["coverage"]["scanners"] = ["vuln"]
    elif mutation == "input":
        report["coverage"]["inputSha256"] = "8" * 64
    elif mutation == "provenance":
        manifest["images"][0]["provenance"]["io.vulnweave.source-tree"] = "7" * 40
    elif mutation == "timestamp":
        manifest["execution"]["finishedAt"] = "2026-10-30T00:00:00Z"
    elif mutation == "unknown-report-field":
        report["counts"]["ignoredHigh"] = 0
    else:
        manifest["scannerPreparation"]["databases"]["java"]["db"] = "not-a-descriptor"
    raw = native.canonical_json(manifest)
    context["artifactBundleSha256"] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(native.NativeArtifactError):
        native.validate_manifest(raw, context=context)


def test_tagless_actual_trivy_report_shape_uses_six_validated_archive_bindings(
    native_artifact_fixture,
):
    preparation, bundle, rebind = native_artifact_fixture
    for image in bundle.manifest["images"]:
        for kind, record in image["reports"].items():
            path = bundle.root / record["file"]["path"]
            value = json.loads(path.read_bytes())
            if kind in {"image", "imageConfig"}:
                del value["Metadata"]["RepoTags"]
            elif kind == "sbom":
                properties = value["metadata"]["component"]["properties"]
                value["metadata"]["component"]["properties"] = [
                    item
                    for item in properties
                    if item["name"] != "aquasecurity:trivy:RepoTag"
                ]
            payload = native.canonical_json(value)
            path.write_bytes(payload)
            record["file"].update(
                sha256=hashlib.sha256(payload).hexdigest(), sizeBytes=len(payload)
            )
            bundle.manifest["files"][record["file"]["path"]] = {
                "sha256": record["file"]["sha256"],
                "sizeBytes": len(payload),
            }
        image["reports"]["sbomScan"]["coverage"]["inputSha256"] = image["reports"][
            "sbom"
        ]["file"]["sha256"]
    rebind()
    result = native.run_native_release_artifact_checks(preparation)
    images = result.public_manifest["images"]
    assert isinstance(images, list) and len(images) == 6
    assert result.public_manifest["securityApproved"] is False


@pytest.mark.parametrize("name", ["postgres", "minio", "redis"])
def test_each_prep_artifact_must_match_exact_reused_fixture_image(
    native_artifact_fixture, monkeypatch, name
):
    import managed_release_artifacts as managed
    import qualification_context

    preparation, bundle, rebind = native_artifact_fixture
    context = qualification_context.require_native_context()
    cast(dict[str, str], context.fixture_image_ids)[name] = "sha256:" + "0" * 64
    if name == "postgres":
        bundle.manifest["toolchains"]["postgres"]["serverImageId"] = (
            context.fixture_image_ids[name]
        )
    rebind()
    with pytest.raises(managed.ReleaseArtifactError):
        native.run_native_release_artifact_checks(preparation)


@pytest.mark.parametrize("name", list(native.IMAGE_NAMES))
def test_all_six_images_require_exact_source_labels_in_inspect_and_archive(
    native_artifact_fixture, name
):
    import managed_release_artifacts as managed

    preparation, bundle, rebind = native_artifact_fixture
    path = bundle.root / f"images/{name}.inspect.json"
    value = json.loads(path.read_bytes())
    del value[0]["Config"]["Labels"]["io.vulnweave.source-tree"]
    raw = native.canonical_json(value)
    path.write_bytes(raw)
    bundle.manifest["files"][f"images/{name}.inspect.json"] = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sizeBytes": len(raw),
    }
    rebind()
    with pytest.raises(managed.ReleaseArtifactError):
        native.run_native_release_artifact_checks(preparation)


@pytest.mark.parametrize("tagless", [False, True])
def test_native_report_acceptance_never_uses_managed_private_file_reads_or_chmod(
    native_artifact_fixture, monkeypatch, tagless
):
    import managed_release_artifacts as managed

    preparation, bundle, rebind = native_artifact_fixture
    if tagless:
        for image in bundle.manifest["images"]:
            for kind, record in image["reports"].items():
                path = bundle.root / record["file"]["path"]
                value = json.loads(path.read_bytes())
                if kind in {"image", "imageConfig"}:
                    value["Metadata"].pop("RepoTags", None)
                elif kind == "sbom":
                    value["metadata"]["component"]["properties"] = [
                        item
                        for item in value["metadata"]["component"]["properties"]
                        if item["name"] != "aquasecurity:trivy:RepoTag"
                    ]
                raw = native.canonical_json(value)
                path.write_bytes(raw)
                record["file"].update(
                    sha256=hashlib.sha256(raw).hexdigest(), sizeBytes=len(raw)
                )
                bundle.manifest["files"][record["file"]["path"]] = {
                    "sha256": record["file"]["sha256"],
                    "sizeBytes": len(raw),
                }
            image["reports"]["sbomScan"]["coverage"]["inputSha256"] = image["reports"][
                "sbom"
            ]["file"]["sha256"]
        rebind()
    original_read = managed._read_regular_bytes
    original_chmod = Path.chmod
    private_source_reads = []

    def private_read(path, **kwargs):
        if path.is_relative_to(bundle.root):
            raise PermissionError("Root bundle files are readonly")
        private_source_reads.append(path.name)
        return original_read(path, **kwargs)

    def chmod(path, *args, **kwargs):
        if path.is_relative_to(bundle.root):
            raise PermissionError("Root bundle files are readonly")
        return original_chmod(path, *args, **kwargs)

    monkeypatch.setattr(managed, "_read_regular_bytes", private_read)
    monkeypatch.setattr(Path, "chmod", chmod)
    result = native.run_native_release_artifact_checks(preparation)
    images = result.public_manifest["images"]
    assert isinstance(images, list) and len(images) == 6
    assert "trivy-report.json" in private_source_reads
