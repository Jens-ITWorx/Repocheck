"""Archive-derived tag binding for actual tagless Trivy JSON/CycloneDX bytes."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
import test_managed_release_artifacts as fixtures

artifacts = fixtures.artifacts


@pytest.fixture
def archive_proof(tmp_path):
    preparation, workspace = fixtures._prepared_scan(tmp_path)
    tag = "vulnweave-qualification-artifact/12345678123442348234123456789abc-api:qualification"
    labels = {
        "io.vulnweave.source-revision": preparation.source_revision,
        "io.vulnweave.source-tree": preparation.source_tree,
        "io.vulnweave.source-archive-sha256": preparation.source_archive_sha256,
    }
    archive = tmp_path / "image.tar"
    image_id = fixtures._write_image_archive(
        archive, config_bytes=fixtures._image_config(labels=labels), image_tag=tag
    )
    identity = artifacts._ImageIdentity(
        image_id, "linux", "amd64", "", (tag,), (), labels
    )
    proof = artifacts._validate_image_archive(
        archive,
        identity=identity,
        image_tag=tag,
        expected_platform="linux/amd64",
        spec=artifacts.load_config().images[0],
        preparation=preparation,
        limits=artifacts.load_config().limits,
    )
    yield archive, identity, tag, proof
    workspace.cleanup()


def report(path, identity, tag, *, kind):
    value: dict[str, Any] = cast(
        dict[str, Any],
        fixtures._minimal_report(identity.image_id, tag)
        if kind == "json"
        else fixtures._minimal_bom(identity.image_id, tag),
    )
    if kind == "json":
        del value["Metadata"]["RepoTags"]
    else:
        value["metadata"]["component"]["properties"] = [
            item
            for item in value["metadata"]["component"]["properties"]
            if item["name"] != "aquasecurity:trivy:RepoTag"
        ]
    fixtures._write_json(path, value)
    return value


@pytest.mark.parametrize("kind", ["json", "cdx"])
def test_missing_report_tags_require_real_archive_proof(tmp_path, archive_proof, kind):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "report.json"
    report(path, identity, tag, kind=kind)
    parser = (
        artifacts._parse_image_report if kind == "json" else artifacts._parse_cyclonedx
    )
    with pytest.raises(artifacts.ReleaseArtifactError):
        parser(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
        )
    before = path.read_bytes()
    parser(
        path,
        image_id=identity.image_id,
        image_tag=tag,
        limits=artifacts.load_config().limits,
        archive_evidence=proof,
    )
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "tags",
    [None, [], ["wrong:tag"], ["duplicate:tag", "duplicate:tag"], "wrongtype", [False]],
)
def test_explicit_json_bad_tags_never_use_fallback(tmp_path, archive_proof, tags):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "report.json"
    value = report(path, identity, tag, kind="json")
    value["Metadata"]["RepoTags"] = tags
    fixtures._write_json(path, value)
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_image_report(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )


@pytest.mark.parametrize(
    "mutation", ["image", "tag", "config", "manifest", "empty", "fake"]
)
def test_wrong_or_forged_proof_is_rejected(tmp_path, archive_proof, mutation):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "report.json"
    report(path, identity, tag, kind="json")
    if mutation == "image":
        proof = replace(proof, image_id="sha256:" + "0" * 64)
    elif mutation == "tag":
        proof = replace(proof, repo_tags=("wrong:tag",))
    elif mutation == "config":
        proof = replace(proof, config_sha256="0" * 64)
    elif mutation == "manifest":
        proof = replace(proof, manifest_sha256="0" * 64)
    elif mutation == "empty":
        proof = SimpleNamespace()
    elif mutation == "fake":
        proof = object()
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_image_report(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )


def test_archive_bytes_cannot_drift_after_validation(tmp_path, archive_proof):
    archive, identity, tag, proof = archive_proof
    path = tmp_path / "report.json"
    report(path, identity, tag, kind="json")
    with archive.open("ab") as stream:
        stream.write(b"changed archive")
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_image_report(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )


def test_raw_archive_proof_is_real_manifest_and_config_bytes(archive_proof):
    archive, identity, tag, proof = archive_proof
    import tarfile

    with tarfile.open(archive) as handle:
        member = handle.extractfile("manifest.json")
        assert member is not None
        raw = member.read()
    assert proof.manifest_sha256 == hashlib.sha256(raw).hexdigest()
    assert proof.image_id == identity.image_id == "sha256:" + proof.config_sha256
    assert proof.repo_tags == (tag,)


@pytest.mark.parametrize("property_value", [None, "", False, "wrong:tag"])
def test_explicit_bad_cdx_tag_property_never_uses_fallback(
    tmp_path, archive_proof, property_value
):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "bom.json"
    value = report(path, identity, tag, kind="cdx")
    value["metadata"]["component"]["properties"].append(
        {"name": "aquasecurity:trivy:RepoTag", "value": property_value}
    )
    fixtures._write_json(path, value)
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_cyclonedx(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )


def test_explicit_duplicate_cdx_tags_never_use_fallback(tmp_path, archive_proof):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "bom.json"
    value = report(path, identity, tag, kind="cdx")
    value["metadata"]["component"]["properties"].extend(
        [{"name": "aquasecurity:trivy:RepoTag", "value": tag}] * 2
    )
    fixtures._write_json(path, value)
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_cyclonedx(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )


@pytest.mark.parametrize(
    "field,severity",
    [("Vulnerabilities", "HIGH"), ("Vulnerabilities", "CRITICAL"), ("Secrets", "LOW")],
)
def test_tagless_native_raw_report_still_denies_security_findings(
    archive_proof, field, severity
):
    import native_release_artifacts as native

    _, identity, tag, proof = archive_proof
    value = {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": identity.image_id,
            "OS": {"Family": "alpine", "Name": "3.23"},
        },
        "Results": [
            {"Target": "image", "Class": "os-pkgs", field: [{"Severity": severity}]}
        ],
    }
    with pytest.raises(native.NativeArtifactError):
        native._raw_report_observations(
            native.canonical_json(value),
            kind="image",
            image_id=identity.image_id,
            image_tag=tag,
            input_sha256=proof.sha256,
            limit=10000,
            archive_evidence=proof,
        )


def test_tagless_native_raw_report_requires_actual_archive_proof(archive_proof):
    import native_release_artifacts as native

    _, identity, tag, proof = archive_proof
    value = {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": identity.image_id,
            "OS": {"Family": "alpine", "Name": "3.23"},
        },
        "Results": [{"Target": "image", "Class": "os-pkgs", "Vulnerabilities": []}],
    }
    with pytest.raises(artifacts.ReleaseArtifactError):
        native._raw_report_observations(
            native.canonical_json(value),
            kind="image",
            image_id=identity.image_id,
            image_tag=tag,
            input_sha256=proof.sha256,
            limit=10000,
        )
    native._raw_report_observations(
        native.canonical_json(value),
        kind="image",
        image_id=identity.image_id,
        image_tag=tag,
        input_sha256=proof.sha256,
        limit=10000,
        archive_evidence=proof,
    )


def test_redis_is_source_built_and_upstream_pins_are_verified(tmp_path):
    spec = artifacts._expected_specs()[-1]
    assert (
        spec.name,
        spec.kind,
        spec.context,
        spec.dockerfile,
        spec.base_image_lock_name,
    ) == ("redis", "source-built", "deploy/redis", "Dockerfile", None)
    target = tmp_path / "deploy/redis/Dockerfile"
    target.parent.mkdir(parents=True)
    target.write_bytes(
        (Path(__file__).resolve().parents[3] / "deploy/redis/Dockerfile").read_bytes()
    )
    lock = artifacts._load_base_image_lock()
    assert len(lock) == 7 and "alpine" in lock
    artifacts._validate_redis_source_inputs(tmp_path, lock)


@pytest.mark.parametrize(
    "mutation", ["redis-pin", "alpine-pin", "extra-stage", "missing-stage", "lock-pin"]
)
def test_redis_source_input_pin_drift_fails_closed(tmp_path, mutation):
    target = tmp_path / "deploy/redis/Dockerfile"
    target.parent.mkdir(parents=True)
    raw = (Path(__file__).resolve().parents[3] / "deploy/redis/Dockerfile").read_text()
    lock = artifacts._load_base_image_lock()
    if mutation == "redis-pin":
        raw = raw.replace(lock["redis"][1], "sha256:" + "0" * 64)
    elif mutation == "alpine-pin":
        raw = raw.replace(lock["alpine"][1], "sha256:" + "0" * 64)
    elif mutation == "extra-stage":
        raw += "\nFROM scratch AS extra\n"
    elif mutation == "missing-stage":
        raw = "\n".join(
            line for line in raw.splitlines() if not line.startswith("FROM alpine:")
        )
    elif mutation == "lock-pin":
        lock["alpine"] = ("alpine:3.23", "sha256:" + "0" * 64)
    target.write_text(raw)
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._validate_redis_source_inputs(tmp_path, lock)


@pytest.mark.parametrize("changed", [None, "wrong-source"])
def test_source_built_redis_archive_requires_exact_source_labels(tmp_path, changed):
    preparation, workspace = fixtures._prepared_scan(tmp_path)
    try:
        tag = "vulnweave-qualification-artifact/12345678123442348234123456789abc-redis:qualification"
        labels = {
            "io.vulnweave.source-revision": preparation.source_revision,
            "io.vulnweave.source-tree": preparation.source_tree,
            "io.vulnweave.source-archive-sha256": preparation.source_archive_sha256,
        }
        if changed is None:
            del labels["io.vulnweave.source-tree"]
        else:
            labels["io.vulnweave.source-tree"] = changed
        archive = tmp_path / "redis.tar"
        image_id = fixtures._write_image_archive(
            archive, config_bytes=fixtures._image_config(labels=labels), image_tag=tag
        )
        identity = artifacts._ImageIdentity(
            image_id, "linux", "amd64", "", (tag,), (), labels
        )
        with pytest.raises(artifacts.ReleaseArtifactError):
            artifacts._validate_image_archive(
                archive,
                identity=identity,
                image_tag=tag,
                expected_platform="linux/amd64",
                spec=artifacts._expected_specs()[-1],
                preparation=preparation,
                limits=artifacts.load_config().limits,
            )
    finally:
        workspace.cleanup()


def test_counterfeit_archive_evidence_has_no_validator_integrity_seal(
    tmp_path, archive_proof
):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "report.json"
    report(path, identity, tag, kind="json")
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_image_report(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=replace(proof, _validation_seal=object()),
        )


@pytest.mark.parametrize("kind", ["json", "cdx"])
def test_correct_plus_foreign_report_tag_is_rejected_with_physical_proof(
    tmp_path, archive_proof, kind
):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "report.json"
    value = report(path, identity, tag, kind=kind)
    if kind == "json":
        value["Metadata"]["RepoTags"] = [tag, "foreign:tag"]
    else:
        value["metadata"]["component"]["properties"].extend(
            [
                {"name": "aquasecurity:trivy:RepoTag", "value": tag},
                {"name": "aquasecurity:trivy:RepoTag", "value": "foreign:tag"},
            ]
        )
    fixtures._write_json(path, value)
    parser = (
        artifacts._parse_image_report if kind == "json" else artifacts._parse_cyclonedx
    )
    with pytest.raises(artifacts.ReleaseArtifactError):
        parser(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )


def test_archive_replacement_after_hash_does_not_switch_opened_tar(
    tmp_path, archive_proof, monkeypatch
):
    archive, identity, tag, proof = archive_proof
    report_path = tmp_path / "report.json"
    report(report_path, identity, tag, kind="json")
    original = artifacts.tarfile.open
    observed = []

    def open_tar(*args, **kwargs):
        # This callback runs after the proof's first streaming hash. Alter the
        # path/inode's bytes before parsing; the bounded same-fd view must reject.
        assert "fileobj" in kwargs and not args
        observed.append(True)
        archive.write_bytes(b"not a tar")
        return original(*args, **kwargs)

    monkeypatch.setattr(artifacts.tarfile, "open", open_tar)
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_image_report(
            report_path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )
    assert observed == [True]


def test_archive_control_view_caps_requested_allocations_before_read(archive_proof):
    archive, _, _, _ = archive_proof
    with archive.open("rb") as stream:
        view = artifacts._ArchiveReadView(stream, archive.stat().st_size, 1024)
        with pytest.raises(artifacts.ReleaseArtifactError):
            view.read(1025)
        with pytest.raises(artifacts.ReleaseArtifactError):
            view.seek(archive.stat().st_size + 1)
        assert stream.tell() == 0


def test_archive_proof_reread_preserves_member_budget(tmp_path, archive_proof):
    _, identity, tag, proof = archive_proof
    path = tmp_path / "report.json"
    report(path, identity, tag, kind="json")
    limits = replace(artifacts.load_config().limits, maximum_tar_members=1)
    with pytest.raises(artifacts.ReleaseArtifactError):
        artifacts._parse_image_report(
            path,
            image_id=identity.image_id,
            image_tag=tag,
            limits=limits,
            archive_evidence=proof,
        )


@pytest.mark.parametrize("kind", ["json", "cdx"])
def test_report_alias_is_accepted_only_when_physically_in_saved_manifest(
    tmp_path, kind
):
    preparation, workspace = fixtures._prepared_scan(tmp_path)
    try:
        tag, alias = "example:qualification", "example:physical-alias"
        labels = {
            "io.vulnweave.source-revision": preparation.source_revision,
            "io.vulnweave.source-tree": preparation.source_tree,
            "io.vulnweave.source-archive-sha256": preparation.source_archive_sha256,
        }
        archive = tmp_path / "alias.tar"
        image_id = fixtures._write_image_archive(
            archive,
            config_bytes=fixtures._image_config(labels=labels),
            image_tag=tag,
            extra_tags=(alias,),
        )
        identity = artifacts._ImageIdentity(
            image_id, "linux", "amd64", "", (tag, alias), (), labels
        )
        proof = artifacts._validate_image_archive(
            archive,
            identity=identity,
            image_tag=tag,
            expected_platform="linux/amd64",
            spec=artifacts._expected_specs()[0],
            preparation=preparation,
            limits=artifacts.load_config().limits,
        )
        path = tmp_path / "report.json"
        value = report(path, identity, tag, kind=kind)
        if kind == "json":
            value["Metadata"]["RepoTags"] = [tag, alias]
        else:
            value["metadata"]["component"]["properties"].extend(
                [
                    {"name": "aquasecurity:trivy:RepoTag", "value": tag},
                    {"name": "aquasecurity:trivy:RepoTag", "value": alias},
                ]
            )
        fixtures._write_json(path, value)
        parser = (
            artifacts._parse_image_report
            if kind == "json"
            else artifacts._parse_cyclonedx
        )
        parser(
            path,
            image_id=image_id,
            image_tag=tag,
            limits=artifacts.load_config().limits,
            archive_evidence=proof,
        )
    finally:
        workspace.cleanup()
