"""Explicit content-digest paths; never infer runtime/build/signature trust."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from repocheck_api.governance.policy_core import canonical_json, instant_text
from repocheck_api.identity.auth import Actor
from repocheck_api.models import Component, ComponentOccurrence, Sbom
from repocheck_api.offline_files import publish_new_file, read_regular_file
from repocheck_api.supply_chain.service import _current_filter

from . import inventory
from .service import CollectorError, require_human

DOCUMENT_LIMIT = 1024 * 1024
BODY_LIMIT = 8 * DOCUMENT_LIMIT + 16384
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
_INDEXES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
_CONFIGS = {
    _OCI_MANIFEST: "application/vnd.oci.image.config.v1+json",
    _DOCKER_MANIFEST: "application/vnd.docker.container.image.v1+json",
}


class LinkQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schemaVersion: Literal[
        "runtime-artifact-link-query-v1",
        "runtime-artifact-link-query-v2",
        "runtime-artifact-link-query-v3",
    ]
    artifactDigest: str = Field(min_length=71, max_length=71)
    configDigest: str = Field(min_length=71, max_length=71)
    manifests: list[str] = Field(min_length=1, max_length=4)
    componentId: str | None = Field(
        default=None,
        min_length=36,
        max_length=36,
        pattern=f"^{_UUID}$",
    )
    limit: int = Field(ge=1, le=25)
    offset: int = Field(ge=0, le=100000)
    sbomId: str | None = Field(
        default=None,
        pattern=f"^{_UUID}$",
        min_length=36,
        max_length=36,
        exclude_if=lambda value: value is None,
    )

    @model_validator(mode="after")
    def validate_selected_sbom(self) -> LinkQuery:
        if self.schemaVersion == "runtime-artifact-link-query-v3":
            if self.sbomId is None or self.offset != 0:
                raise ValueError("An exact SBOM query requires one ID and offset zero")
        elif "sbomId" in self.model_fields_set:
            raise ValueError("An SBOM ID requires query v3")
        return self


class _StrictResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ContentPathEntry(_StrictResponse):
    digest: str = Field(min_length=71, max_length=71)
    mediaType: Literal[
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    ]
    sizeBytes: int = Field(ge=1, le=DOCUMENT_LIMIT)


class LinkedSbom(_StrictResponse):
    sbomId: str = Field(min_length=36, max_length=36)
    evidenceId: str = Field(min_length=36, max_length=36)
    format: Literal["cyclonedx-json", "spdx-json"]
    adapterVersion: str = Field(min_length=1, max_length=64)
    componentCount: int = Field(ge=0)
    registeredAt: str


class LinkSemantics(_StrictResponse):
    authority: Literal["verified_content_digest_path"]
    runtimePresence: Literal["collector_reported_at_snapshot"]
    sbomEvidence: Literal["declared_in_sbom"]
    reachability: Literal["not_assessed"]
    overallClean: None
    signatureSourceTestTrust: Literal["not_assessed"]
    proofRetained: Literal[False]


class _LinkResult(_StrictResponse):
    organisationId: str = Field(min_length=36, max_length=36)
    collectorId: str = Field(min_length=36, max_length=36)
    snapshotId: str = Field(min_length=36, max_length=36)
    sourceInventoryDigest: str = Field(min_length=71, max_length=71)
    observedAt: str
    receivedAt: str
    queriedAt: str
    artifactDigest: str = Field(min_length=71, max_length=71)
    configDigest: str = Field(min_length=71, max_length=71)
    componentId: str | None = Field(min_length=36, max_length=36)
    path: list[ContentPathEntry] = Field(min_length=1, max_length=4)
    observedWorkloadCount: int = Field(ge=0, le=1024)
    sboms: list[LinkedSbom] = Field(max_length=25)
    nextOffset: int | None = Field(ge=0, le=100025)
    semantics: LinkSemantics


class LinkResult(_LinkResult):
    schemaVersion: Literal["runtime-artifact-link-result-v1"]


class _PagedResult(_LinkResult):
    offset: int = Field(ge=0, le=100000)
    limit: int = Field(ge=1, le=25)


class PagedLinkResult(_PagedResult):
    schemaVersion: Literal["runtime-artifact-link-result-v2"]


class SelectedSbomLinkResult(_PagedResult):
    schemaVersion: Literal["runtime-artifact-link-result-v3"]
    sbomId: str = Field(min_length=36, max_length=36, pattern=f"^{_UUID}$")
    offset: Literal[0]
    sboms: list[LinkedSbom] = Field(max_length=1)
    nextOffset: None


def _invalid() -> CollectorError:
    return CollectorError(400, "RUNTIME_ARTIFACT_PROOF_INVALID")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise _invalid()
    return dict(pairs)


def _bounded(value: Any, *, depth: int = 0, budget: list[int]) -> None:
    budget[0] -= 1
    if (
        depth > 16
        or budget[0] < 0
        or (type(value) is float and not math.isfinite(value))
    ):
        raise _invalid()
    if type(value) is dict:
        for key in value:
            _bounded(key, depth=depth + 1, budget=budget)
        for item in value.values():
            _bounded(item, depth=depth + 1, budget=budget)
    elif type(value) is list:
        for item in value:
            _bounded(item, depth=depth + 1, budget=budget)
    elif type(value) is str:
        value.encode("utf-8")


def _metadata(value: dict[str, Any]) -> None:
    annotations = value.get("annotations", {})
    if (
        type(annotations) is not dict
        or len(annotations) > 64
        or any(len(key) > 256 for key in annotations)
        or any(
            type(item) is not str or len(item) > 4096 for item in annotations.values()
        )
        or (
            "artifactType" in value
            and (
                type(value["artifactType"]) is not str
                or len(value["artifactType"]) > 256
            )
        )
    ):
        raise _invalid()


def _descriptor(value: Any) -> None:
    if (
        type(value) is not dict
        or not {"mediaType", "digest", "size"} <= set(value)
        or set(value)
        - {
            "mediaType",
            "digest",
            "size",
            "annotations",
            "urls",
            "platform",
            "artifactType",
        }
        or type(value["mediaType"]) is not str
        or not 1 <= len(value["mediaType"]) <= 256
        or type(value["digest"]) is not str
        or _DIGEST.fullmatch(value["digest"]) is None
        or type(value["size"]) is not int
        or not 0 <= value["size"] < 2**53
    ):
        raise _invalid()
    _metadata(value)
    urls = value.get("urls", [])
    if (
        type(urls) is not list
        or len(urls) > 8
        or any(type(item) is not str or len(item) > 2048 for item in urls)
        or ("platform" in value and type(value["platform"]) is not dict)
        or ("artifactType" in value and type(value["artifactType"]) is not str)
    ):
        raise _invalid()


def verify_path(query: LinkQuery) -> list[dict[str, Any]]:
    """Validate exact original bytes before publishing any content relationship."""
    if any(
        _DIGEST.fullmatch(value) is None
        for value in (query.artifactDigest, query.configDigest)
    ):
        raise _invalid()
    documents: list[dict[str, Any]] = []
    path: list[dict[str, Any]] = []
    seen: set[str] = set()
    budget = [50000]
    try:
        for text in query.manifests:
            raw = text.encode("utf-8")
            if not 0 < len(raw) <= DOCUMENT_LIMIT:
                raise _invalid()
            identity = "sha256:" + hashlib.sha256(raw).hexdigest()
            if identity in seen:
                raise _invalid()
            seen.add(identity)
            document = json.loads(raw, object_pairs_hook=_unique)
            _bounded(document, budget=budget)
            if (
                type(document) is not dict
                or type(document.get("schemaVersion")) is not int
                or document["schemaVersion"] != 2
                or type(document.get("mediaType")) is not str
                or document["mediaType"] not in _INDEXES | set(_CONFIGS)
                or set(document)
                - {
                    "schemaVersion",
                    "mediaType",
                    "config",
                    "layers",
                    "manifests",
                    "annotations",
                    "artifactType",
                    "subject",
                }
            ):
                raise _invalid()
            media = document["mediaType"]
            _metadata(document)
            if "subject" in document:
                _descriptor(document["subject"])
            if media in _INDEXES:
                descriptors = document.get("manifests")
                if "config" in document or "layers" in document:
                    raise _invalid()
            else:
                if "manifests" in document:
                    raise _invalid()
                _descriptor(document.get("config"))
                config = document["config"]
                if config["mediaType"] != _CONFIGS[media]:
                    raise _invalid()
                descriptors = document.get("layers")
            if type(descriptors) is not list or len(descriptors) > 1024:
                raise _invalid()
            for descriptor in descriptors:
                _descriptor(descriptor)
            documents.append(document)
            path.append({"digest": identity, "mediaType": media, "sizeBytes": len(raw)})
    except ValueError, UnicodeError, RecursionError:
        raise _invalid() from None
    if path[0]["digest"] != query.artifactDigest:
        raise _invalid()
    for index, document in enumerate(documents):
        if index == len(documents) - 1:
            if (
                document["mediaType"] not in _CONFIGS
                or document["config"]["digest"] != query.configDigest
            ):
                raise _invalid()
        else:
            if document["mediaType"] not in _INDEXES:
                raise _invalid()
            child = path[index + 1]
            matches = [
                item
                for item in document["manifests"]
                if item["digest"] == child["digest"]
            ]
            if (
                len(matches) != 1
                or matches[0]["size"] != child["sizeBytes"]
                or matches[0]["mediaType"] != child["mediaType"]
            ):
                raise _invalid()
    return path


def read_links(
    session: Session,
    actor: Actor,
    collector_id: str,
    snapshot_id: str,
    query: LinkQuery,
) -> dict[str, Any]:
    require_human(actor)
    detail = inventory.detail(session, actor, collector_id, snapshot_id)
    manifest = detail["manifest"]
    if not manifest["complete"] or not any(
        item["configDigest"] == query.configDigest for item in manifest["images"]
    ):
        raise CollectorError(404, "RUNTIME_ARTIFACT_CONFIG_NOT_FOUND")
    path = verify_path(query)
    statement = select(Sbom).where(
        Sbom.organisation_id == actor.organisation_id,
        Sbom.subject_kind == "artifact",
        Sbom.subject_identity == query.artifactDigest,
        _current_filter(),
    )
    if query.sbomId is not None:
        statement = statement.where(Sbom.id == query.sbomId)
    if query.componentId is not None:
        if (
            session.scalar(
                select(Component.id).where(
                    Component.organisation_id == actor.organisation_id,
                    Component.id == query.componentId,
                )
            )
            is None
        ):
            raise CollectorError(404, "RUNTIME_ARTIFACT_COMPONENT_NOT_FOUND")
        statement = statement.where(
            exists().where(
                ComponentOccurrence.organisation_id == actor.organisation_id,
                ComponentOccurrence.sbom_id == Sbom.id,
                ComponentOccurrence.component_id == query.componentId,
            )
        )
    rows = list(
        session.scalars(
            statement.order_by(Sbom.created_at.desc(), Sbom.id)
            .offset(query.offset)
            .limit(query.limit + 1)
        )
    )
    snapshot = detail["snapshot"]
    result = {
        "schemaVersion": "runtime-artifact-link-result-v1",
        "organisationId": actor.organisation_id,
        "collectorId": collector_id,
        "snapshotId": snapshot_id,
        "sourceInventoryDigest": snapshot["manifestDigest"],
        "observedAt": snapshot["observedAt"],
        "receivedAt": snapshot["receivedAt"],
        "queriedAt": instant_text(datetime.now(UTC)),
        "artifactDigest": query.artifactDigest,
        "configDigest": query.configDigest,
        "componentId": query.componentId,
        "path": path,
        "observedWorkloadCount": sum(
            item["imageConfigDigest"] == query.configDigest
            for item in manifest["workloads"]
        ),
        "sboms": [
            {
                "sbomId": row.id,
                "evidenceId": row.evidence_id,
                "format": row.format,
                "adapterVersion": row.adapter_version,
                "componentCount": row.component_count,
                "registeredAt": instant_text(
                    row.created_at
                    if row.created_at.tzinfo
                    else row.created_at.replace(tzinfo=UTC)
                ),
            }
            for row in rows[: query.limit]
        ],
        "nextOffset": query.offset + query.limit if len(rows) > query.limit else None,
        "semantics": {
            "authority": "verified_content_digest_path",
            "runtimePresence": "collector_reported_at_snapshot",
            "sbomEvidence": "declared_in_sbom",
            "reachability": "not_assessed",
            "overallClean": None,
            "signatureSourceTestTrust": "not_assessed",
            "proofRetained": False,
        },
    }
    if query.sbomId is not None:
        result.update(
            schemaVersion="runtime-artifact-link-result-v3",
            offset=0,
            limit=query.limit,
            sbomId=query.sbomId,
        )
    elif query.schemaVersion == "runtime-artifact-link-query-v2":
        result.update(
            schemaVersion="runtime-artifact-link-result-v2",
            offset=query.offset,
            limit=query.limit,
        )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-digest", required=True)
    parser.add_argument("--config-digest", required=True)
    parser.add_argument("--component-id")
    parser.add_argument(
        "--sbom-id", help="exact current reading ID (offset must be zero)"
    )
    parser.add_argument(
        "--organisation-id", help="organisation for browser proof import"
    )
    parser.add_argument("--collector-id", help="Collector for browser proof import")
    parser.add_argument(
        "--snapshot-id", help="inventory snapshot for browser proof import"
    )
    parser.add_argument(
        "--inventory-manifest-digest",
        help="snapshot manifest SHA-256 for browser proof import",
    )
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--manifest", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        observation = {
            "organisationId": args.organisation_id,
            "collectorId": args.collector_id,
            "snapshotId": args.snapshot_id,
            "sourceInventoryDigest": args.inventory_manifest_digest,
        }
        scoped = any(value is not None for value in observation.values())
        if scoped and (
            any(
                not re.fullmatch(_UUID, observation[field] or "")
                for field in ("organisationId", "collectorId", "snapshotId")
            )
            or not _DIGEST.fullmatch(args.inventory_manifest_digest or "")
        ):
            raise _invalid()
        if not 1 <= len(args.manifest) <= 4:
            raise _invalid()
        texts = [
            read_regular_file(path, DOCUMENT_LIMIT).decode("utf-8")
            for path in args.manifest
        ]
        query = LinkQuery(
            schemaVersion="runtime-artifact-link-query-v3"
            if args.sbom_id is not None
            else "runtime-artifact-link-query-v1",
            artifactDigest=args.artifact_digest,
            configDigest=args.config_digest,
            manifests=texts,
            componentId=args.component_id,
            limit=args.limit,
            offset=args.offset,
            **({"sbomId": args.sbom_id} if args.sbom_id is not None else {}),
        )
        verify_path(query)
        request = query.model_dump(mode="json")
        encoded = canonical_json(request).encode()
        if len(encoded) > BODY_LIMIT:
            raise _invalid()
        if scoped:
            # Match the browser's fixed field ordering, including the inner API request.
            encoded = json.dumps(
                {
                    "schemaVersion": "runtime-artifact-observation-proof-v2"
                    if query.sbomId is not None
                    else "runtime-artifact-observation-proof-v1",
                    "observation": observation,
                    "request": dict(sorted(request.items())),
                },
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode()
        publish_new_file(args.output, encoded)
    except CollectorError, OSError, UnicodeError, ValidationError:
        sys.stderr.write("RUNTIME_ARTIFACT_QUERY_PREPARATION_FAILED\n")
        return 2
    sys.stderr.write("RUNTIME_ARTIFACT_QUERY_WRITTEN\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
