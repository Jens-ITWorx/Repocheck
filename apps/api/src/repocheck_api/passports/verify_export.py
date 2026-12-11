"""Check canonical Passport exports against an independently recorded digest."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from repocheck_api.governance.policy_core import canonical_json, digest
from repocheck_api.offline_files import read_regular_file

MAX_EXPORT_BYTES = 2 * 1024 * 1024
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_PASSPORT_SCHEMA = "security-passport-v1"
_SUPPLEMENT_SCHEMA = "security-passport-supplement-v1"
_PROFILES = {
    _PASSPORT_SCHEMA: ("security-passport-manifest-v1", "passportId"),
    "security-passport-evidence-snapshot-v1": (
        "security-passport-evidence-manifest-v1",
        "snapshotId",
    ),
    _SUPPLEMENT_SCHEMA: (
        "security-passport-supplement-manifest-v1",
        "supplementId",
    ),
}
_COMMON_FIELDS = {
    "schemaVersion",
    "passportId",
    "artifactDigest",
    "createdAt",
    "createdBy",
    "manifestDigest",
    "manifest",
}


def _binding_matches(envelope: dict[str, Any], schema: str, record_id: str) -> bool:
    manifest = envelope["manifest"]
    if (
        manifest["schemaVersion"] != schema
        or manifest["artifactDigest"] != envelope["artifactDigest"]
        or manifest["issuance"]
        != {
            record_id: envelope[record_id],
            "createdAt": envelope["createdAt"],
            "createdBy": envelope["createdBy"],
        }
    ):
        return False
    if record_id == "passportId":
        evaluation = manifest["evaluation"]
        return (
            set(envelope) == _COMMON_FIELDS | {"evaluationId"}
            and evaluation["evaluationId"] == envelope["evaluationId"]
            and evaluation["policy"]["definitionDigest"]
            == f"sha256:{digest(manifest['policyDefinition'])}"
        )
    parent = manifest["passport"]
    return (
        set(envelope)
        == _COMMON_FIELDS | {record_id, "organisationId", "passportManifestDigest"}
        and manifest["organisationId"] == envelope["organisationId"]
        and parent["passportId"] == envelope["passportId"]
        and parent["manifestDigest"] == envelope["passportManifestDigest"]
    )


def _verified_export(raw: bytes, expected_digest: str) -> dict[str, Any] | None:
    if not 0 < len(raw) <= MAX_EXPORT_BYTES or not _DIGEST.fullmatch(expected_digest):
        return None
    try:
        envelope = json.loads(raw.decode("utf-8"))
        if not isinstance(envelope, dict) or canonical_json(envelope).encode() != raw:
            return None
        schema, record_id = _PROFILES[envelope["schemaVersion"]]
        if (
            expected_digest == envelope["manifestDigest"]
            and expected_digest == f"sha256:{digest(envelope['manifest'])}"
            and _binding_matches(envelope, schema, record_id)
        ):
            return envelope
    except ValueError, TypeError, KeyError, RecursionError:
        return None
    return None


def verify_export(raw: bytes, expected_digest: str) -> bool:
    return _verified_export(raw, expected_digest) is not None


def _supplement_matches_provenance(
    child: dict[str, Any], parent: dict[str, Any]
) -> bool:
    try:
        provenance = parent["manifest"]["sections"]["provenance"]
        evidence = child["manifest"]["artifactEvidence"]
        identifier = provenance["provenanceId"]
        return (
            provenance["state"] == "retained"
            and isinstance(identifier, str)
            and bool(identifier)
            and evidence["provenanceId"] == identifier
            and provenance["artifactDigest"] == parent["artifactDigest"]
            and evidence["artifactDigest"] == child["artifactDigest"]
            and evidence["organisationId"] == child["organisationId"]
        )
    except KeyError, TypeError:
        return False


def _snapshot_matches_passport(child: dict[str, Any], parent: dict[str, Any]) -> bool:
    snapshot = child["manifest"]
    original = parent["manifest"]
    try:
        refs = original["evidenceReferences"]
        if (
            not isinstance(refs, list)
            or canonical_json(snapshot["evidenceReferences"]) != canonical_json(refs)
            or snapshot["rawEvidenceAvailability"]
            != {"state": "verified_at_issue", "verifiedAt": child["createdAt"]}
        ):
            return False
        section = original["sections"]["provenance"]
        provenance = snapshot["provenance"]
        if section["state"] == "unknown":
            return (
                provenance is None
                and snapshot["build"] == {"state": "unknown"}
                and snapshot["materials"] == {"state": "unknown"}
            )
        if section["state"] != "retained":
            return False
        trust = original["evaluation"]["input"]["trust"]
        if not isinstance(trust, dict):
            return False
        projected_trust = dict(trust)
        builder = projected_trust.pop("builderId")
        if builder is not None and not isinstance(builder, str):
            return False
        builder_digest = (
            None
            if builder is None
            else "sha256:" + hashlib.sha256(builder.encode()).hexdigest()
        )
        projected_trust["builderIdDigest"] = builder_digest
        return (
            section["artifactDigest"] == parent["artifactDigest"]
            and provenance["provenanceId"] == section["provenanceId"]
            and provenance["evidenceId"] == section["evidence"]["evidenceId"]
            and provenance["statementDigest"] == section["statementDigest"]
            and canonical_json(provenance["trust"]) == canonical_json(projected_trust)
            and snapshot["build"]["builderIdDigest"] == builder_digest
        )
    except KeyError, TypeError, ValueError:
        return False


def verify_export_with_parent(
    raw: bytes, expected_digest: str, parent_raw: bytes, expected_parent_digest: str
) -> bool:
    child = _verified_export(raw, expected_digest)
    parent = _verified_export(parent_raw, expected_parent_digest)
    if (
        child is None
        or child["schemaVersion"] == _PASSPORT_SCHEMA
        or parent is None
        or parent["schemaVersion"] != _PASSPORT_SCHEMA
    ):
        return False
    organisation_id = parent["manifest"].get("organisationId")
    return (
        child["manifest"]["passport"]
        == {
            "passportId": parent["passportId"],
            "manifestDigest": parent["manifestDigest"],
            "evaluationId": parent["evaluationId"],
        }
        and child["artifactDigest"] == parent["artifactDigest"]
        and isinstance(organisation_id, str)
        and child["organisationId"] == organisation_id
        and (
            _supplement_matches_provenance(child, parent)
            if child["schemaVersion"] == _SUPPLEMENT_SCHEMA
            else _snapshot_matches_passport(child, parent)
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--expected-manifest-digest", required=True)
    parser.add_argument("--parent-file", type=Path)
    parser.add_argument("--expected-parent-manifest-digest")
    args = parser.parse_args(argv)
    try:
        raw = read_regular_file(args.file, MAX_EXPORT_BYTES)
        if args.parent_file is None and args.expected_parent_manifest_digest is None:
            valid = verify_export(raw, args.expected_manifest_digest)
        elif (
            args.parent_file is not None
            and args.expected_parent_manifest_digest is not None
        ):
            valid = verify_export_with_parent(
                raw,
                args.expected_manifest_digest,
                read_regular_file(args.parent_file, MAX_EXPORT_BYTES),
                args.expected_parent_manifest_digest,
            )
        else:
            valid = False
    except OSError:
        valid = False
    if not valid:
        sys.stderr.write("PASSPORT_EXPORT_VERIFICATION_FAILED\n")
        return 2
    print("PASSPORT_EXPORT_DIGEST_MATCHED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
