"""Pure, bounded normalization for Trivy JSON SchemaVersion 2 reports.

The adapter projects allowlisted scanner fields and trusted server-owned secret
projection records into immutable observations. It does not execute Trivy,
inspect the filesystem, or retain raw scanner records.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import IO, cast
from urllib.parse import quote, unquote_to_bytes, urlsplit

from repocheck_api.adapters.sdk import (
    MAX_NORMALIZED_OBSERVATIONS,
    AdapterContext,
    AdapterError,
    AdapterResult,
    FindingType,
    NormalizedObservation,
    ObservationLocation,
    ScanCapabilities,
    Severity,
    observation_fingerprint,
    secret_observation_fingerprint,
)
from repocheck_api.evidence import EvidenceError
from repocheck_api.evidence.json_preflight import (
    ParsedJson,
    StrictJsonError,
    parse_strict_json,
)
from repocheck_api.evidence.safety import validate_evidence_json

_ADAPTER_ID = "trivy-json"
_ADAPTER_VERSION = "1"
_SCANNER_KIND = "trivy"
_MAX_REPORT_BYTES = 100 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024
_MAX_RULE_ID = 128
_MAX_COMPONENT_ID = 2048
_MAX_PATH = 1024
_MAX_TEXT = 512
_MAX_DESCRIPTION = 4096
_MAX_REFERENCE_COUNT = 20
_MAX_RAW_ADVISORY_REFERENCES = 512
_MAX_FIX_COUNT = 16
_KNOWN_CLASSES = frozenset(
    {"os-pkgs", "lang-pkgs", "config", "secret", "license", "license-file"}
)
_PACKAGE_CLASSES = frozenset({"os-pkgs", "lang-pkgs"})
_URL_REFERENCE_SCHEMES = frozenset({"http", "https"})
_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_QUALIFIER_KEY = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,127}\Z")
_SEVERITY: dict[str, Severity] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNKNOWN": "UNKNOWN",
}
_SEVERITY_RANK: dict[Severity, int] = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

JsonObject = dict[str, object]


class _InvalidPurl(ValueError):
    pass


class TrivyJsonAdapter:
    """Normalize bounded Trivy v2 reports without side effects."""

    adapter_id = _ADAPTER_ID
    adapter_version = _ADAPTER_VERSION

    def parse(self, report: IO[bytes], context: AdapterContext) -> AdapterResult:
        """Read and normalize one verified report, preserving only safe fields.

        The stream is read from byte zero when it supports seeking and its
        original cursor is restored. Non-seekable streams are consumed from
        their current position. The complete input is bounded and checked
        against ``context.report_digest`` before JSON parsing.
        """
        if type(context) is not AdapterContext:
            raise self._error("internal_adapter_error")

        try:
            payload = self._read_report(report)
        except AdapterError:
            raise
        except Exception:
            raise self._error("internal_adapter_error") from None
        expected_digest = context.report_digest.removeprefix("sha256:")
        if hashlib.sha256(payload).hexdigest() != expected_digest:
            raise self._error("malformed_report")

        # One strict parse per job: the evidence fence below reuses it rather
        # than decoding the same verified bytes a second time.
        parsed = self._parse_json(payload)
        try:
            validate_evidence_json(payload, "application/json", parsed=parsed)
        except EvidenceError as exc:
            code = (
                "unsafe_content"
                if exc.code == "EVIDENCE_SECRET_CONTENT"
                else "malformed_report"
            )
            raise self._error(code) from None
        except Exception:
            raise self._error("internal_adapter_error") from None
        document = parsed.document_for(payload)

        try:
            if _has_reserved_secret_metadata(document):
                raise self._error("unsafe_content")
            if context.secret_projection and _has_secret_collection(document):
                raise self._error("unsafe_content")
            return self._normalize(document, context)
        except AdapterError:
            raise
        except TypeError, ValueError, OverflowError:
            raise self._error("malformed_report") from None
        except Exception:
            raise self._error("internal_adapter_error") from None

    def _read_report(self, report: IO[bytes]) -> bytes:
        original_position: int | None = None
        try:
            original_position = report.tell()
            report.seek(0)
        except Exception:
            original_position = None

        payload = bytearray()
        try:
            while True:
                try:
                    chunk = report.read(_READ_CHUNK_BYTES)
                except Exception:
                    raise self._error("internal_adapter_error") from None
                if type(chunk) is not bytes:
                    raise self._error("malformed_report")
                if not chunk:
                    break
                if len(payload) + len(chunk) > _MAX_REPORT_BYTES:
                    raise self._error("resource_limit")
                payload.extend(chunk)
        finally:
            if original_position is not None:
                try:
                    report.seek(original_position)
                except Exception:
                    raise self._error("internal_adapter_error") from None
        return bytes(payload)

    def _parse_json(self, payload: bytes) -> ParsedJson:
        """Bound nesting and structural complexity, then parse strictly once."""
        try:
            return parse_strict_json(payload, utf8_bom=True)
        except StrictJsonError as exc:
            if exc.reason in {"too_complex", "too_deep"}:
                raise self._error("resource_limit") from None
            raise self._error("malformed_report") from None
        except Exception:
            raise self._error("internal_adapter_error") from None

    def _normalize(self, document: object, context: AdapterContext) -> AdapterResult:
        if not isinstance(document, dict):
            raise self._error("malformed_report")
        schema_version = document.get("SchemaVersion")
        if type(schema_version) is not int:
            raise self._error("malformed_report")
        if schema_version != 2:
            raise self._error("unsupported_version")

        scanner_version, version_missing = self._scanner_version(document, context)
        diagnostics: set[str] = {"coverage_unproven"}
        if version_missing:
            diagnostics.add("scanner_version_missing")

        if "Results" not in document:
            result_items: tuple[JsonObject, ...] = ()
            diagnostics.add("results_missing")
        else:
            raw_results = document["Results"]
            if not isinstance(raw_results, list):
                raise self._error("malformed_report")
            result_items = tuple(self._object_items(raw_results))

        observations: list[NormalizedObservation] = []
        for result_index, result in enumerate(result_items):
            self._normalize_result(
                result,
                result_index,
                context,
                observations,
            )

        observations.extend(secret_observations_from_projection(context))
        self._check_observation_count(observations)

        merged = self._merge_observations(observations)
        observed_types = tuple(sorted({item.finding_type for item in merged}))
        return AdapterResult(
            adapter_id=self.adapter_id,
            adapter_version=self.adapter_version,
            scanner_kind=_SCANNER_KIND,
            scanner_version=scanner_version,
            capabilities=ScanCapabilities(
                supported_types=(
                    "vulnerability",
                    "misconfiguration",
                    "license",
                    "secret",
                ),
                observed_types=cast(tuple[FindingType, ...], observed_types),
            ),
            observations=tuple(merged),
            diagnostics=tuple(sorted(diagnostics)),
        )

    def _scanner_version(
        self, document: JsonObject, context: AdapterContext
    ) -> tuple[str, bool]:
        if "Trivy" not in document:
            return context.scanner_version, True
        trivy = document["Trivy"]
        if not isinstance(trivy, dict):
            raise self._error("malformed_report")
        if "Version" not in trivy or trivy["Version"] == "":
            return context.scanner_version, True
        reported = self._required_text(trivy["Version"], 256, preserve=True)
        if reported != context.scanner_version:
            raise self._error("malformed_report")
        return reported, False

    def _normalize_result(
        self,
        result: JsonObject,
        result_index: int,
        context: AdapterContext,
        output: list[NormalizedObservation],
    ) -> None:
        target = self._optional_text(result, "Target", _MAX_PATH)
        result_class = self._optional_text(result, "Class", 64)
        ecosystem = self._optional_text(result, "Type", 128)
        if result_class is not None and result_class not in _KNOWN_CLASSES:
            raise self._error("unsupported_format")

        vulnerabilities = self._collection(result, "Vulnerabilities")
        misconfigurations = self._collection(result, "Misconfigurations")
        licenses = self._collection(result, "Licenses")

        if vulnerabilities and result_class not in _PACKAGE_CLASSES:
            raise self._error("malformed_report")
        if misconfigurations and result_class != "config":
            raise self._error("malformed_report")

        for item_index, finding in enumerate(vulnerabilities):
            locator = f"/Results/{result_index}/Vulnerabilities/{item_index}"
            output.append(
                self._vulnerability(
                    finding, result_class, ecosystem, target, locator, context
                )
            )
            self._check_observation_count(output)

        for item_index, finding in enumerate(misconfigurations):
            locator = f"/Results/{result_index}/Misconfigurations/{item_index}"
            observation = self._misconfiguration(finding, target, locator, context)
            if observation is not None:
                output.append(observation)
                self._check_observation_count(output)

        for item_index, finding in enumerate(licenses):
            locator = f"/Results/{result_index}/Licenses/{item_index}"
            output.append(
                self._license(
                    finding,
                    result_class,
                    ecosystem,
                    target,
                    locator,
                    context,
                )
            )
            self._check_observation_count(output)

    @staticmethod
    def _object_items(value: list[object]) -> Iterable[JsonObject]:
        for item in value:
            if not isinstance(item, dict):
                raise AdapterError(
                    "malformed_report",
                    adapter_id=_ADAPTER_ID,
                    adapter_version=_ADAPTER_VERSION,
                )
            yield cast(JsonObject, item)

    def _collection(self, result: JsonObject, key: str) -> tuple[JsonObject, ...]:
        if key not in result:
            return ()
        value = result[key]
        if not isinstance(value, list):
            raise self._error("malformed_report")
        return tuple(self._object_items(value))

    def _vulnerability(
        self,
        finding: JsonObject,
        result_class: str | None,
        ecosystem: str | None,
        target: str | None,
        locator: str,
        context: AdapterContext,
    ) -> NormalizedObservation:
        rule_id = self._rule_id(finding.get("VulnerabilityID"), cve=True)
        package_name = self._optional_text(finding, "PkgName", _MAX_COMPONENT_ID)
        installed_version = self._optional_text(finding, "InstalledVersion", 256)
        purl = self._purl(finding)
        if purl is not None:
            purl_version = purl[1]
            if (
                purl_version is not None
                and installed_version is not None
                and purl_version != installed_version
            ):
                raise self._error("malformed_report")
            component_identity = purl[0]
        elif package_name is not None and ecosystem is not None:
            component_identity = self._ecosystem_component(ecosystem, package_name)
        else:
            raise self._error("malformed_report")
        if len(component_identity) > _MAX_COMPONENT_ID:
            raise self._error("resource_limit")

        package_path = self._optional_text(finding, "PkgPath", _MAX_PATH)
        location_path = package_path
        if location_path is None and result_class != "os-pkgs":
            location_path = target
        location = ObservationLocation(path=location_path)

        severity = self._severity(finding.get("Severity"))
        title = self._title(finding.get("Title"), rule_id)
        description = self._description(finding.get("Description"))
        fixed_versions = self._fixed_versions(finding.get("FixedVersion"))
        references = self._references(
            finding, ("PrimaryURL", "References"), advisory=True
        )
        return self._observation(
            finding_type="vulnerability",
            rule_id=rule_id,
            component_identity=component_identity,
            installed_version=installed_version,
            location=location,
            severity=severity,
            title=title,
            description=description,
            fixed_versions=fixed_versions,
            references=references,
            locator=locator,
            context=context,
        )

    def _purl(self, finding: JsonObject) -> tuple[str, str | None] | None:
        identifier = finding.get("PkgIdentifier")
        if identifier is None:
            return None
        if not isinstance(identifier, dict):
            raise self._error("malformed_report")
        if "PURL" not in identifier or identifier["PURL"] is None:
            return None
        raw_purl = self._required_text(
            identifier["PURL"], _MAX_COMPONENT_ID, preserve=True
        )
        try:
            canonical, version = self._canonical_purl(raw_purl)
        except _InvalidPurl:
            return None
        return f"purl:{canonical}", version

    def _canonical_purl(self, value: str) -> tuple[str, str | None]:
        if not value.startswith("pkg:") or _PERCENT_ESCAPE.search(value):
            raise _InvalidPurl
        body = value[4:]
        if body.count("#") > 1:
            raise _InvalidPurl
        before_fragment, marker, fragment = body.partition("#")
        if marker and not fragment:
            raise _InvalidPurl
        path_and_query, query_marker, query = before_fragment.partition("?")
        if query_marker and not query:
            raise _InvalidPurl

        # In a package URL, only an unescaped @ separates the version.
        path, at, encoded_version = path_and_query.rpartition("@")
        if not at:
            path = path_and_query
            encoded_version = ""
        version = self._decode_purl_part(encoded_version, 256) if at else None
        path_parts = path.split("/")
        if len(path_parts) < 2 or path_parts[0] == "":
            raise _InvalidPurl
        package_type = self._decode_purl_part(path_parts[0], 128).lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", package_type):
            raise _InvalidPurl
        components = [self._decode_purl_part(part, 512) for part in path_parts[1:]]
        if any(not component for component in components):
            raise _InvalidPurl

        qualifiers: list[tuple[str, str]] = []
        if query_marker:
            for pair in query.split("&"):
                if not pair or "=" not in pair:
                    raise _InvalidPurl
                key, encoded_value = pair.split("=", 1)
                decoded_key = self._decode_purl_part(key, 128)
                if _QUALIFIER_KEY.fullmatch(decoded_key) is None:
                    raise _InvalidPurl
                normalized_key = decoded_key.lower()
                decoded_value = self._decode_purl_part(encoded_value, 512)
                if any(existing == normalized_key for existing, _ in qualifiers):
                    raise _InvalidPurl
                qualifiers.append((normalized_key, decoded_value))
        qualifiers.sort()

        subpath = ""
        if marker:
            subpath_parts = [
                self._decode_purl_part(part, 512) for part in fragment.split("/")
            ]
            if any(not part or part in {".", ".."} for part in subpath_parts):
                raise _InvalidPurl
            subpath = "#" + "/".join(quote(part, safe="-._~") for part in subpath_parts)

        canonical_path = "/".join(quote(part, safe="-._~") for part in components)
        canonical = f"pkg:{package_type}/{canonical_path}"
        if version is not None:
            canonical += "@" + quote(version, safe="-._~")
        if qualifiers:
            canonical += "?" + "&".join(
                f"{quote(key, safe='-._~')}={quote(item, safe='-._~')}"
                for key, item in qualifiers
            )
        canonical += subpath
        if len(canonical) + len("purl:") > _MAX_COMPONENT_ID:
            raise self._error("resource_limit")
        return canonical, version

    def _decode_purl_part(self, value: str, maximum: int) -> str:
        if _PERCENT_ESCAPE.search(value):
            raise _InvalidPurl
        try:
            decoded = unquote_to_bytes(value).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise _InvalidPurl from None
        if not decoded or len(decoded) > maximum or not decoded.isprintable():
            raise _InvalidPurl
        return decoded

    def _misconfiguration(
        self,
        finding: JsonObject,
        target: str | None,
        locator: str,
        context: AdapterContext,
    ) -> NormalizedObservation | None:
        status = self._required_text(finding.get("Status"), 32, preserve=False).upper()
        if status in {"PASS", "EXCEPTION"}:
            return None
        if status != "FAIL":
            raise self._error("malformed_report")

        rule_value = finding.get("AVDID")
        if rule_value is None or rule_value == "":
            rule_value = finding.get("ID")
        rule_id = self._rule_id(rule_value)
        cause = finding.get("CauseMetadata")
        if cause is not None and not isinstance(cause, dict):
            raise self._error("malformed_report")
        cause_data = cast(JsonObject, cause) if isinstance(cause, dict) else {}
        resource = self._optional_text(cause_data, "Resource", _MAX_PATH)
        start_line = self._optional_line(cause_data, "StartLine")
        end_line = self._optional_line(cause_data, "EndLine")
        try:
            location = ObservationLocation(
                path=target,
                resource=resource,
                start_line=start_line,
                end_line=end_line,
            )
        except ValueError:
            raise self._error("malformed_report") from None

        return self._observation(
            finding_type="misconfiguration",
            rule_id=rule_id,
            component_identity=None,
            installed_version=None,
            location=location,
            severity=self._severity(finding.get("Severity")),
            title=self._title(finding.get("Title"), rule_id),
            description=self._description(finding.get("Description")),
            fixed_versions=(),
            references=self._references(finding, ("PrimaryURL", "References")),
            locator=locator,
            context=context,
        )

    def _license(
        self,
        finding: JsonObject,
        result_class: str | None,
        ecosystem: str | None,
        target: str | None,
        locator: str,
        context: AdapterContext,
    ) -> NormalizedObservation:
        rule_id = self._rule_id(finding.get("Name"))
        package_name = self._optional_text(finding, "PkgName", _MAX_COMPONENT_ID)
        file_path = self._optional_text(finding, "FilePath", _MAX_PATH)
        is_license_file = result_class == "license-file"
        if is_license_file and file_path is None:
            raise self._error("malformed_report")
        if not is_license_file and package_name is not None and ecosystem is not None:
            component_identity = self._ecosystem_component(ecosystem, package_name)
        else:
            component_identity = None
        if component_identity is None and file_path is None:
            raise self._error("malformed_report")
        if (
            component_identity is not None
            and len(component_identity) > _MAX_COMPONENT_ID
        ):
            raise self._error("resource_limit")
        if file_path is not None:
            location_path = file_path
        elif context.subject_type in {"image", "artifact", "sbom", "runtime_image"}:
            location_path = None
        else:
            location_path = target
        location = ObservationLocation(path=location_path)
        return self._observation(
            finding_type="license",
            rule_id=rule_id,
            component_identity=component_identity,
            installed_version=None,
            location=location,
            severity=self._severity(finding.get("Severity")),
            title=rule_id,
            # Trivy's License.Text may contain full license text and is never retained.
            description=None,
            fixed_versions=(),
            references=self._references(finding, ("Link", "PrimaryURL", "References")),
            locator=locator,
            context=context,
        )

    def _observation(
        self,
        *,
        finding_type: FindingType,
        rule_id: str,
        component_identity: str | None,
        installed_version: str | None,
        location: ObservationLocation,
        severity: Severity,
        title: str,
        description: str | None,
        fixed_versions: tuple[str, ...],
        references: tuple[str, ...],
        locator: str,
        context: AdapterContext,
    ) -> NormalizedObservation:
        fingerprint_version, fingerprint = observation_fingerprint(
            finding_type=finding_type,
            rule_id=rule_id,
            component_identity=component_identity,
            installed_version=installed_version,
            subject_type=context.subject_type,
            subject_identity=context.subject_identity,
            location=location,
        )
        return NormalizedObservation(
            finding_type=finding_type,
            rule_id=rule_id,
            component_identity=component_identity,
            installed_version=installed_version,
            subject_type=context.subject_type,
            subject_identity=context.subject_identity,
            location=location,
            scanner_severity=severity,
            title=title,
            description=description,
            fixed_versions=fixed_versions,
            references=references,
            fingerprint_version=fingerprint_version,
            fingerprint=fingerprint,
            evidence_id=context.evidence_id,
            evidence_locator=locator,
        )

    def _merge_observations(
        self, observations: list[NormalizedObservation]
    ) -> list[NormalizedObservation]:
        """Merge equal fingerprints without depending on report ordering.

        Conflicts retain the highest severity, lexically least title and
        description, sorted unions of fixes and references, the minimum start
        and maximum end line, and the least source locator. Identity fields
        remain those already covered by the fingerprint; no finding is dropped
        to satisfy the observation limit.
        """
        grouped: dict[str, list[NormalizedObservation]] = {}
        for observation in observations:
            grouped.setdefault(observation.fingerprint, []).append(observation)
        if len(grouped) > MAX_NORMALIZED_OBSERVATIONS:
            raise self._error("resource_limit")

        merged: list[NormalizedObservation] = []
        for fingerprint in sorted(grouped):
            group = grouped[fingerprint]
            canonical = min(
                group,
                key=lambda item: (
                    item.rule_id,
                    item.component_identity or "",
                    item.installed_version or "",
                    item.location.path or "",
                    item.location.resource or "",
                ),
            )
            if canonical.finding_type == "secret":
                canonical = min(
                    group,
                    key=lambda item: (
                        item.rule_id,
                        item.secret_category or "",
                        item.location.path or "",
                        item.location.resource or "",
                        item.evidence_locator,
                        item.source_locator or "",
                    ),
                )
            start_lines = [
                item.location.start_line
                for item in group
                if item.location.start_line is not None
            ]
            end_lines = [
                item.location.end_line
                for item in group
                if item.location.end_line is not None
            ]
            location = ObservationLocation(
                path=canonical.location.path,
                resource=canonical.location.resource,
                start_line=min(start_lines) if start_lines else None,
                end_line=max(end_lines) if end_lines else None,
            )
            fixed_versions = tuple(
                sorted({value for item in group for value in item.fixed_versions})
            )
            references = tuple(
                sorted({value for item in group for value in item.references})
            )
            if len(fixed_versions) > _MAX_FIX_COUNT or (
                canonical.finding_type != "vulnerability"
                and len(references) > _MAX_REFERENCE_COUNT
            ):
                raise self._error("resource_limit")
            merged.append(
                NormalizedObservation(
                    finding_type=canonical.finding_type,
                    rule_id=canonical.rule_id,
                    component_identity=canonical.component_identity,
                    installed_version=canonical.installed_version,
                    subject_type=canonical.subject_type,
                    subject_identity=canonical.subject_identity,
                    location=location,
                    scanner_severity=max(
                        (item.scanner_severity for item in group),
                        key=_SEVERITY_RANK.__getitem__,
                    ),
                    title=min(item.title for item in group),
                    description=self._preferred_optional(
                        item.description for item in group
                    ),
                    fixed_versions=fixed_versions,
                    references=references[:_MAX_REFERENCE_COUNT],
                    fingerprint_version=canonical.fingerprint_version,
                    fingerprint=canonical.fingerprint,
                    evidence_id=canonical.evidence_id,
                    evidence_locator=(
                        canonical.evidence_locator
                        if canonical.finding_type == "secret"
                        else min(item.evidence_locator for item in group)
                    ),
                    secret_category=canonical.secret_category,
                    secret_value_hmac_sha256=canonical.secret_value_hmac_sha256,
                    secret_key_id=canonical.secret_key_id,
                    secret_scope_organisation_id=(
                        canonical.secret_scope_organisation_id
                    ),
                    original_report_digest=canonical.original_report_digest,
                    source_locator=canonical.source_locator,
                )
            )
        return merged

    @staticmethod
    def _preferred_optional(values: Iterable[str | None]) -> str | None:
        present = [value for value in values if value is not None]
        return min(present) if present else None

    def _check_observation_count(
        self, observations: list[NormalizedObservation]
    ) -> None:
        if len(observations) > MAX_NORMALIZED_OBSERVATIONS:
            raise self._error("resource_limit")

    def _rule_id(self, value: object, *, cve: bool = False) -> str:
        checked = self._required_text(value, _MAX_RULE_ID, preserve=True)
        if cve and checked[:4].upper() == "CVE-":
            checked = checked.upper()
        return checked

    def _title(self, value: object, fallback: str) -> str:
        if value is None or value == "":
            return fallback
        return self._required_text(value, _MAX_TEXT, preserve=False)

    def _description(self, value: object) -> str | None:
        if value is None or value == "":
            return None
        if type(value) is not str:
            raise self._error("malformed_report")
        if len(value) > _MAX_DESCRIPTION + 2:
            raise self._error("resource_limit")
        normalized = value.replace("\r\n", "\n").replace("\r", "\n")
        if len(normalized) > _MAX_DESCRIPTION:
            raise self._error("resource_limit")
        if not all(
            character.isprintable() or character in "\n\t" for character in normalized
        ):
            raise self._error("malformed_report")
        return normalized

    def _fixed_versions(self, value: object) -> tuple[str, ...]:
        if value is None or value == "":
            return ()
        if type(value) is not str:
            raise self._error("malformed_report")
        if value.count(",") >= _MAX_FIX_COUNT:
            raise self._error("resource_limit")
        versions = {item.strip() for item in value.split(",") if item.strip()}
        if len(versions) > _MAX_FIX_COUNT:
            raise self._error("resource_limit")
        checked = tuple(
            sorted(self._required_text(item, 256, preserve=False) for item in versions)
        )
        return checked

    def _references(
        self, finding: JsonObject, keys: tuple[str, ...], *, advisory: bool = False
    ) -> tuple[str, ...]:
        candidates: list[str] = []
        raw_limit = (
            _MAX_RAW_ADVISORY_REFERENCES if advisory else _MAX_REFERENCE_COUNT * 4
        )
        raw_count = 0
        for key in keys:
            value = finding.get(key)
            if value is None or value == "":
                continue
            if key == "References":
                if not isinstance(value, list):
                    raise self._error("malformed_report")
                if len(value) > raw_limit:
                    raise self._error("resource_limit")
                raw_values = value
            elif isinstance(value, list):
                raw_values = value
            else:
                raw_values = [value]
            raw_count += len(raw_values)
            if advisory and raw_count > _MAX_RAW_ADVISORY_REFERENCES + 1:
                raise self._error("resource_limit")
            for raw in raw_values:
                if type(raw) is not str:
                    raise self._error("malformed_report")
                if len(raw) > 2048:
                    raise self._error("resource_limit")
                normalized = raw.strip()
                if self._is_http_reference(normalized):
                    candidates.append(normalized)
        result = tuple(sorted(set(candidates)))
        if not advisory and len(result) > _MAX_REFERENCE_COUNT:
            raise self._error("resource_limit")
        return result[:_MAX_REFERENCE_COUNT]

    @staticmethod
    def _is_http_reference(value: str) -> bool:
        if not value or any(
            character.isspace() or character == "\\" for character in value
        ):
            return False
        try:
            parsed = urlsplit(value)
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError:
            return False
        return (
            parsed.scheme.lower() in _URL_REFERENCE_SCHEMES
            and bool(parsed.netloc)
            and hostname is not None
            and parsed.username is None
            and parsed.password is None
        )

    def _severity(self, value: object) -> Severity:
        if value is None or value == "":
            return "UNKNOWN"
        checked = self._required_text(value, 32, preserve=False)
        return _SEVERITY.get(checked.upper(), "UNKNOWN")

    def _optional_line(self, obj: JsonObject, key: str) -> int | None:
        if key not in obj or obj[key] is None:
            return None
        value = obj[key]
        if type(value) is not int or value < 1 or value > 2**31 - 1:
            raise self._error("malformed_report")
        return value

    def _optional_text(self, obj: JsonObject, key: str, maximum: int) -> str | None:
        if key not in obj or obj[key] is None or obj[key] == "":
            return None
        return self._required_text(obj[key], maximum, preserve=True)

    @staticmethod
    def _ecosystem_component(ecosystem: str, package_name: str) -> str:
        encoded_ecosystem = quote(ecosystem, safe="-._~")
        encoded_name = quote(package_name, safe="-._~")
        return f"ecosystem:{encoded_ecosystem};name:{encoded_name}"

    def _required_text(
        self, value: object, maximum: int, *, preserve: bool = True
    ) -> str:
        if type(value) is not str:
            raise self._error("malformed_report")
        checked = value if preserve else value.strip()
        if not checked or all(character.isspace() for character in checked):
            raise self._error("malformed_report")
        if len(checked) > maximum:
            raise self._error("resource_limit")
        if not checked.isprintable():
            raise self._error("malformed_report")
        return checked

    @staticmethod
    def _error(code: str) -> AdapterError:
        return AdapterError(
            code,
            adapter_id=_ADAPTER_ID,
            adapter_version=_ADAPTER_VERSION,
        )


def secret_observations_from_projection(
    context: AdapterContext,
) -> tuple[NormalizedObservation, ...]:
    """Build the exact secret observations derived from the trusted manifest.

    Worker completion uses this pure function under the lease transaction to
    compare adapter output with the server-owned projection records.
    """

    if type(context) is not AdapterContext:
        raise ValueError("invalid adapter context")
    observations: list[NormalizedObservation] = []
    for index, record in enumerate(context.secret_projection):
        version, fingerprint = secret_observation_fingerprint(
            organisation_id=context.organisation_id,
            rule_id=record.rule_id,
            category=record.category,
            value_hmac_sha256=record.value_hmac_sha256,
            key_id=record.key_id,
            subject_type=context.subject_type,
            subject_identity=context.subject_identity,
            location=record.location,
        )
        observations.append(
            NormalizedObservation(
                finding_type="secret",
                rule_id=record.rule_id,
                component_identity=None,
                installed_version=None,
                subject_type=context.subject_type,
                subject_identity=context.subject_identity,
                location=record.location,
                scanner_severity=record.severity,
                title="Detected secret",
                description=None,
                fixed_versions=(),
                references=(),
                fingerprint_version=version,
                fingerprint=fingerprint,
                evidence_id=context.evidence_id,
                evidence_locator=f"manifest:/records/{index}",
                secret_category=record.category,
                secret_value_hmac_sha256=record.value_hmac_sha256,
                secret_key_id=record.key_id,
                secret_scope_organisation_id=context.organisation_id,
                original_report_digest=context.original_report_digest,
                source_locator=record.source_locator,
            )
        )
    if not observations:
        return ()
    result = AdapterResult(
        adapter_id=_ADAPTER_ID,
        adapter_version=_ADAPTER_VERSION,
        scanner_kind=_SCANNER_KIND,
        scanner_version=context.scanner_version,
        capabilities=ScanCapabilities(
            supported_types=(
                "vulnerability",
                "misconfiguration",
                "license",
                "secret",
            ),
            observed_types=("secret",),
        ),
        observations=tuple(observations),
    )
    return result.observations


def _has_reserved_secret_metadata(document: object) -> bool:
    if type(document) is not dict:
        return False
    return any(
        type(key) is str and key.casefold() == "vulnweavesecretmanifest"
        for key in document
    )


def _has_secret_collection(document: object) -> bool:
    stack = [document]
    while stack:
        value = stack.pop()
        if type(value) is dict:
            for key, child in value.items():
                if type(key) is str and key.casefold() == "secrets":
                    return True
                stack.append(child)
        elif type(value) is list:
            stack.extend(value)
    return False
