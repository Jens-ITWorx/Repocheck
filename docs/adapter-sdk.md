# Scanner Adapter SDK

## Goal

New scanners should integrate without leaking scanner-specific concepts throughout Repocheck core.

Adapters translate evidence into normalized observations.

## Adapter responsibilities

An adapter:

1. identifies supported report format;
2. validates report structure;
3. extracts scanner metadata;
4. declares capability/scope;
5. emits normalized observations;
6. emits safe diagnostics.

An adapter does **not**:

- calculate authoritative Repocheck risk;
- change finding state;
- approve exceptions;
- resolve findings directly;
- mutate policy.

## Python interface

```python
from typing import IO, Protocol


class ScannerAdapter(Protocol):
    adapter_id: str
    adapter_version: str

    def parse(self, report: IO[bytes], context: AdapterContext) -> AdapterResult: ...
```

The worker selects adapters from a server-owned registry and passes a verified,
seekable report stream plus an immutable `AdapterContext`. The context binds
the organisation, scan, evidence, scanner version, immutable subject identity,
and `sha256:<lowercase hex>` digest. Parsers must not select tenants or subjects
from report-controlled display fields. The current worker reads a bounded
report before parsing; adapters still enforce their own input and structural
limits.

The SDK exports `AdapterContext`, `ObservationLocation`,
`NormalizedObservation`, `ScanCapabilities`, `AdapterResult`, `AdapterError`,
and the `ScannerAdapter` protocol from `repocheck_api.adapters.sdk`.
Observations carry finding type, rule and component identity, installed
version, subject and location, scanner severity, safe text, fixes, references,
fingerprint version and value, evidence ID, and a source locator. The immutable
result records adapter/scanner versions, capabilities, observations, and safe
diagnostics.

## Adapter identity

Example:

```text
trivy-json
version 1
```

Adapter version changes when normalization behavior materially changes.

## Capabilities

Capabilities separate types the adapter can normalize from types observed in
this report. The SDK currently requires `authoritative_types` to be empty:
normalization does not prove that a scan covered the complete subject or scope.
For example:

```json
{
  "supportedTypes": ["license", "misconfiguration", "vulnerability"],
  "observedTypes": ["vulnerability"],
  "authoritativeTypes": []
}
```

An absent `Results` collection is recorded with `results_missing`; an empty or
missing collection also carries `coverage_unproven`. Neither state is an
authoritative empty scan and neither can resolve prior findings.

## Normalized observation contract

Adapter must produce:

- type;
- scanner rule/vulnerability ID;
- component identity if relevant;
- subject/location;
- scanner severity;
- safe description;
- references;
- fix metadata;
- identity fields required for fingerprinting;
- raw evidence locator.

## Safe text

Adapter treats scanner text as untrusted.

Constraints:

- bounded lengths;
- no HTML interpretation;
- no external image/script links rendered automatically;
- secret fields use the scan-only safe projection pipeline and server manifest;
  raw candidate text is excluded from normalized payloads and errors.

## Streaming

Large report parsers should stream where format allows rather than loading full report into memory.

## Error classes

`AdapterError` uses stable codes and fixed messages, without echoing scanner
input:

- unsupported_format
- malformed_report
- unsupported_version
- resource_limit
- unsafe_content
- internal_adapter_error

Errors include adapter ID/version.

The current Trivy parser bounds reports to 100 MiB, limits JSON depth and
structural entries, rejects duplicate JSON keys and non-finite numbers, and
caps normalized output at 10,000 observations. Errors report only safe adapter
metadata and one of the fixed error codes.

Each trust boundary parses a report once. API admission makes one strict parse
of the uploaded bytes and reuses it for secret classification and projection,
provenance shape capture and the evidence fence. The worker makes one strict
parse of the verified bytes it reads back from evidence storage and reuses it
for the evidence fence and normalization. A parsed document is bound to the
exact bytes it came from and never crosses a boundary: it is not stored,
queued or logged, and every check that guards a boundary still runs there.

## Golden fixtures

Every adapter includes:

- minimal valid report;
- representative real-format fixtures;
- malformed inputs;
- empty results;
- duplicate findings;
- unusual package paths;
- version compatibility fixtures.

Expected normalized observations are snapshotted.

## Trivy adapter v1

The initial implementation accepts Trivy JSON SchemaVersion 2 and maps:

- vulnerability records from `os-pkgs` and `lang-pkgs`;
- `FAIL` misconfiguration records (PASS and EXCEPTION records are omitted);
- package and file license records.

The server-provided context supplies the immutable repository revision or
artifact/image digest. Mutable report tags and names remain display data.
Vulnerability component identity prefers a valid canonical PURL, then an
encoded ecosystem/package identity. Explicit PURL versions must agree with
`InstalledVersion`. License text is not retained. Only validated HTTP(S)
references are emitted, and identity fields preserve their source spelling
except for the documented PURL canonicalization.

Trivy's license records do not provide an installed package version in the
fields consumed here. The adapter stores `installedVersion: null` and does not
infer a versioned component identity. Package licenses require a known
ecosystem and package name; file licenses use their explicit file path.

Trivy secret observations come from typed safe records in the server-owned
Scan manifest, supplied through `AdapterContext.secret_projection`. The context
report digest identifies retained bytes; the original digest and size identify
the submitted report. Raw positive Secrets are never trusted as adapter input.
The dedicated HMAC key is absent from adapter context. No finding type is
authoritative, so empty or missing results remain non-authoritative. See the
[secret projection contract](secret-projection.md) for admission and provenance.

## SARIF adapter

SARIF requires mapping tool/rule/location into misconfiguration/static-analysis style observations.

SARIF itself does not imply all results are vulnerabilities.

Tool identity remains in observation metadata.

## CycloneDX/SPDX

These are primarily inventory/SBOM adapters, not scanner findings by default.

CycloneDX JSON 1.4–1.6 (`cyclonedx-json-v1`, `cyclonedx-json-v2`) and SPDX JSON 2.2–2.3 (`spdx-json-v1`) are implemented; see [SBOMs, components and occurrences](sbom-components.md).

They populate:

- components;
- component occurrences;
- dependency relationships;
- license metadata.

Vulnerability extensions may be handled explicitly if supported.

## Third-party adapter isolation

Initially adapters ship as trusted built-in code.

Do not load arbitrary plugin code uploaded through UI.

A future plugin model requires separate trust/sandbox design.

## Adding an adapter checklist

1. ADR only if new architectural capability required.
2. Define format/capabilities.
3. Implement parser.
4. Add golden fixtures.
5. Add normalization tests.
6. Add size/fuzz tests.
7. Document resolution scope.
8. Add adapter version.
9. Validate demo/test evidence.
10. Update compatibility documentation.

## Backward compatibility

Historical evidence remains parseable by the adapter version that created observations where feasible.

If old adapter code is removed, preserve normalized observations and raw evidence; reprocessing may require migration tooling.

## Performance

Adapter benchmark metrics:

- bytes/sec;
- memory peak;
- observations/sec;
- malformed input behavior.

Set resource limits in worker.

## Security review

Adapters parse attacker-controlled input.

Review for:

- unsafe deserialization;
- recursion/depth;
- regex DoS;
- zip/archive bombs;
- path traversal;
- accidental secret logging.
