# Trivy adapter fixtures

These fixtures are synthetic, sanitized examples shaped from Trivy's exported
JSON fields at commit [`3683d7d497b60084057f8b332176a32b75cb473a`](https://github.com/aquasecurity/trivy/tree/3683d7d497b60084057f8b332176a32b75cb473a).
They are not output from an executed Trivy scan and do not represent real
findings or credentials. The positive-secret fixture contains only an explicit
fake canary string so the parser's fail-closed behavior can be tested safely.

The source shapes follow the pinned upstream definitions for [`Report` and
`Result`](https://github.com/aquasecurity/trivy/blob/3683d7d497b60084057f8b332176a32b75cb473a/pkg/types/report.go),
[`DetectedVulnerability`](https://github.com/aquasecurity/trivy/blob/3683d7d497b60084057f8b332176a32b75cb473a/pkg/types/vulnerability.go),
[`DetectedMisconfiguration`](https://github.com/aquasecurity/trivy/blob/3683d7d497b60084057f8b332176a32b75cb473a/pkg/types/misconfiguration.go),
[`DetectedLicense`](https://github.com/aquasecurity/trivy/blob/3683d7d497b60084057f8b332176a32b75cb473a/pkg/types/license.go),
[`SecretFinding`](https://github.com/aquasecurity/trivy/blob/3683d7d497b60084057f8b332176a32b75cb473a/pkg/fanal/types/secret.go),
and [`CauseMetadata` / `PolicyMetadata`](https://github.com/aquasecurity/trivy/blob/3683d7d497b60084057f8b332176a32b75cb473a/pkg/fanal/types/misconf.go).
The official [JSON reporting guide](https://trivy.dev/docs/dev/guide/configuration/reporting/)
notes that vulnerability fields may be empty and that secret/license JSON
sections contain findings only. Accordingly, empty or absent collections in
these fixtures never claim authoritative clean coverage.

The repository pair contains duplicate and reversed vulnerability records to
exercise deterministic merge and fingerprint behavior across input order. The
separate PURL mismatch fixture verifies that an explicit package URL version
cannot contradict `InstalledVersion`. The mixed report includes FAIL, PASS,
and EXCEPTION configuration records, package and file licenses, and canary
strings in fields that must not reach normalized output.

Image and repository metadata deliberately contain synthetic digest or commit
values that differ from the trusted subject passed in `AdapterContext`; the
normalized subject must come from that context, not from report-controlled
display or repository metadata.

`exact-identity-values.json` carries boundary spaces and delimiter characters
in identity-bearing text, including a PURL that must not become valid by
trimming. Its expected output preserves the exact source identity values and
percent-encodes fallback component parts to keep separators unambiguous.

Expected normalized JSON files are hand-derived from the adapter contract and
its documented fingerprint recipe; they are reviewed independently of parser
output rather than generated as snapshots from the implementation.
