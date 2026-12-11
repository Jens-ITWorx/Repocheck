# Compliance and Evidence Mapping

## Purpose

Repocheck is not a GRC suite, but the evidence it already produces can support security assurance and future compliance workflows.

The product should avoid fake "compliant" badges based on incomplete data.

## Principle

> Capture verifiable engineering evidence first; map it to frameworks second.

## Evidence classes

Repocheck can provide:

- asset/software inventory;
- SBOM;
- vulnerability history;
- remediation history;
- exception history;
- release policy decisions;
- build/source linkage;
- provenance;
- signatures;
- attestations;
- audit trail;
- agent/remediation attribution.

## SBOM

Support:

- CycloneDX;
- SPDX.

Use cases:

- component inventory;
- license visibility;
- vulnerability correlation;
- release evidence;
- supplier/customer exchange.

## VEX

VEX can communicate whether a known vulnerability affects a product context.

Repocheck's finding states can support generation/import workflows around:

- affected;
- not affected;
- fixed;
- under investigation.

A Repocheck "not affected" decision requires reason/evidence and must not be inferred merely from package absence in one unrelated scan.

## SLSA/provenance

Provenance evidence links:

```text
source revision
 -> build process
 -> artifact digest
```

Repocheck stores/verifies provenance where enabled and includes status in Security Passport.

Repocheck should not claim an SLSA level unless all requirements for that level are actually met.

## Sigstore/Cosign-style signatures

Evidence model supports:

- artifact signature;
- signer identity;
- verification timestamp;
- verification result;
- attestation payload digest.

Signature verification proves identity/integrity properties, not absence of vulnerabilities.

## EU Cyber Resilience Act

Potential future supporting evidence:

- product/component inventory;
- vulnerability monitoring;
- known exploited prioritization;
- remediation timestamps;
- release/security evidence;
- disclosure/decision audit trail.

Repocheck should assist operators with evidence and workflow, not make unsupported legal compliance determinations.

## NIST/secure development mappings

Future reports may map evidence to controls/practices such as:

- vulnerability management;
- secure build;
- component inventory;
- change control;
- security testing;
- remediation.

Mappings are informational unless formally assessed.

## Evidence export

Potential export package:

```text
security-passport.json
sbom.cdx.json
provenance.json
policy-evaluation.json
scan-summary.json
attestations/
signatures/
manifest.sha256
```

## Evidence manifest

Export manifest lists:

- file;
- SHA-256;
- evidence type;
- subject;
- generated/observed timestamp.

## Auditability

A compliance-oriented report should show:

- data freshness;
- missing evidence;
- exceptions;
- failed controls;
- source of each assertion.

Never convert "unknown" into "pass".

## Retention

Compliance/release evidence may require longer retention than operational scan reports.

Use retention classes.

## Future framework adapters

Framework-specific views should be separate mapping layers.

Core domain model remains framework-neutral.

This prevents CRA/NIST/SLSA-specific terminology from contaminating finding identity and remediation logic.

## Non-goals

V1 does not provide:

- legal advice;
- certification;
- automatic declaration of compliance;
- auditor sign-off;
- full policy/control library.

It provides trustworthy technical evidence that those processes may consume.
