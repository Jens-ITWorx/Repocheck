import { ARTIFACT_CATALOGUE_PAGE_SIZE, artifactCatalogueSearch, readArtifactCatalogueEnvelope, readArtifactCatalogueSearch, readReleaseEvaluation, type ReleaseEvaluation } from './releases.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const PASSPORT_EXPORT_MAX_BYTES = 2 * 1024 * 1024;
export const PASSPORT_PAGE_SIZE = ARTIFACT_CATALOGUE_PAGE_SIZE;
export const PASSPORT_SECTIONS = ['scans', 'sbom', 'provenance', 'trust', 'source', 'build', 'materials', 'tests', 'exceptions'] as const;
export type PassportSection = (typeof PASSPORT_SECTIONS)[number];
export interface PassportSummary {
  passportId: string; artifactDigest: string; evaluationId: string; createdAt: string;
  manifestDigest: string; decision: 'pass' | 'warn' | 'block'; version: string; gapCount: number;
}
export interface SecurityPassport extends PassportSummary {
  actorType: 'user' | 'service'; actorId: string; evaluation: ReleaseEvaluation;
  sbomEvidenceId: string | null;
  sections: { section: PassportSection; state: 'retained' | 'unknown' | 'unsupported' }[];
  gaps: { section: string; reason: string }[];
  evidenceReferences: { evidenceId: string; digest: string; sizeBytes: number; evidenceClass: string }[];
  manifest: Record<string, unknown>;
}
function record(value: unknown): value is Record<string, unknown> { return typeof value === 'object' && value !== null && !Array.isArray(value); }
function uuid(value: unknown): value is string { return typeof value === 'string' && UUID.test(value); }
function digest(value: unknown): value is string { return typeof value === 'string' && DIGEST.test(value); }
function instant(value: unknown): value is string { return typeof value === 'string' && value.length <= 64 && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value)); }
function text(value: unknown, max: number): value is string { return typeof value === 'string' && value.length > 0 && value.length <= max; }
function count(value: unknown): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0; }
function summary(raw: unknown): PassportSummary | null {
  if (!record(raw) || !uuid(raw.passportId) || !uuid(raw.evaluationId) || !digest(raw.artifactDigest) || !digest(raw.manifestDigest) || !instant(raw.createdAt)) return null;
  if (!(raw.decision === 'pass' || raw.decision === 'warn' || raw.decision === 'block') || !text(raw.version, 64) || !count(raw.gapCount) || raw.gapCount > 100) return null;
  return { passportId: raw.passportId, evaluationId: raw.evaluationId, artifactDigest: raw.artifactDigest, manifestDigest: raw.manifestDigest,
    createdAt: raw.createdAt, decision: raw.decision, version: raw.version, gapCount: raw.gapCount };
}
export function readPassports(raw: unknown, artifactDigest: string | null = null, evaluationId: string | null = null): { items: PassportSummary[]; nextOffset: number | null } | null {
  if (!record(raw) || raw.schemaVersion !== 'security-passport-list-v1' || !Array.isArray(raw.items) || raw.items.length > 100 || !(raw.nextOffset === null || count(raw.nextOffset) && raw.nextOffset <= 100000)) return null;
  if ((raw.evaluationId ?? null) !== evaluationId ||
      (evaluationId !== null && (raw.items.length > 1 || raw.nextOffset !== null))) return null;
  const items = raw.items.map(summary);
  if (items.some(item => item === null || artifactDigest !== null && item.artifactDigest !== artifactDigest
      || evaluationId !== null && item.evaluationId !== evaluationId)) return null;
  const checked = items as PassportSummary[];
  if (new Set(checked.map(item => item.passportId)).size !== checked.length) return null;
  return { items: checked, nextOffset: raw.nextOffset };
}

export function readPassportCataloguePage(raw: unknown, artifactDigest: string | null, offset: number) {
  const bounded = readArtifactCatalogueEnvelope(raw, offset);
  if (!bounded) return null;
  const page = readPassports(bounded.envelope, artifactDigest);
  return page ? { ...page, atLimit: bounded.atLimit } : null;
}
export function passportCataloguePage(artifactDigest: string | null, offset: number): string {
  const query = artifactCatalogueSearch(artifactDigest, offset);
  return query ? `/passports?${query}` : '/passports';
}

export function passportDetailPage(
  { passportId, manifestDigest }: Pick<PassportSummary, 'passportId' | 'manifestDigest'>,
  catalogue?: { digest: string | null; offset: number },
): string {
  const params = new URLSearchParams({ manifestDigest });
  if (catalogue) {
    const query = artifactCatalogueSearch(catalogue.digest, catalogue.offset);
    if (query) params.set('catalogue', query);
  }
  return `/passports/${encodeURIComponent(passportId)}?${params}`;
}

export function readPassportCatalogueReturn(value: string | string[] | undefined): string {
  const query = readArtifactCatalogueSearch(value);
  return query ? `/passports?${query}` : '/passports';
}

export function readPassportManifestSelector(value: string | string[] | undefined): string | undefined | null {
  if (value === undefined) return undefined;
  return digest(value) ? value : null;
}

export function readPassport(raw: unknown, expectedId?: string, organisationId?: string, expectedManifestDigest?: string): SecurityPassport | null {
  if (!record(raw) || raw.schemaVersion !== 'security-passport-v1' || !uuid(raw.passportId) || expectedId !== undefined && raw.passportId !== expectedId) return null;
  if (!uuid(raw.evaluationId) || !digest(raw.artifactDigest) || !digest(raw.manifestDigest) || !instant(raw.createdAt)) return null;
  if (expectedManifestDigest !== undefined && raw.manifestDigest !== expectedManifestDigest) return null;
  if (!record(raw.createdBy) || !(raw.createdBy.actorType === 'user' || raw.createdBy.actorType === 'service') || !uuid(raw.createdBy.actorId)) return null;
  const manifest = raw.manifest;
  if (!record(manifest) || manifest.schemaVersion !== 'security-passport-manifest-v1' || manifest.artifactDigest !== raw.artifactDigest) return null;
  if (!uuid(manifest.organisationId) || organisationId !== undefined && manifest.organisationId !== organisationId || manifest.rawEvidenceAvailability !== 'not_checked') return null;
  if (!record(manifest.issuance) || manifest.issuance.passportId !== raw.passportId || manifest.issuance.createdAt !== raw.createdAt || !record(manifest.issuance.createdBy)) return null;
  if (manifest.issuance.createdBy.actorId !== raw.createdBy.actorId || manifest.issuance.createdBy.actorType !== raw.createdBy.actorType) return null;
  const evaluation = readReleaseEvaluation(manifest.evaluation, raw.evaluationId);
  if (!evaluation || evaluation.artifactDigest !== raw.artifactDigest || !record(manifest.sections) || !Array.isArray(manifest.gaps) || manifest.gaps.length > 100) return null;
  if (!record(manifest.policyDefinition) || manifest.policyDefinition.kind !== 'release' || manifest.policyDefinition.version !== evaluation.version) return null;
  if (!Array.isArray(manifest.evidenceReferences) || manifest.evidenceReferences.length > 3) return null;
  const references = new Set<string>();
  const evidenceReferences: SecurityPassport['evidenceReferences'] = [];
  for (const reference of manifest.evidenceReferences) {
    if (!record(reference) || !uuid(reference.evidenceId) || references.has(reference.evidenceId) || !digest(reference.digest) || !count(reference.sizeBytes) || !text(reference.evidenceClass, 64)) return null;
    references.add(reference.evidenceId);
    const { evidenceId, digest: referenceDigest, sizeBytes, evidenceClass } = reference;
    evidenceReferences.push({ evidenceId, digest: referenceDigest, sizeBytes, evidenceClass });
  }
  const sections: SecurityPassport['sections'] = [];
  for (const section of PASSPORT_SECTIONS) {
    const value = manifest.sections[section];
    if (!record(value) || !(value.state === 'retained' || value.state === 'unknown' || value.state === 'unsupported')) return null;
    sections.push({ section, state: value.state });
  }
  const gaps: SecurityPassport['gaps'] = [];
  for (const gap of manifest.gaps) {
    if (!record(gap) || !text(gap.section, 64) || !text(gap.reason, 160) || !/^[a-z0-9_]+$/.test(gap.section) || !/^[a-z0-9_]+$/.test(gap.reason)) return null;
    gaps.push({ section: gap.section, reason: gap.reason });
  }
  if (!consistentSections(manifest, evaluation, gaps)) return null;
  const sbom = manifest.sections.sbom;
  const sbomEvidenceId = record(sbom) && sbom.state === 'retained' && record(sbom.evidence) && uuid(sbom.evidence.evidenceId)
    ? sbom.evidence.evidenceId : null;
  return { passportId: raw.passportId, artifactDigest: raw.artifactDigest, evaluationId: raw.evaluationId, createdAt: raw.createdAt,
    manifestDigest: raw.manifestDigest, actorType: raw.createdBy.actorType, actorId: raw.createdBy.actorId,
    decision: evaluation.decision, version: evaluation.version, gapCount: gaps.length, evaluation, sbomEvidenceId,
    sections, gaps, evidenceReferences, manifest };
}

function consistentSections(manifest: Record<string, unknown>, evaluation: ReleaseEvaluation, gaps: SecurityPassport['gaps']): boolean {
  if (!record(manifest.sections) || !record(manifest.evaluation) || !record(manifest.evaluation.input) || !Array.isArray(manifest.evidenceReferences)) return false;
  const input = manifest.evaluation.input;
  const sections = manifest.sections;
  const references = manifest.evidenceReferences;
  const used = new Set<string>();
  const required = new Set<string>();
  const unknown = (section: string, reason: string): boolean => {
    required.add(`${section}:${reason}`);
    return record(sections[section]) && sections[section].state === 'unknown' && Object.keys(sections[section]).length === 1;
  };
  const bound = (name: string, key: string, id: string): Record<string, unknown> | null => {
    const section = sections[name];
    if (!record(section) || section.state !== 'retained' || section[key] !== id || section.artifactDigest !== evaluation.artifactDigest || !record(section.evidence)) return null;
    const evidence = section.evidence;
    const reference = references.find(item => record(item) && item.evidenceId === evidence.evidenceId);
    if (!record(reference) || Object.keys(evidence).length !== 4 || !['evidenceId', 'digest', 'sizeBytes', 'evidenceClass'].every(field => evidence[field] === reference[field])) return null;
    used.add(String(reference.evidenceId));
    return section;
  };
  if (evaluation.scanId === null) {
    if (!unknown('scans', 'no_retained_scan_in_evaluation')) return false;
  } else {
    const scan = bound('scans', 'scanId', evaluation.scanId);
    if (!scan || scan.completedAt !== evaluation.scanCompletedAt || !record(input.coverage) || !record(scan.coverage)) return false;
    for (const kind of ['vulnerability', 'secret', 'misconfiguration', 'license']) {
      const coverage = input.coverage[kind];
      if (coverage !== 'complete' && coverage !== 'unsupported' && coverage !== 'incomplete') return false;
      if (scan.coverage[kind] !== coverage) return false;
      if (coverage !== 'complete') required.add(`scans:coverage_${kind}_${coverage}`);
    }
  }
  if (evaluation.sbomId === null) {
    if (!unknown('sbom', 'no_retained_sbom_in_evaluation')) return false;
  } else if (!bound('sbom', 'sbomId', evaluation.sbomId)) return false;
  if (evaluation.trust === null) {
    if (!unknown('trust', 'trust_not_retained_in_evaluation') || !unknown('provenance', 'provenance_not_retained_in_evaluation')) return false;
  } else {
    const provenance = bound('provenance', 'provenanceId', evaluation.trust.provenanceId);
    const trust = sections.trust;
    if (!provenance || provenance.statementDigest !== evaluation.trust.statementDigest || !record(provenance.evidence) || provenance.evidence.evidenceId !== evaluation.trust.evidenceId || provenance.evidence.digest !== evaluation.trust.evidenceDigest) return false;
    if (!record(trust) || trust.state !== 'retained' || !record(trust.snapshot)) return false;
    try { if (canonical(trust.snapshot) !== canonical(evaluation.trust)) return false; } catch { return false; }
    if (evaluation.trust.verificationId === null) required.add('trust:no_retained_signature_verification');
    else if (evaluation.trust.verificationResult !== 'trusted') required.add('trust:retained_signature_not_trusted');
  }
  for (const name of ['source', 'build', 'materials']) if (!unknown(name, 'not_retained_in_release_input')) return false;
  if (!unknown('tests', 'no_retained_attributable_test_model')) return false;
  const exceptions = sections.exceptions;
  if (!record(exceptions) || exceptions.state !== 'retained' || !Array.isArray(exceptions.items) || !Array.isArray(input.findings)) return false;
  const expected: unknown[] = [];
  for (const finding of input.findings) {
    if (!record(finding) || !uuid(finding.findingId)) return false;
    if (finding.exception !== null) {
      if (!record(finding.exception) || !uuid(finding.exception.exceptionId) || !instant(finding.exception.expiresAt)) return false;
      expected.push({ findingId: finding.findingId, exceptionId: finding.exception.exceptionId, expiresAt: finding.exception.expiresAt });
    }
  }
  try { if (canonical(exceptions.items) !== canonical(expected)) return false; } catch { return false; }
  if (references.length !== used.size) return false;
  if (used.size > 0) required.add('evidence:raw_evidence_availability_not_checked');
  if (evaluation.findingsTruncated) required.add('scans:evaluation_findings_truncated');
  const observed = new Set(gaps.map(gap => `${gap.section}:${gap.reason}`));
  return observed.size === gaps.length && observed.size === required.size && [...required].every(gap => observed.has(gap));
}
export function passportListPath(artifactDigest: string | null, offset: number, evaluationId: string | null = null): string {
  const params = new URLSearchParams({ limit: String(PASSPORT_PAGE_SIZE), offset: String(offset) });
  if (artifactDigest) params.set('artifactDigest', artifactDigest);
  if (evaluationId !== null) params.set('evaluationId', evaluationId);
  return `/api/v1/passports?${params}`;
}
export function issuePassportBody(evaluationId: string): Record<string, unknown> {
  if (!uuid(evaluationId)) throw new Error('A retained release decision is required.');
  return { schemaVersion: 'security-passport-request-v1', evaluationId };
}

/** Schema-controlled JSON has ASCII field names and integer counters only. */
function canonical(value: unknown, depth = 0): string {
  if (depth > 32) throw new Error('Passport nesting exceeds the export profile.');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isSafeInteger(value)) return JSON.stringify(value);
  if (Array.isArray(value) && value.length <= 1000) return `[${value.map(item => canonical(item, depth + 1)).join(',')}]`;
  if (record(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key], depth + 1)}`).join(',')}}`;
  throw new Error('Passport has unsupported export values.');
}

async function canonicalDigest(value: unknown): Promise<string> {
  const bytes = new TextEncoder().encode(canonical(value));
  if (bytes.byteLength > PASSPORT_EXPORT_MAX_BYTES) throw new Error('Passport exceeds the export profile.');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return `sha256:${Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('')}`;
}

export async function verifyPassportManifest(expected: SecurityPassport): Promise<boolean> {
  try {
    const [definitionDigest, manifestDigest] = await Promise.all([
      canonicalDigest(expected.manifest.policyDefinition),
      canonicalDigest(expected.manifest),
    ]);
    return definitionDigest === expected.evaluation.definitionDigest && manifestDigest === expected.manifestDigest;
  } catch { return false; }
}

export async function verifyPassportExport(bytes: Uint8Array<ArrayBuffer>, expected: SecurityPassport): Promise<boolean> {
  try {
    if (bytes.byteLength === 0 || bytes.byteLength > PASSPORT_EXPORT_MAX_BYTES) return false;
    const original = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const envelope = {
      schemaVersion: 'security-passport-v1', passportId: expected.passportId,
      artifactDigest: expected.artifactDigest, evaluationId: expected.evaluationId, createdAt: expected.createdAt,
      createdBy: { actorType: expected.actorType, actorId: expected.actorId }, manifestDigest: expected.manifestDigest,
      manifest: expected.manifest,
    };
    if (original !== canonical(envelope)) return false;
    return await verifyPassportManifest(expected);
  } catch { return false; }
}
