import { passportDetailPage, type PassportSummary } from './passports.ts';

export interface PassportEvidenceBinding {
  passportId: string; passportManifestDigest: string; artifactDigest: string; organisationId: string; evaluationId: string;
}
export interface PassportEvidenceSummary {
  snapshotId: string; passportId: string; artifactDigest: string; createdAt: string;
  manifestDigest: string; verifiedEvidenceCount: number; gapCount: number;
}
export type PassportEvidenceSelection = Pick<PassportEvidenceSummary, 'snapshotId' | 'manifestDigest'>;

export function readPassportEvidenceSelection(snapshotId: unknown, manifestDigest: unknown): PassportEvidenceSelection | null | undefined {
  if (snapshotId === undefined && manifestDigest === undefined) return undefined;
  return uuid(snapshotId) && hash(manifestDigest) ? { snapshotId, manifestDigest } : null;
}

export function passportEvidencePage(parent: Pick<PassportSummary, 'passportId' | 'manifestDigest'>, snapshot: PassportEvidenceSelection): string {
  const selector = new URLSearchParams({ evidenceSnapshotId: snapshot.snapshotId, evidenceManifestDigest: snapshot.manifestDigest });
  return `${passportDetailPage(parent)}&${selector}#passport-evidence-title`;
}
type Actor = { actorType: 'user'; actorId: string };
type Evidence = { evidenceId: string; digest: string; sizeBytes: number; evidenceClass: string };
type Build = { state: 'unknown' } | { state: 'retained'; authority: 'provenance_claims'; builderIdDigest: string | null; buildTypeDigest: string | null; invocationIdDigest: string | null; startedAt: string | null; finishedAt: string | null };
type Materials = { state: 'unknown' } | { state: 'retained'; authority: 'provenance_claims'; count: number; truncated: boolean; items: { uriDigest: string | null; sha256: string | null }[] };
export interface PassportEvidenceSnapshot extends Omit<PassportEvidenceBinding, 'evaluationId'> {
  schemaVersion: 'security-passport-evidence-snapshot-v1'; snapshotId: string; createdAt: string;
  createdBy: Actor; manifestDigest: string;
  manifest: {
    schemaVersion: 'security-passport-evidence-manifest-v1'; organisationId: string; artifactDigest: string;
    passport: { passportId: string; manifestDigest: string; evaluationId: string };
    issuance: { snapshotId: string; createdAt: string; createdBy: Actor };
    rawEvidenceAvailability: { state: 'verified_at_issue'; verifiedAt: string };
    evidenceReferences: Evidence[];
    provenance: null | { provenanceId: string; statementDigest: string; evidenceId: string; subjectBinding: 'statement_subject' | 'uploader_declared'; predicateType: string; parserVersion: string; trust: Record<string, unknown> };
    build: Build; materials: Materials; gaps: { section: string; reason: string }[];
  };
}
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH = /^sha256:[0-9a-f]{64}$/;
export const PASSPORT_EVIDENCE_MAX_BYTES = 2 * 1024 * 1024;
function record(v: unknown): v is Record<string, unknown> { return typeof v === 'object' && v !== null && !Array.isArray(v); }
function keys(v: Record<string, unknown>, names: string): boolean { const all = names.split(' '); return Object.keys(v).length === all.length && all.every(k => Object.hasOwn(v, k)); }
function uuid(v: unknown): v is string { return typeof v === 'string' && v.length === 36 && UUID.test(v); }
function hash(v: unknown): v is string { return typeof v === 'string' && v.length === 71 && HASH.test(v); }
function count(v: unknown, max: number): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= max; }
function text(v: unknown, max: number): v is string { return typeof v === 'string' && v.length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v); }
function instant(v: unknown): v is string {
  if (typeof v !== 'string' || v.length !== 27 || v.startsWith('0000') || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v)) return false;
  const millis = `${v.slice(0, 23)}Z`;
  return Number.isFinite(Date.parse(millis)) && new Date(millis).toISOString() === millis;
}
function actor(v: unknown): v is Actor { return record(v) && keys(v, 'actorType actorId') && v.actorType === 'user' && uuid(v.actorId); }
function nullableHash(v: unknown): v is string | null { return v === null || hash(v); }
function nullableTime(v: unknown): v is string | null { return v === null || instant(v); }
function canonical(v: unknown, depth = 0): string {
  if (depth > 32) throw new Error('Evidence snapshot exceeds the JSON profile.');
  if (v === null || typeof v === 'string' || typeof v === 'boolean' || typeof v === 'number' && Number.isSafeInteger(v)) return JSON.stringify(v);
  if (Array.isArray(v) && v.length <= 1000) return `[${v.map(item => canonical(item, depth + 1)).join(',')}]`;
  if (record(v)) return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k], depth + 1)}`).join(',')}}`;
  throw new Error('Unsupported snapshot value.');
}
async function digest(v: unknown): Promise<string> {
  const bytes = new TextEncoder().encode(canonical(v));
  const result = await crypto.subtle.digest('SHA-256', bytes);
  return `sha256:${Array.from(new Uint8Array(result), b => b.toString(16).padStart(2, '0')).join('')}`;
}
function bindingValid(b: PassportEvidenceBinding): boolean { return uuid(b.passportId) && hash(b.passportManifestDigest) && hash(b.artifactDigest) && uuid(b.organisationId) && uuid(b.evaluationId); }
export function passportEvidencePath(passportId: string, snapshotId?: string): string {
  if (!uuid(passportId) || snapshotId !== undefined && !uuid(snapshotId)) throw new Error('A canonical Passport and snapshot UUID are required.');
  return `/api/v1/passports/${passportId}/evidence-snapshots${snapshotId === undefined ? '' : `/${snapshotId}`}`;
}
export function passportEvidenceListPath(passportId: string, offset: number): string {
  if (!count(offset, 100000)) throw new Error('Invalid snapshot offset.');
  return `${passportEvidencePath(passportId)}?limit=25&offset=${offset}`;
}
export function passportEvidenceRequest(requestId: string) {
  if (!uuid(requestId)) throw new Error('A stable request UUID is required.');
  return { schemaVersion: 'security-passport-evidence-snapshot-request-v1', requestId } as const;
}
export function readPassportEvidenceList(raw: unknown, expected: PassportEvidenceBinding, offset = 0): { items: PassportEvidenceSummary[]; nextOffset: number | null } | null {
  if (!bindingValid(expected) || !record(raw) || !keys(raw, 'schemaVersion organisationId items nextOffset') || raw.schemaVersion !== 'security-passport-evidence-snapshot-list-v1' || raw.organisationId !== expected.organisationId || !Array.isArray(raw.items) || raw.items.length > 25 || !(raw.nextOffset === null || count(raw.nextOffset, 100000) && raw.nextOffset > offset)) return null;
  const items: PassportEvidenceSummary[] = [];
  for (const item of raw.items) {
    if (!record(item) || !keys(item, 'snapshotId passportId artifactDigest createdAt manifestDigest verifiedEvidenceCount gapCount') || !uuid(item.snapshotId) || item.passportId !== expected.passportId || item.artifactDigest !== expected.artifactDigest || !instant(item.createdAt) || !hash(item.manifestDigest) || !count(item.verifiedEvidenceCount, 3) || !count(item.gapCount, 100) || items.some(v => v.snapshotId === item.snapshotId)) return null;
    items.push({ snapshotId: item.snapshotId, passportId: expected.passportId, artifactDigest: expected.artifactDigest, createdAt: item.createdAt, manifestDigest: item.manifestDigest, verifiedEvidenceCount: item.verifiedEvidenceCount, gapCount: item.gapCount });
  }
  return { items, nextOffset: raw.nextOffset };
}

// The trust object is retained historical metadata, never current execution authority.
function trust(v: unknown): v is Record<string, unknown> {
  if (!record(v) || !keys(v, 'provenanceId evidenceId statementDigest evidenceDigest subjectBinding builderIdDigest verificationId verificationResult signatureValid verifiedAt verifierVersion trustRootId keyId rootState rootBuilderAllowed rootKeyMatches')) return false;
  if (!uuid(v.provenanceId) || !uuid(v.evidenceId) || !hash(v.statementDigest) || !hash(v.evidenceDigest) || !(v.subjectBinding === 'statement_subject' || v.subjectBinding === 'uploader_declared') || !nullableHash(v.builderIdDigest)) return false;
  if (!(v.verificationId === null || uuid(v.verificationId)) || !(v.verificationResult === null || v.verificationResult === 'trusted' || v.verificationResult === 'untrusted' || v.verificationResult === 'unverified') || !nullableTime(v.verifiedAt) || !(v.verifierVersion === null || text(v.verifierVersion, 64))) return false;
  if (!(v.trustRootId === null || uuid(v.trustRootId)) || !nullableHash(v.keyId) || !(v.rootState === null || typeof v.rootState === 'string' && ['active', 'key_revoked', 'key_expired', 'key_not_yet_valid', 'missing'].includes(v.rootState)) || typeof v.signatureValid !== 'boolean' || typeof v.rootBuilderAllowed !== 'boolean' || typeof v.rootKeyMatches !== 'boolean') return false;
  if ((v.verificationId === null) !== (v.verifiedAt === null) || (v.verificationId === null) !== (v.verifierVersion === null) || (v.verificationId === null) !== (v.verificationResult === null)) return false;
  if (v.verificationId === null && (v.signatureValid || v.trustRootId !== null || v.keyId !== null)) return false;
  if ((v.trustRootId === null) !== (v.keyId === null) || (v.trustRootId === null) !== (v.rootState === null) || v.trustRootId === null && (v.rootBuilderAllowed || v.rootKeyMatches)) return false;
  return v.verificationResult !== 'trusted' || v.signatureValid && v.trustRootId !== null;
}

export function readPassportEvidenceSnapshot(raw: unknown, expected: PassportEvidenceBinding, snapshotId?: string, expectedManifestDigest?: string): PassportEvidenceSnapshot | null {
  if (!bindingValid(expected) || !record(raw) || !keys(raw, 'schemaVersion snapshotId passportId organisationId artifactDigest passportManifestDigest createdAt createdBy manifestDigest manifest') || raw.schemaVersion !== 'security-passport-evidence-snapshot-v1' || !uuid(raw.snapshotId) || snapshotId !== undefined && raw.snapshotId !== snapshotId || raw.passportId !== expected.passportId || raw.organisationId !== expected.organisationId || raw.artifactDigest !== expected.artifactDigest || raw.passportManifestDigest !== expected.passportManifestDigest || !instant(raw.createdAt) || !actor(raw.createdBy) || !hash(raw.manifestDigest)) return null;
  if (expectedManifestDigest !== undefined && raw.manifestDigest !== expectedManifestDigest) return null;
  const m = raw.manifest;
  if (!record(m) || !keys(m, 'schemaVersion organisationId artifactDigest passport issuance rawEvidenceAvailability evidenceReferences provenance build materials gaps') || m.schemaVersion !== 'security-passport-evidence-manifest-v1' || m.organisationId !== expected.organisationId || m.artifactDigest !== expected.artifactDigest) return null;
  if (!record(m.passport) || !keys(m.passport, 'passportId manifestDigest evaluationId') || m.passport.passportId !== expected.passportId || m.passport.manifestDigest !== expected.passportManifestDigest || m.passport.evaluationId !== expected.evaluationId) return null;
  if (!record(m.issuance) || !keys(m.issuance, 'snapshotId createdAt createdBy') || m.issuance.snapshotId !== raw.snapshotId || m.issuance.createdAt !== raw.createdAt || !actor(m.issuance.createdBy) || m.issuance.createdBy.actorId !== raw.createdBy.actorId) return null;
  if (!record(m.rawEvidenceAvailability) || !keys(m.rawEvidenceAvailability, 'state verifiedAt') || m.rawEvidenceAvailability.state !== 'verified_at_issue' || m.rawEvidenceAvailability.verifiedAt !== raw.createdAt) return null;
  if (!Array.isArray(m.evidenceReferences) || m.evidenceReferences.length > 3) return null;
  const refs: Evidence[] = []; let total = 0;
  for (const r of m.evidenceReferences) {
    if (!record(r) || !keys(r, 'evidenceId digest sizeBytes evidenceClass') || !uuid(r.evidenceId) || !hash(r.digest) || !count(r.sizeBytes, 16 * 1024 * 1024) || !text(r.evidenceClass, 64) || !['raw_scan_report', 'sbom', 'attestation', 'provenance', 'export'].includes(r.evidenceClass) || refs.length > 0 && refs[refs.length - 1].evidenceId >= r.evidenceId) return null;
    total += r.sizeBytes; if (total > 16 * 1024 * 1024) return null;
    refs.push({ evidenceId: r.evidenceId, digest: r.digest, sizeBytes: r.sizeBytes, evidenceClass: r.evidenceClass });
  }
  let provenance: PassportEvidenceSnapshot['manifest']['provenance'] = null;
  if (m.provenance !== null) {
    const p = m.provenance;
    if (!record(p) || !keys(p, 'provenanceId statementDigest evidenceId subjectBinding predicateType parserVersion trust') || !uuid(p.provenanceId) || !hash(p.statementDigest) || !uuid(p.evidenceId) || !(p.subjectBinding === 'statement_subject' || p.subjectBinding === 'uploader_declared') || !(p.predicateType === 'https://slsa.dev/provenance/v1' || p.predicateType === 'https://slsa.dev/provenance/v0.2') || p.parserVersion !== 'provenance-v1' || !trust(p.trust)) return null;
    const ref = refs.find(r => r.evidenceId === p.evidenceId);
    if (!ref || p.trust.provenanceId !== p.provenanceId || p.trust.evidenceId !== p.evidenceId || p.trust.statementDigest !== p.statementDigest || p.trust.evidenceDigest !== ref.digest || p.trust.subjectBinding !== p.subjectBinding) return null;
    provenance = { provenanceId: p.provenanceId, statementDigest: p.statementDigest, evidenceId: p.evidenceId, subjectBinding: p.subjectBinding, predicateType: p.predicateType, parserVersion: p.parserVersion, trust: p.trust };
  }
  if (!record(m.build) || !record(m.materials)) return null;
  let build: Build; let materials: Materials;
  if (provenance === null) {
    if (!keys(m.build, 'state') || m.build.state !== 'unknown' || !keys(m.materials, 'state') || m.materials.state !== 'unknown') return null;
    build = { state: 'unknown' }; materials = { state: 'unknown' };
  } else {
    const b = m.build; const a = m.materials;
    if (!keys(b, 'state authority builderIdDigest buildTypeDigest invocationIdDigest startedAt finishedAt') || b.state !== 'retained' || b.authority !== 'provenance_claims' || !nullableHash(b.builderIdDigest) || !nullableHash(b.buildTypeDigest) || !nullableHash(b.invocationIdDigest) || !nullableTime(b.startedAt) || !nullableTime(b.finishedAt) || b.startedAt !== null && b.finishedAt !== null && b.startedAt > b.finishedAt) return null;
    if (b.builderIdDigest !== provenance.trust.builderIdDigest) return null;
    if (!keys(a, 'state authority count truncated items') || a.state !== 'retained' || a.authority !== 'provenance_claims' || !count(a.count, 500) || typeof a.truncated !== 'boolean' || !Array.isArray(a.items) || a.items.length !== a.count) return null;
    const items: { uriDigest: string | null; sha256: string | null }[] = [];
    for (const item of a.items) {
      if (!record(item) || !keys(item, 'uriDigest sha256') || !nullableHash(item.uriDigest) || !nullableHash(item.sha256)) return null;
      items.push({ uriDigest: item.uriDigest, sha256: item.sha256 });
    }
    build = { state: 'retained', authority: 'provenance_claims', builderIdDigest: b.builderIdDigest, buildTypeDigest: b.buildTypeDigest, invocationIdDigest: b.invocationIdDigest, startedAt: b.startedAt, finishedAt: b.finishedAt };
    materials = { state: 'retained', authority: 'provenance_claims', count: a.count, truncated: a.truncated, items };
  }
  if (!Array.isArray(m.gaps) || m.gaps.length > 100) return null;
  const gaps: { section: string; reason: string }[] = [];
  for (const g of m.gaps) {
    if (!record(g) || !keys(g, 'section reason') || !text(g.section, 64) || !text(g.reason, 160) || !/^[a-z_]+$/.test(g.section) || !/^[a-z0-9_]+$/.test(g.reason) || gaps.some(v => v.section === g.section && v.reason === g.reason)) return null;
    gaps.push({ section: g.section, reason: g.reason });
  }
  const required = [{ section: 'source', reason: 'not_retained_source_binding' }, { section: 'tests', reason: 'no_retained_attributable_test_model' }, ...(provenance === null ? ['provenance', 'build', 'materials'].map(section => ({ section, reason: 'no_retained_provenance' })) : []), ...(materials.state === 'retained' && materials.truncated ? [{ section: 'materials', reason: 'provenance_materials_truncated' }] : [])];
  if (required.some(g => !gaps.some(v => v.section === g.section && v.reason === g.reason))) return null;
  if (refs.length === 0 && !gaps.some(g => g.section === 'evidence' && g.reason === 'no_retained_evidence_references')) return null;
  if (provenance !== null && provenance.trust.verificationResult !== 'trusted' && !gaps.some(g => g.section === 'trust' && g.reason === 'retained_signature_not_trusted')) return null;
  const manifest: PassportEvidenceSnapshot['manifest'] = { schemaVersion: 'security-passport-evidence-manifest-v1', organisationId: expected.organisationId, artifactDigest: expected.artifactDigest, passport: { passportId: expected.passportId, manifestDigest: expected.passportManifestDigest, evaluationId: expected.evaluationId }, issuance: { snapshotId: raw.snapshotId, createdAt: raw.createdAt, createdBy: raw.createdBy }, rawEvidenceAvailability: { state: 'verified_at_issue', verifiedAt: raw.createdAt }, evidenceReferences: refs, provenance, build, materials, gaps };
  const result: PassportEvidenceSnapshot = {
    schemaVersion: 'security-passport-evidence-snapshot-v1', passportId: expected.passportId,
    passportManifestDigest: expected.passportManifestDigest, artifactDigest: expected.artifactDigest, organisationId: expected.organisationId,
    snapshotId: raw.snapshotId, createdAt: raw.createdAt, createdBy: raw.createdBy, manifestDigest: raw.manifestDigest, manifest,
  };
  try { if (new TextEncoder().encode(canonical(result)).byteLength > PASSPORT_EVIDENCE_MAX_BYTES) return null; } catch { return null; }
  return result;
}
export async function verifyPassportEvidenceSnapshot(snapshot: PassportEvidenceSnapshot): Promise<boolean> {
  try { return await digest(snapshot.manifest) === snapshot.manifestDigest; } catch { return false; }
}
export async function verifyPassportEvidenceExport(bytes: Uint8Array<ArrayBuffer>, expected: PassportEvidenceSnapshot, binding: PassportEvidenceBinding): Promise<boolean> {
  try {
    if (bytes.byteLength > PASSPORT_EVIDENCE_MAX_BYTES) return false;
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const raw: unknown = JSON.parse(text);
    const read = readPassportEvidenceSnapshot(raw, binding, expected.snapshotId);
    return read !== null && text === canonical(read) && canonical(read) === canonical(expected) && await verifyPassportEvidenceSnapshot(read);
  } catch { return false; }
}
