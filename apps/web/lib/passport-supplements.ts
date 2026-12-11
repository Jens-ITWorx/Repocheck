import { canonicalEvidence, evidenceCount, evidenceDigest, evidenceGaps, evidenceHash, evidenceInstant, evidenceIssuer, evidenceKeys, evidenceRecord, evidenceUuid, readArtifactEvidence, type ArtifactEvidence } from './artifact-evidence.ts';
import { passportDetailPage, type PassportSummary } from './passports.ts';

export interface PassportSupplementBinding {
  passportId: string; passportManifestDigest: string; artifactDigest: string;
  organisationId: string; evaluationId: string; provenanceId: string | null;
}
export interface PassportSupplement {
  schemaVersion: 'security-passport-supplement-v1'; supplementId: string; passportId: string;
  organisationId: string; artifactDigest: string; passportManifestDigest: string; createdAt: string;
  createdBy: { actorType: 'user'; actorId: string }; manifestDigest: string;
  manifest: {
    schemaVersion: 'security-passport-supplement-manifest-v1'; organisationId: string; artifactDigest: string;
    passport: { passportId: string; manifestDigest: string; evaluationId: string };
    issuance: { supplementId: string; createdAt: string; createdBy: { actorType: 'user'; actorId: string } };
    artifactEvidence: ArtifactEvidence;
    evidenceReferences: { evidenceId: string; digest: string; sizeBytes: number; evidenceClass: 'attestation' }[];
    rawEvidenceAvailability: { state: 'verified_at_issue'; verifiedAt: string };
    authority: 'authenticated_registration_claim'; gaps: { section: string; reason: string }[];
  };
}
export type PassportSupplementSummary = Pick<PassportSupplement, 'supplementId' | 'passportId' | 'artifactDigest' | 'createdAt' | 'manifestDigest'>;
export type PassportSupplementSelection = Pick<PassportSupplement, 'supplementId' | 'manifestDigest'>;

export function readPassportSupplementSelection(id: unknown, manifest: unknown): PassportSupplementSelection | null | undefined {
  if (id === undefined && manifest === undefined) return undefined;
  return evidenceUuid(id) && evidenceDigest(manifest) ? { supplementId: id, manifestDigest: manifest } : null;
}

export function passportSupplementPage(parent: Pick<PassportSummary, 'passportId' | 'manifestDigest'>, supplement: PassportSupplementSelection): string {
  const selector = new URLSearchParams({ supplementId: supplement.supplementId, supplementManifestDigest: supplement.manifestDigest });
  return `${passportDetailPage(parent)}&${selector}#passport-supplements-title`;
}

export const PASSPORT_SUPPLEMENT_MAX_BYTES = 2 * 1024 * 1024;
function bindingValid(b: PassportSupplementBinding) { return evidenceUuid(b.passportId) && evidenceDigest(b.passportManifestDigest) && evidenceDigest(b.artifactDigest) && evidenceUuid(b.organisationId) && evidenceUuid(b.evaluationId) && (b.provenanceId === null || evidenceUuid(b.provenanceId)); }
export function passportSupplementPath(passportId: string, supplementId?: string): string {
  if (!evidenceUuid(passportId) || supplementId !== undefined && !evidenceUuid(supplementId)) throw new Error('Canonical Passport and supplement IDs are required.');
  return `/api/v1/passports/${passportId}/supplements${supplementId === undefined ? '' : `/${supplementId}`}`;
}
export function passportSupplementListPath(passportId: string, offset = 0): string {
  if (!evidenceCount(offset, 100000)) throw new Error('Invalid supplement offset.');
  return `${passportSupplementPath(passportId)}?limit=25&offset=${offset}`;
}
export function passportSupplementRequest(requestId: string, artifactEvidenceId: string) {
  if (![requestId, artifactEvidenceId].every(evidenceUuid)) throw new Error('Canonical stable request and evidence IDs are required.');
  return { schemaVersion: 'security-passport-supplement-request-v1', requestId, artifactEvidenceId } as const;
}
export function readPassportSupplement(raw: unknown, expected: PassportSupplementBinding, supplementId?: string, expectedManifestDigest?: string): PassportSupplement | null {
  if (!bindingValid(expected) || expected.provenanceId === null || !evidenceRecord(raw) || !evidenceKeys(raw, 'schemaVersion supplementId passportId organisationId artifactDigest passportManifestDigest createdAt createdBy manifestDigest manifest') || raw.schemaVersion !== 'security-passport-supplement-v1' || !evidenceUuid(raw.supplementId) || supplementId !== undefined && raw.supplementId !== supplementId || raw.passportId !== expected.passportId || raw.organisationId !== expected.organisationId || raw.artifactDigest !== expected.artifactDigest || raw.passportManifestDigest !== expected.passportManifestDigest || !evidenceInstant(raw.createdAt) || !evidenceIssuer(raw.createdBy) || raw.createdBy.actorType !== 'user' || !evidenceDigest(raw.manifestDigest)) return null;
  const m = raw.manifest;
  if (expectedManifestDigest !== undefined && raw.manifestDigest !== expectedManifestDigest) return null;
  if (!evidenceRecord(m) || !evidenceKeys(m, 'schemaVersion organisationId artifactDigest passport issuance artifactEvidence evidenceReferences rawEvidenceAvailability authority gaps') || m.schemaVersion !== 'security-passport-supplement-manifest-v1' || m.organisationId !== expected.organisationId || m.artifactDigest !== expected.artifactDigest || m.authority !== 'authenticated_registration_claim' || !evidenceGaps(m.gaps)) return null;
  if (!evidenceRecord(m.passport) || !evidenceKeys(m.passport, 'passportId manifestDigest evaluationId') || m.passport.passportId !== expected.passportId || m.passport.manifestDigest !== expected.passportManifestDigest || m.passport.evaluationId !== expected.evaluationId) return null;
  if (!evidenceRecord(m.issuance) || !evidenceKeys(m.issuance, 'supplementId createdAt createdBy') || m.issuance.supplementId !== raw.supplementId || m.issuance.createdAt !== raw.createdAt || !evidenceIssuer(m.issuance.createdBy) || m.issuance.createdBy.actorType !== 'user' || m.issuance.createdBy.actorId !== raw.createdBy.actorId) return null;
  const artifact = readArtifactEvidence(m.artifactEvidence, { organisationId: expected.organisationId, artifactDigest: expected.artifactDigest, provenanceId: expected.provenanceId });
  if (!artifact || artifact.createdAt > raw.createdAt || !Array.isArray(m.evidenceReferences) || m.evidenceReferences.length !== 1) return null;
  const ref = m.evidenceReferences[0];
  if (!evidenceRecord(ref) || !evidenceKeys(ref, 'evidenceId digest sizeBytes evidenceClass') || ref.evidenceId !== artifact.evidenceId || !evidenceDigest(ref.digest) || !evidenceCount(ref.sizeBytes, 1048576) || ref.evidenceClass !== 'attestation') return null;
  if (!evidenceRecord(m.rawEvidenceAvailability) || !evidenceKeys(m.rawEvidenceAvailability, 'state verifiedAt') || m.rawEvidenceAvailability.state !== 'verified_at_issue' || m.rawEvidenceAvailability.verifiedAt !== raw.createdAt) return null;
  const value = raw as unknown as PassportSupplement;
  try { if (new TextEncoder().encode(canonicalEvidence(value)).byteLength > PASSPORT_SUPPLEMENT_MAX_BYTES) return null; } catch { return null; }
  return value;
}
export async function verifyPassportSupplement(value: PassportSupplement): Promise<boolean> { try { return await evidenceHash(value.manifest) === value.manifestDigest; } catch { return false; } }
export async function verifyPassportSupplementExport(bytes: Uint8Array<ArrayBuffer>, expected: PassportSupplement, binding: PassportSupplementBinding): Promise<boolean> {
  try {
    if (bytes.byteLength > PASSPORT_SUPPLEMENT_MAX_BYTES) return false;
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const read = readPassportSupplement(JSON.parse(text), binding, expected.supplementId);
    return read !== null && text === canonicalEvidence(read) && text === canonicalEvidence(expected) && await verifyPassportSupplement(read);
  } catch { return false; }
}
export function readPassportSupplementList(raw: unknown, binding: PassportSupplementBinding, offset = 0): { items: PassportSupplementSummary[]; nextOffset: number | null } | null {
  if (!bindingValid(binding) || !evidenceCount(offset, 100000) || !evidenceRecord(raw) || !evidenceKeys(raw, 'schemaVersion organisationId items nextOffset') || raw.schemaVersion !== 'security-passport-supplement-list-v1' || raw.organisationId !== binding.organisationId || !Array.isArray(raw.items) || raw.items.length > 25) return null;
  if (!(raw.nextOffset === null || evidenceCount(raw.nextOffset, 100000) && raw.nextOffset === offset + 25 && raw.items.length === 25)) return null;
  const items: PassportSupplementSummary[] = [];
  for (const item of raw.items) {
    if (!evidenceRecord(item) || !evidenceKeys(item, 'supplementId passportId artifactDigest createdAt manifestDigest') || !evidenceUuid(item.supplementId) || item.passportId !== binding.passportId || item.artifactDigest !== binding.artifactDigest || !evidenceInstant(item.createdAt) || !evidenceDigest(item.manifestDigest) || items.some(v => v.supplementId === item.supplementId)) return null;
    items.push(item as unknown as PassportSupplementSummary);
  }
  return { items, nextOffset: raw.nextOffset };
}
