/** Metadata claims only. Neither attribution nor passing cases establish execution trust. */
export const ARTIFACT_EVIDENCE_GAPS = [
  { section: 'source', reason: 'source_artifact_link_not_independently_verified' },
  { section: 'tests', reason: 'test_execution_not_independently_verified' },
] as const;
export type EvidenceIssuer = { actorType: 'user' | 'service'; actorId: string };
export interface ArtifactEvidence {
  schemaVersion: 'artifact-evidence-v1'; recordId: string; organisationId: string;
  artifactDigest: string; evidenceId: string; provenanceId: string; repositoryId: string;
  repositoryRevisionId: string; commitSha: string; executionId: string;
  startedAt: string; finishedAt: string; suiteVersionDigest: string;
  counts: { total: number; passed: number; failed: number; error: number; skipped: number };
  authority: 'authenticated_registration_claim'; statementDigest: string; metadataDigest: string;
  createdBy: EvidenceIssuer; createdAt: string; gaps: { section: string; reason: string }[];
}
export interface ArtifactEvidenceBinding { organisationId: string; artifactDigest?: string; provenanceId?: string }
export type ArtifactEvidenceSelection = Pick<ArtifactEvidence, 'recordId' | 'metadataDigest'>;
export function evidenceRecord(v: unknown): v is Record<string, unknown> { return v !== null && typeof v === 'object' && !Array.isArray(v); }
export function evidenceKeys(v: Record<string, unknown>, names: string): boolean { const keys = names.split(' '); return Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k)); }
export function evidenceUuid(v: unknown): v is string { return typeof v === 'string' && v.length === 36 && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v); }
export function evidenceDigest(v: unknown): v is string { return typeof v === 'string' && v.length === 71 && /^sha256:[0-9a-f]{64}$/.test(v); }
export function evidenceCount(v: unknown, max: number): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= max; }
export function evidenceInstant(v: unknown): v is string {
  if (typeof v !== 'string' || v.length !== 27 || v.startsWith('0000') || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v)) return false;
  const millis = `${v.slice(0, 23)}Z`;
  return Number.isFinite(Date.parse(millis)) && new Date(millis).toISOString() === millis;
}
export function evidenceIssuer(v: unknown): v is EvidenceIssuer { return evidenceRecord(v) && evidenceKeys(v, 'actorType actorId') && (v.actorType === 'user' || v.actorType === 'service') && evidenceUuid(v.actorId); }
export function evidenceGaps(v: unknown): v is { section: string; reason: string }[] {
  return Array.isArray(v) && v.length === 2 && ARTIFACT_EVIDENCE_GAPS.every((expected, i) => evidenceRecord(v[i]) && evidenceKeys(v[i], 'section reason') && v[i].section === expected.section && v[i].reason === expected.reason);
}
export function canonicalEvidence(v: unknown, depth = 0): string {
  if (depth > 32) throw new Error('Metadata exceeds its depth limit.');
  if (v === null || typeof v === 'string' || typeof v === 'boolean' || typeof v === 'number' && Number.isSafeInteger(v)) return JSON.stringify(v);
  if (Array.isArray(v) && v.length <= 1000) return `[${v.map(item => canonicalEvidence(item, depth + 1)).join(',')}]`;
  if (evidenceRecord(v)) return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonicalEvidence(v[k], depth + 1)}`).join(',')}}`;
  throw new Error('Unsupported metadata value.');
}
export async function evidenceHash(v: unknown): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalEvidence(v));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return `sha256:${Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')}`;
}
export function readArtifactEvidence(raw: unknown, expected: ArtifactEvidenceBinding, recordId?: string): ArtifactEvidence | null {
  if (!evidenceUuid(expected.organisationId) || expected.artifactDigest !== undefined && !evidenceDigest(expected.artifactDigest) || expected.provenanceId !== undefined && !evidenceUuid(expected.provenanceId)) return null;
  if (!evidenceRecord(raw) || !evidenceKeys(raw, 'schemaVersion recordId organisationId artifactDigest evidenceId provenanceId repositoryId repositoryRevisionId commitSha executionId startedAt finishedAt suiteVersionDigest counts authority statementDigest metadataDigest createdBy createdAt gaps') || raw.schemaVersion !== 'artifact-evidence-v1' || raw.organisationId !== expected.organisationId || !evidenceUuid(raw.recordId) || recordId !== undefined && raw.recordId !== recordId) return null;
  for (const key of ['evidenceId', 'provenanceId', 'repositoryId', 'repositoryRevisionId', 'executionId']) if (!evidenceUuid(raw[key])) return null;
  for (const key of ['artifactDigest', 'suiteVersionDigest', 'statementDigest', 'metadataDigest']) if (!evidenceDigest(raw[key])) return null;
  if (expected.artifactDigest !== undefined && raw.artifactDigest !== expected.artifactDigest || expected.provenanceId !== undefined && raw.provenanceId !== expected.provenanceId) return null;
  if (typeof raw.commitSha !== 'string' || ![40, 64].includes(raw.commitSha.length) || !/^[0-9a-f]+$/.test(raw.commitSha)) return null;
  if (!evidenceInstant(raw.startedAt) || !evidenceInstant(raw.finishedAt) || !evidenceInstant(raw.createdAt) || raw.startedAt > raw.finishedAt || raw.finishedAt > raw.createdAt || !evidenceIssuer(raw.createdBy) || raw.authority !== 'authenticated_registration_claim' || !evidenceGaps(raw.gaps)) return null;
  const counts = raw.counts;
  if (!evidenceRecord(counts) || !evidenceKeys(counts, 'total passed failed error skipped') || !['total', 'passed', 'failed', 'error', 'skipped'].every(k => evidenceCount(counts[k], 10000))) return null;
  if ((counts.passed as number) + (counts.failed as number) + (counts.error as number) + (counts.skipped as number) !== counts.total) return null;
  return raw as unknown as ArtifactEvidence;
}
export function artifactEvidenceListPath(artifactDigest: string, offset = 0, provenanceId?: string): string {
  if (!evidenceDigest(artifactDigest) || !evidenceCount(offset, 100000)) throw new Error('Invalid artifact evidence selection.');
  const query = new URLSearchParams({ artifactDigest, limit: '25', offset: String(offset) });
  if (provenanceId !== undefined) {
    if (!evidenceUuid(provenanceId)) throw new Error('Invalid provenance reference.');
    query.set('provenanceId', provenanceId);
  }
  return `/api/v1/artifact-evidence?${query}`;
}
export function readArtifactEvidenceSelection(params: Pick<URLSearchParams, 'getAll'>): ArtifactEvidenceSelection | null | undefined {
  const ids = params.getAll('artifactEvidenceId'), digests = params.getAll('artifactEvidenceDigest');
  if (ids.length === 0 && digests.length === 0) return undefined;
  return ids.length === 1 && digests.length === 1 && evidenceUuid(ids[0]) && evidenceDigest(digests[0])
    ? { recordId: ids[0], metadataDigest: digests[0] } : null;
}
export function provenanceArtifactEvidenceHref(provenanceId: string, selection: ArtifactEvidenceSelection): string | null {
  if (!evidenceUuid(provenanceId) || !evidenceUuid(selection.recordId) || !evidenceDigest(selection.metadataDigest)) return null;
  return `/provenance/${provenanceId}?${new URLSearchParams({ artifactEvidenceId: selection.recordId, artifactEvidenceDigest: selection.metadataDigest })}`;
}
export function readSelectedArtifactEvidence(raw: unknown, binding: ArtifactEvidenceBinding, selection: ArtifactEvidenceSelection): ArtifactEvidence | null {
  const value = readArtifactEvidence(raw, binding, selection.recordId);
  return value?.metadataDigest === selection.metadataDigest ? value : null;
}
export function artifactEvidenceRequest(requestId: string, evidenceId: string, provenanceId: string) {
  if (![requestId, evidenceId, provenanceId].every(evidenceUuid)) throw new Error('Canonical request, evidence and provenance IDs are required.');
  return { schemaVersion: 'artifact-evidence-registration-v1', requestId, evidenceId, provenanceId } as const;
}
export function readArtifactEvidenceList(raw: unknown, expected: ArtifactEvidenceBinding, offset = 0): { items: ArtifactEvidence[]; nextOffset: number | null } | null {
  const keys = expected.provenanceId === undefined ? 'schemaVersion items nextOffset' : 'schemaVersion provenanceId items nextOffset';
  if (!evidenceCount(offset, 100000) || !evidenceRecord(raw) || !evidenceKeys(raw, keys)
      || raw.provenanceId !== expected.provenanceId || raw.schemaVersion !== 'artifact-evidence-list-v1'
      || !Array.isArray(raw.items) || raw.items.length > 25) return null;
  if (!(raw.nextOffset === null || evidenceCount(raw.nextOffset, 100000) && raw.nextOffset === offset + 25 && raw.items.length === 25)) return null;
  const items: ArtifactEvidence[] = [];
  for (const item of raw.items) { const read = readArtifactEvidence(item, expected); if (!read || items.some(v => v.recordId === read.recordId)) return null; items.push(read); }
  return { items, nextOffset: raw.nextOffset };
}
