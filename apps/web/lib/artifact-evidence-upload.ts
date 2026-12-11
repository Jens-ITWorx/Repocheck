/** Local review only; the backend validates exact JSON bytes and retained source authority. */
import { evidenceDigest, evidenceKeys, evidenceRecord, evidenceUuid, evidenceInstant, readArtifactEvidence, type ArtifactEvidence } from './artifact-evidence.ts';

export const ARTIFACT_EVIDENCE_UPLOAD_MAX_BYTES = 1024 * 1024;
export interface ArtifactEvidenceUploadBinding { organisationId: string; artifactDigest: string; provenanceId: string }
export interface ArtifactEvidenceUploadDocument {
  schemaVersion: 'artifact-test-evidence-v1'; artifactDigest: string; repositoryId: string; repositoryRevisionId: string;
  provenanceId: string; executionId: string; startedAt: string; finishedAt: string; suiteVersionDigest: string;
  cases: { caseId: string; outcome: 'passed' | 'failed' | 'error' | 'skipped' }[];
}
export interface ArtifactEvidenceUploadReview {
  binding: ArtifactEvidenceUploadBinding; statementUTF8: string; bytes: number; rawDigest: string; statementDigest: string;
  document: ArtifactEvidenceUploadDocument; normalizedStartedAt: string; normalizedFinishedAt: string; counts: ArtifactEvidence['counts'];
}
function validBinding(v: ArtifactEvidenceUploadBinding): boolean { return evidenceUuid(v.organisationId) && evidenceDigest(v.artifactDigest) && evidenceUuid(v.provenanceId); }
/** Common UTC-zero ISO forms; original timestamp spelling stays in the statement hash. */
function normalizedInstant(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > 64) return null;
  const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::(\d{2})(?:[.,](\d{1,6}))?)?(?:Z|[+-]00(?::?00)?)$/.exec(raw);
  if (!match || match[0] !== raw) return null;
  const value = `${match[1]}T${match[2]}:${match[3] ?? '00'}.${(match[4] ?? '').padEnd(6, '0')}Z`;
  return evidenceInstant(value) ? value : null;
}
function micros(v: string): bigint { return BigInt(Date.parse(v)) * 1000n + BigInt(v.slice(23, 26)); }
/** This producer allows 10,000 cases; do not widen the shared 1,000-item metadata helper. */
function canonical(v: unknown, depth = 0): string {
  if (depth > 32) throw new Error('Artifact evidence exceeds its depth limit.');
  if (v === null || typeof v === 'boolean' || typeof v === 'number' && Number.isSafeInteger(v) || typeof v === 'string' && v.isWellFormed()) return JSON.stringify(v);
  if (Array.isArray(v) && v.length <= 10000) return `[${v.map(item => canonical(item, depth + 1)).join(',')}]`;
  if (evidenceRecord(v) && Object.keys(v).every(k => k.isWellFormed())) return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k], depth + 1)}`).join(',')}}`;
  throw new Error('Unsupported artifact evidence value.');
}
async function hash(bytes: Uint8Array): Promise<string> { const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes)); return `sha256:${Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')}`; }
export async function reviewArtifactEvidenceUpload(bytes: Uint8Array, binding: ArtifactEvidenceUploadBinding, now = Date.now()): Promise<ArtifactEvidenceUploadReview | null> {
  try {
    if (!validBinding(binding) || bytes.length < 1 || bytes.length > ARTIFACT_EVIDENCE_UPLOAD_MAX_BYTES || !Number.isSafeInteger(now) || now < 0) return null;
    // Preserve the BOM too: JSON.parse/backend strict JSON must refuse it rather than silently change bytes.
    const statementUTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    // JSON.parse is a provisional preview. Original text is uploaded so the server can reject duplicate keys.
    const v: unknown = JSON.parse(statementUTF8);
    if (!evidenceRecord(v) || !evidenceKeys(v, 'schemaVersion artifactDigest repositoryId repositoryRevisionId provenanceId executionId startedAt finishedAt suiteVersionDigest cases') || v.schemaVersion !== 'artifact-test-evidence-v1' || v.artifactDigest !== binding.artifactDigest || v.provenanceId !== binding.provenanceId || !['repositoryId', 'repositoryRevisionId', 'executionId'].every(k => evidenceUuid(v[k])) || !evidenceDigest(v.suiteVersionDigest) || !Array.isArray(v.cases) || v.cases.length > 10000) return null;
    const normalizedStartedAt = normalizedInstant(v.startedAt), normalizedFinishedAt = normalizedInstant(v.finishedAt);
    if (!normalizedStartedAt || !normalizedFinishedAt || normalizedStartedAt > normalizedFinishedAt || micros(normalizedFinishedAt) > BigInt(now) * 1000n + 999n) return null;
    const counts: ArtifactEvidence['counts'] = { total: v.cases.length, passed: 0, failed: 0, error: 0, skipped: 0 }, seen = new Set<string>();
    for (const item of v.cases) {
      if (!evidenceRecord(item) || !evidenceKeys(item, 'caseId outcome') || typeof item.caseId !== 'string' || item.caseId.length > 128 || item.caseId.trim() !== item.caseId || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(item.caseId) || seen.has(item.caseId) || !(item.outcome === 'passed' || item.outcome === 'failed' || item.outcome === 'error' || item.outcome === 'skipped')) return null;
      seen.add(item.caseId); counts[item.outcome]++;
    }
    const canonicalBytes = new TextEncoder().encode(canonical(v));
    const [rawDigest, statementDigest] = await Promise.all([hash(bytes), hash(canonicalBytes)]);
    return { binding: { ...binding }, statementUTF8, bytes: bytes.length, rawDigest, statementDigest, document: v as unknown as ArtifactEvidenceUploadDocument, normalizedStartedAt, normalizedFinishedAt, counts };
  } catch { return null; }
}
export function artifactEvidenceUploadRequest(requestId: string, provenanceId: string, review: ArtifactEvidenceUploadReview) {
  if (!evidenceUuid(requestId) || !evidenceUuid(provenanceId) || provenanceId !== review.document.provenanceId || provenanceId !== review.binding.provenanceId || !validBinding(review.binding) || review.document.artifactDigest !== review.binding.artifactDigest || review.bytes < 1 || review.bytes > ARTIFACT_EVIDENCE_UPLOAD_MAX_BYTES || new TextEncoder().encode(review.statementUTF8).length !== review.bytes) throw new Error('Review the exact artifact evidence file and provenance before uploading.');
  return { schemaVersion: 'artifact-evidence-upload-v1', requestId, provenanceId, statementUTF8: review.statementUTF8 } as const;
}
export function matchesArtifactEvidenceUpload(raw: unknown, review: ArtifactEvidenceUploadReview, binding: ArtifactEvidenceUploadBinding, actorId: string): boolean {
  const value = readArtifactEvidence(raw, binding), d = review.document;
  return validBinding(binding) && evidenceUuid(actorId) && value !== null && review.binding.organisationId === binding.organisationId && review.binding.artifactDigest === binding.artifactDigest && review.binding.provenanceId === binding.provenanceId && value.createdBy.actorType === 'user' && value.createdBy.actorId === actorId && value.repositoryId === d.repositoryId && value.repositoryRevisionId === d.repositoryRevisionId && value.executionId === d.executionId && value.suiteVersionDigest === d.suiteVersionDigest && value.statementDigest === review.statementDigest && value.startedAt === review.normalizedStartedAt && value.finishedAt === review.normalizedFinishedAt && ['total', 'passed', 'failed', 'error', 'skipped'].every(k => value.counts[k as keyof ArtifactEvidence['counts']] === review.counts[k as keyof ArtifactEvidence['counts']]);
}
