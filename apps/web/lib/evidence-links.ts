import { isArtifactDigest } from './artifact-digest.ts';
import { evidenceCount, evidenceRecord, evidenceUuid } from './artifact-evidence.ts';
import type { EvidenceMetadataDTO } from './types.ts';

export function retainedEvidencePage(evidenceId: string, digest: string): string | null {
  if (!evidenceUuid(evidenceId) || !isArtifactDigest(digest)) return null;
  return `/evidence/${evidenceId}?${new URLSearchParams({ digest })}`;
}

export function readEvidenceDigestSearch(params: Pick<URLSearchParams, 'getAll'>) {
  const values = params.getAll('digest');
  if (values.length === 0) return { digest: null, invalid: false };
  if (values.length === 1 && isArtifactDigest(values[0])) return { digest: values[0], invalid: false };
  return { digest: null, invalid: true };
}

export function readEvidenceMetadata(raw: unknown, evidenceId: string, digest: string | null): EvidenceMetadataDTO | null {
  if (!evidenceUuid(evidenceId) || !evidenceRecord(raw) || raw.evidenceId !== evidenceId
      || typeof raw.sha256 !== 'string' || !isArtifactDigest(`sha256:${raw.sha256}`)
      || (digest !== null && `sha256:${raw.sha256}` !== digest)
      || !evidenceCount(raw.sizeBytes, Number.MAX_SAFE_INTEGER)
      || typeof raw.contentType !== 'string' || typeof raw.evidenceClass !== 'string'
      || typeof raw.sourceIdentity !== 'string' || typeof raw.immutable !== 'boolean'
      || typeof raw.createdAt !== 'string' || !(raw.retentionUntil === null || typeof raw.retentionUntil === 'string')) return null;
  const { sha256, sizeBytes, contentType, evidenceClass, sourceIdentity, createdAt, retentionUntil, immutable } = raw;
  return { evidenceId, sha256, sizeBytes, contentType, evidenceClass, sourceIdentity, createdAt, retentionUntil, immutable };
}
