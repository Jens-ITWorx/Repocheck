/** Build provenance (E01) and its signature and trust decisions (E02). Responses are read strictly. */

import { isArtifactDigest } from './artifact-digest.ts';
import { evidenceInstant, evidenceKeys, evidenceUuid } from './artifact-evidence.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const PREDICATES = ['https://slsa.dev/provenance/v1', 'https://slsa.dev/provenance/v0.2'] as const;

export interface ProvenanceDetail {
  provenanceId: string;
  artifactDigest: string;
  subjectBinding: 'statement_subject' | 'uploader_declared';
  envelope: 'statement' | 'dsse';
  predicateType: (typeof PREDICATES)[number];
  builderId: string | null;
  buildType: string | null;
  buildStartedAt: string | null;
  buildFinishedAt: string | null;
  subjectCount: number;
  materials: { uri: string | null; digest: string | null }[];
  materialsTruncated: boolean;
  statementSha256: string;
  latestVerification: Verification | null;
  selectedVerification: Verification | null;
  verifications: Verification[];
}

export interface ProvenanceSummary {
  count: number;
  latest: { provenanceId: string; predicateType: string; builderId: string | null; subjectBinding: string } | null;
  trust: { trusted: number; latestResult: VerificationResult | null } | null;
}

export const VERIFICATION_RESULTS = ['trusted', 'untrusted', 'unverified'] as const;
export type VerificationResult = (typeof VERIFICATION_RESULTS)[number];
export const VERIFICATION_REASONS = [
  'trusted_key', 'not_signed', 'no_signatures', 'no_trusted_key', 'key_revoked', 'key_expired', 'key_not_yet_valid', 'builder_not_allowed', 'statement_changed',
] as const;
export type VerificationReason = (typeof VERIFICATION_REASONS)[number];
export const REASON_TEXT: Readonly<Record<VerificationReason, string>> = {
  trusted_key: 'Signed by a trusted key that may vouch for this builder.',
  not_signed: 'A plain statement without a signature envelope.',
  no_signatures: 'A signature envelope without signatures.',
  no_trusted_key: 'No signature matches a trust root of this organisation.',
  key_revoked: 'The signature is valid, but its key was revoked.',
  key_expired: 'The signature is valid, but its key is past its validity window.',
  key_not_yet_valid: 'The signature is valid, but its key is not valid yet.',
  builder_not_allowed: 'The signature is valid, but the key may not vouch for this builder.',
  statement_changed: 'The signed statement differs from the registered one.',
};

export interface Verification {
  verificationId: string;
  sequence: number;
  result: VerificationResult;
  reason: VerificationReason;
  signatureCount: number;
  signatureValid: boolean;
  trustRootId: string | null;
  keyId: string | null;
  builderId: string | null;
  verifiedAt: string;
}

export interface TrustRoot {
  trustRootId: string;
  name: string;
  algorithm: 'ecdsa-p256-sha256' | 'ed25519';
  keyId: string;
  builderIds: string[];
  validFrom: string;
  validUntil: string | null;
  revokedAt: string | null;
  state: 'active' | 'key_revoked' | 'key_expired' | 'key_not_yet_valid';
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nullableText(value: unknown, max = 2048): value is string | null {
  return value === null || (typeof value === 'string' && value.length > 0 && value.length <= max);
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function readVerification(raw: unknown): Verification | null {
  if (!isRecord(raw) || typeof raw.verificationId !== 'string' || !UUID.test(raw.verificationId) || !count(raw.sequence) || raw.sequence < 1) return null;
  if (!(VERIFICATION_RESULTS as readonly unknown[]).includes(raw.result) || !(VERIFICATION_REASONS as readonly unknown[]).includes(raw.reason)) return null;
  if (!count(raw.signatureCount) || typeof raw.signatureValid !== 'boolean' || !nullableText(raw.builderId, 2048) || !nullableText(raw.verifiedAt, 64)) return null;
  if (!(raw.trustRootId === null || (typeof raw.trustRootId === 'string' && UUID.test(raw.trustRootId)))) return null;
  if (!(raw.keyId === null || (typeof raw.keyId === 'string' && DIGEST.test(raw.keyId)))) return null;
  // Trusted needs a valid signature from a named root; nothing else may say trusted_key.
  const trusted = raw.result === 'trusted';
  if (trusted !== (raw.reason === 'trusted_key') || (trusted && (!raw.signatureValid || raw.trustRootId === null))) return null;
  return {
    verificationId: raw.verificationId, sequence: raw.sequence, result: raw.result as VerificationResult, reason: raw.reason as VerificationReason,
    signatureCount: raw.signatureCount, signatureValid: raw.signatureValid, trustRootId: raw.trustRootId as string | null,
    keyId: raw.keyId as string | null, builderId: raw.builderId, verifiedAt: raw.verifiedAt as string,
  };
}

const ROOT_STATES = ['active', 'key_revoked', 'key_expired', 'key_not_yet_valid'] as const;

export function readTrustRoots(value: unknown): TrustRoot[] | null {
  if (!isRecord(value) || !Array.isArray(value.items)) return null;
  const items: TrustRoot[] = [];
  for (const raw of value.items) {
    if (!isRecord(raw) || typeof raw.trustRootId !== 'string' || !UUID.test(raw.trustRootId) || !nullableText(raw.name, 120) || raw.name === null) return null;
    if (raw.algorithm !== 'ecdsa-p256-sha256' && raw.algorithm !== 'ed25519') return null;
    if (typeof raw.keyId !== 'string' || !DIGEST.test(raw.keyId) || !Array.isArray(raw.builderIds) || !raw.builderIds.every((item) => nullableText(item, 512) && item !== null)) return null;
    if (!nullableText(raw.validFrom, 64) || raw.validFrom === null || !nullableText(raw.validUntil, 64) || !nullableText(raw.revokedAt, 64)) return null;
    if (!(ROOT_STATES as readonly unknown[]).includes(raw.state) || (raw.revokedAt !== null) !== (raw.state === 'key_revoked')) return null;
    items.push({
      trustRootId: raw.trustRootId, name: raw.name, algorithm: raw.algorithm, keyId: raw.keyId, builderIds: raw.builderIds as string[],
      validFrom: raw.validFrom, validUntil: raw.validUntil, revokedAt: raw.revokedAt, state: raw.state as TrustRoot['state'],
    });
  }
  return items;
}

export function trustRootBody(name: string, publicKeyPem: string, builderIds: string[], validUntil: string | null): Record<string, unknown> {
  return { schemaVersion: 'provenance-trust-root-v1', name: name.trim(), publicKeyPem: publicKeyPem.trim(), builderIds, validUntil };
}

export function revokeRootBody(): Record<string, unknown> {
  return { schemaVersion: 'provenance-trust-root-revoke-v1' };
}

export function verifyBody(): Record<string, unknown> {
  return { schemaVersion: 'provenance-verify-v1' };
}

export function parseBuilderIds(input: string): string[] | null {
  const items = [...new Set(input.split(/\s*\n\s*/).map((item) => item.trim()).filter(Boolean))];
  return items.length <= 20 && items.every((item) => item.length <= 512) ? items : null;
}

export function looksLikePublicKey(pem: string): boolean {
  const value = pem.trim();
  return value.startsWith('-----BEGIN PUBLIC KEY-----') && value.endsWith('-----END PUBLIC KEY-----') && value.length <= 4096 && !value.includes('PRIVATE');
}

export function readVerificationSelection(params: Pick<URLSearchParams, 'getAll'>) {
  const values = params.getAll('verificationId');
  if (values.length === 0) return { verificationId: null, invalid: false };
  if (values.length === 1 && UUID.exec(values[0])?.[0] === values[0]) {
    return { verificationId: values[0], invalid: false };
  }
  return { verificationId: null, invalid: true };
}

const VERIFICATION_PAGE_SIZE = 20;
function verificationSequence(value: unknown): value is number {
  return count(value) && value > 0 && value <= 2_147_483_647;
}

export function verificationHistoryPath(provenanceId: string, beforeSequence: number | null): string {
  if (!evidenceUuid(provenanceId) || (beforeSequence !== null && !verificationSequence(beforeSequence))) throw new TypeError('Invalid verification history position');
  const path = `/api/v1/provenance/${provenanceId}/verifications`;
  return beforeSequence === null ? path : `${path}?${new URLSearchParams({ beforeSequence: String(beforeSequence) })}`;
}

export function readVerificationHistory(value: unknown, organisationId: string, provenanceId: string, beforeSequence: number | null): { items: Verification[]; nextBeforeSequence: number | null } | null {
  if (!evidenceUuid(organisationId) || !evidenceUuid(provenanceId) || !isRecord(value)
      || !evidenceKeys(value, 'schemaVersion organisationId provenanceId beforeSequence items nextBeforeSequence')
      || value.schemaVersion !== 'provenance-verification-history-v1' || value.organisationId !== organisationId
      || value.provenanceId !== provenanceId || value.beforeSequence !== beforeSequence
      || !Array.isArray(value.items) || value.items.length > VERIFICATION_PAGE_SIZE) return null;
  const items: Verification[] = [];
  const ids = new Set<string>();
  let previous = beforeSequence;
  for (const raw of value.items) {
    const item = readVerification(raw);
    if (!item || !evidenceUuid(item.verificationId) || !evidenceInstant(item.verifiedAt) || !verificationSequence(item.sequence)
        || (previous !== null && item.sequence >= previous) || ids.has(item.verificationId)) return null;
    items.push(item);
    ids.add(item.verificationId);
    previous = item.sequence;
  }
  const next = value.nextBeforeSequence;
  if (next !== null && (!verificationSequence(next) || next <= 1 || next !== previous || items.length !== VERIFICATION_PAGE_SIZE)) return null;
  return { items, nextBeforeSequence: next };
}

export function readProvenance(value: unknown, provenanceId: string, verificationId: string | null = null): ProvenanceDetail | null {
  if (!isRecord(value) || value.provenanceId !== provenanceId || typeof value.artifactDigest !== 'string' || !DIGEST.test(value.artifactDigest)) return null;
  // E01 never claims verification; anything else is not from this API.
  if (value.verification !== 'unverified') return null;
  if (value.subjectBinding !== 'statement_subject' && value.subjectBinding !== 'uploader_declared') return null;
  if (value.envelope !== 'statement' && value.envelope !== 'dsse') return null;
  if (!(PREDICATES as readonly unknown[]).includes(value.predicateType)) return null;
  if (!nullableText(value.builderId) || !nullableText(value.buildType) || !nullableText(value.buildStartedAt, 64) || !nullableText(value.buildFinishedAt, 64)) return null;
  if (typeof value.subjectCount !== 'number' || !Array.isArray(value.materials) || typeof value.materialsTruncated !== 'boolean') return null;
  if (typeof value.statementSha256 !== 'string' || !DIGEST.test(value.statementSha256)) return null;
  const materials = value.materials.map((item) => isRecord(item) && nullableText(item.uri) && (item.digest === null || (typeof item.digest === 'string' && DIGEST.test(item.digest)))
    ? { uri: item.uri as string | null, digest: item.digest as string | null } : null);
  if (materials.some((item) => item === null)) return null;
  const history = value.verifications === undefined ? [] : value.verifications;
  if (!Array.isArray(history) || history.length > 20) return null;
  const verifications = history.map(readVerification);
  if (verifications.some((item) => item === null)) return null;
  const latestVerification = value.latestVerification === undefined || value.latestVerification === null ? null : readVerification(value.latestVerification);
  if (value.latestVerification && !latestVerification) return null;
  if (latestVerification && verifications[0]?.verificationId !== latestVerification.verificationId) return null;
  const selectedVerification = verificationId === null ? null : readVerification(value.selectedVerification);
  if (verificationId === null ? value.selectedVerification !== undefined
    : selectedVerification?.verificationId !== verificationId || latestVerification !== null || verifications.length !== 0) return null;
  return {
    provenanceId, artifactDigest: value.artifactDigest, subjectBinding: value.subjectBinding, envelope: value.envelope,
    predicateType: value.predicateType as ProvenanceDetail['predicateType'], builderId: value.builderId, buildType: value.buildType,
    buildStartedAt: value.buildStartedAt, buildFinishedAt: value.buildFinishedAt, subjectCount: value.subjectCount,
    materials: materials as ProvenanceDetail['materials'], materialsTruncated: value.materialsTruncated, statementSha256: value.statementSha256,
    latestVerification, selectedVerification, verifications: verifications as Verification[],
  };
}

export function readProvenanceSummary(value: unknown): ProvenanceSummary | null {
  if (!isRecord(value) || !count(value.count) || value.count > 20 || value.verification !== 'unverified') return null;
  const latest = value.latest;
  if (latest !== null && !(isRecord(latest) && typeof latest.provenanceId === 'string' && UUID.test(latest.provenanceId))) return null;
  if ((latest === null) !== (value.count === 0)) return null;
  if (isRecord(latest) && (!nullableText(latest.builderId) || !nullableText(latest.predicateType) || latest.predicateType === null || (latest.subjectBinding !== 'statement_subject' && latest.subjectBinding !== 'uploader_declared'))) return null;
  const trust = value.trust;
  if (trust !== undefined && !(isRecord(trust) && count(trust.trusted) && trust.trusted <= value.count
    && (trust.latestResult === null || (VERIFICATION_RESULTS as readonly unknown[]).includes(trust.latestResult)))) return null;
  if (isRecord(trust) && latest === null && trust.latestResult !== null) return null;
  return {
    count: value.count, latest: latest as ProvenanceSummary['latest'],
    trust: trust === undefined ? null : { trusted: (trust as { trusted: number }).trusted, latestResult: (trust as { latestResult: VerificationResult | null }).latestResult },
  };
}

export interface ProvenanceListItem {
  provenanceId: string;
  artifactDigest: string;
  predicateType: string;
  builderId: string | null;
  createdAt: string;
  latestResult: VerificationResult | null;
}

export function readProvenanceList(value: unknown, artifactDigest: string | null = null): { items: ProvenanceListItem[]; truncated: boolean } | null {
  if (!isRecord(value) || (value.artifactDigest ?? null) !== artifactDigest
      || !Array.isArray(value.items) || value.items.length > 100 || typeof value.truncated !== 'boolean') return null;
  const items = readListItems(value.items, artifactDigest);
  return items ? { items, truncated: value.truncated } : null;
}

function readListItems(rows: unknown[], artifactDigest: string | null): ProvenanceListItem[] | null {
  const items: ProvenanceListItem[] = [];
  for (const raw of rows) {
    if (!isRecord(raw) || typeof raw.provenanceId !== 'string' || !UUID.test(raw.provenanceId) || !isArtifactDigest(raw.artifactDigest)
        || (artifactDigest !== null && raw.artifactDigest !== artifactDigest)) return null;
    if (!(PREDICATES as readonly unknown[]).includes(raw.predicateType) || !nullableText(raw.builderId) || !nullableText(raw.createdAt, 64) || raw.createdAt === null) return null;
    const latest = raw.latestVerification === undefined || raw.latestVerification === null ? null : readVerification(raw.latestVerification);
    if (raw.latestVerification && !latest) return null;
    items.push({
      provenanceId: raw.provenanceId, artifactDigest: raw.artifactDigest, predicateType: raw.predicateType as string, builderId: raw.builderId,
      createdAt: raw.createdAt, latestResult: latest?.result ?? null,
    });
  }
  return items;
}

const CATALOGUE_PAGE_SIZE = 25;
function catalogueCursor(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 4096 && /^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/.exec(value)?.[0] === value;
}

export function provenanceCataloguePath(artifactDigest: string | null, cursor: string | null): string {
  const query = new URLSearchParams({ limit: String(CATALOGUE_PAGE_SIZE) });
  if (artifactDigest !== null) {
    if (!isArtifactDigest(artifactDigest)) throw new TypeError('Invalid artifact digest');
    query.set('artifactDigest', artifactDigest);
  }
  if (cursor !== null) {
    if (!catalogueCursor(cursor)) throw new TypeError('Invalid provenance cursor');
    query.set('cursor', cursor);
  }
  return `/api/v1/provenance/catalogue?${query}`;
}

export function readProvenanceCatalogue(value: unknown, organisationId: string, artifactDigest: string | null, after: string | null): { items: ProvenanceListItem[]; nextCursor: string | null } | null {
  const fields = 'schemaVersion organisationId items nextCursor';
  if (!evidenceUuid(organisationId) || !isRecord(value) || value.schemaVersion !== 'provenance-catalogue-page-v1' || value.organisationId !== organisationId
      || !evidenceKeys(value, artifactDigest === null ? fields : `${fields} artifactDigest`)
      || (value.artifactDigest ?? null) !== artifactDigest || !Array.isArray(value.items) || value.items.length > CATALOGUE_PAGE_SIZE) return null;
  const next = value.nextCursor;
  if (next !== null && (!catalogueCursor(next) || next === after || value.items.length !== CATALOGUE_PAGE_SIZE)) return null;
  const items = readListItems(value.items, artifactDigest);
  if (!items) return null;
  const seen = new Set<string>();
  let previous: ProvenanceListItem | undefined;
  for (const item of items) {
    if (!evidenceUuid(item.provenanceId) || !evidenceInstant(item.createdAt) || seen.has(item.provenanceId)
        || previous && (previous.createdAt < item.createdAt || previous.createdAt === item.createdAt && previous.provenanceId <= item.provenanceId)) return null;
    seen.add(item.provenanceId);
    previous = item;
  }
  return { items, nextCursor: next };
}
