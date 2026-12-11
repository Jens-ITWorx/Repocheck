import { evidenceDigest } from './artifact-evidence.ts';
import { actionQueueReturnPath } from './sla.ts';
import type { RiskDTO } from './types';
import { findingQueueReturnPath } from './view-models.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HISTORY_PAGE_SIZE = 10;
const BANDS: RiskDTO['band'][] = ['low', 'moderate', 'high', 'severe', 'immediate'];

export function readRiskEvaluationSelection(params: Pick<URLSearchParams, 'getAll'>) {
  const values = params.getAll('riskEvaluationId');
  const digests = params.getAll('riskEvaluationDigest');
  if (values.length === 0 && digests.length === 0) return { evaluationId: null, evaluationDigest: null, invalid: false };
  if (values.length === 1 && UUID.exec(values[0])?.[0] === values[0]
      && (digests.length === 0 || (digests.length === 1 && evidenceDigest(digests[0])))) {
    return { evaluationId: values[0], evaluationDigest: digests[0] ?? null, invalid: false };
  }
  return { evaluationId: null, evaluationDigest: null, invalid: true };
}

export function riskEvaluationPage(
  findingId: string, evaluationId: string | null, digest: string | null = null,
  origin?: Pick<URLSearchParams, 'getAll'>,
): string | null {
  if (evaluationId === null || UUID.exec(findingId)?.[0] !== findingId || UUID.exec(evaluationId)?.[0] !== evaluationId) return null;
  if (digest !== null && !evidenceDigest(digest)) return null;
  const params = new URLSearchParams({ riskEvaluationId: evaluationId });
  if (digest !== null) params.set('riskEvaluationDigest', digest);
  if (origin && findingQueueReturnPath(origin)) params.set('queue', origin.getAll('queue')[0]);
  else if (origin && actionQueueReturnPath(origin)) params.set('actionQueue', origin.getAll('actionQueue')[0]);
  return `/findings/${findingId}?${params}`;
}

type RiskHistoryItem = Pick<RiskDTO, 'evaluationId' | 'evaluatedAt' | 'modelVersion' | 'score' | 'band'>;

export function riskHistoryPath(findingId: string, offset: number) {
  return `/api/v1/findings/${encodeURIComponent(findingId)}/risk/history?limit=${HISTORY_PAGE_SIZE}&offset=${offset}`;
}

export function readRiskHistory(value: unknown, findingId: string, organisationId: string, offset: number) {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;
  if (raw.schemaVersion !== 'finding-risk-history-v1' || raw.findingId !== findingId
      || raw.organisationId !== organisationId || raw.offset !== offset
      || !Array.isArray(raw.items) || raw.items.length > HISTORY_PAGE_SIZE) return null;
  const nextOffset = raw.nextOffset;
  if (nextOffset !== null && (nextOffset !== offset + HISTORY_PAGE_SIZE || nextOffset > 100_000
      || raw.items.length !== HISTORY_PAGE_SIZE)) return null;
  const items: RiskHistoryItem[] = [];
  const seen = new Set<string>();
  for (const item of raw.items) {
    if (!item || typeof item !== 'object' || typeof item.evaluationId !== 'string'
        || UUID.exec(item.evaluationId)?.[0] !== item.evaluationId || seen.has(item.evaluationId)
        || typeof item.evaluatedAt !== 'string' || item.evaluatedAt.length > 40 || !Number.isFinite(Date.parse(item.evaluatedAt))
        || typeof item.modelVersion !== 'string' || !item.modelVersion || item.modelVersion.length > 64
        || !Number.isInteger(item.score) || item.score < 0 || item.score > 100 || !BANDS.includes(item.band)) return null;
    items.push(item as RiskHistoryItem);
    seen.add(item.evaluationId);
  }
  return { items, nextOffset };
}

export function matchesRiskEvaluation(
  risk: RiskDTO,
  findingId: string,
  organisationId: string,
  evaluationId: string | null,
  expectedDigest: string | null = null,
): boolean {
  return risk.findingId === findingId && risk.organisationId === organisationId
    && typeof risk.evaluationId === 'string' && UUID.test(risk.evaluationId) && typeof risk.isCurrent === 'boolean'
    && (evaluationId === null ? risk.isCurrent === true : risk.evaluationId === evaluationId)
    && (expectedDigest === null || evaluationId !== null && risk.evaluationDigest === expectedDigest)
    && Array.isArray(risk.contributions);
}
