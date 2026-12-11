/** Remediation attempts verified only by scan evidence (T03); see docs/finding-remediation.md. */

export const REMEDIATION_STATUSES = ['planned', 'verification_pending', 'verified', 'failed', 'cancelled'] as const;
export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];
export type VerificationResult = 'verified' | 'failed' | 'inconclusive';

export const STATUS_LABELS: Readonly<Record<RemediationStatus, string>> = {
  planned: 'Planned',
  verification_pending: 'Waiting for verification',
  verified: 'Verified by rescan',
  failed: 'Failed: still found by rescan',
  cancelled: 'Cancelled',
};

/** Plain-language reasons for each server decision. */
export const REASON_LABELS: Readonly<Record<string, string>> = {
  finding_absent_at_fix_revision: 'A newer, complete scan at the fix commit no longer finds it.',
  finding_still_present: 'A newer, complete scan at the fix commit still finds it.',
  no_attributable_rescan: 'No scan with the same profile has run at the fix commit yet.',
  evidence_older_than_baseline: 'The only scans at that commit are not newer than the scan that found it.',
  coverage_incomplete: "The scan at the fix commit did not fully cover this Finding's type.",
};

export const REMEDIATION_ROLES: ReadonlySet<string> = new Set(['security_analyst', 'administrator']);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const REVISION = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const PULL_REQUEST = /^https:\/\/[^\s/]+\/\S{1,480}$/;

export interface RemediationPerson {
  userId: string;
  displayName: string | null;
  member: boolean;
}

export interface RemediationVerification {
  sequence: number;
  result: VerificationResult;
  reason: string;
  fixRevision: string;
  scanId: string | null;
  incompleteScanId: string | null;
  createdAt: string;
}

export interface RemediationHistoryItem {
  sequence: number;
  kind: 'created' | 'fix_submitted' | 'verification_recorded' | 'cancelled';
  actorId: string;
  note: string | null;
  occurredAt: string;
}

export interface Remediation {
  remediationId: string;
  status: RemediationStatus;
  strategy: string;
  fixVersions: string[];
  baselineScanId: string | null;
  fixRevision: string | null;
  pullRequestUrl: string | null;
  createdBy: RemediationPerson;
  createdAt: string;
  version: number;
  regressedSinceVerification: boolean;
  regressionEvent: { eventId: string; scanId: string | null } | null;
  verifications: RemediationVerification[];
  history: RemediationHistoryItem[];
}

export interface FindingRemediations {
  findingId: string;
  supported: boolean;
  findingState: 'active' | 'resolved' | 'historical';
  items: Remediation[];
  truncated: boolean;
}

export type RemediationChange =
  | { action: 'created'; strategy: string }
  | { action: 'fix_submitted'; previous: Remediation; revision: string; pullRequestUrl: string }
  | { action: 'verification_recorded' | 'cancelled'; previous: Remediation };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

function uuid(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

export function readRemediationSelection(params: Pick<URLSearchParams, 'getAll'>) {
  const values = params.getAll('remediationId');
  if (values.length === 0) return { id: null, invalid: false };
  if (values.length !== 1 || !uuid(values[0])) return { id: null, invalid: true };
  return { id: values[0], invalid: false };
}

export function remediationAttemptPage(findingId: string, attemptId: string, search = ''): string | null {
  if (!uuid(findingId) || !uuid(attemptId)) return null;
  const params = new URLSearchParams(search);
  params.set('remediationId', attemptId);
  return `/findings/${findingId}?${params}#finding-remediation-title`;
}

export function remediationReferencePath(attemptId: string): string | null {
  return uuid(attemptId) ? `/api/v1/remediations/${attemptId}/reference` : null;
}

export function readRemediationReference(value: unknown, attemptId: string): string | null {
  if (!isRecord(value) || Object.keys(value).length !== 2 || value.remediationId !== attemptId || !uuid(value.findingId)) return null;
  return remediationAttemptPage(value.findingId, attemptId);
}

function readIncompleteScan(raw: Record<string, unknown>, baselineAssessmentId: unknown, baselineScanId: string | null): string | null {
  if (raw.result !== 'inconclusive' || raw.reason !== 'coverage_incomplete' || raw.scanId !== null || raw.assessmentId !== null) return null;
  const evidence = raw.evidence;
  if (!isRecord(evidence) || evidence.schemaVersion !== 'remediation-verification-evidence-v1' ||
      !uuid(baselineAssessmentId) || evidence.baselineAssessmentId !== baselineAssessmentId ||
      evidence.fixRevision !== raw.fixRevision || !uuid(evidence.assessmentId) || evidence.assessmentId === baselineAssessmentId ||
      !uuid(evidence.scanId) || evidence.scanId === baselineScanId ||
      (evidence.coverage !== null && (!isRecord(evidence.coverage) || evidence.coverage.authoritative !== false))) return null;
  return evidence.scanId;
}

function readItem(value: unknown, findingId: string): Remediation | null {
  if (!isRecord(value) || value.findingId !== findingId || typeof value.remediationId !== 'string' || !UUID.test(value.remediationId)) return null;
  if (typeof value.status !== 'string' || !(REMEDIATION_STATUSES as readonly string[]).includes(value.status)) return null;
  if (!text(value.strategy) || !text(value.createdAt) || typeof value.regressedSinceVerification !== 'boolean') return null;
  if (value.fixRevision !== null && !(typeof value.fixRevision === 'string' && REVISION.test(value.fixRevision))) return null;
  // Only a safe https link is ever rendered as a link.
  if (value.pullRequestUrl !== null && !(typeof value.pullRequestUrl === 'string' && PULL_REQUEST.test(value.pullRequestUrl))) return null;
  if (!Array.isArray(value.fixVersions) || !value.fixVersions.every((item) => typeof item === 'string')) return null;
  const baselineScanId = value.baselineScanId ?? null;
  if (baselineScanId !== null && !uuid(baselineScanId)) return null;
  if (typeof value.version !== 'number' || !Number.isSafeInteger(value.version) || value.version < 1) return null;
  const regression = value.regressionEvent ?? null;
  if (regression !== null && (value.status !== 'verified' || !value.regressedSinceVerification ||
      !isRecord(regression) || !uuid(regression.eventId) || (regression.scanId !== null && !uuid(regression.scanId)))) return null;
  const creator = value.createdBy;
  if (!isRecord(creator) || typeof creator.userId !== 'string' || !UUID.test(creator.userId) || typeof creator.member !== 'boolean') return null;
  if (creator.displayName !== null && !text(creator.displayName)) return null;
  if (!Array.isArray(value.verifications) || !Array.isArray(value.history)) return null;
  const verifications: RemediationVerification[] = [];
  for (const raw of value.verifications) {
    if (!isRecord(raw) || typeof raw.sequence !== 'number' || !['verified', 'failed', 'inconclusive'].includes(raw.result as string)) return null;
    if (!text(raw.reason) || typeof raw.fixRevision !== 'string' || !REVISION.test(raw.fixRevision) || !text(raw.createdAt)) return null;
    if (raw.scanId !== null && !uuid(raw.scanId)) return null;
    // A conclusive decision must name the scan it rests on.
    if (raw.result !== 'inconclusive' && raw.scanId === null) return null;
    verifications.push({
      sequence: raw.sequence, result: raw.result as VerificationResult, reason: raw.reason,
      fixRevision: raw.fixRevision, scanId: raw.scanId, createdAt: raw.createdAt,
      incompleteScanId: readIncompleteScan(raw, value.baselineAssessmentId, baselineScanId),
    });
  }
  if ((value.status === 'verified' || value.status === 'failed') && verifications.at(-1)?.result !== value.status) return null;
  const history: RemediationHistoryItem[] = [];
  for (const raw of value.history) {
    if (!isRecord(raw) || typeof raw.sequence !== 'number') return null;
    if (!['created', 'fix_submitted', 'verification_recorded', 'cancelled'].includes(raw.kind as string)) return null;
    if (!text(raw.actorId) || !(raw.note === null || text(raw.note)) || !text(raw.occurredAt)) return null;
    history.push({ sequence: raw.sequence, kind: raw.kind as RemediationHistoryItem['kind'], actorId: raw.actorId, note: raw.note as string | null, occurredAt: raw.occurredAt });
  }
  return {
    remediationId: value.remediationId,
    status: value.status as RemediationStatus,
    strategy: value.strategy,
    fixVersions: value.fixVersions as string[],
    baselineScanId,
    fixRevision: value.fixRevision,
    pullRequestUrl: value.pullRequestUrl,
    createdBy: { userId: creator.userId, displayName: creator.displayName as string | null, member: creator.member },
    createdAt: value.createdAt,
    version: value.version,
    regressedSinceVerification: value.regressedSinceVerification,
    regressionEvent: regression === null ? null : { eventId: regression.eventId as string, scanId: regression.scanId as string | null },
    verifications,
    history,
  };
}

export function readRemediationChangeConfirmation(
  value: unknown, findingId: string, actorId: string, change: RemediationChange,
): Remediation | null {
  const item = readItem(value, findingId);
  const event = item?.history.at(-1);
  if (!item || !event || event.kind !== change.action || event.actorId !== actorId || event.sequence !== item.version) return null;
  if (change.action === 'created') {
    return item.status === 'planned' && item.version === 1 && item.createdBy.userId === actorId
      && item.strategy === change.strategy.trim() ? item : null;
  }
  const previous = change.previous;
  if (item.remediationId !== previous.remediationId || item.version !== previous.version + 1) return null;
  if (change.action === 'fix_submitted') {
    return item.status === 'verification_pending' && item.fixRevision === change.revision
      && item.pullRequestUrl === (change.pullRequestUrl.trim() || null) ? item : null;
  }
  if (change.action === 'cancelled') return item.status === 'cancelled' ? item : null;
  const latest = item.verifications.at(-1);
  return latest && latest.sequence === (previous.verifications.at(-1)?.sequence ?? 0) + 1
    && latest.fixRevision === previous.fixRevision && item.fixRevision === previous.fixRevision
    && item.status === (latest.result === 'inconclusive' ? 'verification_pending' : latest.result) ? item : null;
}

export function readFindingRemediations(value: unknown, findingId: string, attemptId: string | null = null): FindingRemediations | null {
  if (!isRecord(value) || value.findingId !== findingId || typeof value.supported !== 'boolean' || typeof value.truncated !== 'boolean') return null;
  if (value.findingState !== 'active' && value.findingState !== 'resolved' && value.findingState !== 'historical') return null;
  if (!Array.isArray(value.items)) return null;
  const items: Remediation[] = [];
  for (const raw of value.items) {
    const item = readItem(raw, findingId);
    if (!item) return null;
    items.push(item);
  }
  if (attemptId !== null && (value.truncated || items.length !== 1 || items[0].remediationId !== attemptId)) return null;
  return { findingId, supported: value.supported, findingState: value.findingState, items, truncated: value.truncated };
}

export function canManageRemediations(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && typeof role === 'string' && REMEDIATION_ROLES.has(role);
}

export function createBody(strategy: string): Record<string, unknown> {
  return { schemaVersion: 'finding-remediation-create-v1', strategy: strategy.trim() };
}

/** Lower-cases a pasted commit; returns null when it is not a full SHA. */
export function normaliseRevision(value: string): string | null {
  const revision = value.trim().toLowerCase();
  return REVISION.test(revision) ? revision : null;
}

export function fixBody(version: number, revision: string, pullRequestUrl: string): Record<string, unknown> {
  const link = pullRequestUrl.trim();
  return {
    schemaVersion: 'finding-remediation-fix-v1',
    expectedVersion: version,
    revision,
    ...(link ? { pullRequestUrl: link } : {}),
  };
}

export function pullRequestProblem(value: string): string | null {
  const link = value.trim();
  return !link || PULL_REQUEST.test(link) ? null : 'Use a full https:// link, or leave it empty.';
}

/** Verification takes no result: the server decides from scan evidence. */
export function verifyBody(version: number): Record<string, unknown> {
  return { schemaVersion: 'finding-remediation-verify-v1', expectedVersion: version };
}

export function cancelBody(version: number, note: string): Record<string, unknown> {
  const trimmed = note.trim();
  return { schemaVersion: 'finding-remediation-cancel-v1', expectedVersion: version, ...(trimmed ? { note: trimmed.slice(0, 500) } : {}) };
}
