import type { ActionQueueDTO, FindingSlaDTO, Page, PostureWindowDays, ProjectDTO, ProjectSlaPolicyDTO, SlaPolicyReferenceDTO, SlaStatus } from './types.ts';
import { csvCell } from './csv.ts';
import { evidenceHash } from './artifact-evidence.ts';
import { POSTURE_WINDOWS } from './posture.ts';

export const SLA_QUEUE_STATUSES = ['on_track', 'due', 'overdue', 'not_configured', 'not_evaluated', 'unscoped'] as const;
export const SLA_PROJECT_PAGE_SIZE = 25;
const SLA_STATUSES: SlaStatus[] = [...SLA_QUEUE_STATUSES, 'inactive'];
const BANDS = ['low', 'moderate', 'high', 'severe', 'immediate'] as const;
export const SLA_QUEUE_RISK_BANDS = [...BANDS, 'not_evaluated'] as const;
type QueueRiskBand = (typeof SLA_QUEUE_RISK_BANDS)[number];
const CRITICALITIES = ['low', 'normal', 'high', 'critical'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const VERSION = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/;
const QUERY_KEYS = new Set(['projectId', 'status', 'riskBand', 'limit', 'cursor', 'posture']);
const ACTION_QUEUE_RETURN = 'actionQueue';
const MAX_ACTION_QUEUE_CONTEXT = 4400;
const FINDING_KEYS = ['schemaVersion', 'findingId', 'projectId', 'assessedAt', 'firstSeenAt', 'ageSeconds',
  'operationalState', 'risk', 'policy', 'deadlineAt', 'status'];
const POLICY_KEYS = ['versionId', 'version', 'contentDigest', 'criticality'];
const ACTION_QUEUE_COLUMNS = [
  'assessedAt', 'findingId', 'projectId', 'firstSeenAt', 'ageSeconds', 'slaStatus', 'deadlineAt',
  'riskStatus', 'riskEvaluationId', 'riskBand', 'riskScore', 'policyVersionId', 'policyVersion',
  'policyContentDigest', 'policyCriticality',
];

/** Export the verified server page in order, including its original assessment time. */
export function actionQueuePageCsv(page: ActionQueueDTO): string {
  const lines = [ACTION_QUEUE_COLUMNS.join(',')];
  for (const item of page.items) {
    const { risk, policy } = item;
    lines.push([
      page.assessedAt, item.findingId, item.projectId, item.firstSeenAt, item.ageSeconds, item.status,
      item.deadlineAt, risk.status, risk.evaluationId, risk.band, risk.score, policy?.versionId,
      policy?.version, policy?.contentDigest, policy?.criticality,
    ].map(csvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function exact(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === 'string' && pattern.exec(value)?.[0] === value;
}

function utc(value: unknown): value is string {
  if (!matches(value, UTC_TIME) || value.startsWith('0000-')) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString().slice(0, 19) === value.slice(0, 19);
}

function cursor(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 4096 && !/[\u0000-\u001f\u007f]/.test(value);
}

function policyReference(value: unknown, withDays = false): value is SlaPolicyReferenceDTO & Record<string, unknown> {
  if (!record(value) || !exact(value, withDays ? [...POLICY_KEYS, 'bandDays'] : POLICY_KEYS)
    || !matches(value.versionId, UUID) || !matches(value.version, VERSION)
    || !matches(value.contentDigest, DIGEST) || !CRITICALITIES.includes(value.criticality as string)) return false;
  if (!withDays) return true;
  const days = value.bandDays;
  return record(days) && exact(days, BANDS) && BANDS.every((band) =>
    typeof days[band] === 'number' && Number.isInteger(days[band]) && days[band] >= 1 && days[band] <= 3650);
}

/** Validate shape and binding; do not derive SLA decisions from the browser clock. */
export function readFindingSla(value: unknown, findingId?: string): FindingSlaDTO | null {
  if (!record(value) || !exact(value, FINDING_KEYS) || value.schemaVersion !== 'finding-sla-v1'
    || !matches(value.findingId, UUID) || (findingId !== undefined && value.findingId !== findingId)
    || (value.projectId !== null && !matches(value.projectId, UUID))
    || !utc(value.assessedAt) || !utc(value.firstSeenAt)
    || typeof value.ageSeconds !== 'number' || !Number.isSafeInteger(value.ageSeconds) || value.ageSeconds < 0
    || !matches(value.operationalState, /^[a-z][a-z0-9_]{0,63}$/)
    || !SLA_STATUSES.includes(value.status as SlaStatus)
    || !record(value.risk) || !exact(value.risk, ['status', 'evaluationId', 'band', 'score'])
    || (value.policy !== null && !policyReference(value.policy))
    || (value.deadlineAt !== null && !utc(value.deadlineAt))) return null;
  const risk = value.risk;
  if (risk.status === 'evaluated') {
    if (!matches(risk.evaluationId, UUID) || !BANDS.includes(risk.band as (typeof BANDS)[number])
      || typeof risk.score !== 'number' || !Number.isInteger(risk.score) || risk.score < 0 || risk.score > 100) return null;
  } else if (risk.status !== 'not_evaluated' || risk.evaluationId !== null || risk.band !== null || risk.score !== null) return null;
  const timed = ['on_track', 'due', 'overdue'].includes(value.status as string);
  if (timed && (value.deadlineAt === null || value.policy === null || value.projectId === null
    || value.operationalState !== 'active' || risk.status !== 'evaluated')) return null;
  if (!timed && value.deadlineAt !== null) return null;
  if (value.projectId === null && value.policy !== null) return null;
  if (value.status === 'inactive' ? value.operationalState === 'active' : value.operationalState !== 'active') return null;
  if (value.status === 'unscoped' && value.projectId !== null) return null;
  if (value.status === 'not_configured' && (value.projectId === null || value.policy !== null)) return null;
  if (value.status === 'not_evaluated' && (risk.status !== 'not_evaluated' || value.projectId === null || value.policy === null)) return null;
  return value as unknown as FindingSlaDTO;
}

export function readProjectSlaPolicy(value: unknown, projectId?: string): ProjectSlaPolicyDTO | null {
  if (!record(value) || !exact(value, ['schemaVersion', 'projectId', 'status', 'policy', 'activatedAt'])
    || value.schemaVersion !== 'project-sla-policy-v1' || !matches(value.projectId, UUID)
    || (projectId !== undefined && value.projectId !== projectId)) return null;
  if (value.status === 'active') {
    if (!policyReference(value.policy, true) || !utc(value.activatedAt)) return null;
  } else if (value.status !== 'not_configured' || value.policy !== null || value.activatedAt !== null) return null;
  return value as unknown as ProjectSlaPolicyDTO;
}

export async function verifyRetainedSlaPolicy(
  value: unknown, organisationId: string, projectId: string, expected: SlaPolicyReferenceDTO,
): Promise<Record<typeof BANDS[number], number> | null> {
  if (!matches(organisationId, UUID) || !matches(projectId, UUID) || !record(value)
      || !exact(value, ['schemaVersion', 'organisationId', 'projectId', 'policy'])
      || value.schemaVersion !== 'project-sla-policy-version-v1'
      || value.organisationId !== organisationId || value.projectId !== projectId
      || !policyReference(value.policy, true)) return null;
  const { versionId, contentDigest, version, criticality, bandDays } = value.policy;
  if (versionId !== expected.versionId || contentDigest !== expected.contentDigest
      || version !== expected.version || criticality !== expected.criticality) return null;
  try {
    const digest = await evidenceHash({ schemaVersion: 'sla-policy-v1', version, criticality, bandDays });
    return digest === `sha256:${contentDigest}` ? bandDays as Record<typeof BANDS[number], number> : null;
  } catch { return null; }
}

export function readSlaProjectPage(value: unknown, organisationId: string, after: string | null): Page<ProjectDTO> | null {
  if (!matches(organisationId, UUID) || !record(value) || !exact(value, ['items', 'nextCursor']) ||
      !Array.isArray(value.items) || value.items.length > SLA_PROJECT_PAGE_SIZE ||
      (value.nextCursor !== null && (!cursor(value.nextCursor) || value.nextCursor === after || value.items.length !== SLA_PROJECT_PAGE_SIZE))) return null;
  const seen = new Set<string>();
  for (const row of value.items) {
    if (!record(row) || row.organisationId !== organisationId || !matches(row.projectId, UUID) || seen.has(row.projectId) ||
        typeof row.name !== 'string' || !row.name || typeof row.slug !== 'string' || !row.slug || !utc(row.createdAt)) return null;
    seen.add(row.projectId);
  }
  return value as unknown as Page<ProjectDTO>;
}

export interface ActionQueueSearch {
  projectId: string;
  status: (typeof SLA_QUEUE_STATUSES)[number] | '';
  riskBand: QueueRiskBand | '';
  limit: number;
  cursor: string | null;
  posture: string | null;
  error: string | null;
}

/** Unsupported or ambiguous URLs never request an unintended queue. */
export function readActionQueueSearch(input: string | URLSearchParams): ActionQueueSearch {
  const params = new URLSearchParams(input);
  const projectId = params.get('projectId') ?? '';
  const status = params.get('status') ?? '';
  const riskBand = params.get('riskBand') ?? '';
  const rawLimit = params.get('limit') ?? '50';
  const limit = Number(rawLimit);
  const pageCursor = params.get('cursor');
  const posture = params.get('posture');
  let error: string | null = null;
  for (const key of params.keys()) {
    if (!QUERY_KEYS.has(key) || params.getAll(key).length !== 1) {
      error = 'This queue link contains unsupported or duplicate parameters. Apply the filters to correct it.';
    }
  }
  if (projectId && !matches(projectId, UUID)) error = 'Enter a project ID as a lowercase UUID, including hyphens.';
  if (status && !SLA_QUEUE_STATUSES.includes(status as (typeof SLA_QUEUE_STATUSES)[number])) error = 'Choose a supported SLA status.';
  if (params.has('riskBand') && !SLA_QUEUE_RISK_BANDS.includes(riskBand as QueueRiskBand)) error = 'Choose a supported risk band.';
  if (!matches(rawLimit, /^[1-9][0-9]{0,2}$/) || !Number.isInteger(limit) || limit < 1 || limit > 250) {
    error = 'Rows per page must be a whole number from 1 to 250.';
  }
  if (pageCursor !== null && !cursor(pageCursor)) error = 'This page cursor is invalid. Apply the filters to return to the first page.';
  if (posture !== null && !actionQueuePostureReturnPath(posture)) error = 'The posture link is invalid. Apply the filters to start a new queue.';
  return { projectId, status: SLA_QUEUE_STATUSES.includes(status as (typeof SLA_QUEUE_STATUSES)[number])
    ? status as ActionQueueSearch['status'] : '', riskBand: SLA_QUEUE_RISK_BANDS.includes(riskBand as QueueRiskBand) ? riskBand as QueueRiskBand : '',
  limit: Number.isInteger(limit) && limit >= 1 && limit <= 250 ? limit : 50,
  cursor: pageCursor, posture, error };
}

export function actionQueueSelectionParams(values: { projectId: string; status: string; riskBand?: string; limit: string | number; posture?: string | null }): URLSearchParams {
  const params = new URLSearchParams();
  if (values.projectId) params.set('projectId', values.projectId);
  if (values.status) params.set('status', values.status);
  if (values.riskBand) params.set('riskBand', values.riskBand);
  params.set('limit', String(values.limit));
  if (values.posture && actionQueuePostureReturnPath(values.posture)) params.set('posture', values.posture);
  return params;
}

export function actionQueueCursorParams(search: ActionQueueSearch, pageCursor: string | null): URLSearchParams {
  const params = actionQueueSelectionParams(search);
  if (pageCursor !== null) params.set('cursor', pageCursor);
  return params;
}

export function actionQueueFindingParams(search: ActionQueueSearch): URLSearchParams {
  if (search.error) return new URLSearchParams();
  const context = actionQueueCursorParams(search, search.cursor).toString();
  return context.length <= MAX_ACTION_QUEUE_CONTEXT
    ? new URLSearchParams({ [ACTION_QUEUE_RETURN]: context })
    : new URLSearchParams();
}

export function actionQueueFindingPath(findingId: string, search: ActionQueueSearch): string {
  const path = `/findings/${encodeURIComponent(findingId)}`;
  const params = actionQueueFindingParams(search);
  return params.size ? `${path}?${params}` : path;
}

export function actionQueueReturnPath(params: Pick<URLSearchParams, 'getAll'>): string | null {
  const values = params.getAll(ACTION_QUEUE_RETURN);
  const context = values[0];
  if (values.length !== 1 || !context || context.length > MAX_ACTION_QUEUE_CONTEXT) return null;
  const search = readActionQueueSearch(context);
  if (search.error || actionQueueCursorParams(search, search.cursor).toString() !== context) return null;
  return `/actions?${context}`;
}

export function actionQueueApiPath(input: string | URLSearchParams): string | null {
  const search = readActionQueueSearch(input);
  if (search.error) return null;
  const params = actionQueueCursorParams(search, search.cursor);
  params.delete('posture');
  return `/api/v1/action-queue?${params}`;
}

export function actionQueuePostureReturnPath(context: string | null): string | null {
  if (context === null || context.length > 39) return null;
  const [scope, window, extra] = context.split('/');
  if (extra !== undefined || !POSTURE_WINDOWS.some(days => String(days) === window)) return null;
  if (scope === 'portfolio') return `/?window=${window}`;
  return matches(scope, UUID) ? `/projects/${scope}?window=${window}` : null;
}

export function actionQueuePage(
  projectId: string | null, status: ActionQueueSearch['status'] = '', riskBand: ActionQueueSearch['riskBand'] = '',
  origin?: { projectId: string | null; windowDays: PostureWindowDays },
): string {
  const params = new URLSearchParams();
  if (matches(projectId, UUID)) params.set('projectId', projectId);
  if (status) params.set('status', status);
  if (riskBand) params.set('riskBand', riskBand);
  if (origin) {
    const context = `${origin.projectId ?? 'portfolio'}/${origin.windowDays}`;
    if (actionQueuePostureReturnPath(context)) params.set('posture', context);
  }
  return params.size ? `/actions?${params}` : '/actions';
}

export function findingSlaQueuePage(finding: Pick<FindingSlaDTO, 'projectId' | 'status'>): string {
  return actionQueuePage(finding.projectId, finding.status === 'inactive' ? '' : finding.status);
}

export function actionQueueFindingsPage(search: Pick<ActionQueueSearch, 'projectId' | 'error'>): string {
  if (search.error || !matches(search.projectId, UUID)) return '/findings';
  return `/findings?${new URLSearchParams({ projectId: search.projectId })}`;
}

/** Keep filtered empty-page progress, with each row bound to the frozen assessment. */
export function readActionQueue(value: unknown, search: Pick<ActionQueueSearch, 'limit' | 'projectId' | 'status' | 'riskBand'>): ActionQueueDTO | null {
  if (!record(value) || !exact(value, ['schemaVersion', 'assessedAt', 'items', 'nextCursor'])
    || value.schemaVersion !== 'action-queue-v1' || !utc(value.assessedAt)
    || !Array.isArray(value.items) || value.items.length > search.limit || value.items.length > 250
    || (value.nextCursor !== null && !cursor(value.nextCursor))) return null;
  const seen = new Set<string>();
  for (const item of value.items) {
    const finding = readFindingSla(item);
    if (!finding || finding.status === 'inactive' || finding.assessedAt !== value.assessedAt || seen.has(finding.findingId)
      || (search.projectId && finding.projectId !== search.projectId) || (search.status && finding.status !== search.status)
      || (search.riskBand && (finding.risk.band ?? 'not_evaluated') !== search.riskBand)) return null;
    seen.add(finding.findingId);
  }
  return value as unknown as ActionQueueDTO;
}

const STATUS_LABELS: Record<SlaStatus, string> = {
  on_track: 'On track', due: 'Due within 24 hours', overdue: 'Overdue', not_configured: 'No SLA policy configured',
  not_evaluated: 'Risk not evaluated', unscoped: 'No project scope', inactive: 'Inactive finding',
};

export function slaStatusLabel(status: SlaStatus): string {
  return STATUS_LABELS[status];
}

export function slaStatusDescription(status: SlaStatus): string {
  const descriptions: Record<SlaStatus, string> = {
    on_track: 'The server reports that the configured deadline is more than 24 hours after assessment.',
    due: 'The server reports that the configured deadline is within 24 hours after assessment.',
    overdue: 'The server reports that the configured deadline has been reached.',
    not_configured: 'This project has no active SLA policy. No default deadline is assumed.',
    not_evaluated: 'Risk has not been evaluated. No risk band, score or deadline is assumed.',
    unscoped: 'This finding has no project scope for an SLA policy. No deadline is assumed.',
    inactive: 'This finding is outside the active action queue. Its retained risk remains available.',
  };
  return descriptions[status];
}

/** Display the server's age, without substituting browser wall-clock time. */
export function formatSlaAge(ageSeconds: number): string {
  if (!Number.isSafeInteger(ageSeconds) || ageSeconds < 0) return 'Unknown';
  const days = Math.floor(ageSeconds / 86400);
  const hours = Math.floor(ageSeconds % 86400 / 3600);
  const minutes = Math.floor(ageSeconds % 3600 / 60);
  if (days) return `${days} ${days === 1 ? 'day' : 'days'}${hours ? `, ${hours} ${hours === 1 ? 'hour' : 'hours'}` : ''}`;
  if (hours) return `${hours} ${hours === 1 ? 'hour' : 'hours'}${minutes ? `, ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}` : ''}`;
  if (minutes) return `${minutes} ${minutes === 1 ? 'minute' : 'minutes'}`;
  return `${ageSeconds} ${ageSeconds === 1 ? 'second' : 'seconds'}`;
}

export interface SlaClock {
  /** Share of the SLA window used at assessment time; above 1 when overdue. */
  readonly used: number;
  /** Seconds left at assessment time; negative when overdue. */
  readonly remainingSeconds: number;
}

/**
 * Display-only reading of a server SLA decision, measured at the server's own
 * assessment time so a page never drifts with the viewer's clock.
 */
export function slaClock(firstSeenAt: string | null, deadlineAt: string | null, assessedAt: string): SlaClock | null {
  if (!firstSeenAt || !deadlineAt) return null;
  const start = Date.parse(firstSeenAt);
  const end = Date.parse(deadlineAt);
  const now = Date.parse(assessedAt);
  if (![start, end, now].every(Number.isFinite) || end <= start) return null;
  return { used: Math.max(0, (now - start) / (end - start)), remainingSeconds: Math.round((end - now) / 1000) };
}

export function slaRemainingText(clock: SlaClock): string {
  const overdue = clock.remainingSeconds < 0;
  const age = formatSlaAge(Math.abs(clock.remainingSeconds));
  return overdue ? `${age} over` : `${age} left`;
}
