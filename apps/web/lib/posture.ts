import type {
  PostureChangesDTO, PostureFreshness, PostureProjectDTO, PostureSlaStatus, PostureWindowDays, RiskBand,
  SecurityPostureDTO,
} from './types.ts';
import { csvCell } from './csv.ts';

export const POSTURE_WINDOWS: readonly PostureWindowDays[] = [7, 30, 90];
export const DEFAULT_POSTURE_WINDOW: PostureWindowDays = 30;

export function postureTrendFindingPage(
  data: SecurityPostureDTO, day: string, kind: keyof PostureChangesDTO,
): string {
  const params = new URLSearchParams({ transition: `${day}/${kind}/${data.assessedAt}` });
  if (data.projectId) params.set('projectId', data.projectId);
  return `/findings?${params}`;
}

const RISK_BANDS: RiskBand[] = ['low', 'moderate', 'high', 'severe', 'immediate', 'not_evaluated'];
const SLA_STATUSES: PostureSlaStatus[] = ['overdue', 'due', 'on_track', 'not_configured', 'not_evaluated', 'unscoped'];
const FRESHNESS: PostureFreshness[] = ['current', 'stale', 'unknown'];
const CHANGE_KEYS = ['new', 'resolved', 'regressed'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const DAY_MS = 24 * 60 * 60 * 1000;
const KEYS = ['schemaVersion', 'organisationId', 'projectId', 'assessedAt', 'windowDays', 'windowStart',
  'staleAfterDays', 'status', 'totals', 'projects', 'projectsTruncated', 'trend'];
const TOTAL_KEYS = ['projects', 'activeFindings', 'unassignedActiveFindings', 'byRiskBand', 'slaStatus', 'changes'];
const PROJECT_KEYS = ['projectId', 'slug', 'name', 'activeFindings', 'byRiskBand', 'slaStatus', 'changes',
  'latestCompletedScanAt', 'freshness'];

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function exact(value: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function utc(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 27 || !UTC_TIME.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString().slice(0, 23) === value.slice(0, 23);
}

function counts(value: unknown, keys: string[]): boolean {
  return record(value) && exact(value, keys) && keys.every((key) => count(value[key]));
}

function sum(value: Record<string, number>): number {
  return Object.values(value).reduce((total, item) => total + item, 0);
}

function changes(value: unknown): value is PostureChangesDTO {
  return counts(value, CHANGE_KEYS);
}

/** Aggregates must be internally consistent; an incomplete portfolio never shows partial counts. */
function project(value: unknown, complete: boolean): value is PostureProjectDTO {
  if (!record(value) || !exact(value, PROJECT_KEYS) || typeof value.projectId !== 'string'
    || !UUID.test(value.projectId) || typeof value.slug !== 'string' || typeof value.name !== 'string'
    || !changes(value.changes) || !FRESHNESS.includes(value.freshness as PostureFreshness)) return false;
  if ((value.latestCompletedScanAt === null) !== (value.freshness === 'unknown')) return false;
  if (value.latestCompletedScanAt !== null && !utc(value.latestCompletedScanAt)) return false;
  if (!complete) return value.activeFindings === null && value.byRiskBand === null && value.slaStatus === null;
  return count(value.activeFindings) && counts(value.byRiskBand, RISK_BANDS) && counts(value.slaStatus, SLA_STATUSES)
    && sum(value.byRiskBand as Record<string, number>) === value.activeFindings
    && sum(value.slaStatus as Record<string, number>) === value.activeFindings;
}

export function readSecurityPosture(value: unknown, projectId: string | null = null, organisationId?: string, windowDays?: PostureWindowDays): SecurityPostureDTO | null {
  if (!record(value) || !exact(value, KEYS) || value.schemaVersion !== 'security-posture-v1'
    || typeof value.organisationId !== 'string' || !UUID.test(value.organisationId)
    || (organisationId !== undefined && value.organisationId !== organisationId)
    || (value.projectId !== null && (typeof value.projectId !== 'string' || !UUID.test(value.projectId)))
    || value.projectId !== projectId
    || !utc(value.assessedAt) || !utc(value.windowStart)
    || !POSTURE_WINDOWS.includes(value.windowDays as PostureWindowDays)
    || (windowDays !== undefined && value.windowDays !== windowDays)
    || !count(value.staleAfterDays) || (value.status !== 'complete' && value.status !== 'too_large')
    || typeof value.projectsTruncated !== 'boolean' || !Array.isArray(value.projects)
    || !Array.isArray(value.trend) || value.trend.length !== value.windowDays) return null;
  const complete = value.status === 'complete';
  const totals = value.totals;
  if (!record(totals) || !exact(totals, TOTAL_KEYS) || !count(totals.projects) || !changes(totals.changes)) return null;
  if (complete) {
    if (!count(totals.activeFindings) || !count(totals.unassignedActiveFindings)
      || !counts(totals.byRiskBand, RISK_BANDS) || !counts(totals.slaStatus, SLA_STATUSES)
      || sum(totals.byRiskBand as Record<string, number>) !== totals.activeFindings
      || sum(totals.slaStatus as Record<string, number>) !== totals.activeFindings) return null;
  } else if (totals.activeFindings !== null || totals.unassignedActiveFindings !== null
    || totals.byRiskBand !== null || totals.slaStatus !== null) return null;
  if (!value.projects.every((row) => project(row, complete))) return null;
  if (new Set(value.projects.map(row => row.projectId)).size !== value.projects.length) return null;
  if (projectId !== null && (totals.projects !== 1 || value.projects.length !== 1 || value.projects[0].projectId !== projectId)) return null;
  if (value.projects.length > totals.projects || value.projectsTruncated !== (value.projects.length < totals.projects)) return null;
  const start = Date.parse(value.windowStart);
  const assessedDay = Date.parse(`${value.assessedAt.slice(0, 10)}T00:00:00Z`);
  if (start !== assessedDay - (value.trend.length - 1) * DAY_MS) return null;
  if (!value.trend.every((point, index) => record(point) && exact(point, ['date', ...CHANGE_KEYS])
    && point.date === new Date(start + index * DAY_MS).toISOString().slice(0, 10) && changes({ new: point.new, resolved: point.resolved,
    regressed: point.regressed }))) return null;
  return value as unknown as SecurityPostureDTO;
}

export function postureTrendCsv(data: SecurityPostureDTO): string {
  const lines = ['assessedAt,projectId,windowDays,date,new,resolved,regressed'];
  for (const point of data.trend) {
    lines.push([data.assessedAt, data.projectId, data.windowDays, point.date, point.new, point.resolved, point.regressed].map(csvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function readPostureWindow(value: string | null): PostureWindowDays {
  const parsed = Number(value);
  return POSTURE_WINDOWS.includes(parsed as PostureWindowDays) && String(parsed) === value
    ? parsed as PostureWindowDays
    : DEFAULT_POSTURE_WINDOW;
}

export function postureApiPath(windowDays: PostureWindowDays, projectId?: string): string {
  const base = projectId === undefined ? '/api/v1/posture' : `/api/v1/projects/${encodeURIComponent(projectId)}/posture`;
  return `${base}?windowDays=${windowDays}`;
}

function attention(row: PostureProjectDTO): number[] {
  return [row.slaStatus?.overdue ?? 0, row.byRiskBand?.immediate ?? 0, row.slaStatus?.due ?? 0,
    row.byRiskBand?.severe ?? 0, row.changes.new + row.changes.regressed];
}

/** Action-first order within the returned rows; ties fall back to the project name. */
export function sortPostureProjects(rows: readonly PostureProjectDTO[]): PostureProjectDTO[] {
  return [...rows].sort((left, right) => {
    const a = attention(left);
    const b = attention(right);
    for (let index = 0; index < a.length; index += 1) {
      if (a[index] !== b[index]) return b[index] - a[index];
    }
    return left.name.localeCompare(right.name) || left.projectId.localeCompare(right.projectId);
  });
}

export function freshnessDescription(row: PostureProjectDTO, staleAfterDays: number): string {
  if (row.freshness === 'unknown') return 'No completed scan recorded';
  if (row.freshness === 'stale') return `Last completed scan is older than ${staleAfterDays} days`;
  return 'Scanned recently';
}

const RISK_MIX_ORDER: readonly { band: RiskBand; label: string }[] = [
  { band: 'immediate', label: 'Immediate' }, { band: 'severe', label: 'Severe' }, { band: 'high', label: 'High' },
  { band: 'moderate', label: 'Moderate' }, { band: 'low', label: 'Low' }, { band: 'not_evaluated', label: 'Not evaluated' },
];

/** Text form of a project's risk mix, most urgent first, so the bar never carries meaning by colour alone. */
export function riskMixText(byRiskBand: Record<RiskBand, number>): string {
  return RISK_MIX_ORDER.filter(({ band }) => byRiskBand[band] > 0)
    .map(({ band, label }) => `${byRiskBand[band]} ${label}`).join(' · ');
}
