import type { FindingDTO, FindingExportDTO } from './types.ts';
import { csvCell } from './csv.ts';
import { findingSearchParams, findingTransitionDetails, resolveViewer, type FindingSearchState } from './view-models.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const KEYS = ['schemaVersion', 'organisationId', 'exportedAt', 'filters', 'order', 'rowLimit', 'rowCount',
  'truncated', 'truncationReason', 'items'];
const FILTER_KEYS = ['state', 'severity', 'findingType', 'projectId', 'repositoryId', 'scanId', 'change', 'riskBand',
  'workStatus', 'assignee', 'overdue', 'exception'];
// Echoed only when the export used them.
const OPTIONAL_FILTERS: Record<string, (value: unknown) => boolean> = {
  transition: (value) => typeof value === 'string' && findingTransitionDetails(value) !== null,
  q: (value) => typeof value === 'string' && value.length > 0 && value.length <= 128,
  fixAvailable: (value) => typeof value === 'boolean',
  kev: (value) => typeof value === 'boolean',
  minAgeDays: (value) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= 3650,
};

export const EXPORT_COLUMNS = [
  'findingId', 'projectId', 'repositoryId', 'type', 'state', 'operationalState', 'scannerSeverity',
  'riskStatus', 'riskBand', 'riskScore', 'riskModelVersion', 'title', 'ruleId', 'componentIdentity',
  'installedVersion', 'fixedVersions', 'secretCategory', 'locationPath', 'locationResource', 'startLine',
  'endLine', 'latestTransition', 'firstSeenAt', 'lastSeenAt', 'resolvedAt',
  'workStatus', 'workAssigneeUserId', 'workDueOn', 'workOverdue', 'exceptionKind', 'exceptionExpiresAt',
] as const;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function exact(value: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/** Same filter set as the Explorer, without cursor, page size or order (exports keep their fixed order). */
export function findingExportApiPath(search: FindingSearchState, actorId?: string | null): string | null {
  const params = resolveViewer(findingSearchParams(search, { includeCursor: false }), actorId);
  if (!params) return null;
  params.delete('limit');
  params.delete('sort');
  params.delete('order');
  const query = params.toString();
  return query ? `/api/v1/findings/export?${query}` : '/api/v1/findings/export';
}

/** Accept only a consistent export envelope for the connected organisation. */
export function readFindingExport(value: unknown, organisationId: string): FindingExportDTO | null {
  if (!record(value) || !exact(value, KEYS)) return null;
  const { filters, items } = value;
  if (
    value.schemaVersion !== 'findings-export-v1' ||
    value.organisationId !== organisationId || !UUID.test(organisationId) ||
    typeof value.exportedAt !== 'string' || !UTC_TIME.test(value.exportedAt) ||
    value.order !== 'firstSeenAt desc, findingId desc' ||
    !count(value.rowLimit) || !count(value.rowCount) ||
    typeof value.truncated !== 'boolean' ||
    !(value.truncationReason === null || value.truncationReason === 'rows' || value.truncationReason === 'bytes') ||
    value.truncated !== (value.truncationReason !== null) ||
    !record(filters) ||
    !exact(filters, [...FILTER_KEYS, ...Object.keys(OPTIONAL_FILTERS).filter((key) => Object.hasOwn(filters, key))]) ||
    !Object.entries(filters).every(([key, filter]) =>
      Object.hasOwn(OPTIONAL_FILTERS, key) ? OPTIONAL_FILTERS[key](filter)
        : key === 'overdue' ? typeof filter === 'boolean' : filter === null || typeof filter === 'string') ||
    !Array.isArray(items) || items.length !== value.rowCount || value.rowCount > value.rowLimit ||
    !items.every((item) => record(item) && item.organisationId === organisationId && typeof item.findingId === 'string')
  ) {
    return null;
  }
  return value as unknown as FindingExportDTO;
}

function row(finding: FindingDTO): unknown[] {
  const location = finding.location;
  return [
    finding.findingId, finding.projectId, finding.repositoryId, finding.type, finding.state,
    finding.operationalState, finding.scannerSeverity, finding.currentRisk.status, finding.currentRisk.band,
    finding.currentRisk.score, finding.currentRisk.modelVersion, finding.title, finding.ruleId,
    finding.componentIdentity, finding.installedVersion, finding.fixedVersions.join('; '), finding.secretCategory,
    location.path, location.resource, location.startLine, location.endLine, finding.latestTransition?.kind,
    finding.firstSeenAt, finding.lastSeenAt, finding.resolvedAt,
    finding.work.status, finding.work.assigneeUserId, finding.work.dueOn, finding.work.overdue,
    finding.exception?.kind, finding.exception?.expiresAt,
  ];
}

/** RFC 4180 CSV of the safe projection; spreadsheet formulas are neutralised. */
export function findingExportCsv(exported: FindingExportDTO): string {
  const lines = [EXPORT_COLUMNS.join(',')];
  for (const finding of exported.items) lines.push(row(finding).map(csvCell).join(','));
  return `${lines.join('\r\n')}\r\n`;
}

export function findingExportFilename(exported: FindingExportDTO): string {
  const stamp = exported.exportedAt.slice(0, 19).replaceAll(':', '').replace('T', '-');
  return `repocheck-findings-${stamp}Z.csv`;
}

/** Plain-language explanation of what the file contains and what it omits. */
export function findingExportSummary(exported: FindingExportDTO): string {
  // "Not overdue" is the absence of that filter; fixAvailable/kev false are real filters.
  const active = Object.entries(exported.filters).filter(([key, value]) =>
    value !== null && !(key === 'overdue' && value === false));
  const scope = active.length === 0 ? 'no filters' : active.map(([key, value]) => `${key}=${value}`).join(', ');
  const rows = `${exported.rowCount} finding${exported.rowCount === 1 ? '' : 's'}`;
  const base = `${rows} as of ${exported.exportedAt} with ${scope}.`;
  if (exported.truncationReason === 'rows') {
    return `${base} The export stopped at the ${exported.rowLimit}-row limit; narrow the filters to export the rest.`;
  }
  if (exported.truncationReason === 'bytes') {
    return `${base} The export stopped at its file-size limit; narrow the filters to export the rest.`;
  }
  return base;
}
