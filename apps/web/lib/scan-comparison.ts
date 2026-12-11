import type { FindingEventDTO, FindingType, ScannerSeverity } from './types';

export interface ScanComparisonSnapshotDTO {
  scanId: string;
  evidenceId: string;
  observationIds: string[];
  observationCount: number;
  observationIdsTruncated: boolean;
  scannerSeverity: ScannerSeverity;
  ruleId: string;
  componentIdentity: string | null;
  installedVersion: string | null;
}

export interface ScanComparisonCoverageDTO {
  status: 'unproven' | 'disabled' | 'partial' | 'failed' | 'complete_candidate';
  reasons: string[];
  authoritative: boolean;
}

/** All observation values are historical snapshots supplied by the comparison API. */
export interface ScanComparisonDTO {
  baselineScanId: string;
  targetScanId: string;
  status: 'authoritative' | 'observed_only';
  reasons: string[];
  coverage: {
    type: FindingType;
    baseline: ScanComparisonCoverageDTO;
    target: ScanComparisonCoverageDTO;
    comparable: boolean;
  }[];
  items: {
    findingId: string;
    type: FindingType;
    classification: 'new' | 'unchanged' | 'changed' | 'resolved' | 'regressed' | 'observed_only';
    reasons: string[];
    baseline: ScanComparisonSnapshotDTO | null;
    target: ScanComparisonSnapshotDTO | null;
    eventId: string | null;
  }[];
  nextCursor: string | null;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\s\S])/;
const QUERY_KEYS = new Set(['baselineScanId', 'targetScanId', 'limit', 'cursor']);
const FINDING_TYPES = new Set(['vulnerability', 'misconfiguration', 'secret', 'license']);
const COVERAGE_STATUSES = new Set(['unproven', 'disabled', 'partial', 'failed', 'complete_candidate']);
const CLASSIFICATIONS = new Set(['new', 'unchanged', 'changed', 'resolved', 'regressed', 'observed_only']);
const SEVERITIES = new Set(['unknown', 'low', 'medium', 'high', 'critical']);
const EVENT_KINDS = new Set(['new', 'changed', 'resolved', 'regressed', 'unchanged', 'historical']);

interface ComparisonEventScope {
  findingId: string;
  eventId: string;
  scanId: string;
}

export interface ScanComparisonSearch {
  baselineScanId: string;
  targetScanId: string;
  limit: number;
  cursor: string | null;
  error: string | null;
  ready: boolean;
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function identifier(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value);
}

function member(value: unknown, values: ReadonlySet<string>): value is string {
  return typeof value === 'string' && values.has(value);
}

function reasons(value: unknown, limit: number): value is string[] {
  return Array.isArray(value) && value.length <= limit &&
    value.every(reason => typeof reason === 'string' && /^[a-z_]{1,64}(?![\s\S])/.test(reason));
}

function coverageSide(value: unknown): value is ScanComparisonCoverageDTO {
  return record(value) && member(value.status, COVERAGE_STATUSES) && reasons(value.reasons, 18) &&
    typeof value.authoritative === 'boolean' &&
    (!value.authoritative || value.status === 'complete_candidate');
}

function snapshot(value: unknown, scanId: string): boolean {
  if (value === null) return true;
  if (!record(value) || value.scanId !== scanId || !identifier(value.evidenceId) ||
      !Array.isArray(value.observationIds) || value.observationIds.length > 100 ||
      !value.observationIds.every(identifier) ||
      typeof value.observationCount !== 'number' || !Number.isInteger(value.observationCount) ||
      value.observationCount < 1 || value.observationCount > 10000) return false;
  return value.observationIds.length === Math.min(value.observationCount, 100) &&
    new Set(value.observationIds).size === value.observationIds.length &&
    value.observationIdsTruncated === (value.observationCount > 100) &&
    member(value.scannerSeverity, SEVERITIES) && typeof value.ruleId === 'string' &&
    (value.componentIdentity === null || typeof value.componentIdentity === 'string') &&
    (value.installedVersion === null || typeof value.installedVersion === 'string');
}

function cursorValue(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 4096 &&
    !/[\u0000-\u001f\u007f]/.test(value);
}

/** Verify the page is for the requested pair before using its observations or next cursor. */
export function readScanComparison(value: unknown, search: ScanComparisonSearch): ScanComparisonDTO | null {
  if (!search.ready || !record(value) || value.baselineScanId !== search.baselineScanId ||
      value.targetScanId !== search.targetScanId || !reasons(value.reasons, 5) ||
      !Array.isArray(value.coverage) || value.coverage.length !== FINDING_TYPES.size ||
      !Array.isArray(value.items) || value.items.length > search.limit ||
      (value.nextCursor !== null && (!cursorValue(value.nextCursor) ||
        value.nextCursor === search.cursor || value.items.length !== search.limit))) return null;

  const coverage = new Map<string, boolean>();
  for (const row of value.coverage) {
    if (!record(row) || !member(row.type, FINDING_TYPES) || coverage.has(row.type) ||
        !coverageSide(row.baseline) || !coverageSide(row.target) || typeof row.comparable !== 'boolean' ||
        (row.comparable && !(row.baseline.authoritative && row.target.authoritative))) return null;
    coverage.set(row.type, row.comparable);
  }
  const authoritative = [...coverage.values()].every(Boolean);
  if (value.status !== (authoritative ? 'authoritative' : 'observed_only') ||
      (value.reasons.length === 0) !== authoritative) return null;

  const findings = new Set<string>();
  for (const row of value.items) {
    if (!record(row) || !identifier(row.findingId) || findings.has(row.findingId) ||
        !member(row.type, FINDING_TYPES) || !member(row.classification, CLASSIFICATIONS) ||
        !reasons(row.reasons, 5) || !snapshot(row.baseline, search.baselineScanId) ||
        !snapshot(row.target, search.targetScanId) || (row.baseline === null && row.target === null) ||
        (row.eventId !== null && !identifier(row.eventId))) return null;
    if (row.classification === 'observed_only') {
      if (row.reasons.length === 0) return null;
    } else if (!coverage.get(row.type) || row.reasons.length > 0 || row.eventId === null) {
      return null;
    }
    if ((row.classification === 'resolved' && (row.baseline === null || row.target !== null)) ||
        (['new', 'regressed'].includes(row.classification) && (row.baseline !== null || row.target === null)) ||
        (['unchanged', 'changed'].includes(row.classification) && (row.baseline === null || row.target === null))) return null;
    findings.add(row.findingId);
  }
  return value as unknown as ScanComparisonDTO;
}

/** Reject ambiguous links instead of silently comparing a different pair. */
export function readComparisonSearch(input: string | URLSearchParams): ScanComparisonSearch {
  const params = new URLSearchParams(input);
  const baselineScanId = params.get('baselineScanId') ?? '';
  const targetScanId = params.get('targetScanId') ?? '';
  const rawLimit = params.get('limit') ?? '50';
  const limit = Number(rawLimit);
  const cursor = params.get('cursor');
  let error: string | null = null;
  for (const key of params.keys()) {
    if (!QUERY_KEYS.has(key)) error = 'This comparison link contains an unsupported parameter. Apply the scan selection to correct it.';
    else if (params.getAll(key).length !== 1) error = 'Each comparison parameter must appear only once. Apply the scan selection to correct it.';
  }
  if ((baselineScanId && !UUID.test(baselineScanId)) || (targetScanId && !UUID.test(targetScanId))) {
    error = 'Enter scan IDs as lowercase UUIDs, including hyphens.';
  } else if (baselineScanId && baselineScanId === targetScanId) {
    error = 'Choose two different scans.';
  } else if (!/^[1-9][0-9]{0,2}$/.test(rawLimit) || !Number.isInteger(limit) || limit < 1 || limit > 250) {
    error = 'Rows per page must be a whole number from 1 to 250.';
  } else if (cursor !== null && !cursorValue(cursor)) {
    error = 'This page cursor is invalid. Apply the scan selection to return to the first page.';
  }
  return {
    baselineScanId,
    targetScanId,
    limit: Number.isInteger(limit) && limit >= 1 && limit <= 250 ? limit : 50,
    cursor,
    error,
    ready: !error && Boolean(baselineScanId && targetScanId),
  };
}

/** Applying a pair or page size always discards the cursor bound to the previous selection. */
export function comparisonSelectionParams(values: {
  baselineScanId: string;
  targetScanId: string;
  limit: string | number;
}): URLSearchParams {
  const params = new URLSearchParams();
  if (values.baselineScanId) params.set('baselineScanId', values.baselineScanId);
  if (values.targetScanId) params.set('targetScanId', values.targetScanId);
  params.set('limit', String(values.limit));
  return params;
}

export function comparisonCursorParams(search: ScanComparisonSearch, cursor: string | null): URLSearchParams {
  const params = comparisonSelectionParams(search);
  if (cursor !== null) params.set('cursor', cursor);
  return params;
}

export function comparisonApiPath(input: string | URLSearchParams): string | null {
  const search = readComparisonSearch(input);
  return search.ready
    ? `/api/v1/scan-comparisons?${comparisonCursorParams(search, search.cursor).toString()}`
    : null;
}

export function comparisonFindingPage(findingId: string, eventId: string | null, search: ScanComparisonSearch): string | null {
  if (!identifier(findingId) || !search.ready || (eventId !== null && !identifier(eventId))) return null;
  const params = new URLSearchParams({ comparison: comparisonCursorParams(search, search.cursor).toString() });
  if (eventId !== null) params.set('comparisonEventId', eventId);
  return `/findings/${findingId}?${params}`;
}

export function readFindingComparison(params: Pick<URLSearchParams, 'getAll'>) {
  const links = params.getAll('comparison');
  const events = params.getAll('comparisonEventId');
  if (links.length !== 1 || events.length > 1 || (events.length === 1 && !identifier(events[0]))) return null;
  const search = readComparisonSearch(links[0]);
  if (!search.ready) return null;
  return {
    baselineScanId: search.baselineScanId,
    targetScanId: search.targetScanId,
    eventId: events[0] ?? null,
    href: `/scans/compare?${comparisonCursorParams(search, search.cursor)}`,
  };
}

export function comparisonEventPath({ findingId, eventId, scanId }: ComparisonEventScope): string | null {
  if (![findingId, eventId, scanId].every(identifier)) return null;
  return `/api/v1/findings/${findingId}/events?${new URLSearchParams({ eventId, scanId })}`;
}

export function readComparisonEvent(value: unknown, scope: ComparisonEventScope): (FindingEventDTO & { assessmentId: string; scanId: string }) | null {
  if (!record(value) || value.nextCursor !== null || !Array.isArray(value.items) || value.items.length !== 1) return null;
  const event: unknown = value.items[0];
  if (!record(event) || event.eventId !== scope.eventId || event.findingId !== scope.findingId ||
      event.scanId !== scope.scanId || !identifier(event.assessmentId) || !member(event.kind, EVENT_KINDS) ||
      typeof event.sequence !== 'number' || !Number.isSafeInteger(event.sequence) || event.sequence < 1 ||
      typeof event.createdAt !== 'string' || !Number.isFinite(Date.parse(event.createdAt))) return null;
  return event as unknown as FindingEventDTO & { assessmentId: string; scanId: string };
}

export function scanComparisonPage(baselineScanId: string | null, targetScanId: string | null): string | null {
  if (!identifier(baselineScanId) || !identifier(targetScanId) || baselineScanId === targetScanId) return null;
  return `/scans/compare?${new URLSearchParams({baselineScanId, targetScanId})}`;
}

export function readBaselinePickerTarget(params: URLSearchParams): string | null {
  const [target, ...duplicates] = params.getAll('targetScanId');
  return duplicates.length === 0 && identifier(target) ? target : null;
}

export function baselinePickerPage(target: {
  scanId: string;
  state: string;
  projectId?: string | null;
  repositoryId?: string | null;
}): string | null {
  if (target.state !== 'completed' || !identifier(target.scanId)) return null;
  const params = new URLSearchParams({ targetScanId: target.scanId, state: 'completed' });
  if (identifier(target.projectId)) params.set('projectId', target.projectId);
  if (identifier(target.repositoryId)) params.set('repositoryId', target.repositoryId);
  return `/scans?${params}`;
}
