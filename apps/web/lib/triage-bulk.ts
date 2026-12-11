/** Bulk assign/plan for the Explorer (T04); every item carries the version the viewer saw. */

import type { FindingDTO } from './types.ts';

export const BULK_LIMIT = 100;

export type BulkChange =
  | { action: 'assign'; assigneeUserId: string | null }
  | { action: 'plan'; dueOn: string | null };

export interface BulkResultItem {
  findingId: string;
  outcome: 'applied' | 'refused';
  code: string | null;
  version: number | null;
}

export interface BulkResult {
  action: 'assign' | 'plan';
  applied: number;
  refused: number;
  results: BulkResultItem[];
}

const REFUSAL_TEXT: Readonly<Record<string, string>> = {
  WORK_VERSION_CONFLICT: 'changed since you loaded the list',
  WORK_NO_CHANGE: 'already set',
  WORK_NOT_FOUND: 'not found',
  WORK_ASSIGNEE_INVALID: 'owner is not an active member',
  WORK_DUE_DATE_INVALID: 'due date is in the past',
  WORK_ACCESS_DENIED: 'not permitted',
};

/** Selected rows in page order, bounded, each with the version shown on screen. */
export function bulkBody(change: BulkChange, rows: readonly FindingDTO[], selected: ReadonlySet<string>): Record<string, unknown> | null {
  const items = rows
    .filter((row) => selected.has(row.findingId))
    .map((row) => ({ findingId: row.findingId, expectedVersion: row.work.version }));
  if (items.length === 0 || items.length > BULK_LIMIT) return null;
  return { schemaVersion: 'finding-work-bulk-v1', ...change, items };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Accept only a result that answers exactly the items that were sent. */
export function readBulkResult(value: unknown, sent: readonly string[]): BulkResult | null {
  if (!isRecord(value) || (value.action !== 'assign' && value.action !== 'plan') || !Array.isArray(value.results)) return null;
  const results: BulkResultItem[] = [];
  for (const raw of value.results) {
    if (!isRecord(raw) || typeof raw.findingId !== 'string' || (raw.outcome !== 'applied' && raw.outcome !== 'refused')) return null;
    if (raw.outcome === 'refused' && typeof raw.code !== 'string') return null;
    results.push({
      findingId: raw.findingId,
      outcome: raw.outcome,
      code: typeof raw.code === 'string' ? raw.code : null,
      version: typeof raw.version === 'number' ? raw.version : null,
    });
  }
  if (results.length !== sent.length || results.some((item, index) => item.findingId !== sent[index])) return null;
  const applied = results.filter((item) => item.outcome === 'applied').length;
  if (value.applied !== applied || value.refused !== results.length - applied) return null;
  return { action: value.action, applied, refused: results.length - applied, results };
}

export function refusalText(code: string | null): string {
  return (code && REFUSAL_TEXT[code]) ?? 'refused';
}

/** One sentence for the status line, e.g. "Assigned 3 of 4; 1 was refused." */
export function bulkSummary(result: BulkResult): string {
  const verb = result.action === 'assign' ? 'Updated the owner of' : 'Updated the due date of';
  const total = result.applied + result.refused;
  const base = `${verb} ${result.applied} of ${total} finding${total === 1 ? '' : 's'}.`;
  return result.refused === 0 ? base : `${base} ${result.refused} ${result.refused === 1 ? 'was' : 'were'} refused; see the list below.`;
}
