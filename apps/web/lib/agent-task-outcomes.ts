/** Human-readable recorded A03 attempts, never a claim about today's PR head. */
import { scanComparisonPage } from './scan-comparison.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const REASONS = ['pull_request_not_linked', 'head_not_scanned', 'head_scan_failed', 'evidence_not_independent', 'baseline_not_scanned', 'finding_not_in_baseline', 'comparison_not_authoritative'] as const;
const CLASSIFICATIONS = ['new', 'regressed', 'resolved', 'unchanged', 'changed', 'observed_only'] as const;
const COMPARISON_REASONS = ['scope_mismatch', 'order_unproven', 'target_not_after_baseline', 'coverage_not_authoritative'] as const;
const MAX_REFERENCES = 100;
const MAX_COMPARISON_FINDINGS = 20000;

export type AgentOutcomeReason = (typeof REASONS)[number];
export interface AgentOutcomePolicyCheck {
  status: 'waiting' | 'evaluated' | 'evidence_missing' | 'superseded';
  decision: 'pass' | 'warn' | 'block' | null;
}
export interface AgentTaskOutcomeDelta {
  schemaVersion: 'agent-outcome-delta-v1';
  policyCheck?: AgentOutcomePolicyCheck | null;
  comparisonStatus?: 'authoritative' | 'observed_only';
  comparisonReasons?: (typeof COMPARISON_REASONS)[number][];
  taskFinding?: (typeof CLASSIFICATIONS)[number] | null;
  resolved?: string[];
  resolvedCount?: number;
  introduced?: string[];
  introducedCount?: number;
  remainingCount?: number;
  unprovenCount?: number;
}
export interface AgentTaskOutcome {
  outcomeId: string;
  taskId: string;
  sequence: number;
  result: 'fixed' | 'not_fixed' | 'inconclusive';
  reason: AgentOutcomeReason | null;
  headSha: string | null;
  targetScanId: string | null;
  baselineScanId: string | null;
  delta: AgentTaskOutcomeDelta;
  policyCheckId: string | null;
  recordedBy: { actorType: 'user' | 'service'; actorId: string };
  recordedAt: string;
}
export interface AgentTaskOutcomes { taskId: string; items: AgentTaskOutcome[] }

const object = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const uuid = (value: unknown): value is string => typeof value === 'string' && value.length === 36 && UUID.test(value);
const nullableUuid = (value: unknown): value is string | null => value === null || uuid(value);
const count = (value: unknown, maximum = MAX_COMPARISON_FINDINGS): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= maximum;
function oneOf<T extends string>(value: unknown, choices: readonly T[]): value is T { return typeof value === 'string' && choices.includes(value as T); }
function keys(value: Record<string, unknown>, names: string[]): boolean { return JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...names].sort()); }
function instant(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 27 || value.startsWith('0000') || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value)) return false;
  const millis = value.slice(0, 23) + 'Z';
  return Number.isFinite(Date.parse(millis)) && new Date(millis).toISOString() === millis;
}
function references(value: unknown, total: unknown): value is string[] {
  return count(total) && Array.isArray(value) && value.length === Math.min(total, MAX_REFERENCES)
    && value.every(uuid) && value.every((id, index) => index === 0 || value[index - 1] < id);
}

export function canReadAgentTaskOutcomes(role: string | null | undefined, actorType: string | undefined): boolean {
  return actorType === 'user' && oneOf(role, ['viewer', 'developer', 'security_analyst', 'project_owner', 'administrator']);
}
export function agentTaskOutcomesPath(taskId: string): string {
  if (!uuid(taskId)) throw new TypeError('Invalid agent task identity');
  return `/api/v1/agent-tasks/${taskId}/outcomes`;
}

export function agentOutcomeComparisonPage(attempt: AgentTaskOutcome): string | null {
  return attempt.delta.comparisonStatus
    ? scanComparisonPage(attempt.baselineScanId, attempt.targetScanId)
    : null;
}

function readOutcome(raw: unknown, taskId: string, findingId: string): AgentTaskOutcome | null {
  if (!object(raw) || !keys(raw, ['outcomeId', 'taskId', 'sequence', 'result', 'reason', 'headSha', 'targetScanId', 'baselineScanId', 'delta', 'policyCheckId', 'recordedBy', 'recordedAt'])
      || !uuid(raw.outcomeId) || raw.taskId !== taskId || !count(raw.sequence, Number.MAX_SAFE_INTEGER) || raw.sequence < 1
      || !oneOf(raw.result, ['fixed', 'not_fixed', 'inconclusive']) || !nullableUuid(raw.targetScanId) || !nullableUuid(raw.baselineScanId)
      || !nullableUuid(raw.policyCheckId) || !instant(raw.recordedAt)
      || !(raw.headSha === null || typeof raw.headSha === 'string' && [40, 64].includes(raw.headSha.length) && /^[0-9a-f]+$/.test(raw.headSha))
      || !object(raw.recordedBy) || !keys(raw.recordedBy, ['actorType', 'actorId'])
      || !oneOf(raw.recordedBy.actorType, ['user', 'service']) || !uuid(raw.recordedBy.actorId)
      || !object(raw.delta) || raw.delta.schemaVersion !== 'agent-outcome-delta-v1') return null;
  const delta = raw.delta;
  if (raw.result === 'inconclusive' ? !oneOf(raw.reason, REASONS) : raw.reason !== null) return null;
  if (raw.reason === 'pull_request_not_linked') {
    if (!keys(delta, ['schemaVersion']) || raw.headSha !== null || raw.targetScanId !== null || raw.baselineScanId !== null || raw.policyCheckId !== null) return null;
  } else {
    if (raw.headSha === null || !('policyCheck' in delta)) return null;
    const check = delta.policyCheck;
    if (check === null) { if (raw.policyCheckId !== null) return null; }
    else if (!object(check) || !keys(check, ['status', 'decision']) || raw.policyCheckId === null
        || !oneOf(check.status, ['waiting', 'evaluated', 'evidence_missing', 'superseded'])
        || (oneOf(check.status, ['waiting', 'superseded']) ? check.decision !== null : !oneOf(check.decision, ['pass', 'warn', 'block']))) return null;
    const compared = raw.result !== 'inconclusive' || oneOf(raw.reason, ['finding_not_in_baseline', 'comparison_not_authoritative']);
    if (!compared) {
      if (!keys(delta, ['schemaVersion', 'policyCheck']) || raw.baselineScanId !== null
          || (raw.reason === 'head_not_scanned' ? raw.targetScanId !== null : raw.targetScanId === null)) return null;
    } else {
      if (!keys(delta, ['schemaVersion', 'policyCheck', 'comparisonStatus', 'comparisonReasons', 'taskFinding', 'resolved', 'resolvedCount', 'introduced', 'introducedCount', 'remainingCount', 'unprovenCount'])
          || raw.targetScanId === null || raw.baselineScanId === null || raw.targetScanId === raw.baselineScanId
          || !oneOf(delta.comparisonStatus, ['authoritative', 'observed_only']) || !Array.isArray(delta.comparisonReasons)
          || delta.comparisonReasons.length > 4 || !delta.comparisonReasons.every(reason => oneOf(reason, COMPARISON_REASONS))
          || new Set(delta.comparisonReasons).size !== delta.comparisonReasons.length
          || (delta.comparisonStatus === 'authoritative') !== (delta.comparisonReasons.length === 0)
          || !(delta.taskFinding === null || oneOf(delta.taskFinding, CLASSIFICATIONS))
          || !references(delta.resolved, delta.resolvedCount) || !references(delta.introduced, delta.introducedCount)
          || !count(delta.remainingCount) || !count(delta.unprovenCount)) return null;
      const resolved = delta.resolved, introduced = delta.introduced;
      const resolvedCount = delta.resolvedCount as number, introducedCount = delta.introducedCount as number;
      if (resolved.some(id => introduced.includes(id)) || resolvedCount + introducedCount + delta.remainingCount + delta.unprovenCount > MAX_COMPARISON_FINDINGS) return null;
      if (delta.comparisonReasons.some(reason => reason !== 'coverage_not_authoritative') && resolvedCount + introducedCount + delta.remainingCount !== 0) return null;
      if (raw.result === 'fixed' ? delta.taskFinding !== 'resolved' : raw.result === 'not_fixed' ? !oneOf(delta.taskFinding, ['unchanged', 'changed'])
          : raw.reason === 'finding_not_in_baseline' ? delta.taskFinding !== null : !oneOf(delta.taskFinding, ['new', 'regressed', 'observed_only'])) return null;
      if (delta.taskFinding === 'resolved') {
        if (resolvedCount < 1 || introduced.includes(findingId) || resolvedCount <= MAX_REFERENCES && !resolved.includes(findingId)) return null;
      } else if (oneOf(delta.taskFinding, ['new', 'regressed'])) {
        if (introducedCount < 1 || resolved.includes(findingId) || introducedCount <= MAX_REFERENCES && !introduced.includes(findingId)) return null;
      } else if (resolved.includes(findingId) || introduced.includes(findingId)
          || oneOf(delta.taskFinding, ['unchanged', 'changed']) && delta.remainingCount < 1
          || delta.taskFinding === 'observed_only' && delta.unprovenCount < 1) return null;
    }
  }
  return { ...raw, delta: { ...delta, ...(Array.isArray(delta.resolved) ? { resolved: [...delta.resolved], introduced: [...delta.introduced as string[]], comparisonReasons: [...delta.comparisonReasons as string[]] } : {}) },
    recordedBy: { ...raw.recordedBy } } as unknown as AgentTaskOutcome;
}

export function readAgentTaskOutcomes(value: unknown, taskId: string, findingId: string): AgentTaskOutcomes | null {
  if (!uuid(taskId) || !uuid(findingId) || !object(value) || !keys(value, ['taskId', 'items']) || value.taskId !== taskId || !Array.isArray(value.items) || value.items.length > 50) return null;
  const items: AgentTaskOutcome[] = [];
  const ids = new Set<string>();
  for (const raw of value.items) {
    const item = readOutcome(raw, taskId, findingId);
    if (!item || ids.has(item.outcomeId) || items.length > 0 && items[items.length - 1].sequence <= item.sequence) return null;
    ids.add(item.outcomeId);
    items.push(item);
  }
  return { taskId, items };
}
