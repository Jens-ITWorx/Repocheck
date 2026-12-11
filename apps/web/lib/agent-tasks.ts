/** Bounded agent remediation tasks (A02). Linking work never means fixed. */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export const TASK_CAPABILITIES = ['read_repository', 'create_change_branch', 'update_change_branch', 'open_pull_request', 'request_validation'] as const;
export type TaskCapability = (typeof TASK_CAPABILITIES)[number];
export type TaskStatus = 'prepared' | 'started' | 'cancelled' | 'expired';

export interface AgentTask {
  taskId: string;
  findingId: string;
  agentIdentityId: string;
  baseRevision: string;
  capabilities: TaskCapability[];
  status: TaskStatus;
  createdAt: string;
  expiresAt: string;
  attribution: { provider: string; model: string; harness: string; harnessVersion: string | null; startedAt: string } | null;
  branchName: string | null;
  pullRequest: { fullName: string; number: number; headSha: string } | null;
  lessonCount: number;
  lessonReferences: TaskLessonReference[] | null;
  latestOutcome: { result: OutcomeResult; reason: string | null; headSha: string | null; recordedAt: string } | null;
  version: number;
}

interface TaskLessonReference {
  lessonId: string;
  version: number;
  purpose: 'task_preparation' | 'agent_request';
}

export type OutcomeResult = 'fixed' | 'not_fixed' | 'inconclusive';

export const OUTCOME_REASON_TEXT: Readonly<Record<string, string>> = {
  pull_request_not_linked: 'No pull request is linked yet.',
  head_not_scanned: 'The pull request head has no completed scan yet (or it moved since).',
  head_scan_failed: 'The newest scan of the head failed.',
  baseline_not_scanned: 'The base revision has no completed scan to compare with.',
  evidence_not_independent: 'The head scan came from the agent itself, so it does not count.',
  comparison_not_authoritative: 'Coverage, order or scope cannot prove the finding is gone.',
  finding_not_in_baseline: 'The base revision scan does not contain this finding.',
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function readTask(raw: unknown): AgentTask | null {
  if (!isRecord(raw) || typeof raw.taskId !== 'string' || !UUID.test(raw.taskId) || typeof raw.findingId !== 'string' || !UUID.test(raw.findingId)) return null;
  if (typeof raw.agentIdentityId !== 'string' || !UUID.test(raw.agentIdentityId) || typeof raw.baseRevision !== 'string' || !SHA.test(raw.baseRevision)) return null;
  if (!Array.isArray(raw.capabilities) || raw.capabilities.length === 0 || !raw.capabilities.every((item) => (TASK_CAPABILITIES as readonly string[]).includes(item as string))) return null;
  if (!['prepared', 'started', 'cancelled', 'expired'].includes(raw.status as string) || !text(raw.createdAt, 64) || !text(raw.expiresAt, 64)) return null;
  const attribution = raw.attribution;
  if (!(attribution === null || (isRecord(attribution) && text(attribution.provider, 128) && text(attribution.model, 128) && text(attribution.harness, 128) && text(attribution.startedAt, 64)))) return null;
  // A started task always says who works on it; a prepared one never does.
  if (raw.status === 'started' && attribution === null) return null;
  if (raw.status === 'prepared' && attribution !== null) return null;
  if (!(raw.branchName === null || text(raw.branchName, 200))) return null;
  const pull = raw.pullRequest;
  if (!(pull === null || (isRecord(pull) && text(pull.fullName, 256) && count(pull.number) && typeof pull.headSha === 'string' && SHA.test(pull.headSha)))) return null;
  if (!count(raw.lessonCount) || !count(raw.version) || raw.version < 1) return null;
  const outcome = raw.latestOutcome;
  if (!(outcome === null || (isRecord(outcome) && ['fixed', 'not_fixed', 'inconclusive'].includes(outcome.result as string) && text(outcome.recordedAt, 64)))) return null;
  // Only an inconclusive outcome carries a reason; fixed and not_fixed never do.
  if (outcome !== null && (outcome.result === 'inconclusive') !== (typeof outcome.reason === 'string')) return null;
  const references = raw.lessonReferences;
  const lessonReferences: TaskLessonReference[] = [];
  if (references !== undefined) {
    if (!Array.isArray(references) || references.length > 30) return null;
    const seen = new Set<string>();
    for (const reference of references) {
      if (!isRecord(reference) || !uuid(reference.lessonId) || !count(reference.version) || reference.version < 1 ||
          (reference.purpose !== 'task_preparation' && reference.purpose !== 'agent_request')) return null;
      const key = `${reference.lessonId}:${reference.version}:${reference.purpose}`;
      if (seen.has(key)) return null;
      seen.add(key);
      lessonReferences.push({ lessonId: reference.lessonId, version: reference.version, purpose: reference.purpose });
    }
  }
  return {
    taskId: raw.taskId, findingId: raw.findingId, agentIdentityId: raw.agentIdentityId, baseRevision: raw.baseRevision,
    capabilities: raw.capabilities as TaskCapability[], status: raw.status as TaskStatus, createdAt: raw.createdAt, expiresAt: raw.expiresAt,
    attribution: attribution as AgentTask['attribution'], branchName: raw.branchName, pullRequest: pull as AgentTask['pullRequest'],
    lessonCount: raw.lessonCount, lessonReferences: references === undefined ? null : lessonReferences,
    latestOutcome: outcome as AgentTask['latestOutcome'], version: raw.version,
  };
}

function uuid(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

export function readTaskSelection(params: Pick<URLSearchParams, 'getAll'>) {
  const values = params.getAll('agentTaskId');
  if (values.length === 0) return { id: null, invalid: false };
  if (values.length !== 1 || !uuid(values[0])) return { id: null, invalid: true };
  return { id: values[0], invalid: false };
}

export function findingAgentTaskPage(findingId: string, taskId: string): string | null {
  if (!uuid(findingId) || !uuid(taskId)) return null;
  return `/findings/${findingId}?${new URLSearchParams({ agentTaskId: taskId })}#agent-tasks-${findingId}`;
}

export function readTasks(value: unknown, findingId: string, taskId: string | null = null): AgentTask[] | null {
  if (!isRecord(value) || !Array.isArray(value.items)) return null;
  const items = value.items.map(readTask);
  if (items.some((item) => item === null || item.findingId !== findingId)) return null;
  if (taskId !== null && (items.length !== 1 || items[0]?.taskId !== taskId)) return null;
  return items as AgentTask[];
}

export function prepareBody(findingId: string, agentIdentityId: string, capabilities: TaskCapability[], tags: string[], key: string): Record<string, unknown> {
  return { schemaVersion: 'agent-task-prepare-v1', findingId, agentIdentityId, capabilities, tags, ttlHours: 72, idempotencyKey: key };
}

export function verifyBody(): Record<string, unknown> {
  return { schemaVersion: 'agent-task-verify-v1' };
}

export function cancelBody(version: number): Record<string, unknown> {
  return { schemaVersion: 'agent-task-cancel-v1', expectedVersion: version };
}

export function newIdempotencyKey(random: () => string = () => crypto.randomUUID()): string {
  return `ui-${random()}`;
}
