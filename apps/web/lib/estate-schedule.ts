/** Human administration of bounded server evaluations; grants no scan authority. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
function record(raw: unknown): raw is Record<string, unknown> { return raw !== null && typeof raw === 'object' && !Array.isArray(raw); }
function keys(raw: Record<string, unknown>, expected: string[]): boolean { return Object.keys(raw).sort().join('|') === [...expected].sort().join('|'); }
function id(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 36 && UUID.test(raw); }
function integer(raw: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): raw is number { return typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= min && raw <= max; }
function instant(raw: unknown): raw is string { return typeof raw === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(raw) && !raw.startsWith('0000') && Number.isFinite(Date.parse(raw)) && new Date(raw).toISOString() === `${raw.slice(0, 23)}Z`; }
function nullableInstant(raw: unknown): raw is string | null { return raw === null || instant(raw); }
export interface EstateSchedule { schemaVersion: 'estate-schedule-v1'; collectorId: string; scheduleId: string | null; revision: number; enabled: boolean; intervalSeconds: number; nextDueAt: string | null; updatedAt: string | null; updatedBy: { actorType: 'user'; actorId: string } | null }
export interface EstateScheduleRequest { schemaVersion: 'estate-schedule-request-v1'; expectedRevision: number; enabled: boolean; intervalSeconds: number }
export function estateScheduleRequest(expectedRevision: unknown, enabled: unknown, intervalSeconds: unknown): EstateScheduleRequest | null {
  return integer(expectedRevision) && typeof enabled === 'boolean' && integer(intervalSeconds, 3600, 604800) ? { schemaVersion: 'estate-schedule-request-v1', expectedRevision, enabled, intervalSeconds } : null;
}
export function readEstateSchedule(raw: unknown, collectorId: string): EstateSchedule | null {
  if (!id(collectorId) || !record(raw) || !keys(raw, ['schemaVersion', 'collectorId', 'scheduleId', 'revision', 'enabled', 'intervalSeconds', 'nextDueAt', 'updatedAt', 'updatedBy']) || raw.schemaVersion !== 'estate-schedule-v1' || raw.collectorId !== collectorId || !(raw.scheduleId === null || id(raw.scheduleId)) || !integer(raw.revision) || typeof raw.enabled !== 'boolean' || !integer(raw.intervalSeconds, 3600, 604800) || !nullableInstant(raw.nextDueAt) || !nullableInstant(raw.updatedAt)) return null;
  let updatedBy: EstateSchedule['updatedBy'] = null;
  if (raw.updatedBy !== null) {
    if (!record(raw.updatedBy) || !keys(raw.updatedBy, ['actorType', 'actorId']) || raw.updatedBy.actorType !== 'user' || !id(raw.updatedBy.actorId)) return null;
    updatedBy = { actorType: 'user', actorId: raw.updatedBy.actorId };
  }
  if (raw.scheduleId === null ? raw.revision !== 0 || raw.enabled || raw.intervalSeconds !== 3600 || raw.nextDueAt !== null || raw.updatedAt !== null || updatedBy !== null : raw.revision === 0 || raw.updatedAt === null || updatedBy === null || raw.enabled !== (raw.nextDueAt !== null)) return null;
  return { schemaVersion: 'estate-schedule-v1', collectorId, scheduleId: raw.scheduleId, revision: raw.revision, enabled: raw.enabled, intervalSeconds: raw.intervalSeconds, nextDueAt: raw.nextDueAt, updatedAt: raw.updatedAt, updatedBy };
}
export function matchesEstateScheduleUpdate(raw: unknown, previous: EstateSchedule, request: EstateScheduleRequest): EstateSchedule | null {
  const updated = readEstateSchedule(raw, previous.collectorId);
  if (!updated || request.expectedRevision !== previous.revision || updated.revision !== previous.revision + 1 || updated.enabled !== request.enabled || updated.intervalSeconds !== request.intervalSeconds || previous.scheduleId !== null && updated.scheduleId !== previous.scheduleId) return null;
  return updated;
}
export interface EstateScheduledProvenance { scheduleId: string; scheduleRevision: number; jobId: string; attemptId: string; workerId: string; scheduledFor: string; enqueuedAt: string }
export function readEstateScheduledProvenance(raw: unknown): EstateScheduledProvenance | null {
  if (!record(raw) || !keys(raw, ['scheduleId', 'scheduleRevision', 'jobId', 'attemptId', 'workerId', 'scheduledFor', 'enqueuedAt']) || !id(raw.scheduleId) || !integer(raw.scheduleRevision, 1) || !id(raw.jobId) || !id(raw.attemptId) || !id(raw.workerId) || !instant(raw.scheduledFor) || !instant(raw.enqueuedAt) || raw.enqueuedAt < raw.scheduledFor) return null;
  return { scheduleId: raw.scheduleId, scheduleRevision: raw.scheduleRevision, jobId: raw.jobId, attemptId: raw.attemptId, workerId: raw.workerId, scheduledFor: raw.scheduledFor, enqueuedAt: raw.enqueuedAt };
}
const STATUSES = ['queued', 'leased', 'completed', 'failed', 'cancelled'] as const;
const ERRORS = ['ESTATE_JOB_RETRY_EXHAUSTED', 'ESTATE_JOB_INTEGRITY_ERROR', 'ESTATE_JOB_INPUT_UNAVAILABLE', 'ESTATE_JOB_CANCELLED'] as const;
export interface EstateJob { schemaVersion: 'estate-job-v1'; jobId: string; collectorId: string; scheduleId: string; scheduleRevision: number; scheduledFor: string; enqueuedAt: string; policy: { policyVersionId: string; kind: 'estate'; version: string; definitionDigest: string }; activationSequence: number; status: typeof STATUSES[number]; attemptCount: number; evaluationId: string | null; startedAt: string | null; finishedAt: string | null; errorCode: typeof ERRORS[number] | null; workerId: string | null }
export function readEstateJob(raw: unknown, collectorId: string): EstateJob | null {
  if (!record(raw) || !keys(raw, ['schemaVersion', 'jobId', 'collectorId', 'scheduleId', 'scheduleRevision', 'scheduledFor', 'enqueuedAt', 'policy', 'activationSequence', 'status', 'attemptCount', 'evaluationId', 'startedAt', 'finishedAt', 'errorCode', 'workerId']) || raw.schemaVersion !== 'estate-job-v1' || raw.collectorId !== collectorId || !id(collectorId) || !id(raw.jobId) || !id(raw.scheduleId) || !integer(raw.scheduleRevision, 1) || !instant(raw.scheduledFor) || !instant(raw.enqueuedAt) || raw.enqueuedAt < raw.scheduledFor || !integer(raw.activationSequence) || typeof raw.status !== 'string' || !STATUSES.includes(raw.status as EstateJob['status']) || !integer(raw.attemptCount) || !(raw.evaluationId === null || id(raw.evaluationId)) || !(raw.workerId === null || id(raw.workerId)) || !nullableInstant(raw.startedAt) || !nullableInstant(raw.finishedAt) || !(raw.errorCode === null || typeof raw.errorCode === 'string' && ERRORS.includes(raw.errorCode as typeof ERRORS[number]))) return null;
  if (!record(raw.policy) || !keys(raw.policy, ['policyVersionId', 'kind', 'version', 'definitionDigest']) || !id(raw.policy.policyVersionId) || raw.policy.kind !== 'estate' || typeof raw.policy.version !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(raw.policy.version) || typeof raw.policy.definitionDigest !== 'string' || !DIGEST.test(raw.policy.definitionDigest)) return null;
  if (raw.startedAt !== null && raw.startedAt < raw.enqueuedAt || raw.finishedAt !== null && raw.finishedAt < (raw.startedAt ?? raw.enqueuedAt)) return null;
  if (raw.attemptCount > 3 || (raw.startedAt === null) !== (raw.workerId === null) || raw.startedAt !== null && raw.attemptCount === 0) return null;
  if (raw.status === 'completed' ? raw.evaluationId === null || raw.finishedAt === null || raw.startedAt === null || raw.workerId === null || raw.errorCode !== null : raw.evaluationId !== null) return null;
  if (raw.status === 'leased' && (raw.startedAt === null || raw.workerId === null || raw.finishedAt !== null || raw.errorCode !== null) || raw.status === 'queued' && (raw.startedAt !== null || raw.workerId !== null || raw.finishedAt !== null || raw.errorCode !== null) || (raw.status === 'cancelled' || raw.status === 'failed') && (raw.finishedAt === null || raw.errorCode === null)) return null;
  if (raw.status === 'cancelled' && raw.errorCode !== 'ESTATE_JOB_CANCELLED' || raw.status === 'failed' && raw.errorCode === 'ESTATE_JOB_CANCELLED') return null;
  return { schemaVersion: 'estate-job-v1', jobId: raw.jobId, collectorId, scheduleId: raw.scheduleId, scheduleRevision: raw.scheduleRevision, scheduledFor: raw.scheduledFor, enqueuedAt: raw.enqueuedAt, policy: { policyVersionId: raw.policy.policyVersionId, kind: 'estate', version: raw.policy.version, definitionDigest: raw.policy.definitionDigest }, activationSequence: raw.activationSequence, status: raw.status as EstateJob['status'], attemptCount: raw.attemptCount, evaluationId: raw.evaluationId, startedAt: raw.startedAt, finishedAt: raw.finishedAt, errorCode: raw.errorCode as EstateJob['errorCode'], workerId: raw.workerId };
}
export function readEstateJobs(raw: unknown, collectorId: string, offset = 0): { items: EstateJob[]; nextOffset: number | null } | null {
  if (!record(raw) || !keys(raw, ['schemaVersion', 'collectorId', 'items', 'nextOffset']) || raw.schemaVersion !== 'estate-job-list-v1' || raw.collectorId !== collectorId || !Array.isArray(raw.items) || raw.items.length > 25 || !integer(offset, 0, 100000) || offset % 25 !== 0 || !(raw.nextOffset === null || integer(raw.nextOffset, 0, 100000) && raw.nextOffset === offset + raw.items.length && raw.items.length === 25)) return null;
  const items = raw.items.map(item => readEstateJob(item, collectorId));
  if (items.some(item => item === null) || new Set(items.map(item => item?.jobId)).size !== items.length) return null;
  return { items: items as EstateJob[], nextOffset: raw.nextOffset };
}
export function matchesEstateJobEvaluation(job: EstateJob, summary: { evaluationId: string; collectorId: string; evaluatedAt: string; policy: { policyVersionId: string; definitionDigest: string; version: string }; activationSequence: number; evaluatedBy: { actorType: string; actorId: string }; scheduledProvenance?: EstateScheduledProvenance | null }): boolean {
  const p = summary.scheduledProvenance;
  return job.status === 'completed' && job.evaluationId === summary.evaluationId && job.collectorId === summary.collectorId && summary.evaluatedAt >= job.startedAt! && summary.evaluatedAt <= job.finishedAt! && summary.policy.policyVersionId === job.policy.policyVersionId && summary.policy.definitionDigest === job.policy.definitionDigest && summary.policy.version === job.policy.version && summary.activationSequence === job.activationSequence && summary.evaluatedBy.actorType === 'system' && summary.evaluatedBy.actorId === job.jobId && !!p && p.jobId === job.jobId && p.scheduleId === job.scheduleId && p.scheduleRevision === job.scheduleRevision && p.workerId === job.workerId && p.scheduledFor === job.scheduledFor && p.enqueuedAt === job.enqueuedAt;
}
