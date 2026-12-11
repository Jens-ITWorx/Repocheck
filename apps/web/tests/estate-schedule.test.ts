import assert from 'node:assert/strict';
import { test } from 'node:test';
import { estateScheduleRequest, matchesEstateJobEvaluation, matchesEstateScheduleUpdate, readEstateJob, readEstateJobs, readEstateSchedule, readEstateScheduledProvenance } from '../lib/estate-schedule.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const TIME = '2026-11-08T00:00:00.000001Z', DUE = '2026-11-08T01:00:00.000001Z';
const HASH = `sha256:${'a'.repeat(64)}`;
const initial = () => ({ schemaVersion: 'estate-schedule-v1', collectorId: id(1), scheduleId: null, revision: 0, enabled: false, intervalSeconds: 3600, nextDueAt: null, updatedAt: null, updatedBy: null });
const active = () => ({ ...initial(), scheduleId: id(2), revision: 1, enabled: true, nextDueAt: DUE, updatedAt: TIME, updatedBy: { actorType: 'user', actorId: id(3) } });
const job = () => ({ schemaVersion: 'estate-job-v1', jobId: id(4), collectorId: id(1), scheduleId: id(2), scheduleRevision: 1, scheduledFor: DUE, enqueuedAt: DUE, policy: { policyVersionId: id(5), kind: 'estate', version: 'estate-v1', definitionDigest: HASH }, activationSequence: 2, status: 'queued', attemptCount: 0, evaluationId: null as string | null, startedAt: null as string | null, finishedAt: null as string | null, errorCode: null as string | null, workerId: null as string | null });
const completed = () => ({ ...job(), status: 'completed', attemptCount: 1, startedAt: DUE, finishedAt: DUE, evaluationId: id(6), workerId: id(7) });
const provenance = () => ({ scheduleId: id(2), scheduleRevision: 1, jobId: id(4), attemptId: id(8), workerId: id(7), scheduledFor: DUE, enqueuedAt: DUE });

test('estate scheduling is opt-in, scoped, bounded and strict about configured versus initial state', () => {
  assert.ok(readEstateSchedule(initial(), id(1)));
  assert.ok(readEstateSchedule(active(), id(1)));
  assert.ok(readEstateSchedule({ ...active(), enabled: false, nextDueAt: null }, id(1)));
  for (const raw of [
    { ...initial(), enabled: true }, { ...initial(), revision: 1 }, { ...initial(), intervalSeconds: 7200 },
    { ...active(), collectorId: id(9) }, { ...active(), nextDueAt: null }, { ...active(), enabled: false },
    { ...active(), intervalSeconds: '3600' }, { ...active(), intervalSeconds: 3599 }, { ...active(), intervalSeconds: 604801 },
    { ...active(), revision: 1.5 }, { ...active(), updatedAt: '2026-02-30T00:00:00.000000Z' },
    { ...active(), updatedBy: { actorType: 'system', actorId: id(3) } }, { ...active(), execute: true },
  ]) assert.equal(readEstateSchedule(raw, id(1)), null);
  for (const interval of [3600, 604800]) assert.ok(estateScheduleRequest(0, true, interval));
  for (const args of [[-1, true, 3600], [0, 'true', 3600], [0, false, 3600.5], [0, true, '3600']]) assert.equal(estateScheduleRequest(...args as [unknown, unknown, unknown]), null);
});

test('schedule acknowledgements bind the original CAS revision and exact intended configuration', () => {
  const previous = readEstateSchedule(initial(), id(1))!;
  const body = estateScheduleRequest(0, true, 3600)!;
  assert.ok(matchesEstateScheduleUpdate(active(), previous, body));
  for (const raw of [{ ...active(), revision: 2 }, { ...active(), intervalSeconds: 7200 }, { ...active(), enabled: false, nextDueAt: null }]) assert.equal(matchesEstateScheduleUpdate(raw, previous, body), null);
  const retained = readEstateSchedule(active(), id(1))!;
  assert.equal(matchesEstateScheduleUpdate({ ...active(), scheduleId: id(9), revision: 2 }, retained, { ...body, expectedRevision: 1 }), null);
  assert.equal(matchesEstateScheduleUpdate(active(), previous, { ...body, expectedRevision: 1 }), null);
});

test('estate job states require authentic bounded attempts, scope, lifecycle timestamps and result binding', () => {
  assert.ok(readEstateJob(job(), id(1)));
  assert.ok(readEstateJob(completed(), id(1)));
  assert.ok(readEstateJob({ ...job(), status: 'leased', attemptCount: 1, startedAt: DUE, workerId: id(7) }, id(1)));
  assert.ok(readEstateJob({ ...job(), status: 'cancelled', finishedAt: DUE, errorCode: 'ESTATE_JOB_CANCELLED' }, id(1)));
  assert.ok(readEstateJob({ ...job(), status: 'queued', attemptCount: 2 }, id(1)));
  for (const raw of [
    { ...job(), collectorId: id(9) }, { ...job(), attemptCount: 4 }, { ...job(), attemptCount: '0' },
    { ...job(), status: ['queued'] }, { ...job(), enqueuedAt: TIME }, { ...job(), workerId: id(7) },
    { ...job(), errorCode: 'ESTATE_JOB_CANCELLED' }, { ...job(), status: 'failed' },
    { ...completed(), evaluationId: null }, { ...completed(), workerId: null }, { ...completed(), attemptCount: 0 },
    { ...completed(), finishedAt: TIME }, { ...completed(), errorCode: 'SECRET_PRIVATE_DRIVER_DETAIL' },
    { ...completed(), policy: { ...job().policy, kind: 'release' } }, { ...completed(), leaseToken: 'secret' },
  ]) assert.equal(readEstateJob(raw, id(1)), null);
  const list = { schemaVersion: 'estate-job-list-v1', collectorId: id(1), items: [job()], nextOffset: null };
  assert.ok(readEstateJobs(list, id(1)));
  assert.equal(readEstateJobs({ ...list, items: [job(), job()] }, id(1)), null);
  assert.equal(readEstateJobs({ ...list, nextOffset: 25 }, id(1)), null);
  const page = Array.from({ length: 25 }, (_, index) => ({ ...job(), jobId: id(index + 100) }));
  assert.ok(readEstateJobs({ ...list, items: page, nextOffset: 50 }, id(1), 25));
  assert.equal(readEstateJobs({ ...list, items: page, nextOffset: 25 }, id(1), 25), null);
});

test('scheduled results must match the exact job, policy snapshot, system actor and provenance', () => {
  const retained = readEstateJob(completed(), id(1))!;
  const summary = { evaluationId: id(6), collectorId: id(1), evaluatedAt: DUE, policy: job().policy, activationSequence: 2, evaluatedBy: { actorType: 'system', actorId: id(4) }, scheduledProvenance: provenance() };
  assert.ok(matchesEstateJobEvaluation(retained, summary));
  assert.equal(readEstateScheduledProvenance({ ...provenance(), enqueuedAt: TIME }), null);
  assert.equal(readEstateScheduledProvenance({ ...provenance(), extra: true }), null);
  for (const changed of [
    { ...summary, evaluationId: id(9) }, { ...summary, collectorId: id(9) }, { ...summary, evaluatedAt: TIME },
    { ...summary, activationSequence: 3 }, { ...summary, policy: { ...summary.policy, definitionDigest: `sha256:${'b'.repeat(64)}` } },
    { ...summary, evaluatedBy: { actorType: 'user', actorId: id(4) } }, { ...summary, evaluatedBy: { actorType: 'system', actorId: id(9) } },
    { ...summary, scheduledProvenance: { ...provenance(), scheduleRevision: 2 } },
    { ...summary, scheduledProvenance: { ...provenance(), workerId: id(9) } },
  ]) assert.equal(matchesEstateJobEvaluation(retained, changed), false);
});
