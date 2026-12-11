import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { LAB_COMPARISON_LIMITATIONS, labComparisonPath, parseLabComparisonSelectors, readLabComparison, verifyLabComparison } from '../lib/lab-comparison.ts';
import type { LabCaseScores, LabRun } from '../lib/lab-execution.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const SHA = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-08T12:00:00.000001Z';
const LATER = '2026-11-08T12:00:01.000001Z';
const canonical = (v: unknown): string => Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v !== null && typeof v === 'object' ? `{${Object.keys(v).sort().map(key => `${JSON.stringify(key)}:${canonical((v as Record<string, unknown>)[key])}`).join(',')}}` : JSON.stringify(v);
const hash = (v: unknown) => `sha256:${createHash('sha256').update(canonical(v)).digest('hex')}`;
function queued(n: number): LabRun {
  const bytes = 20;
  return { schemaVersion: 'lab-run-v1', runId: id(n), organisationId: id(1), requestId: id(n + 100), mode: 'provided_candidate', challengeVersionId: id(6), challengeManifestDigest: SHA, profileId: id(3), profileDigest: SHA, manifestDigest: SHA, candidate: { path: 'app.py', bytes, sha256: SHA, candidateDigest: hash({ schemaVersion: 'lab-candidate-v1', files: [{ path: 'app.py', bytes, sha256: SHA }] }) }, createdAt: TIME, createdBy: { actorType: 'user', actorId: id(2) }, status: 'queued', attemptCount: 0, startedAt: null, finishedAt: null, errorCode: null, result: null };
}
function completed(n: number, incomplete = false): LabRun {
  const run = queued(n);
  const scores: LabCaseScores = { schemaVersion: 'lab-case-scores-v1', scoringVersion: 'lab-case-counts-v1', overallClean: null, functional: { required: 5, passed: 5, failed: 0, errors: 0, notRun: 0, complete: true, score: { numerator: 5, denominator: 5 } }, security: incomplete ? { required: 9, passed: 7, failed: 0, errors: 1, notRun: 1, complete: false, score: null } : { required: 9, passed: 8, failed: 1, errors: 0, notRun: 0, complete: true, score: { numerator: 8, denominator: 9 } } };
  const result = { schemaVersion: 'lab-run-result-v1' as const, resultId: id(n + 200), receiptDigest: SHA, qualificationId: id(9), attemptId: id(n + 300), acceptedAt: LATER, scores };
  return { ...run, status: 'completed', attemptCount: 1, startedAt: TIME, finishedAt: LATER, result: { ...result, resultDigest: hash(result) } };
}
function fixture(runs: LabRun[] = [completed(4), queued(5)]) {
  return { schemaVersion: 'lab-run-comparison-v1', organisationId: id(1), authority: 'descriptive_provided_candidate', observedAt: LATER, limitations: [...LAB_COMPARISON_LIMITATIONS], compatibility: { challengeVersionId: id(6), challengeManifestDigest: SHA, profileDigest: SHA, scoringVersion: 'lab-case-counts-v1' }, runs };
}

test('descriptive comparison preserves exact selected order, failed cases and unknown queued scores', async () => {
  const raw = fixture(), selected = raw.runs.map(run => run.runId);
  const value = readLabComparison(raw, id(1), selected);
  assert.ok(value); assert.equal(await verifyLabComparison(value), true);
  assert.deepEqual(value.runs.map(run => run.runId), selected);
  assert.equal(value.runs[0].result?.scores.security.failed, 1);
  assert.equal(value.runs[1].status, 'queued'); assert.equal(value.runs[1].result, null);
  assert.equal(readLabComparison(raw, id(2), selected), null);
  assert.equal(readLabComparison(raw, id(1), [...selected].reverse()), null);
  assert.equal(readLabComparison({ ...raw, runs: [raw.runs[0]] }, id(1), selected), null);
});

test('cancelled, failed, leased and incomplete completed runs remain distinct without invented zero scores', async () => {
  const runs: LabRun[] = [
    { ...queued(4), status: 'cancelled', finishedAt: LATER, errorCode: 'LAB_EXECUTION_CANCELLED' },
    { ...queued(5), status: 'failed', attemptCount: 3, startedAt: TIME, finishedAt: LATER, errorCode: 'LAB_EXECUTION_RETRY_EXHAUSTED' },
    { ...queued(7), status: 'leased', attemptCount: 1, startedAt: TIME },
    completed(8, true),
  ];
  const raw = fixture(runs); const value = readLabComparison(raw, id(1), runs.map(run => run.runId));
  assert.ok(value); assert.equal(await verifyLabComparison(value), true);
  assert.deepEqual(value.runs.map(run => run.status), ['cancelled', 'failed', 'leased', 'completed']);
  assert.ok(value.runs.slice(0, 3).every(run => run.result === null));
  assert.equal(value.runs[3].result?.scores.security.score, null);
  assert.equal(value.runs[3].result?.scores.security.notRun, 1);
});

test('whole comparison refuses mismatched contracts, wider claims, malformed times and omitted limitations', () => {
  const raw = fixture(), selected = raw.runs.map(run => run.runId);
  const bad = [
    { ...raw, authority: 'controlled_experiment' }, { ...raw, provider: 'hidden' },
    { ...raw, observedAt: '2026-02-30T12:00:01.000001Z' },
    { ...raw, limitations: raw.limitations.slice(1) },
    { ...raw, compatibility: { ...raw.compatibility, scoringVersion: 'other' } },
    { ...raw, runs: [raw.runs[0], { ...raw.runs[1], challengeManifestDigest: `sha256:${'b'.repeat(64)}` }] },
    { ...raw, runs: [raw.runs[0], { ...raw.runs[1], profileDigest: `sha256:${'b'.repeat(64)}`, manifestDigest: `sha256:${'b'.repeat(64)}` }] },
    { ...raw, runs: [raw.runs[0], { ...raw.runs[1], candidateSource: 'secret' }] },
  ];
  for (const value of bad) assert.equal(readLabComparison(value, id(1), selected), null);
  assert.equal(readLabComparison(raw, id(1), [selected[0], selected[0]]), null);
});

test('candidate and result metadata tampering fails the combined asynchronous digest gate', async () => {
  const raw = fixture(), selected = raw.runs.map(run => run.runId);
  const candidateTamper = structuredClone(raw); candidateTamper.runs[1].candidate.bytes += 1;
  const parsedCandidate = readLabComparison(candidateTamper, id(1), selected); assert.ok(parsedCandidate);
  assert.equal(await verifyLabComparison(parsedCandidate), false);
  const resultTamper = structuredClone(raw); resultTamper.runs[0].result!.resultDigest = SHA;
  const parsedResult = readLabComparison(resultTamper, id(1), selected); assert.ok(parsedResult);
  assert.equal(await verifyLabComparison(parsedResult), false);
});

test('route and API selectors allow only repeated two-to-four unique canonical IDs in retained order', () => {
  const ids = [id(4), id(5)];
  assert.deepEqual(parseLabComparisonSelectors({ runId: ids }), ids);
  assert.equal(labComparisonPath(ids), `/api/v1/lab/run-comparison?runId=${ids[0]}&runId=${ids[1]}`);
  for (const params of [{}, { runId: ids[0] }, { runId: [ids[0]] }, { runId: [ids[0], ids[0]] }, { runId: [...ids, id(6), id(7), id(8)] }, { runId: [ids[0], ids[1] + '\n'] }, { runId: ids, raw: 'true' }]) assert.equal(parseLabComparisonSelectors(params), null);
  for (const value of [[id(4)], [id(4), id(4)], [id(4), '../secret']]) assert.throws(() => labComparisonPath(value));
});
