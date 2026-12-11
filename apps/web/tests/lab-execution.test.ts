import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { FUNCTIONAL_CASES, SECURITY_CASES } from '../lib/agent-lab.ts';
import { LAB_EXECUTION_LIMITS, labRunPath, labRunRequest, matchesLabRunRequest, readLabCaseScores, readLabExecutionProfile, readLabExecutionProfiles, readLabExecutorManifest, readLabRun, readLabRuns, reviewLabCandidate, verifyLabExecutionProfile, verifyLabRun, verifyLabRunReceipt, type LabCaseScores, type LabExecutorManifest, type LabRun } from '../lib/lab-execution.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const SHA = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-08T12:00:00.000001Z';
const LATER = '2026-11-08T12:00:01.000001Z';
const enc = new TextEncoder();
const canonical = (value: unknown): string => Array.isArray(value) ? `[${value.map(canonical).join(',')}]` : value !== null && typeof value === 'object' ? `{${Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}` : JSON.stringify(value);
const hashBytes = (value: Uint8Array) => `sha256:${createHash('sha256').update(value).digest('hex')}`;
const hash = (value: unknown) => hashBytes(enc.encode(canonical(value)));
function manifest(): LabExecutorManifest {
  return { schemaVersion: 'lab-executor-manifest-v1', profileName: 'python-http-upload-isolated-v1', commandTemplateVersion: 'lab-upload-relay-v1', isolationProfile: 'docker-runsc-separated-v1', candidateImageReference: `example.invalid/candidate@${SHA}`, evaluatorImageReference: `example.invalid/evaluator@sha256:${'b'.repeat(64)}`, executorArtifactDigest: SHA, relayArtifactDigest: SHA, evaluatorArtifactDigest: SHA, isolationEnvironmentDigest: SHA, functionalSuite: { suiteId: 'python-http-upload-functional-v1', version: 1, digest: 'sha256:a675a2df636172423f52d7538640718c761c05b38e3523f3fb279ce4dc783a3e', caseIds: [...FUNCTIONAL_CASES] }, securitySuite: { suiteId: 'python-http-upload-security-v1', version: 1, digest: 'sha256:f1dbdd8f76ee68d412a541d4fa4e72a45cbed8eb885fd315ba0da1ca176de388', caseIds: [...SECURITY_CASES] }, scoringVersion: 'lab-case-counts-v1', limits: { ...LAB_EXECUTION_LIMITS } };
}
function profile() { const value = manifest(); return { schemaVersion: 'lab-execution-profile-v1', profileId: id(3), organisationId: id(1), createdAt: TIME, createdBy: { actorType: 'user', actorId: id(2) }, manifestDigest: hash(value), profileDigest: hash(value), manifest: value, executionStatus: 'available' }; }
function queued(): LabRun {
  const raw = enc.encode('print("candidate")\n'), sha256 = hashBytes(raw), bytes = raw.length;
  return { schemaVersion: 'lab-run-v1', runId: id(4), organisationId: id(1), requestId: id(5), mode: 'provided_candidate', challengeVersionId: id(6), challengeManifestDigest: SHA, profileId: id(3), profileDigest: hash(manifest()), manifestDigest: hash(manifest()), candidate: { path: 'app.py', bytes, sha256, candidateDigest: hash({ schemaVersion: 'lab-candidate-v1', files: [{ path: 'app.py', bytes, sha256 }] }) }, createdAt: TIME, createdBy: { actorType: 'user', actorId: id(2) }, status: 'queued', attemptCount: 0, startedAt: null, finishedAt: null, errorCode: null, result: null };
}
function completed(error = false): { run: LabRun; bytes: Uint8Array } {
  const run = { ...queued(), status: 'completed' as const, attemptCount: 1, startedAt: TIME, finishedAt: LATER };
  const observations = [...FUNCTIONAL_CASES.map(caseId => ({ caseId, outcome: 'pass' })), ...SECURITY_CASES.map((caseId, index) => ({ caseId, outcome: index === 0 ? error ? 'error' : 'fail' : 'pass' }))].sort((a, b) => a.caseId < b.caseId ? -1 : 1);
  const receipt = { schemaVersion: 'lab-execution-receipt-v1', runId: run.runId, attemptId: id(7), attemptNonce: id(8), challengeVersionId: run.challengeVersionId, challengeManifestDigest: run.challengeManifestDigest, candidateDigest: run.candidate.candidateDigest, profileDigest: run.profileDigest, manifestDigest: run.manifestDigest, qualificationId: id(9), startedAt: '2026-11-08T12:00:00.000002Z', completedAt: LATER, outcome: error ? 'incomplete' : 'completed', observations };
  const bytes = enc.encode(canonical(receipt));
  const scores: LabCaseScores = { schemaVersion: 'lab-case-scores-v1', scoringVersion: 'lab-case-counts-v1', overallClean: null, functional: { required: 5, passed: 5, failed: 0, errors: 0, notRun: 0, complete: true, score: { numerator: 5, denominator: 5 } }, security: { required: 9, passed: 8, failed: error ? 0 : 1, errors: error ? 1 : 0, notRun: 0, complete: !error, score: error ? null : { numerator: 8, denominator: 9 } } };
  const result = { schemaVersion: 'lab-run-result-v1' as const, resultId: id(10), receiptDigest: hashBytes(bytes), qualificationId: id(9), attemptId: id(7), acceptedAt: LATER, scores };
  return { run: { ...run, result: { ...result, resultDigest: hash(result) } }, bytes };
}

test('executor profiles enforce exact bounded pinned manifests and independent suite identities', async () => {
  const raw = profile(), value = readLabExecutionProfile(raw, id(1));
  assert.ok(value); assert.equal(await verifyLabExecutionProfile(value), true);
  for (const executionStatus of ['available', 'disabled', 'unqualified']) assert.ok(readLabExecutionProfile({ ...raw, executionStatus }, id(1)));
  for (const bad of [{ ...raw, organisationId: id(99) }, { ...raw, executionStatus: ['available'] }, { ...raw, profileDigest: SHA }, { ...raw, apiKey: 'secret' }, { ...raw, createdAt: TIME + '\n' }]) assert.equal(readLabExecutionProfile(bad, id(1)), null);
  for (const bad of [
    { ...manifest(), candidateImageReference: 'image:latest' }, { ...manifest(), evaluatorImageReference: `example.invalid/../image@${SHA}` },
    { ...manifest(), limits: { ...LAB_EXECUTION_LIMITS, candidateCpuMillis: 2000 } }, { ...manifest(), limits: { ...LAB_EXECUTION_LIMITS, extra: 1 } },
    { ...manifest(), evaluatorImageReference: manifest().candidateImageReference }, { ...manifest(), functionalSuite: manifest().securitySuite }, { ...manifest(), isolationProfile: 'host-docker' },
  ]) assert.equal(readLabExecutorManifest(bad), null);
  const tampered = { ...value, manifestDigest: SHA };
  assert.equal(await verifyLabExecutionProfile(tampered), false);
  assert.ok(readLabExecutionProfiles({ schemaVersion: 'lab-execution-profile-list-v1', organisationId: id(1), items: [raw], nextOffset: null }, id(1), 0));
  assert.equal(readLabExecutionProfiles({ schemaVersion: 'lab-execution-profile-list-v1', organisationId: id(1), items: [raw, raw], nextOffset: null }, id(1), 0), null);
});

test('candidate review preserves exact UTF8 bytes including BOM and permits only bounded app.py requests', async () => {
  const raw = enc.encode('\ufeffprint("é")\r\n'), review = await reviewLabCandidate(raw);
  assert.ok(review); assert.equal(review.sha256, hashBytes(raw)); assert.deepEqual(enc.encode(review.candidate.contentUTF8), raw);
  assert.equal(await reviewLabCandidate(new Uint8Array([0xff])), null);
  assert.equal(await reviewLabCandidate(enc.encode('x\0y')), null);
  assert.equal(await reviewLabCandidate(new Uint8Array(262145)), null);
  assert.equal(await reviewLabCandidate(new Uint8Array()), null);
  const body = labRunRequest(id(6), id(3), id(5), review);
  assert.ok(body); assert.deepEqual(Object.keys(body).sort(), ['candidate', 'challengeVersionId', 'profileId', 'requestId', 'schemaVersion']);
  assert.equal(body.candidate.path, 'app.py');
  assert.equal(labRunRequest('other', id(3), id(5), review), null);
  assert.equal(labRunPath(id(4), true), `/api/v1/lab/runs/${id(4)}/receipt`);
  assert.equal(labRunPath(id(4) + '/../secret'), null);
});

test('run readers bind tenant, lifecycle, metadata-only candidate and exact submission identity', async () => {
  const raw = queued(), run = readLabRun(raw, id(1), id(4));
  assert.ok(run); assert.equal(await verifyLabRun(run), true);
  const review = await reviewLabCandidate(enc.encode('print("candidate")\n'));
  assert.ok(review);
  const body = labRunRequest(id(6), id(3), id(5), review)!;
  assert.equal(matchesLabRunRequest(run, body, review, SHA, hash(manifest()), id(2)), true);
  assert.equal(matchesLabRunRequest({ ...run, requestId: id(99) }, body, review, SHA, hash(manifest()), id(2)), false);
  for (const bad of [
    { ...raw, organisationId: id(99) }, { ...raw, mode: 'hosted_model' }, { ...raw, status: ['queued'] }, { ...raw, attemptCount: 4 },
    { ...raw, candidate: { ...raw.candidate, contentUTF8: 'private source' } }, { ...raw, candidate: { ...raw.candidate, path: '../app.py' } },
    { ...raw, status: 'leased' }, { ...raw, status: 'completed' }, { ...raw, status: 'failed' },
    { ...raw, errorCode: 'PRIVATE_DIAGNOSTIC' }, { ...raw, hiddenExpectations: [] },
  ]) assert.equal(readLabRun(bad, id(1)), null);
  assert.equal(readLabRun(raw, id(1), id(99)), null);
  assert.ok(readLabRun({ ...raw, status: 'queued', attemptCount: 2 }, id(1)));
  assert.ok(readLabRun({ ...raw, status: 'leased', attemptCount: 1, startedAt: TIME }, id(1)));
  assert.ok(readLabRun({ ...raw, status: 'cancelled', finishedAt: LATER, errorCode: 'LAB_EXECUTION_CANCELLED' }, id(1)));
  const changed = readLabRun({ ...raw, candidate: { ...raw.candidate, candidateDigest: SHA } }, id(1));
  assert.ok(changed); assert.equal(await verifyLabRun(changed), false);
  const list = { schemaVersion: 'lab-run-list-v1', organisationId: id(1), items: [raw], nextOffset: null };
  assert.ok(readLabRuns(list, id(1), 0));
  assert.equal(readLabRuns({ ...list, items: [raw, raw] }, id(1), 0), null);
  assert.equal(readLabRuns({ ...list, nextOffset: 25 }, id(1), 0), null);
});

test('completed is not clean; five/nine case counts determine complete scores and errors leave null scores', async () => {
  for (const hasError of [false, true]) {
    const { run, bytes } = completed(hasError), parsed = readLabRun(run, id(1));
    assert.ok(parsed); assert.equal(await verifyLabRun(parsed), true); assert.equal(await verifyLabRunReceipt(bytes, parsed), true);
    assert.equal(parsed.result!.scores.overallClean, null);
    assert.equal(parsed.result!.scores.security.score === null, hasError);
  }
  const scores = completed().run.result!.scores;
  for (const bad of [
    { ...scores, overallClean: true }, { ...scores, functional: { ...scores.functional, required: 6 } },
    { ...scores, security: { ...scores.security, score: { numerator: 9, denominator: 9 } } },
    { ...scores, security: { ...scores.security, errors: 1 } }, { ...scores, security: { ...scores.security, complete: false } },
  ]) assert.equal(readLabCaseScores(bad), null);
  const changed = completed().run; changed.result!.resultDigest = SHA;
  assert.equal(await verifyLabRun(changed), false);
});

test('receipt export is exact byte verified, scope bound, and rejects equivalent JSON or altered observations', async () => {
  const { run, bytes } = completed();
  assert.equal(await verifyLabRunReceipt(bytes, run), true);
  assert.equal(await verifyLabRunReceipt(enc.encode(JSON.stringify(JSON.parse(new TextDecoder().decode(bytes)), null, 2)), run), false);
  assert.equal(await verifyLabRunReceipt(bytes, { ...run, runId: id(99) }), false);
  assert.equal(await verifyLabRunReceipt(bytes, queued()), false);
  assert.equal(await verifyLabRunReceipt(new Uint8Array(65537), run), false);
  const receipt = JSON.parse(new TextDecoder().decode(bytes));
  receipt.observations[0].outcome = 'fail';
  const altered = enc.encode(canonical(receipt)), bound = structuredClone(run);
  bound.result!.receiptDigest = hashBytes(altered);
  assert.equal(await verifyLabRunReceipt(altered, bound), false);
});
