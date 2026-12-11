import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  canManageExceptions, confirmsExceptionDecision, confirmsExceptionRequest, decisionBody, draftProblem, exceptionRecordsForDisplay, exceptionRequestBody, expiryInstant, findingExceptionPath, readFindingException, readFindingExceptions, revokeBody,
  type ExceptionDraft,
} from '../lib/finding-exceptions.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const FINDING = 'a1234567-b123-4123-8123-a123456789ab';
const EXCEPTION = 'c1234567-b123-4123-8123-a123456789ab';
const USER = 'b1234567-b123-4123-8123-a123456789ab';
const ORIGIN = 'http://web.local';
const API = 'http://api.internal:8000';
const TIME = '2026-10-24T12:00:00+00:00';

function record(changes: Record<string, unknown> = {}) {
  const person = { userId: USER, displayName: 'Ada', member: true };
  return {
    exceptionId: EXCEPTION, findingId: FINDING, kind: 'accepted_risk', status: 'active', effectiveStatus: 'active',
    justification: 'Internal only', vexJustification: null, compensatingControls: 'WAF', evidenceIds: [],
    owner: person, requestedBy: person, requestedAt: TIME, reviewOn: null, expiresAt: TIME,
    decidedBy: { ...person, userId: FINDING }, decidedAt: TIME, revokedBy: null, revokedAt: null,
    renewsExceptionId: null, version: 2,
    history: [{ sequence: 1, kind: 'requested', actorId: USER, note: null, occurredAt: TIME }],
    ...changes,
  };
}

function list(changes: Record<string, unknown> = {}) {
  return { findingId: FINDING, assessedAt: TIME, effective: record(), items: [record()], truncated: false, ...changes };
}

const draft = (changes: Partial<ExceptionDraft> = {}): ExceptionDraft => ({
  kind: 'accepted_risk', justification: 'Internal only', vexJustification: '', compensatingControls: 'WAF',
  expiresOn: '2026-11-30', reviewOn: '', ...changes,
});

test('reader accepts the API shape and rejects mismatched or unsafe records', () => {
  assert.equal(readFindingExceptions(list(), FINDING)?.effective?.kind, 'accepted_risk');
  assert.equal(readFindingExceptions(list({ effective: null }), FINDING)?.effective, null);
  for (const bad of [
    list({ findingId: USER }),
    list({ items: [record({ kind: 'wildcard' })] }),
    list({ items: [record({ effectiveStatus: 'forever' })] }),
    list({ items: [record({ kind: 'not_affected', vexJustification: null })] }),
    list({ items: [record({ vexJustification: 'component_not_present' })] }),
    list({ items: [record({ evidenceIds: ['../etc'] })] }),
    list({ items: [record({ version: 0 })] }),
    // An "effective" record that is not active is a contract violation.
    list({ effective: record({ effectiveStatus: 'expired' }) }),
  ]) {
    assert.equal(readFindingExceptions(bad, FINDING), null);
  }
});

test('drafts enforce kind rules, a 365-day horizon and review before expiry', () => {
  const today = '2026-10-24';
  assert.equal(draftProblem(draft(), today), null);
  assert.match(draftProblem(draft({ justification: '  ' }), today) ?? '', /justified/);
  assert.match(draftProblem(draft({ compensatingControls: '' }), today) ?? '', /compensating/);
  assert.match(draftProblem(draft({ kind: 'not_affected', compensatingControls: '' }), today) ?? '', /not affected/);
  assert.equal(draftProblem(draft({ kind: 'not_affected', vexJustification: 'component_not_present', compensatingControls: '' }), today), null);
  assert.match(draftProblem(draft({ expiresOn: '2026-10-23' }), today) ?? '', /expiry/);
  assert.equal(draftProblem(draft({ expiresOn: '2027-10-23' }), today), null);
  assert.match(draftProblem(draft({ expiresOn: '2027-10-24' }), today) ?? '', /365/);
  assert.match(draftProblem(draft({ reviewOn: '2026-12-01' }), today) ?? '', /review/);
});

test('exception writes confirm the draft or the exact record, actor, version and outcome', () => {
  const body = exceptionRequestBody(draft());
  const submitted = record({
    status: 'requested', effectiveStatus: 'requested', version: 1,
    decidedBy: null, expiresAt: body.expiresAt?.replace('Z', '+00:00'),
  });
  assert.ok(confirmsExceptionRequest(submitted, FINDING, USER, body));
  assert.equal(confirmsExceptionRequest({ ...submitted, expiresAt: TIME }, FINDING, USER, body), false);
  assert.equal(confirmsExceptionRequest({ ...submitted, justification: 'Different draft' }, FINDING, USER, body), false);
  assert.equal(confirmsExceptionRequest(submitted, FINDING, EXCEPTION, body), false);
  const previous = readFindingException(submitted, FINDING, EXCEPTION);
  assert.ok(previous);
  assert.ok(confirmsExceptionDecision(record(), previous, FINDING, 'active'));
  assert.equal(confirmsExceptionDecision(record(), previous, USER, 'active'), false);
  assert.equal(confirmsExceptionDecision(record(), previous, FINDING, 'rejected'), false);
  assert.equal(confirmsExceptionDecision(record({ exceptionId: USER }), previous, FINDING, 'active'), false);
  assert.equal(confirmsExceptionDecision(record({ version: 3 }), previous, FINDING, 'active'), false);
  assert.ok(confirmsExceptionDecision(record({ status: 'revoked', effectiveStatus: 'revoked', revokedBy: submitted.requestedBy }), previous, USER, 'revoked'));
});

test('the current exception remains visible when outside the newest history page', () => {
  const terminal = record({ exceptionId: USER, status: 'rejected', effectiveStatus: 'rejected' });
  const page = readFindingExceptions(list({ items: [terminal], truncated: true }), FINDING);
  assert.ok(page);
  assert.deepEqual(exceptionRecordsForDisplay(page, true).map(row => row.exceptionId), [EXCEPTION, USER]);
  assert.deepEqual(exceptionRecordsForDisplay(page, false).map(row => row.exceptionId), [USER]);
  const currentInPage = readFindingExceptions(list(), FINDING);
  assert.ok(currentInPage);
  assert.equal(exceptionRecordsForDisplay(currentInPage, true).length, 1);
  assert.equal(readFindingExceptions(list({ items: [record({ version: 3 })] }), FINDING), null);
});

test('bodies are strict: end-of-day UTC expiry, only relevant fields, versioned decisions', () => {
  // End of the chosen local day, whatever the runner's time zone.
  const end = new Date(expiryInstant('2026-11-30') ?? '');
  assert.deepEqual([end.getFullYear(), end.getMonth(), end.getDate(), end.getHours(), end.getMinutes()], [2026, 10, 30, 23, 59]);
  assert.equal(expiryInstant('30-11-2026'), null);
  assert.equal(expiryInstant('2026-02-30'), null);
  assert.deepEqual(exceptionRequestBody(draft({ kind: 'false_positive', compensatingControls: ' ' })), {
    schemaVersion: 'finding-exception-request-v1', kind: 'false_positive', justification: 'Internal only',
    expiresAt: expiryInstant('2026-11-30'),
  });
  const notAffected = exceptionRequestBody(draft({ kind: 'not_affected', vexJustification: 'component_not_present', reviewOn: '2026-11-01' }));
  assert.equal(notAffected.vexJustification, 'component_not_present');
  assert.equal(notAffected.reviewOn, '2026-11-01');
  assert.deepEqual(decisionBody(1, false, ''), { schemaVersion: 'finding-exception-decision-v1', expectedVersion: 1, decision: 'reject' });
  assert.deepEqual(revokeBody(2, ' fixed '), { schemaVersion: 'finding-exception-revoke-v1', expectedVersion: 2, note: 'fixed' });
  assert.equal(canManageExceptions('security_analyst', 'user'), true);
  assert.equal(canManageExceptions('project_owner', 'user'), false);
  assert.equal(canManageExceptions('administrator', 'service'), false);
});

test('the exact reader binds the Finding and exception and keeps historical status', () => {
  const expired = record({ effectiveStatus: 'expired' });
  assert.equal(readFindingException(expired, FINDING, EXCEPTION)?.effectiveStatus, 'expired');
  assert.equal(readFindingException(expired, USER, EXCEPTION), null);
  assert.equal(readFindingException(expired, FINDING, USER), null);
  assert.equal(findingExceptionPath(FINDING, EXCEPTION), `/findings/${FINDING}/exceptions/${EXCEPTION}`);
});

test('proxy admits Finding exception list and detail reads and three change routes', async () => {
  const seen: string[] = [];
  const fetcher = (async (input, init) => {
    const target = new URL(String(input));
    seen.push(`${init?.method} ${target.pathname}${target.search}`);
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API, allowDevelopment: true, authMode: 'token' as const };
  const read = ['findings', FINDING, 'exceptions'];
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${read.join('/')}`), read, config, fetcher)).status, 200);
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${read.join('/')}?before=${EXCEPTION}`), read, config, fetcher)).status, 200);
  const detail = [...read, EXCEPTION];
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${detail.join('/')}`), detail, config, fetcher)).status, 200);
  const invalidDetail = [...read, 'not-a-uuid'];
  assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${invalidDetail.join('/')}`), invalidDetail, config, fetcher)).status, 400);
  const post = (path: string[]) => new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}',
    headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  });
  for (const path of [read, ['exceptions', EXCEPTION, 'decision'], ['exceptions', EXCEPTION, 'revoke']]) {
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 200, path.join('/'));
  }
  for (const path of [
    ['exceptions', EXCEPTION, 'approve'], ['exceptions', 'nope', 'decision'], ['exceptions', EXCEPTION],
    ['findings', FINDING, 'exceptions', EXCEPTION], ['projects', FINDING, 'exceptions'],
  ]) {
    assert.equal((await proxyChange(post(path), path, config, fetcher)).status, 400, path.join('/'));
  }
  assert.deepEqual(seen, [
    `GET /api/v1/findings/${FINDING}/exceptions`,
    `GET /api/v1/findings/${FINDING}/exceptions?before=${EXCEPTION}`,
    `GET /api/v1/findings/${FINDING}/exceptions/${EXCEPTION}`,
    `POST /api/v1/findings/${FINDING}/exceptions`,
    `POST /api/v1/exceptions/${EXCEPTION}/decision`,
    `POST /api/v1/exceptions/${EXCEPTION}/revoke`,
  ]);
});

test('exception error codes cross the proxy with local text; self-approval is explained', async () => {
  const path = ['exceptions', EXCEPTION, 'decision'];
  const request = new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}',
    headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  });
  const fetcher = (async () => Response.json({ error: { code: 'EXCEPTION_SELF_APPROVAL', message: 'raw' } }, { status: 403 })) as typeof fetch;
  const response = await proxyChange(request, path, { apiBaseUrl: API, allowDevelopment: true, authMode: 'token' }, fetcher);
  const body = await response.json() as { error: { code: string; message: string } };
  assert.equal(response.status, 403);
  assert.equal(body.error.code, 'EXCEPTION_SELF_APPROVAL');
  assert.match(body.error.message, /someone else must decide/);
});
