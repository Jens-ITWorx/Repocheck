import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkDeliveryHistoryPath, checksHref, parsePullRequestOffset, pullCheckHistoryPath, pullRequestsPath, readBindings, readCheckDeliveryHistory, readCheckDetail, readIntegrationStatus, readPullCheckHistory, readPullRequests } from '../lib/gitea-checks.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const CHECK = 'a1234567-b123-4123-8123-a123456789ab';
const PULL = 'b1234567-b123-4123-8123-a123456789ab';
const REPO = 'c1234567-b123-4123-8123-a123456789ab';
const EVALUATION = 'd1234567-b123-4123-8123-a123456789ab';
const DELIVERY = 'e1234567-b123-4123-8123-a123456789ab';
const HEAD = 'a'.repeat(40);
const BASE = 'c'.repeat(40);
const TIME = '2026-10-24T12:00:00.000000Z';
const ORIGIN = 'http://web.local';

function delivery(changes: Record<string, unknown> = {}) {
  return { deliveryId: DELIVERY, commitSha: HEAD, state: 'failure', description: '2 rules block under pull-request-v1', status: 'delivered', attempts: 1, lastError: null, createdAt: TIME, deliveredAt: TIME, ...changes };
}

function check(changes: Record<string, unknown> = {}) {
  return {
    checkId: CHECK, headSha: HEAD, baselineSha: BASE, status: 'evaluated', decision: 'block', reason: null, policyEvaluationId: EVALUATION,
    createdAt: TIME, waitUntil: TIME, decidedAt: TIME, latestStatus: delivery(), ...changes,
  };
}

const pull = { pullRequestId: PULL, bindingId: CHECK, repositoryId: REPO, fullName: 'team/service', number: 7, state: 'open', headSha: HEAD, baselineSha: BASE, baseRef: 'main', fromFork: false, updatedAt: TIME };

test('a check is never shown green or decided without its basis', () => {
  assert.equal(readPullRequests({ items: [{ ...pull, check: check() }], offset: 0, nextOffset: null }, 0)?.items[0].check?.decision, 'block');
  const waiting = check({ status: 'waiting', decision: null, policyEvaluationId: null, decidedAt: null, latestStatus: delivery({ state: 'pending', status: 'queued', deliveredAt: null }) });
  assert.equal(readPullRequests({ items: [{ ...pull, check: waiting }], offset: 0, nextOffset: null }, 0)?.items[0].check?.status, 'waiting');
  for (const bad of [
    check({ latestStatus: delivery({ state: 'success' }) }),
    check({ status: 'waiting', decision: null, policyEvaluationId: null, latestStatus: delivery({ state: 'success' }) }),
    check({ policyEvaluationId: null }),
    check({ status: 'evidence_missing' }),
    check({ status: 'waiting' }),
    check({ headSha: BASE }),
    check({ latestStatus: delivery({ status: 'delivered', deliveredAt: null }) }),
  ]) {
    assert.equal(readPullRequests({ items: [{ ...pull, check: bad }], offset: 0, nextOffset: null }, 0), null);
  }
  const missing = check({ status: 'evidence_missing', reason: 'target_scan_missing', policyEvaluationId: null });
  assert.equal(readPullRequests({ items: [{ ...pull, check: missing }], offset: 0, nextOffset: null }, 0)?.items[0].check?.reason, 'target_scan_missing');
});

test('check detail binds statuses to its own commit', () => {
  const detail = { ...check(), pullRequest: pull, current: true, statuses: [delivery()] };
  assert.equal(readCheckDetail(detail, CHECK)?.current, true);
  assert.equal(readCheckDetail({ ...detail, current: false }, CHECK), null);
  assert.equal(readCheckDetail({ ...detail, statuses: [delivery({ commitSha: BASE })] }, CHECK), null);
  const moved = { ...detail, pullRequest: { ...pull, headSha: 'b'.repeat(40) }, current: false };
  assert.equal(readCheckDetail(moved, CHECK)?.current, false);
  const scanEvidence = { policyEvaluationId: EVALUATION, baselineSha: BASE, headSha: HEAD, baselineScanId: PULL, targetScanId: REPO };
  assert.deepEqual(readCheckDetail({ ...moved, scanEvidence }, CHECK)?.scanEvidence, { baselineScanId: PULL, targetScanId: REPO });
  const evaluationDigest = `sha256:${'d'.repeat(64)}`;
  const pinned = { ...scanEvidence, evaluationDigest };
  assert.deepEqual(readCheckDetail({ ...moved, scanEvidence: pinned }, CHECK)?.scanEvidence, {
    baselineScanId: PULL, targetScanId: REPO, evaluationDigest,
  });
  for (const bad of [
    { ...pinned, headSha: BASE }, { ...pinned, policyEvaluationId: CHECK }, { ...pinned, targetScanId: PULL },
    { ...pinned, evaluationDigest: null }, { ...pinned, evaluationDigest: `${evaluationDigest}\n` },
  ]) {
    assert.equal(readCheckDetail({ ...moved, scanEvidence: bad }, CHECK), null);
  }
});

test('pull history keeps prior and current heads separate and refuses foreign pages', () => {
  const history = { schemaVersion: 'gitea-check-history-v1', pullRequest: { ...pull, headSha: BASE }, before: null, items: [check()], nextBefore: null };
  assert.equal(readPullCheckHistory(history, PULL, null)?.items[0].headSha, HEAD);
  assert.equal(readPullCheckHistory(history, CHECK, null), null);
  assert.equal(readPullCheckHistory(history, PULL, CHECK), null);
  assert.equal(readPullCheckHistory({ ...history, nextBefore: CHECK }, PULL, null), null);
  assert.equal(readPullCheckHistory({ ...history, items: [check(), check()] }, PULL, null), null);
  assert.equal(readPullCheckHistory({ ...history, items: [check({ latestStatus: delivery({ commitSha: BASE }) })] }, PULL, null), null);
  assert.equal(pullCheckHistoryPath(PULL, CHECK), `/api/v1/integrations/gitea/pull-requests/${PULL}/checks?before=${CHECK}`);
  const movedBase = { ...pull, baselineSha: 'b'.repeat(40) };
  const stale = { ...check(), pullRequest: movedBase, current: false, statuses: [] };
  assert.equal(readCheckDetail(stale, CHECK)?.current, false);
  assert.equal(readCheckDetail({ ...stale, current: true }, CHECK), null);
  const pair = { ...history, pullRequest: movedBase, items: [check({ checkId: REPO, baselineSha: movedBase.baselineSha }), check()] };
  assert.equal(readPullCheckHistory(pair, PULL, null)?.items.length, 2);
  assert.equal(readPullRequests({ items: [{ ...movedBase, check: check() }], offset: 0, nextOffset: null }, 0), null);
});

test('delivery history binds the tenant, check, exact pair and page position', () => {
  const page = { schemaVersion: 'gitea-delivery-history-v1', organisationId: REPO, checkId: CHECK, headSha: HEAD, baselineSha: BASE, before: null, items: [delivery()], nextBefore: null };
  assert.equal(checkDeliveryHistoryPath(CHECK, DELIVERY), `/api/v1/policy-checks/${CHECK}/deliveries?before=${DELIVERY}`);
  assert.equal(checkDeliveryHistoryPath(CHECK, DELIVERY + '\n'), null);
  assert.deepEqual(readCheckDeliveryHistory(page, REPO, check(), null)?.items, page.items);
  assert.equal(readCheckDeliveryHistory(page, PULL, check(), null), null);
  assert.equal(readCheckDeliveryHistory(page, REPO, check({ baselineSha: HEAD }), null), null);
  assert.equal(readCheckDeliveryHistory(page, REPO, check(), DELIVERY), null);
  assert.equal(readCheckDeliveryHistory({ ...page, items: [delivery({ commitSha: BASE })] }, REPO, check(), null), null);
  assert.equal(readCheckDeliveryHistory({ ...page, items: [delivery({ payload: {} })] }, REPO, check(), null), null);
  assert.equal(readCheckDeliveryHistory({ ...page, items: [delivery(), delivery()] }, REPO, check(), null), null);
});

test('PR lists admit only the requested page and valid continuations', () => {
  const items = Array.from({ length: 25 }, (_, index) => ({
    ...pull, pullRequestId: `b1234567-b123-4123-8123-${String(index).padStart(12, '0')}`, check: check(),
  }));
  const page = { items, offset: 25, nextOffset: 50 };
  assert.equal(readPullRequests(page, 25)?.nextOffset, 50);
  assert.equal(readPullRequests(page, 0), null);
  assert.equal(readPullRequests({ ...page, nextOffset: 25 }, 25), null);
  assert.equal(readPullRequests({ ...page, items: items.slice(1) }, 25), null);
  assert.equal(readPullRequests({ ...page, items: [items[1], ...items.slice(1)] }, 25), null);
  assert.equal(readPullRequests({ ...page, offset: 100_000, nextOffset: 100_025 }, 100_000)?.nextOffset, null);
  assert.equal(parsePullRequestOffset('25'), 25);
  assert.equal(parsePullRequestOffset('100000'), 100_000);
  for (const invalid of ['25\n', '026', '26', '-25', '100025', ['25', '50']]) {
    assert.equal(parsePullRequestOffset(invalid), 0);
  }
  assert.equal(checksHref(0), '/checks');
  assert.equal(checksHref(25, `/checks/${CHECK}`), `/checks/${CHECK}?offset=25`);
});

test('integration status and bindings', () => {
  const status = { enabled: true, webhookConfigured: true, publishingConfigured: true, publishingPaused: false, evidenceWaitMinutes: 120, queued: 1, failed: 0, delivered: 3 };
  assert.equal(readIntegrationStatus(status)?.delivered, 3);
  assert.equal(readIntegrationStatus({ ...status, queued: -1 }), null);
  assert.equal(readBindings({ items: [{ bindingId: CHECK, repositoryId: REPO, giteaRepositoryId: 4, fullName: 'team/service', createdAt: TIME, disabledAt: null }] })?.length, 1);
  assert.equal(pullRequestsPath(25), '/api/v1/integrations/gitea/pull-requests?offset=25&limit=25');
});

test('proxy admits check reads and administrator binding changes; the webhook stays off the browser', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const get = (path: string[]) => proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { headers: { 'x-repocheck-user': 'local-admin' } }), path, config, fetcher);
  assert.equal((await get(['policy-checks', CHECK, 'deliveries'])).status, 200);
  assert.equal((await get(['policy-checks', CHECK, 'deliveries', 'retry'])).status, 400);
  for (const path of [['integrations', 'gitea'], ['integrations', 'gitea', 'bindings'], ['integrations', 'gitea', 'pull-requests'], ['integrations', 'gitea', 'pull-requests', PULL, 'checks'], ['policy-checks', CHECK]]) {
    assert.equal((await get(path)).status, 200, path.join('/'));
  }
  for (const path of [['integrations', 'github'], ['integrations', 'gitea', 'webhook'], ['policy-checks', 'x'], ['policy-checks']]) {
    assert.equal((await get(path)).status, 400, path.join('/'));
  }
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { origin: ORIGIN, 'content-type': 'application/json', 'x-repocheck-user': 'local-admin' },
  }), path, config, fetcher);
  // Bindings are administrator settings (the API enforces the role); webhooks only come from Gitea.
  assert.equal((await post(['integrations', 'gitea', 'bindings'])).status, 200);
  assert.equal((await post(['policy-checks', CHECK, 'deliveries'])).status, 400);
  for (const path of [['integrations', 'gitea', 'webhook'], ['integrations', 'gitea']]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
});
