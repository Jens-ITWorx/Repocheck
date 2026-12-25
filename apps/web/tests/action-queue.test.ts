import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { createElement, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

import * as api from '../lib/api.ts';
import * as csv from '../lib/csv.ts';
import * as riskEvaluation from '../lib/risk-evaluation.ts';
import * as sla from '../lib/sla.ts';
import type { ActionQueueDTO, FindingSlaDTO } from '../lib/types.ts';
import * as views from '../lib/view-models.ts';

const require = createRequire(import.meta.url);
const FINDING = 'a1234567-b123-4123-8123-a123456789ab';
const PROJECT = 'b1234567-b123-4123-8123-a123456789ab';
const POLICY = 'c1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-14T12:00:00Z';

function finding(changes: Partial<FindingSlaDTO> = {}): FindingSlaDTO {
  return { schemaVersion: 'finding-sla-v1', findingId: FINDING, projectId: PROJECT, assessedAt: TIME,
    firstSeenAt: '2026-10-10T12:00:00Z', ageSeconds: 345600, operationalState: 'active',
    risk: { status: 'evaluated', evaluationId: POLICY, band: 'severe', score: 73 },
    policy: { versionId: POLICY, version: 'sla-v1', contentDigest: 'a'.repeat(64), criticality: 'high' },
    deadlineAt: '2026-10-13T12:00:00Z', status: 'overdue', ...changes };
}

function queue(items: FindingSlaDTO[] = [finding()], nextCursor: string | null = null): ActionQueueDTO {
  return { schemaVersion: 'action-queue-v1', assessedAt: TIME, items, nextCursor };
}

/** Compile repository TSX in memory using the installed compiler; no dependency or file mutation. */
function loadComponent(url: URL, mocks: Record<string, unknown> = {}): Record<string, unknown> {
  const source = readFileSync(url, 'utf8');
  const output = ts.transpileModule(source, { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true,
  }, fileName: url.pathname }).outputText;
  const module = { exports: {} };
  const factory = new Function('require', 'module', 'exports', output);
  factory((specifier: string) => Object.hasOwn(mocks, specifier) ? mocks[specifier] : require(specifier), module, module.exports);
  return module.exports;
}

const ui = loadComponent(new URL('../components/ui.tsx', import.meta.url));

interface Query {
  data: unknown;
  loading: boolean;
  error: api.ApiError | null;
}

/** These are source render tests with query/navigation doubles, not browser/session acceptance. */
function harness(search = '', initial: Partial<Query> = {}) {
  const state: Query = { data: null, loading: false, error: null, ...initial };
  const paths: (string | null)[] = [];
  const navigation: string[] = [];
  let retries = 0;
  const components = loadComponent(new URL('../components/screens/action-queue-screen.tsx', import.meta.url), {
    'next/link': ({ href, children, prefetch: _prefetch, ...props }:
      { href: string; children: ReactNode; prefetch?: boolean }) => createElement('a', { ...props, href }, children),
    'next/navigation': { useRouter: () => ({ push: (href: string) => navigation.push(href) }), useSearchParams: () => new URLSearchParams(search) },
    '../../lib/api': api, '../../lib/csv': csv, '../../lib/risk-evaluation': riskEvaluation,
    '../../lib/sla': sla, '../../lib/view-models': views, '../ui': ui,
    '../use-api-operation': { useApiOperation: () => ({ pending: false }) },
    '../getting-started': { RiskBandHelp: () => null },
    '../scope-filter': {
      ScopeFilter: ({ selection }: { selection: { id: string } | null }) => createElement('select', { name: 'projectId', value: selection?.id ?? '', readOnly: true }),
      scopeOption: (_resource: string, id: string) => id ? { id, label: `Project ${id.slice(0, 8)}` } : null,
    },
    '../connection-provider': { useConnection: () => ({ connection: null }), useApiQuery: (path: string | null) => {
      paths.push(path);
      return { ...(path === null ? { data: null, loading: false, error: null } : state), reload: () => { retries += 1; } };
    } },
  }) as unknown as {
    ActionQueueScreen: () => ReactElement;
    ActionQueuePreview: () => ReactElement;
    FindingSlaPanel: (props: { findingId: string }) => ReactElement;
  };
  return { ...components, state, paths, navigation, retries: () => retries };
}

function findNode(node: ReactNode, predicate: (element: ReactElement<Record<string, unknown>>) => boolean): ReactElement<Record<string, unknown>> | null {
  if (Array.isArray(node)) {
    for (const child of node) {
      const found = findNode(child, predicate);
      if (found) return found;
    }
    return null;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return null;
  return predicate(node) ? node : findNode(node.props.children as ReactNode, predicate);
}

test('queue renders assessed age/deadline/risk/policy and binds the Finding link to its queue page', () => {
  const view = harness(`projectId=${PROJECT}&status=overdue&limit=25`, { data: queue() });
  const html = renderToStaticMarkup(createElement(view.ActionQueueScreen));
  assert.deepEqual(view.paths, [`/api/v1/action-queue?projectId=${PROJECT}&status=overdue&limit=25`]);
  for (const text of ['Action queue', 'Assessed', '4 days', 'Overdue', 'score 73', 'sla-v1', 'Policy criticality: High', 'a'.repeat(64)]) {
    assert.ok(html.includes(text), text);
  }
  assert.ok(html.includes(views.formatTimestamp(TIME)));
  assert.ok(html.includes(views.formatTimestamp(finding().deadlineAt)));
  const detail = new URL(html.match(/href="(\/findings\/[^"]+)"/)?.[1] ?? '/', 'https://fixture.invalid');
  assert.equal(detail.pathname, `/findings/${FINDING}`);
  assert.equal(sla.actionQueueReturnPath(detail.searchParams), `/actions?projectId=${PROJECT}&status=overdue&limit=25`);
  const riskAnchor = html.match(/<a\b[^>]*riskEvaluationId=[^>]*>/)?.[0];
  assert.ok(riskAnchor?.includes('target="_blank"'));
  const riskLink = riskAnchor?.match(/href="([^"]+)"/)?.[1];
  assert.ok(riskLink);
  const recorded = new URL(riskLink.replaceAll('&amp;', '&'), 'https://fixture.invalid');
  assert.equal(recorded.pathname, detail.pathname);
  assert.equal(recorded.searchParams.get('riskEvaluationId'), POLICY);
  assert.equal(sla.actionQueueReturnPath(recorded.searchParams), sla.actionQueueReturnPath(detail.searchParams));
  assert.ok(html.includes(`href="/projects/${PROJECT}"`));
  assert.ok(html.includes('aria-label="Finding action queue"'));
  assert.ok(html.includes('scope="col"'));
  assert.equal(html.includes('/admin/'), false);
  assert.equal(html.includes('Configure policy'), false);
});

test('Finding return preserves the accepted queue cursor and rejects ambiguous or noncanonical URLs', () => {
  const context = `projectId=${PROJECT}&status=overdue&riskBand=severe&limit=25&posture=portfolio%2F7&cursor=page_1`;
  const path = sla.actionQueueFindingPath(FINDING, sla.readActionQueueSearch(context));
  const detail = new URL(path, 'https://fixture.invalid');
  detail.searchParams.set('eventCursor', 'unrelated');
  assert.equal(sla.actionQueueReturnPath(detail.searchParams), `/actions?${context}`);
  detail.searchParams.append('actionQueue', context);
  assert.equal(sla.actionQueueReturnPath(detail.searchParams), null);

  for (const value of ['//example.invalid', 'limit=25&limit=50', 'limit=25&target=/admin', 'limit=001',
    'status=overdue&limit=25&riskBand=severe', 'limit=25&cursor=%0A', `limit=25&cursor=${'x'.repeat(4500)}`]) {
    assert.equal(sla.actionQueueReturnPath(new URLSearchParams({ actionQueue: value })), null);
  }
  assert.equal(sla.actionQueueFindingPath(FINDING, sla.readActionQueueSearch('limit=0')), `/findings/${FINDING}`);
});

test('unknown and unconfigured rows expose null facts without zero risk or fabricated deadlines', () => {
  const notEvaluated = finding({ status: 'not_evaluated', deadlineAt: null,
    risk: { status: 'not_evaluated', evaluationId: null, band: null, score: null } });
  const unconfigured = finding({ findingId: POLICY, status: 'not_configured', policy: null, deadlineAt: null,
    risk: { status: 'not_evaluated', evaluationId: null, band: null, score: null } });
  const view = harness('', { data: queue([notEvaluated, unconfigured]) });
  const html = renderToStaticMarkup(createElement(view.ActionQueueScreen));
  assert.ok(html.includes('Risk not evaluated'));
  assert.ok(html.includes('No SLA policy configured'));
  assert.ok(html.includes('No deadline available'));
  assert.ok(html.includes('No default deadline is assumed'));
  assert.equal(html.includes('score 0'), false);
  assert.equal(html.includes('1970'), false);
});

test('filtered empty pages preserve forward progress and expose the fixed assessment time', () => {
  const view = harness('status=overdue&limit=25&cursor=old', { data: queue([], 'opaque-next') });
  const html = renderToStaticMarkup(createElement(view.ActionQueueScreen));
  assert.ok(html.includes('No matches in this bounded page'));
  assert.ok(html.includes('Next page'));
  assert.ok(html.includes('First page'));
  assert.ok(html.includes(views.formatTimestamp(TIME)));
  assert.equal(html.includes('no actions remain'), false);
});

test('actual queue pagination callbacks preserve filters and reset only the opaque cursor', () => {
  const view = harness(`projectId=${PROJECT}&status=overdue&limit=25&posture=portfolio%2F7&cursor=old`, { data: queue([], 'opaque+/=?&') });
  const html = renderToStaticMarkup(createElement(view.ActionQueueScreen));
  assert.ok(html.includes('href="/?window=7"') && html.includes('Back to posture'));
  assert.deepEqual(view.paths, [`/api/v1/action-queue?projectId=${PROJECT}&status=overdue&limit=25&cursor=old`]);
  const tree = view.ActionQueueScreen();
  const pagination = findNode(tree, (node) => node.type === ui.Pagination);
  assert.ok(pagination);
  assert.equal(pagination.props.nextCursor, 'opaque+/=?&');
  (pagination.props.onNext as () => void)();
  (pagination.props.onReset as () => void)();
  const next = new URL(view.navigation[0], 'https://web.local');
  const first = new URL(view.navigation[1], 'https://web.local');
  assert.equal(next.pathname, '/actions');
  assert.equal(next.searchParams.get('cursor'), 'opaque+/=?&');
  for (const params of [next.searchParams, first.searchParams]) {
    assert.equal(params.get('projectId'), PROJECT);
    assert.equal(params.get('status'), 'overdue');
    assert.equal(params.get('limit'), '25');
    assert.equal(params.get('posture'), 'portfolio/7');
  }
  assert.equal(first.searchParams.has('cursor'), false);
  const reload = findNode(tree, (node) => node.type === 'button' && node.props.children === 'Reload page');
  assert.ok(reload);
  (reload.props.onClick as () => void)();
  assert.equal(view.retries(), 1);
});

test('loading, authentication failures and invalid projections hide retained rows with a safe retry state', () => {
  for (const initial of [
    { loading: true, data: queue() },
    { error: new api.ApiError('echoed-private-token', 401, 'AUTH'), data: queue() },
    { error: new api.ApiError('echoed-private-token', 403, 'DENIED'), data: queue() },
    { data: { ...queue(), items: [finding({ projectId: POLICY })] } },
  ]) {
    const view = harness(`projectId=${PROJECT}`, initial);
    const html = renderToStaticMarkup(createElement(view.ActionQueueScreen));
    assert.equal(html.includes(`/findings/${FINDING}`), false);
    assert.equal(html.includes('echoed-private-token'), false);
    assert.ok(html.includes(initial.loading ? 'Loading current data' : 'Try again'));
  }
});

test('invalid query parameters disable the request; stale server cursors offer a first-page recovery', () => {
  const invalid = harness('token=credential&status=overdue', { data: queue() });
  const html = renderToStaticMarkup(createElement(invalid.ActionQueueScreen));
  assert.deepEqual(invalid.paths, [null]);
  assert.ok(html.includes('unsupported or duplicate parameters'));
  assert.equal(html.includes('credential'), false);
  assert.equal(html.includes(`/findings/${FINDING}`), false);
  const stale = harness('cursor=expired&status=overdue', { error: new api.ApiError('unsafe cursor detail', 400, 'SLA_INVALID_QUERY') });
  const errorHtml = renderToStaticMarkup(createElement(stale.ActionQueueScreen));
  assert.ok(errorHtml.includes('expired, stale or incompatible cursor'));
  assert.ok(errorHtml.includes('First page'));
  assert.equal(errorHtml.includes('unsafe cursor detail'), false);
});

test('query-layer clearing on reconnect removes the previous identity data from queue and preview', () => {
  const view = harness('', { data: queue() });
  assert.ok(renderToStaticMarkup(createElement(view.ActionQueueScreen)).includes(`/findings/${FINDING}`));
  view.state.data = null;
  assert.equal(renderToStaticMarkup(createElement(view.ActionQueueScreen)).includes(`/findings/${FINDING}`), false);
  assert.equal(renderToStaticMarkup(createElement(view.ActionQueuePreview)).includes(`/findings/${FINDING}`), false);
  assert.equal(view.paths.some((path) => path?.includes('token=')), false);
});

test('finding panel rejects a foreign finding binding and keeps policy version/risk references read-only', () => {
  const view = harness('', { data: finding() });
  const html = renderToStaticMarkup(createElement(view.FindingSlaPanel, { findingId: FINDING }));
  assert.deepEqual(view.paths, [`/api/v1/findings/${FINDING}/sla`]);
  assert.ok(html.includes('Finding age and SLA'));
  assert.ok(html.includes('Risk evaluation'));
  assert.ok(html.includes('sla-v1'));
  assert.ok(html.includes('original first-seen time'));
  view.state.data = finding({ findingId: POLICY });
  const invalid = renderToStaticMarkup(createElement(view.FindingSlaPanel, { findingId: FINDING }));
  assert.ok(invalid.includes('Try again'));
  assert.equal(invalid.includes('sla-v1'), false);
});

test('overview preview is explicitly bounded and cannot imply an organisation-wide overdue count', () => {
  const view = harness('', { data: queue([], 'progress') });
  const html = renderToStaticMarkup(createElement(view.ActionQueuePreview));
  assert.deepEqual(view.paths, ['/api/v1/action-queue?status=overdue&limit=5']);
  assert.ok(html.includes('not a total overdue count'));
  assert.ok(html.includes('More candidates remain'));
  assert.ok(html.includes('href="/actions?status=overdue"'));
});
