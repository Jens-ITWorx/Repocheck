import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { createElement, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import * as api from '../lib/api.ts';
import * as audit from '../lib/audit.ts';
import * as views from '../lib/view-models.ts';

const require = createRequire(import.meta.url);
const ID = '0199e5a0-0000-7000-8000-000000000005';
const TARGET = '0199e5a0-0000-7000-8000-000000000004';
const TIME = '2026-10-24T12:00:00.000000Z';

function load(url: URL, mocks: Record<string, unknown> = {}): Record<string, unknown> {
  const output = ts.transpileModule(readFileSync(url, 'utf8'), { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true,
  }, fileName: url.pathname }).outputText;
  const module = { exports: {} };
  new Function('require', 'module', 'exports', output)((name: string) => Object.hasOwn(mocks, name) ? mocks[name] : require(name), module, module.exports);
  return module.exports;
}
const ui = load(new URL('../components/ui.tsx', import.meta.url));

function fixture(items: unknown[] = [{ eventId: ID, occurredAt: TIME, actorType: 'user', actorId: ID, action: 'release.evaluated', targetType: 'release_evaluation', targetId: TARGET, requestId: null }], changes: Record<string, unknown> = {}) {
  return { schemaVersion: 'audit-log-v1', assessedAt: TIME, filters: { action: null, actorId: null, targetId: null, requestId: null, since: null }, items, nextCursor: null, ...changes };
}

function harness(raw = '', options: { data?: unknown; loading?: boolean; error?: api.ApiError | null; role?: string; actorType?: string } = {}) {
  const paths: (string | null)[] = [];
  const navigations: string[] = [];
  let retries = 0;
  const component = load(new URL('../components/screens/audit-screen.tsx', import.meta.url), {
    'next/link': ({ children, href, title }: { children: ReactNode; href: string; title?: string }) => createElement('a', { href, title }, children),
    'next/navigation': { useSearchParams: () => new URLSearchParams(raw), useRouter: () => ({ push: (path: string) => navigations.push(path) }) },
    '../../lib/api': api, '../../lib/audit': audit, '../../lib/view-models': views, '../ui': ui,
    '../connection-provider': {
      useConnection: () => ({ connection: { actor: { role: options.role ?? 'administrator', actor_type: options.actorType ?? 'user' } } }),
      useApiQuery: (path: string | null) => { paths.push(path); return { data: options.data ?? null, loading: options.loading ?? false, error: options.error ?? null, reload: () => { retries += 1; } }; },
    },
  });
  return { Screen: component.AuditScreen as () => ReactElement, paths, navigations, retries: () => retries };
}

function find(node: ReactNode, predicate: (element: ReactElement<Record<string, unknown>>) => boolean): ReactElement<Record<string, unknown>> | null {
  if (Array.isArray(node)) {
    for (const child of node) { const result = find(child, predicate); if (result) return result; }
    return null;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return null;
  return predicate(node) ? node : find(node.props.children as ReactNode, predicate);
}

test('audit screen renders only validated retained metadata and safe target links', () => {
  const view = harness('', { data: fixture() });
  const html = renderToStaticMarkup(createElement(view.Screen));
  assert.deepEqual(view.paths, ['/api/v1/admin/audit-events?limit=50']);
  for (const text of ['Audit log', 'release.evaluated', 'Audit events', views.formatTimestamp(TIME), 'Raw payloads', 'No canonical request reference']) assert.ok(html.includes(text), text);
  assert.ok(html.includes(`href="/releases/${TARGET}"`));
  assert.ok(html.includes('scope="col"'));
});

test('non-admin human roles and service identities cannot request or show cached audit data', () => {
  for (const options of [{ role: 'viewer' }, { role: 'security_analyst' }, { actorType: 'service' }]) {
    const view = harness('', { ...options, data: fixture() });
    const html = renderToStaticMarkup(createElement(view.Screen));
    assert.deepEqual(view.paths, [null]);
    assert.ok(html.includes('Only human administrators'));
    assert.equal(html.includes('release.evaluated'), false);
    assert.equal(html.includes(TARGET), false);
  }
});

test('actor and request drilldowns start with their exact reference and the same assessment', () => {
  const raw = `action=release.evaluated&limit=25&asOf=${TIME}&cursor=previous`;
  const payload = fixture(undefined, { filters: { action: 'release.evaluated', actorId: null, targetId: null, requestId: null, since: null } });
  payload.items = [{ ...(payload.items[0] as object), requestId: TARGET }];
  const view = harness(raw, { data: payload });
  const tree = view.Screen();
  for (const [title, field, id] of [
    ['Audit events for this actor ID', 'actorId', ID],
    ['Audit events for this request', 'requestId', TARGET],
  ]) {
    const link = find(tree, node => node.props.title === title);
    assert.ok(link);
    const url = new URL(link.props.href as string, 'http://web.local');
    assert.equal(url.pathname, '/audit');
    assert.deepEqual(Object.fromEntries(url.searchParams), { [field]: id, asOf: TIME, limit: '25' });
    assert.equal(audit.readAuditSearch(url.search).valid, true);
    assert.equal(link.props.prefetch, false);
  }
});

test('loading, errors and malformed responses never retain rows or reflect raw error text', () => {
  for (const options of [
    { loading: true, data: fixture() },
    { error: new api.ApiError('private-error-sentinel', 403, 'DENIED'), data: fixture() },
    { data: fixture([{ eventId: ID, payload: 'private-payload-sentinel' }]) },
  ]) {
    const view = harness('', options);
    const html = renderToStaticMarkup(createElement(view.Screen));
    assert.equal(html.includes(`href="/releases/${TARGET}"`), false);
    assert.equal(html.includes('private-'), false);
    assert.ok(html.includes('Loading current data') || html.includes('Try again'));
  }
});

test('invalid URL queries disable reads and offer clear filters without reflecting unknown values', () => {
  const view = harness('token=private-query-sentinel', { data: fixture() });
  const html = renderToStaticMarkup(createElement(view.Screen));
  assert.deepEqual(view.paths, [null]);
  assert.ok(html.includes('invalid filters or pagination'));
  assert.ok(html.includes('Clear audit filters'));
  assert.equal(html.includes('private-query-sentinel'), false);
});

test('actual pagination and refresh callbacks preserve filters and reset only the appropriate boundary', () => {
  const raw = `action=release.evaluated&limit=25&asOf=${TIME}&cursor=previous`;
  const view = harness(raw, { data: fixture(undefined, { nextCursor: 'next', filters: { action: 'release.evaluated', actorId: null, targetId: null, requestId: null, since: null } }) });
  const tree = view.Screen();
  const pagination = find(tree, node => node.type === ui.Pagination);
  assert.ok(pagination);
  (pagination.props.onNext as () => void)();
  (pagination.props.onReset as () => void)();
  const next = new URL(view.navigations[0], 'http://web.local');
  assert.equal(next.searchParams.get('cursor'), 'next');
  assert.equal(next.searchParams.get('asOf'), TIME);
  const first = new URL(view.navigations[1], 'http://web.local');
  assert.equal(first.searchParams.has('cursor'), false);
  assert.equal(first.searchParams.get('asOf'), TIME);
  const header = find(tree, node => node.type === ui.PageHeader)!;
  const refresh = find(header.props.actions as ReactNode, node => node.type === 'button')!;
  (refresh.props.onClick as () => void)();
  const fresh = new URL(view.navigations[2], 'http://web.local');
  assert.equal(fresh.searchParams.has('cursor'), false);
  assert.equal(fresh.searchParams.has('asOf'), false);
  assert.equal(fresh.searchParams.get('action'), 'release.evaluated');
  assert.equal(fresh.searchParams.get('limit'), '25');
});

test('empty results remain honest and refreshing an unbounded first page issues a reload', () => {
  const view = harness('', { data: fixture([]) });
  const html = renderToStaticMarkup(createElement(view.Screen));
  assert.ok(html.includes('No audit events match this view.'));
  const header = find(view.Screen(), node => node.type === ui.PageHeader)!;
  const button = find(header.props.actions as ReactNode, node => node.type === 'button')!;
  (button.props.onClick as () => void)();
  assert.equal(view.retries(), 1);
  assert.equal(view.navigations.length, 0);
});
