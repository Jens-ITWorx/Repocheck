import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import * as React from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import * as api from '../lib/api.ts';
import * as artifactEvidence from '../lib/artifact-evidence.ts';
import * as checks from '../lib/gitea-checks.ts';
import * as settings from '../lib/settings.ts';

const require = createRequire(import.meta.url);
const ORG = 'a1234567-b123-4123-8123-a123456789ab';
const PROJECT = 'b1234567-b123-4123-8123-a123456789ab';
const REPO1 = 'c1234567-b123-4123-8123-a123456789ab';
const REPO2 = 'd1234567-b123-4123-8123-a123456789ab';
const CURSOR = 'opaque+/cursor=';
const PAGE1 = { items: [{ repositoryId: REPO1, organisationId: ORG, projectId: PROJECT, displayUri: 'owner/first', createdAt: '2026-11-16T00:00:00Z' }], nextCursor: CURSOR };
const PAGE2 = { items: [{ repositoryId: REPO2, organisationId: ORG, projectId: PROJECT, displayUri: 'owner/second', createdAt: '2026-11-16T00:01:00Z' }], nextCursor: null };

type Element = ReactElement<Record<string, any>>;
function find(node: ReactNode, predicate: (element: Element) => boolean): Element {
  const visit = (value: ReactNode): Element | null => {
    if (Array.isArray(value)) { for (const child of value) { const found = visit(child); if (found) return found; } return null; }
    if (!React.isValidElement<Record<string, any>>(value)) return null;
    return predicate(value) ? value : visit(value.props.children);
  };
  const found = visit(node);
  assert.ok(found, 'expected control is rendered');
  return found;
}

/** Stateful source-render harness; no browser or service acceptance is claimed. */
function harness() {
  const values: unknown[] = [];
  let index = 0;
  const view = { pending: false, loading: false, error: null as api.ApiError | null, data: null as unknown, sessionVersion: 1 };
  const paths: string[] = [];
  const sent: { path: string; body: unknown }[] = [];
  const mocks: Record<string, unknown> = {
    react: { ...React, useState: (initial: unknown) => {
      const slot = index++;
      if (!(slot in values)) values[slot] = typeof initial === 'function' ? initial() : initial;
      return [values[slot], (next: unknown) => { values[slot] = typeof next === 'function' ? next(values[slot]) : next; }];
    } },
    'next/link': ({ children }: { children: ReactNode }) => React.createElement('span', null, children),
    'next/navigation': { useRouter: () => ({ replace() {} }), useSearchParams: () => new URLSearchParams('section=integrations') },
    '../../lib/api': api, '../../lib/artifact-evidence': artifactEvidence,
    '../../lib/gitea-checks': checks, '../../lib/settings': settings,
    '../../lib/policy': {}, '../../lib/provenance': {}, '../../lib/sla': {}, '../../lib/theme': {},
    '../../lib/view-models': {},
    '../connection-provider': {
      useConnection: () => ({ sessionVersion: view.sessionVersion, connection: { organisation: { id: ORG }, actor: { actor_type: 'user', role: 'administrator' } }, send: async (path: string, body: unknown) => { sent.push({ path, body }); return {}; } }),
      useApiQuery: (path: string | null) => {
        if (path?.startsWith('/api/v1/repositories?')) {
          paths.push(path);
          return { data: view.data ?? (path.includes('cursor=') ? PAGE2 : PAGE1), loading: view.loading, error: view.error, reload() {} };
        }
        return { data: path?.endsWith('/bindings') ? { items: [] } : null, loading: false, error: null, reload() {} };
      },
    },
    '../use-api-operation': { useApiOperation: () => ({ pending: view.pending, run: async (operation: (signal: AbortSignal) => Promise<unknown>, callbacks: any) => { const result = await operation(new AbortController().signal); callbacks.onSuccess(result); callbacks.onSettled?.(); return true; } }) },
    './intelligence-settings': {}, './human-access-settings': {}, './notification-settings': {},
    '../ui': {
      ShortId: ({ value }: { value: string }) => React.createElement('span', null, value),
      AsyncState: ({ loading, error, empty, emptyMessage }: any) => React.createElement('div', { role: error ? 'alert' : loading ? 'status' : undefined }, error ? 'Repository request failed' : loading ? 'Loading repositories' : empty ? emptyMessage : null),
    },
  };
  const url = new URL('../components/screens/settings-screen.tsx', import.meta.url);
  const source = readFileSync(url, 'utf8') + '\nexport { IntegrationsSection };\n';
  const output = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true }, fileName: url.pathname }).outputText;
  const module = { exports: {} as Record<string, any> };
  new Function('require', 'module', 'exports', output)((name: string) => Object.hasOwn(mocks, name) ? mocks[name] : require(name), module, module.exports);
  const render = () => { index = 0; return module.exports.IntegrationsSection({ admin: true }) as ReactNode; };
  const screen = () => module.exports.SettingsScreen() as ReactNode;
  const button = (tree: ReactNode, label: string) => find(tree, element => element.type === 'button' && element.props.children === label);
  return { view, paths, sent, render, screen, button };
}

test('repository picker follows one opaque page at a time and retains an explicit selection', () => {
  const h = harness();
  let tree = h.render();
  assert.deepEqual(h.paths, ['/api/v1/repositories?limit=25']);
  find(tree, el => el.type === 'select').props.onChange({ target: { value: REPO1 } });
  tree = h.render();
  h.button(tree, 'Next repositories').props.onClick();
  tree = h.render();
  assert.equal(h.paths.at(-1), `/api/v1/repositories?limit=25&cursor=${encodeURIComponent(CURSOR)}`);
  const html = renderToStaticMarkup(tree);
  assert.ok(html.includes('owner/first (selected on another page)'));
  assert.ok(html.includes('owner/second'));
  assert.ok(html.includes('No further repositories'));
  assert.equal(find(tree, el => el.type === 'select').props.value, REPO1);
  assert.equal(h.button(tree, 'Next repositories').props.disabled, true);
  h.button(tree, 'Previous repositories').props.onClick();
  tree = h.render();
  assert.equal(h.paths.at(-1), '/api/v1/repositories?limit=25');
  assert.equal(find(tree, el => el.type === 'select').props.value, REPO1);
  assert.ok(h.paths.every(path => !path.includes('limit=100')));
});

test('pending, loading and invalid pages lock navigation and mutation without changing selection', () => {
  const h = harness();
  let tree = h.render();
  find(tree, el => el.type === 'select').props.onChange({ target: { value: REPO1 } });
  find(tree, el => el.type === 'input' && el.props.inputMode === 'numeric').props.onChange({ target: { value: '9' } });
  find(tree, el => el.type === 'input' && el.props.placeholder === 'owner/repository').props.onChange({ target: { value: 'owner/repo' } });
  h.view.pending = true;
  tree = h.render();
  assert.equal(h.button(tree, 'Next repositories').props.disabled, true);
  assert.equal(h.button(tree, 'Connect repository').props.disabled, true);
  find(tree, el => el.type === 'form').props.onSubmit({ preventDefault() {} });
  h.button(tree, 'Next repositories').props.onClick();
  assert.equal(h.sent.length, 0);
  h.view.pending = false;
  h.view.loading = true;
  tree = h.render();
  assert.equal(find(tree, el => el.type === 'select').props.disabled, true);
  h.view.loading = false;
  h.view.data = { ...PAGE1, items: [{ ...PAGE1.items[0], organisationId: PROJECT }] };
  tree = h.render();
  assert.equal(h.button(tree, 'Connect repository').props.disabled, true);
  assert.ok(renderToStaticMarkup(tree).includes('Repository request failed'));
  assert.equal(find(tree, el => el.type === 'select').props.value, REPO1);
});

test('empty pages and cursor failures stay explicit and allow first-page recovery', () => {
  const h = harness();
  let tree = h.render();
  h.button(tree, 'Next repositories').props.onClick();
  h.view.data = { items: [], nextCursor: null };
  tree = h.render();
  assert.ok(renderToStaticMarkup(tree).includes('No repositories were returned on this page.'));
  h.view.error = new api.ApiError('cursor expired', 400, 'BROWSE_INVALID_CURSOR');
  tree = h.render();
  assert.equal(h.button(tree, 'Next repositories').props.disabled, true);
  assert.equal(h.button(tree, 'First repository page').props.disabled, false);
  h.button(tree, 'First repository page').props.onClick();
  h.view.error = null; h.view.data = null;
  h.render();
  assert.equal(h.paths.at(-1), '/api/v1/repositories?limit=25');
});

test('retained cross-page selection binds the submitted ID and reconnect remounts the integration state', () => {
  const h = harness();
  let tree = h.render();
  find(tree, el => el.type === 'select').props.onChange({ target: { value: REPO1 } });
  h.button(tree, 'Next repositories').props.onClick();
  tree = h.render();
  find(tree, el => el.type === 'input' && el.props.inputMode === 'numeric').props.onChange({ target: { value: '9' } });
  find(tree, el => el.type === 'input' && el.props.placeholder === 'owner/repository').props.onChange({ target: { value: 'owner/repo' } });
  tree = h.render();
  assert.equal(h.button(tree, 'Connect repository').props.disabled, false);
  find(tree, el => el.type === 'form').props.onSubmit({ preventDefault() {} });
  assert.deepEqual(h.sent, [{ path: '/api/v1/integrations/gitea/bindings', body: { schemaVersion: 'gitea-binding-v1', repositoryId: REPO1, giteaRepositoryId: 9, fullName: 'owner/repo' } }]);
  const key = () => find(h.screen(), el => typeof el.type === 'function' && el.type.name === 'IntegrationsSection').key;
  assert.equal(key(), '1');
  h.view.sessionVersion = 2;
  assert.equal(key(), '2');
});
