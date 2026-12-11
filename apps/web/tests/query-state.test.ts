import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import type { ReactElement } from 'react';
import ts from 'typescript';
import { idleQuery, queryKey, rejectQuery, resolveQuery, startQuery, viewQuery, type QueryState } from '../lib/query-state.ts';

type State = QueryState<{ id: string }, string>;
const A = queryKey(1, '/api/v1/findings/a');
const B = queryKey(1, '/api/v1/findings/b');
const NEXT_SESSION_A = queryKey(2, '/api/v1/findings/a');
const loaded = (key: string, id: string): State => resolveQuery(key, { id });

test('a reload keeps the previous data visible and reports it as refreshing', () => {
  const before = loaded(A, 'a');
  const reloading = startQuery(before, A);
  assert.deepEqual(reloading.data, { id: 'a' });
  const view = viewQuery(reloading, A);
  assert.deepEqual(view, { data: { id: 'a' }, loading: true, refreshing: true, error: null });
  const after = viewQuery(resolveQuery(A, { id: 'a2' }), A);
  assert.deepEqual(after, { data: { id: 'a2' }, loading: false, refreshing: false, error: null });
});

test('a first load is loading, not refreshing', () => {
  const view = viewQuery(startQuery(idleQuery<{ id: string }, string>(null), A), A);
  assert.deepEqual(view, { data: null, loading: true, refreshing: false, error: null });
});

test('a different resource never shows the previous entity', () => {
  const before = loaded(A, 'a');
  // The render before the effect runs already hides it.
  assert.deepEqual(viewQuery(before, B), { data: null, loading: true, refreshing: false, error: null });
  const switched = startQuery(before, B);
  assert.equal(switched.data, null);
  assert.equal(viewQuery(switched, B).data, null);
});

test('keepPrevious retains a list across filters but never across sessions', () => {
  const before = loaded(A, 'a');
  assert.deepEqual(viewQuery(before, B, true), { data: { id: 'a' }, loading: true, refreshing: true, error: null });
  assert.deepEqual(startQuery(before, B, true).data, { id: 'a' });
  assert.equal(viewQuery(before, NEXT_SESSION_A, true).data, null);
  assert.equal(startQuery(before, NEXT_SESSION_A, true).data, null);
});

test('a failed request clears data and an idle query shows nothing', () => {
  const failed = rejectQuery<{ id: string }, string>(A, 'boom');
  assert.deepEqual(viewQuery(failed, A), { data: null, loading: false, refreshing: false, error: 'boom' });
  assert.equal(viewQuery(failed, B).error, null, 'errors belong to their own request');
  assert.deepEqual(viewQuery(loaded(A, 'a'), null), { data: null, loading: false, refreshing: false, error: null });
  assert.deepEqual(idleQuery(null), { key: null, data: null, loading: false, error: null });
});

test('the Findings workspace stays mounted across filter and page changes', () => {
  const require = createRequire(import.meta.url);
  const url = new URL('../components/screens/findings-screen.tsx', import.meta.url);
  const output = ts.transpileModule(readFileSync(url, 'utf8'), { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true,
  }, fileName: url.pathname }).outputText;
  const keys: (string | null)[] = [];
  for (const search of ['', 'state=active', 'state=active&cursor=next']) {
    const mocks: Record<string, unknown> = {
      'next/navigation': { useSearchParams: () => new URLSearchParams(search) },
      '../connection-provider': { useConnection: () => ({ sessionVersion: 3 }) },
    };
    const module = { exports: {} as { FindingsScreen: () => ReactElement } };
    new Function('require', 'module', 'exports', output)((name: string) => Object.hasOwn(mocks, name) ? mocks[name] : name.startsWith('.') ? {} : require(name), module, module.exports);
    keys.push(module.exports.FindingsScreen().key);
  }
  assert.deepEqual(keys, ['3', '3', '3']);
});
