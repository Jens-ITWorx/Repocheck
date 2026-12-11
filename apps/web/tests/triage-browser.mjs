// Focused interaction regression. Requires the same Playwright tooling as the
// managed browser checks; uses synthetic HTTP responses, no backing services.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const { chromium } = createRequire(import.meta.url)('playwright');
const root = fileURLToPath(new URL('../../../', import.meta.url));
const navigation = `
  import { useSyncExternalStore } from 'react';
  let search = ''; const listeners = new Set();
  export function navigate(value) { search = value.replace(/^.*\\?/, ''); listeners.forEach(fn => fn()); }
  export function useSearchParams() {
    return new URLSearchParams(useSyncExternalStore(fn => { listeners.add(fn); return () => listeners.delete(fn); }, () => search));
  }
  export function usePathname() { return '/findings'; }
  export function useRouter() { return { push: navigate }; }
`;
const entry = `
  import React from 'react';
  import { createRoot } from 'react-dom/client';
  import { ConnectionProvider, useConnection } from './components/connection-provider';
  import { FindingsScreen } from './components/screens/findings-screen';
  import { navigate } from 'next/navigation';
  const id = n => 'a1234567-b123-4123-8123-' + String(n).padStart(12, '0');
  let version = 1, pending = null;
  const calls = [];
  function finding(n) { return {
    findingId: id(n), organisationId: id(100), projectId: null, repositoryId: null,
    title: 'Finding ' + n, type: 'vulnerability', state: 'active', ruleId: 'CVE-test',
    scannerSeverity: 'high', currentRisk: { band: 'high', score: 60 },
    work: { status: 'triaged', version, assigneeUserId: null, dueOn: null, overdue: false },
    exception: null, latestTransition: null, firstSeenAt: null, lastSeenAt: null,
  }; }
  globalThis.fetch = async (input, init) => {
    const url = new URL(input);
    if (url.pathname.endsWith('/me')) return Response.json({ actor_type: 'user', actor_id: id(101), organisation_id: id(100), role: 'administrator', scopes: [] });
    if (url.pathname.includes('/organisations/')) return Response.json({ id: id(100), name: 'Synthetic', mode: 'real' });
    if (init.method === 'POST') {
      const body = JSON.parse(init.body); calls.push(body);
      return new Promise(resolve => { pending = { resolve, body, signal: init.signal }; });
    }
    return Response.json({ items: url.pathname.endsWith('/findings') ? [finding(1), finding(2)] : [], nextCursor: null });
  };
  function Controls() {
    const { connect, disconnect, connection } = useConnection();
    return <><button onClick={() => connect({ kind: 'development', subject: 'local-admin' })}>Connect fixture</button>
      <button onClick={disconnect}>Disconnect fixture</button><p>{connection ? 'Fixture connected' : 'Fixture disconnected'}</p><FindingsScreen /></>;
  }
  window.triage = { navigate, calls,
    aborted: () => pending?.signal.aborted,
    unauthorized: () => pending.resolve(Response.json({ error: {} }, { status: 401 })),
    complete: (action, refused = false) => {
      const { resolve, body } = pending;
      version += 1;
      resolve(Response.json({ action: action ?? body.action,
        applied: refused ? 0 : body.items.length, refused: refused ? body.items.length : 0,
        results: body.items.map(item => ({ findingId: item.findingId, outcome: refused ? 'refused' : 'applied', code: refused ? 'WORK_VERSION_CONFLICT' : null, version: refused ? null : version })) }));
    },
  };
  createRoot(document.getElementById('root')).render(<ConnectionProvider allowDevelopment><Controls /></ConnectionProvider>);
`;
const bundle = await build({
  stdin: { contents: entry, resolveDir: `${root}/apps/web`, loader: 'tsx' },
  bundle: true, write: false, format: 'iife', jsx: 'automatic',
  plugins: [{ name: 'browser-navigation-fixture', setup(builder) {
    builder.onResolve({ filter: /^next\/(navigation|link)$/ }, args => ({ path: args.path, namespace: 'fixture' }));
    builder.onLoad({ filter: /.*/, namespace: 'fixture' }, args => ({
      contents: args.path === 'next/navigation' ? navigation : 'export default function Link({children, ...props}) { return <a {...props}>{children}</a>; }',
      loader: 'tsx', resolveDir: `${root}/apps/web`,
    }));
  } }],
});
const server = createServer((request, response) => {
  response.setHeader('content-type', request.url === '/app.js' ? 'text/javascript' : 'text/html');
  response.end(request.url === '/app.js' ? bundle.outputFiles[0].contents : '<div id="root"></div><script src="/app.js"></script>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
let browser;
try {
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto(`http://127.0.0.1:${server.address().port}`);
  await page.addStyleTag({ path: `${root}/apps/web/app/globals.css` });
  await page.addStyleTag({ path: `${root}/apps/web/app/shell.css` });
  await page.getByRole('button', { name: 'Connect fixture', exact: true }).click();
  const selected = page.getByRole('checkbox', { name: 'Select Finding 1', exact: true });
  const assign = page.getByRole('button', { name: 'Assign to me', exact: true });
  await selected.waitFor();
  assert.equal(await assign.count(), 0);
  await page.setViewportSize({ width: 360, height: 740 });
  const table = page.getByRole('table', { name: /Findings by first seen date/ });
  assert.equal(await table.evaluate(node => node.scrollWidth <= node.clientWidth), true);
  assert.equal(await table.getByRole('rowheader').count(), 2);
  await selected.check();
  await selected.press('Tab');
  await page.keyboard.press('Enter');
  await page.keyboard.press('Tab');
  assert.equal(await assign.evaluate(node => document.activeElement === node), true);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByRole('combobox', { name: 'Severity', exact: true }).selectOption('high');
  await page.getByRole('button', { name: 'Apply', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('[name="severity"]').value === 'high');
  await selected.waitFor();
  assert.equal(await selected.isChecked(), false, 'filter changes must clear selection even when the row remains visible');
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await selected.waitFor();
  assert.equal(await selected.isChecked(), false, 'returning to a filter must not resurrect selection');

  await selected.check();
  await assign.click();
  assert.equal(await selected.isDisabled(), true, 'pending changes lock selected rows');
  assert.equal(await page.getByRole('checkbox', { name: 'Select all findings on this page' }).isDisabled(), true);
  await page.evaluate(() => window.triage.complete(undefined, true));
  await page.getByText('changed since you loaded the list', { exact: false }).waitFor();
  await page.waitForFunction(() => !document.querySelector('[aria-label="Select Finding 1"]').disabled);
  assert.equal(await selected.isChecked(), false, 'refused rows require deliberate reselection after reload');
  assert.equal(await assign.count(), 0);
  await selected.check();
  await assign.click();
  assert.equal(await page.evaluate(() => window.triage.calls.at(-1).items[0].expectedVersion), 2, 'reselection sends the freshly displayed version');
  await page.evaluate(() => window.triage.complete('plan'));
  await page.getByRole('alert').getByText('The bulk response could not be verified.', { exact: true }).waitFor();

  await selected.check();
  await assign.click();
  await page.getByRole('combobox', { name: 'Rows per page', exact: true }).selectOption('25');
  await page.waitForFunction(() => window.triage.aborted() === true);
  await selected.waitFor();
  await page.evaluate(() => window.triage.complete());
  assert.equal(await selected.isChecked(), false);
  assert.equal(await page.getByText(/Updated the owner of/).count(), 0, 'late results must not appear on a different page');

  await selected.check();
  await assign.click();
  await page.getByRole('button', { name: 'Disconnect fixture', exact: true }).click();
  await page.waitForFunction(() => window.triage.aborted() === true);
  await page.getByRole('button', { name: 'Connect fixture', exact: true }).click();
  await selected.waitFor();
  await page.evaluate(() => window.triage.unauthorized());
  assert.equal(await selected.isChecked(), false, 'reconnecting the same actor clears selections');
  await page.getByText('Fixture connected', { exact: true }).waitFor();
  assert.equal(await page.getByText(/Updated the owner of/).count(), 0, 'previous-session results must not appear');
  assert.deepEqual(errors, []);
  console.log('Triage browser regression passed: filters, refresh/version, pending lock, action mismatch, pagination cancellation and reconnect. Synthetic responses only.');
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}
