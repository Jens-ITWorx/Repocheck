import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { PAGE_TITLES, SITE_TITLE, TITLE_TEMPLATE, pageMetadata, type PageRoute } from '../lib/page-titles.ts';
import { shouldFocusMainAfterNavigation } from '../lib/navigation.ts';

const app = fileURLToPath(new URL('../app/', import.meta.url));

function routes(): { route: string; dir: string }[] {
  const found: { route: string; dir: string }[] = [];
  (function walk(dir: string) {
    for (const entry of readdirSync(dir)) {
      const full = path.join(dir, entry);
      if (statSync(full).isDirectory()) walk(full);
      else if (entry === 'page.tsx') {
        const relative = path.relative(app, dir).split(path.sep).join('/');
        found.push({ route: relative ? `/${relative}` : '/', dir });
      }
    }
  })(app);
  return found;
}

test('every route has exactly one entry in the title table and the table has no stale routes', () => {
  const pages = routes().map(page => page.route).sort();
  assert.deepEqual(Object.keys(PAGE_TITLES).sort(), pages);
});

test('route titles are distinct, short and leave the product name to the template', () => {
  const titles = Object.values(PAGE_TITLES);
  assert.equal(new Set(titles).size, titles.length);
  for (const title of titles) {
    assert.ok(title.length > 0 && title.length <= 40, title);
    assert.equal(title.includes(SITE_TITLE), false, title);
  }
  assert.equal(TITLE_TEMPLATE, '%s · Repocheck');
  assert.deepEqual(pageMetadata('/findings/[findingId]'), { title: 'Finding' });
  // The template does not reach the root layout's own page.
  assert.deepEqual(pageMetadata('/'), { title: { absolute: 'Overview · Repocheck' } });
});

test('each route declares its own title in its page or, for a client page, in its layout', () => {
  for (const { route, dir } of routes()) {
    const page = readFileSync(path.join(dir, 'page.tsx'), 'utf8');
    const declaration = `export const metadata = pageMetadata("${route as PageRoute}");`;
    if (/^["']use client["']/.test(page)) {
      const layout = path.join(dir, 'layout.tsx');
      assert.ok(existsSync(layout), `${route} needs a layout for its title`);
      assert.ok(readFileSync(layout, 'utf8').includes(declaration), route);
    } else {
      assert.ok(page.includes(declaration), route);
    }
  }
});

test('the root layout uses the title template with the product name as the default', () => {
  const layout = readFileSync(path.join(app, 'layout.tsx'), 'utf8');
  assert.ok(layout.includes('title: { default: SITE_TITLE, template: TITLE_TEMPLATE }'));
});

test('focus moves to main only after a client-side pathname change', () => {
  assert.equal(shouldFocusMainAfterNavigation(null, '/findings'), false, 'first load');
  assert.equal(shouldFocusMainAfterNavigation('/findings', '/findings'), false, 'query-only filter change');
  assert.equal(shouldFocusMainAfterNavigation('/findings', '/findings/abc'), true);
  assert.equal(shouldFocusMainAfterNavigation('/nexus', '/'), true);
});

test('the shell focuses main without scrolling after a route change', () => {
  const shell = readFileSync(fileURLToPath(new URL('../components/app-shell.tsx', import.meta.url)), 'utf8');
  assert.ok(shell.includes('shouldFocusMainAfterNavigation(previous, pathname)'));
  assert.ok(shell.includes('document.getElementById("main-content")?.focus({ preventScroll: true })'));
  // Both shells keep a programmatically focusable main landmark.
  assert.equal(shell.match(/<main [^>]*id="main-content" tabIndex=\{-1\}/g)?.length, 2);
});
