import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  SAVED_VIEW_LIMIT, canonicalViewQuery, loadSavedViews, normaliseViewName, removeView, saveView, savedViewsKey,
  type ViewStorage,
} from '../lib/saved-views.ts';

const ORG = 'a1234567-b123-4123-8123-a123456789ab';

function memory(): ViewStorage & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return { data, getItem: (key) => data.get(key) ?? null, setItem: (key, value) => { data.set(key, value); } };
}

test('views are keyed per organisation and actor', () => {
  const storage = memory();
  const mine = savedViewsKey(ORG, 'alice');
  assert.ok(saveView(storage, mine, [], 'Critical', 'severity=critical').ok);
  assert.equal(loadSavedViews(storage, savedViewsKey(ORG, 'bob')).length, 0);
  assert.equal(loadSavedViews(storage, savedViewsKey('other-org', 'alice')).length, 0);
  assert.deepEqual(loadSavedViews(storage, mine), [{ name: 'Critical', query: 'severity=critical&limit=50' }]);
});

test('stored queries keep only supported filters and never a cursor', () => {
  assert.equal(canonicalViewQuery('cursor=abc&state=open&type=secret&evil=1&limit=999'), 'type=secret&limit=250');
});

test('names are bounded and replacing by name keeps the list bounded', () => {
  assert.equal(normaliseViewName('  My   view '), 'My view');
  assert.equal(normaliseViewName(''), null);
  assert.equal(normaliseViewName('x'.repeat(61)), null);
  assert.equal(normaliseViewName('a\u0000b'), null);

  const storage = memory();
  const key = savedViewsKey(ORG, 'alice');
  let views = loadSavedViews(storage, key);
  for (let index = 0; index < SAVED_VIEW_LIMIT; index += 1) {
    const result = saveView(storage, key, views, `View ${index}`, 'state=active');
    assert.ok(result.ok);
    views = result.views;
  }
  assert.deepEqual(saveView(storage, key, views, 'One more', ''), { ok: false, reason: 'limit_reached' });
  const replaced = saveView(storage, key, views, 'View 3', 'state=resolved');
  assert.ok(replaced.ok);
  assert.equal(replaced.views.length, SAVED_VIEW_LIMIT);
  assert.equal(replaced.views[0].query, 'state=resolved&limit=50');
  const removed = removeView(storage, key, replaced.views, 'View 3');
  assert.ok(removed.ok);
  assert.equal(loadSavedViews(storage, key).length, SAVED_VIEW_LIMIT - 1);
});

test('corrupt or unavailable storage degrades to no views', () => {
  const storage = memory();
  const key = savedViewsKey(ORG, 'alice');
  storage.data.set(key, '{not json');
  assert.deepEqual(loadSavedViews(storage, key), []);
  storage.data.set(
    key,
    JSON.stringify([{ name: 'ok', query: 'state=active' }, { name: 5 }, 'x', { name: 'ok', query: '' }]),
  );
  assert.deepEqual(loadSavedViews(storage, key), [{ name: 'ok', query: 'state=active&limit=50' }]);
  const throwing: ViewStorage = {
    getItem: () => { throw new Error('denied'); },
    setItem: () => { throw new Error('denied'); },
  };
  assert.deepEqual(loadSavedViews(throwing, key), []);
  assert.deepEqual(saveView(throwing, key, [], 'x', ''), { ok: false, reason: 'storage_unavailable' });
  assert.deepEqual(saveView(null, key, [], 'x', ''), { ok: false, reason: 'storage_unavailable' });
});
