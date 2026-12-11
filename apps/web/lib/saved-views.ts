import { findingSearchParams, readFindingSearch } from './view-models.ts';

/**
 * Saved Explorer views are a per-viewer convenience: they hold only a validated
 * filter query (never Finding data) and are keyed by organisation and actor, so
 * switching tenant or user never shows another scope's views. The browser proxy
 * stays GET-only; nothing here is shared or authoritative.
 */
export const SAVED_VIEW_LIMIT = 20;
export const SAVED_VIEW_NAME_LIMIT = 60;
const STORAGE_PREFIX = 'vulnweave.savedFindingViews.v1';
const QUERY_LIMIT = 2048;
const CONTROL = /[\u0000-\u001f\u007f]/;

export interface SavedFindingView {
  name: string;
  query: string;
}

export interface ViewStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export function savedViewsKey(organisationId: string, actorId: string): string {
  return `${STORAGE_PREFIX}:${encodeURIComponent(organisationId)}:${encodeURIComponent(actorId)}`;
}

/** Canonical filter query: supported filters and page size only, never a cursor. */
export function canonicalViewQuery(query: string): string {
  return findingSearchParams(readFindingSearch(query), { includeCursor: false }).toString();
}

export function normaliseViewName(name: string): string | null {
  const trimmed = name.trim().replace(/\s+/g, ' ');
  if (!trimmed || trimmed.length > SAVED_VIEW_NAME_LIMIT || CONTROL.test(trimmed)) return null;
  return trimmed;
}

function readView(value: unknown): SavedFindingView | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  const { name, query } = value as Record<string, unknown>;
  if (typeof name !== 'string' || typeof query !== 'string' || query.length > QUERY_LIMIT) return null;
  const safeName = normaliseViewName(name);
  if (safeName === null) return null;
  return { name: safeName, query: canonicalViewQuery(query) };
}

/** Read views defensively; unreadable storage or entries yield an empty list. */
export function loadSavedViews(storage: ViewStorage | null, key: string): SavedFindingView[] {
  let raw: string | null = null;
  try {
    raw = storage?.getItem(key) ?? null;
  } catch {
    return [];
  }
  if (!raw || raw.length > SAVED_VIEW_LIMIT * (QUERY_LIMIT + 256)) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const views: SavedFindingView[] = [];
  for (const entry of parsed.slice(0, SAVED_VIEW_LIMIT)) {
    const view = readView(entry);
    if (view && !views.some((existing) => existing.name === view.name)) views.push(view);
  }
  return views;
}

export type SaveViewResult =
  | { ok: true; views: SavedFindingView[] }
  | { ok: false; reason: 'invalid_name' | 'limit_reached' | 'storage_unavailable' };

/** Add or replace a view by name; the list is bounded and newest-first. */
export function saveView(
  storage: ViewStorage | null,
  key: string,
  views: SavedFindingView[],
  name: string,
  query: string,
): SaveViewResult {
  const safeName = normaliseViewName(name);
  if (safeName === null) return { ok: false, reason: 'invalid_name' };
  const others = views.filter((view) => view.name !== safeName);
  if (others.length >= SAVED_VIEW_LIMIT) return { ok: false, reason: 'limit_reached' };
  const next = [{ name: safeName, query: canonicalViewQuery(query) }, ...others];
  return persist(storage, key, next);
}

export function removeView(
  storage: ViewStorage | null,
  key: string,
  views: SavedFindingView[],
  name: string,
): SaveViewResult {
  return persist(storage, key, views.filter((view) => view.name !== name));
}

function persist(storage: ViewStorage | null, key: string, views: SavedFindingView[]): SaveViewResult {
  if (!storage) return { ok: false, reason: 'storage_unavailable' };
  try {
    storage.setItem(key, JSON.stringify(views));
  } catch {
    return { ok: false, reason: 'storage_unavailable' };
  }
  return { ok: true, views };
}

export function browserViewStorage(): ViewStorage | null {
  try {
    return typeof globalThis.localStorage === 'object' ? globalThis.localStorage : null;
  } catch {
    return null;
  }
}
