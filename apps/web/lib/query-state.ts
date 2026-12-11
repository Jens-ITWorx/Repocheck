// State transitions for useApiQuery, kept pure so they can be tested directly.
//
// A reload of the same request keeps the last response visible until the
// replacement arrives (stale-while-revalidate), so refresh controls and tables
// do not disappear and reappear. A different request clears the response
// unless the caller opts into keepPrevious, and even then only within the same
// session scope: data from another session or a failed request is never shown.

export interface QueryState<T, E> {
  /** Request key (`scope\0path`) the state belongs to. */
  key: string | null;
  data: T | null;
  loading: boolean;
  error: E | null;
}

export interface QueryView<T, E> {
  data: T | null;
  /** A request is in flight, including a refresh that keeps the previous data. */
  loading: boolean;
  /** A request is in flight while previous data stays visible. */
  refreshing: boolean;
  error: E | null;
}

export function queryKey(scope: string | number, path: string): string {
  return `${scope}\u0000${path}`;
}

function scopeOf(key: string | null): string | null {
  if (key === null) return null;
  const end = key.indexOf('\u0000');
  return end < 0 ? key : key.slice(0, end);
}

function retainable(previous: string | null, next: string | null, keepPrevious: boolean): boolean {
  if (previous === null || next === null) return false;
  if (previous === next) return true;
  return keepPrevious && scopeOf(previous) === scopeOf(next);
}

export function idleQuery<T, E>(key: string | null): QueryState<T, E> {
  return { key, data: null, loading: false, error: null };
}

export function startQuery<T, E>(state: QueryState<T, E>, key: string, keepPrevious = false): QueryState<T, E> {
  const data = retainable(state.key, key, keepPrevious) ? state.data : null;
  return { key, data, loading: true, error: null };
}

export function resolveQuery<T, E>(key: string, data: T): QueryState<T, E> {
  return { key, data, loading: false, error: null };
}

// A failed request clears the data: an error must not sit beside a response it
// could not confirm.
export function rejectQuery<T, E>(key: string, error: E): QueryState<T, E> {
  return { key, data: null, loading: false, error };
}

/** What the hook returns for the current render, before its effect has run. */
export function viewQuery<T, E>(state: QueryState<T, E>, activeKey: string | null, keepPrevious = false): QueryView<T, E> {
  if (activeKey === null) return { data: null, loading: false, refreshing: false, error: null };
  const current = state.key === activeKey;
  const data = retainable(state.key, activeKey, keepPrevious) ? state.data : null;
  const loading = !current || state.loading;
  return { data, loading, refreshing: loading && data !== null, error: current ? state.error : null };
}
