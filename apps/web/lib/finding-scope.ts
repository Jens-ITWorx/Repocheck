const PAGE_SIZE = 25;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type FindingScopeResource = 'projects' | 'repositories';
export interface FindingScopeOption { id: string; label: string }

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validId(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

export function findingScopePath(resource: FindingScopeResource, cursor: string | null, projectId: string): string {
  const params = new URLSearchParams({ limit: String(PAGE_SIZE) });
  if (resource === 'repositories' && projectId) params.set('projectId', projectId);
  if (cursor !== null) params.set('cursor', cursor);
  return `/api/v1/${resource}?${params}`;
}

export function readFindingScopePage(
  raw: unknown, resource: FindingScopeResource, organisationId: string, cursor: string | null, projectId: string,
): { items: FindingScopeOption[]; nextCursor: string | null } | null {
  if (!record(raw) || !Array.isArray(raw.items) || raw.items.length > PAGE_SIZE) return null;
  const { nextCursor } = raw;
  if (nextCursor !== null && (typeof nextCursor !== 'string' || !nextCursor || nextCursor.length > 4096
      || /[\u0000-\u001f\u007f]/.test(nextCursor) || nextCursor === cursor || raw.items.length !== PAGE_SIZE)) return null;
  const items: FindingScopeOption[] = [];
  const seen = new Set<string>();
  for (const row of raw.items) {
    if (!record(row) || row.organisationId !== organisationId) return null;
    if (resource === 'repositories' && (!validId(row.projectId) || (projectId && row.projectId !== projectId))) return null;
    const id = resource === 'projects' ? row.projectId : row.repositoryId;
    const label = resource === 'projects' ? row.name : row.displayUri ?? id;
    if (!validId(id) || seen.has(id) || typeof label !== 'string' || !label || label.length > 2048) return null;
    items.push({ id, label });
    seen.add(id);
  }
  return { items, nextCursor };
}
