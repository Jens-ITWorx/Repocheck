/** Local membership edits are bounded CAS intents, never IdP or identity provisioning. */
export const HUMAN_ACCESS_ROLES = ['viewer', 'developer', 'project_owner', 'security_analyst', 'administrator'] as const;
export type HumanAccessRole = typeof HUMAN_ACCESS_ROLES[number];
export interface HumanAccessMember { userId: string; displayName: string; role: HumanAccessRole; disabledAt: string | null; revision: number; projectIds: string[] }
export interface HumanAccessProject { projectId: string; name: string }
export interface HumanAccessChange { schemaVersion: 'human-access-change-v1'; expectedRevision: number; role: HumanAccessRole; projectIds: string[] }
interface Page<T> { organisationId: string; items: T[]; nextOffset: number | null }
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function record(v: unknown): v is Record<string, unknown> { return typeof v === 'object' && v !== null && !Array.isArray(v); }
function keys(v: Record<string, unknown>, all: string): boolean { const names = all.split(' '); return Object.keys(v).length === names.length && names.every(k => Object.hasOwn(v, k)); }
function uuid(v: unknown): v is string { return typeof v === 'string' && v.length === 36 && UUID.test(v); }
function integer(v: unknown, min: number, max = Number.MAX_SAFE_INTEGER): v is number { return typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max; }
function text(v: unknown, max: number): v is string { return typeof v === 'string' && v.length <= max * 2 && Array.from(v).length <= max; }
function instant(v: unknown): v is string { return typeof v === 'string' && v.length === 27 && !v.startsWith('0000') && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === `${v.slice(0, 23)}Z`; }
export function isHumanAccessRole(v: unknown): v is HumanAccessRole { return v === 'viewer' || v === 'developer' || v === 'project_owner' || v === 'security_analyst' || v === 'administrator'; }
function projectIds(v: unknown): v is string[] { return Array.isArray(v) && v.length <= 64 && v.every((id, index) => uuid(id) && (index === 0 || v[index - 1] < id)); }
function member(v: unknown): HumanAccessMember | null {
  if (!record(v) || !keys(v, 'userId displayName role disabledAt revision projectIds') || !uuid(v.userId) || !text(v.displayName, 200) || !isHumanAccessRole(v.role) || !(v.disabledAt === null || instant(v.disabledAt)) || !integer(v.revision, 1) || !projectIds(v.projectIds)) return null;
  return { userId: v.userId, displayName: v.displayName, role: v.role, disabledAt: v.disabledAt, revision: v.revision, projectIds: [...v.projectIds] };
}
function page(raw: unknown, schemaVersion: string, organisationId: string, offset: number, search?: string, projectId?: string): Record<string, unknown> | null {
  const fields = `schemaVersion organisationId items nextOffset${search === undefined ? '' : ' search'}${projectId === undefined ? '' : ' projectId'}`;
  if (!uuid(organisationId) || !integer(offset, 0, 100000) || !record(raw) || !keys(raw, fields) || raw.search !== search || raw.projectId !== projectId || raw.schemaVersion !== schemaVersion || raw.organisationId !== organisationId || !Array.isArray(raw.items) || raw.items.length > 25 || !(raw.nextOffset === null || integer(raw.nextOffset, 0, 100000) && raw.items.length === 25 && raw.nextOffset === offset + 25)) return null;
  return raw;
}
export function readHumanAccess(raw: unknown, organisationId: string, offset = 0, search?: string, projectId?: string): Page<HumanAccessMember> | null {
  if (search !== undefined && !isHumanAccessSearch(search) || projectId !== undefined && !uuid(projectId)) return null;
  const p = page(raw, 'human-access-overview-v1', organisationId, offset, search, projectId);
  if (!p || !Array.isArray(p.items)) return null;
  const items: HumanAccessMember[] = [];
  for (const raw of p.items) { const item = member(raw); if (!item || projectId !== undefined && !item.projectIds.includes(projectId) || items.some(v => v.userId === item.userId)) return null; items.push(item); }
  return { organisationId, items, nextOffset: typeof p.nextOffset === 'number' ? p.nextOffset : null };
}
export function readHumanAccessProjects(raw: unknown, organisationId: string, offset = 0, search?: string): Page<HumanAccessProject> | null {
  if (search !== undefined && !isHumanAccessSearch(search)) return null;
  const p = page(raw, 'human-access-project-list-v1', organisationId, offset, search);
  if (!p || !Array.isArray(p.items)) return null;
  const items: HumanAccessProject[] = [];
  for (const item of p.items) {
    if (!record(item) || !keys(item, 'projectId name') || !uuid(item.projectId) || !text(item.name, 200) || items.some(v => v.projectId === item.projectId)) return null;
    items.push({ projectId: item.projectId, name: item.name });
  }
  return { organisationId, items, nextOffset: typeof p.nextOffset === 'number' ? p.nextOffset : null };
}
export function humanAccessPath(userId?: string): string {
  if (userId !== undefined && !uuid(userId)) throw new Error('A canonical member UUID is required.');
  return `/api/v1/admin/human-access${userId === undefined ? '' : `/${userId}`}`;
}
export function humanAccessMemberHref(userId: string, projectId?: string): string | null {
  return uuid(userId) && (projectId === undefined || uuid(projectId)) ? `/settings?${new URLSearchParams({ section: 'human-access', memberId: userId, ...(projectId ? { projectId } : {}) })}` : null;
}
export function humanAccessProjectHref(projectId: string): string | null {
  return uuid(projectId) ? `/settings?${new URLSearchParams({ section: 'human-access', projectId })}` : null;
}
export function readHumanAccessSelection(params: Pick<URLSearchParams, 'getAll'>, key: 'memberId' | 'projectId' = 'memberId'): string | null | undefined {
  const values = params.getAll(key);
  if (values.length === 0) return undefined;
  return values.length === 1 && uuid(values[0]) ? values[0] : null;
}
export function readHumanAccessMember(raw: unknown, organisationId: string, userId: string): HumanAccessMember | null {
  if (!uuid(organisationId) || !uuid(userId) || !record(raw) || !keys(raw, 'schemaVersion organisationId member') || raw.schemaVersion !== 'human-access-member-v1' || raw.organisationId !== organisationId) return null;
  const result = member(raw.member);
  return result?.userId === userId ? result : null;
}
export function isHumanAccessSearch(value: string): boolean {
  return value.length > 0 && text(value, 80) && value === value.trim() && !/[\u0000-\u001f\u007f-\u009f\ufffd]/.test(value);
}
export function humanAccessListPath(kind: 'members' | 'projects', offset: number, search?: string, projectId?: string): string {
  if (!(kind === 'members' || kind === 'projects') || !integer(offset, 0, 100000)) throw new Error('Invalid access list page.');
  const params = new URLSearchParams({ limit: '25', offset: String(offset) });
  if (search !== undefined) {
    if (!isHumanAccessSearch(search)) throw new Error('Invalid access list search.');
    params.set('search', search);
  }
  if (projectId !== undefined) {
    if (kind !== 'members' || !uuid(projectId)) throw new Error('Invalid access project selector.');
    params.set('projectId', projectId);
  }
  return `${humanAccessPath()}${kind === 'projects' ? '/projects' : ''}?${params}`;
}
export function humanAccessChange(base: HumanAccessMember, role: unknown, selected: unknown): HumanAccessChange | null {
  if (!member(base) || base.revision === Number.MAX_SAFE_INTEGER || !isHumanAccessRole(role) || !Array.isArray(selected) || selected.length > 64 || !selected.every(uuid) || new Set(selected).size !== selected.length) return null;
  const ids = [...selected].sort();
  if (role === base.role && ids.join(',') === base.projectIds.join(',')) return null;
  const request: HumanAccessChange = { schemaVersion: 'human-access-change-v1', expectedRevision: base.revision, role, projectIds: ids };
  return new TextEncoder().encode(JSON.stringify(request)).byteLength <= 8192 ? request : null;
}
export function humanAccessProjectChange(base: HumanAccessMember, projectId: string, action: 'add' | 'remove'): HumanAccessChange | null {
  if (!uuid(projectId) || !member(base)) return null;
  const projectIds = action === 'add' ? [...base.projectIds, projectId] : base.projectIds.filter(id => id !== projectId);
  return humanAccessChange(base, base.role, projectIds);
}
export function matchesHumanAccessChange(raw: unknown, organisationId: string, base: HumanAccessMember, request: HumanAccessChange): HumanAccessMember | null {
  if (request.expectedRevision !== base.revision) return null;
  const expected = humanAccessChange(base, request.role, request.projectIds);
  const result = readHumanAccessMember(raw, organisationId, base.userId);
  if (!expected || !result || result.revision !== base.revision + 1 || result.role !== expected.role || result.projectIds.join(',') !== expected.projectIds.join(',')) return null;
  return result;
}
