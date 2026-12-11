/** Metadata registration only; this grants no source/scan verification authority. */
import type { ActorDTO, OrganisationDTO, ProjectDTO } from './types.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const PROJECT_REGISTRATION_PATH = '/api/v2/projects';
export const REPOSITORY_REGISTRATION_PATH = '/api/v2/repositories';
export interface ProjectRegistration { readonly slug: string; readonly name: string }
export interface RepositoryRegistration { readonly projectId: string; readonly canonicalKey: string; readonly displayUri: string | null }
export interface RegisteredRepository { repositoryId: string; organisationId: string; projectId: string; canonicalKey: string; displayUri: string | null; createdAt: string }
type RegistrationConnection = { actor: Pick<ActorDTO, 'actor_type' | 'actor_id' | 'role'>; organisation: Pick<OrganisationDTO, 'id' | 'mode'> };
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const uuid = (v: unknown): v is string => typeof v === 'string' && UUID.test(v);

function printable(value: unknown, maximum: number): value is string {
  return typeof value === 'string' && value.length > 0 && value === value.trim() && [...value].length <= maximum && !/[\p{C}\p{Z}]/u.test(value.replaceAll(' ', ''));
}
function credentialFree(value: string): boolean {
  if (!value.includes('://')) return true;
  try { const url = new URL(value); return !url.username && !url.password && !url.search && !url.hash; } catch { return false; }
}
function displayUrl(value: unknown): value is string {
  if (!printable(value, 1024)) return false;
  try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.search && !url.hash; } catch { return false; }
}
function instant(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?Z$/.exec(value);
  if (!match || value.startsWith('0000') || !Number.isFinite(Date.parse(value))) return false;
  return new Date(value).toISOString() === `${match[1]}.${(match[2] ?? '').padEnd(3, '0').slice(0, 3)}Z`;
}
function keys(value: Record<string, unknown>, expected: string[]): boolean {
  return JSON.stringify(Object.keys(value).sort()) === JSON.stringify(expected.sort());
}

export function canRegisterInventory(connection: RegistrationConnection | null): boolean {
  return connection !== null && connection.actor.actor_type === 'user' && connection.actor.role === 'administrator' && connection.organisation.mode === 'real' && uuid(connection.organisation.id) && uuid(connection.actor.actor_id);
}
export function projectRegistration(slug: string, name: string): ProjectRegistration | null {
  return /^[a-z0-9][a-z0-9-]{0,79}$/.test(slug) && printable(name, 200) ? Object.freeze({ slug, name }) : null;
}
export function repositoryRegistration(projectId: string, canonicalKey: string, displayUri: string): RepositoryRegistration | null {
  if (!uuid(projectId) || !printable(canonicalKey, 512) || !credentialFree(canonicalKey) || (displayUri !== '' && !displayUrl(displayUri))) return null;
  return Object.freeze({ projectId, canonicalKey, displayUri: displayUri || null });
}

export function isRegistrationInventoryPage(value: unknown, organisationId: string, projectId?: string): boolean {
  if (!uuid(organisationId) || (projectId !== undefined && !uuid(projectId)) || !object(value)
    || !Array.isArray(value.items) || value.items.length > (projectId === undefined ? 50 : 8)
    || (value.nextCursor !== null && (typeof value.nextCursor !== 'string' || value.nextCursor.length === 0))) return false;
  return value.items.every(item => object(item) && item.organisationId === organisationId && uuid(item.projectId)
    && (projectId === undefined || (item.projectId === projectId && uuid(item.repositoryId))));
}

export function readRegisteredProject(value: unknown, organisationId: string, request: ProjectRegistration): ProjectDTO | null {
  if (!uuid(organisationId) || !object(value) || !keys(value, ['projectId', 'organisationId', 'slug', 'name', 'createdAt']) || !uuid(value.projectId) || value.organisationId !== organisationId || value.slug !== request.slug || value.name !== request.name || !instant(value.createdAt)) return null;
  if (!projectRegistration(value.slug as string, value.name as string)) return null;
  return { projectId: value.projectId, organisationId, slug: request.slug, name: request.name, createdAt: value.createdAt };
}
export function readRegisteredRepository(value: unknown, organisationId: string, request: RepositoryRegistration): RegisteredRepository | null {
  if (!uuid(organisationId) || !object(value) || !keys(value, ['repositoryId', 'organisationId', 'projectId', 'canonicalKey', 'displayUri', 'createdAt']) || !uuid(value.repositoryId) || value.organisationId !== organisationId || value.projectId !== request.projectId || value.canonicalKey !== request.canonicalKey || value.displayUri !== request.displayUri || !instant(value.createdAt)) return null;
  if (!repositoryRegistration(request.projectId, request.canonicalKey, request.displayUri ?? '')) return null;
  return { repositoryId: value.repositoryId, organisationId, projectId: request.projectId, canonicalKey: request.canonicalKey, displayUri: request.displayUri, createdAt: value.createdAt };
}
