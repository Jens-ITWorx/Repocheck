/** Existing repository tracking/verifier actions; no branch or revision proof input. */
import type { ServiceIdentity } from './settings.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const id = (v: unknown): v is string => typeof v === 'string' && UUID.test(v);
const count = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const keys = (value: Record<string, unknown>, expected: string[]) => JSON.stringify(Object.keys(value).sort()) === JSON.stringify(expected.sort());
const printable = (v: unknown, maximum: number): v is string => typeof v === 'string' && v.length > 0 && [...v].length <= maximum && !/[\p{C}\p{Z}]/u.test(v.replaceAll(' ', ''));
function instant(v: unknown): v is string { return typeof v === 'string' && !v.startsWith('0000') && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === `${v.slice(0, 23)}Z`; }
export interface RepositoryBinding { organisationId: string; projectId: string; repositoryId: string }
export interface RepositoryBranch { branchId: string; canonicalRef: string; isTracked: boolean; headGeneration: number; head: { revisionId: string; commitSha: string; objectFormat: 'sha1' | 'sha256'; verifiedAt: string } | null; createdAt: string }
export interface RepositoryBranchList extends RepositoryBinding { schemaVersion: 'repository-branches-v1'; items: RepositoryBranch[]; nextCursor: string | null }
export interface RepositoryVerifier { verifierGrantId: string; serviceIdentityId: string; createdAt: string; revokedAt: string | null }
export interface RepositoryVerifierList extends RepositoryBinding { schemaVersion: 'repository-verifiers-v1'; items: RepositoryVerifier[]; offset: number; nextOffset: number | null }

function bound(raw: Record<string, unknown>, binding: RepositoryBinding): boolean {
  return id(binding.organisationId) && id(binding.projectId) && id(binding.repositoryId) && raw.organisationId === binding.organisationId && raw.projectId === binding.projectId && raw.repositoryId === binding.repositoryId;
}
export function repositoryBranchesPath(repositoryId: string, cursor: string | null = null): string | null {
  if (!id(repositoryId) || cursor !== null && (!cursor.length || cursor.length > 4096 || /[\u0000-\u001f\u007f]/.test(cursor))) return null;
  const params = new URLSearchParams({ limit: '50' }); if (cursor) params.set('cursor', cursor);
  return `/api/v1/repositories/${repositoryId}/branches?${params}`;
}
export function repositoryVerifiersPath(repositoryId: string, offset = 0): string | null {
  return id(repositoryId) && count(offset) && offset <= 100000 ? `/api/v1/admin/repositories/${repositoryId}/inventory-verifiers?limit=25&offset=${offset}` : null;
}
export function readRepositoryBranches(raw: unknown, binding: RepositoryBinding): RepositoryBranchList | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'projectId', 'repositoryId', 'items', 'nextCursor']) || raw.schemaVersion !== 'repository-branches-v1' || !bound(raw, binding) || !Array.isArray(raw.items) || raw.items.length > 50 || !(raw.nextCursor === null || typeof raw.nextCursor === 'string' && raw.nextCursor.length > 0 && raw.nextCursor.length <= 4096 && !/[\u0000-\u001f\u007f]/.test(raw.nextCursor))) return null;
  const seen = new Set<string>();
  for (const item of raw.items) {
    if (!object(item) || !keys(item, ['branchId', 'canonicalRef', 'isTracked', 'headGeneration', 'head', 'createdAt']) || !id(item.branchId) || seen.has(item.branchId) || !printable(item.canonicalRef, 256) || typeof item.isTracked !== 'boolean' || !count(item.headGeneration) || !instant(item.createdAt) || (item.headGeneration === 0) !== (item.head === null)) return null;
    seen.add(item.branchId);
    if (item.head !== null) {
      const head = item.head;
      if (!object(head) || !keys(head, ['revisionId', 'commitSha', 'objectFormat', 'verifiedAt']) || !id(head.revisionId) || !instant(head.verifiedAt) || !['sha1', 'sha256'].includes(head.objectFormat as string) || typeof head.commitSha !== 'string' || !(head.objectFormat === 'sha1' ? /^[0-9a-f]{40}$/ : /^[0-9a-f]{64}$/).test(head.commitSha)) return null;
    }
  }
  return raw as unknown as RepositoryBranchList;
}
export function readRepositoryVerifiers(raw: unknown, binding: RepositoryBinding, offset: number): RepositoryVerifierList | null {
  if (!object(raw) || !keys(raw, ['schemaVersion', 'organisationId', 'projectId', 'repositoryId', 'items', 'offset', 'nextOffset']) || raw.schemaVersion !== 'repository-verifiers-v1' || !bound(raw, binding) || raw.offset !== offset || !Array.isArray(raw.items) || raw.items.length > 25 || !(raw.nextOffset === null || count(raw.nextOffset) && raw.nextOffset === offset + 25 && raw.items.length === 25)) return null;
  const seen = new Set<string>(), services = new Set<string>();
  for (const item of raw.items) {
    if (!object(item) || !keys(item, ['verifierGrantId', 'serviceIdentityId', 'createdAt', 'revokedAt']) || !id(item.verifierGrantId) || seen.has(item.verifierGrantId) || !id(item.serviceIdentityId) || services.has(item.serviceIdentityId) || !instant(item.createdAt) || !(item.revokedAt === null || instant(item.revokedAt))) return null;
    seen.add(item.verifierGrantId); services.add(item.serviceIdentityId);
  }
  return raw as unknown as RepositoryVerifierList;
}
export function eligibleRepositoryVerifier(identity: ServiceIdentity): boolean {
  return ['ci', 'collector', 'integration'].includes(identity.kind) && identity.revokedAt === null && identity.activeTokens > 0 && identity.scopes.includes('inventory:write');
}
export function repositoryTrackingPath(repositoryId: string, branchId: string): string | null {
  return id(repositoryId) && id(branchId) ? `/api/v2/repositories/${repositoryId}/branches/${branchId}/tracking` : null;
}
export function repositoryVerifierGrantPath(repositoryId: string): string | null { return id(repositoryId) ? `/api/v2/repositories/${repositoryId}/inventory-verifiers` : null; }
export function repositoryVerifierRevokePath(repositoryId: string, grantId: string): string | null { return id(repositoryId) && id(grantId) ? `/api/v2/repositories/${repositoryId}/inventory-verifiers/${grantId}/revoke` : null; }
export function repositoryTrackingBody(isTracked: boolean): Readonly<{ isTracked: boolean }> { return Object.freeze({ isTracked }); }
export function repositoryVerifierBody(serviceIdentityId: string): Readonly<{ serviceIdentityId: string }> | null { return id(serviceIdentityId) ? Object.freeze({ serviceIdentityId }) : null; }
export function matchesTrackingReply(raw: unknown, repositoryId: string, branch: RepositoryBranch, desired: boolean): boolean {
  return object(raw) && keys(raw, ['branchId', 'repositoryId', 'canonicalRef', 'headGeneration', 'headRevisionId', 'isTracked', 'createdAt']) && raw.repositoryId === repositoryId && raw.branchId === branch.branchId && raw.canonicalRef === branch.canonicalRef && raw.isTracked === desired && count(raw.headGeneration) && (raw.headGeneration === 0 ? raw.headRevisionId === null : id(raw.headRevisionId)) && instant(raw.createdAt);
}
export function matchesVerifierGrantReply(raw: unknown, repositoryId: string, serviceIdentityId: string): boolean {
  return object(raw) && keys(raw, ['verifierGrantId', 'repositoryId', 'serviceIdentityId', 'createdAt']) && id(raw.verifierGrantId) && raw.repositoryId === repositoryId && raw.serviceIdentityId === serviceIdentityId && instant(raw.createdAt);
}
export function matchesVerifierRevokeReply(raw: unknown, repositoryId: string, grant: RepositoryVerifier): boolean {
  return object(raw) && keys(raw, ['verifierGrantId', 'repositoryId', 'serviceIdentityId', 'revokedAt']) && raw.verifierGrantId === grant.verifierGrantId && raw.repositoryId === repositoryId && raw.serviceIdentityId === grant.serviceIdentityId && instant(raw.revokedAt);
}
