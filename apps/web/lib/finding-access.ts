export const FINDING_PERMISSIONS = ['canTriage', 'canAssign', 'canRequestException', 'canDecideException', 'canCreateRemediation', 'canRecordFix', 'canVerifyRemediation', 'canCancelRemediation'] as const;
export type FindingPermissions = Record<typeof FINDING_PERMISSIONS[number], boolean>;
export const NO_FINDING_PERMISSIONS: FindingPermissions = Object.freeze(Object.fromEntries(FINDING_PERMISSIONS.map(key => [key, false])) as FindingPermissions);

export function readFindingAccess(raw: unknown, findingId: string, organisationId: string): FindingPermissions | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const value = raw as Record<string, unknown>;
  if (Object.keys(value).length !== 4 || !['schemaVersion', 'findingId', 'organisationId', 'permissions'].every(key => Object.hasOwn(value, key)) || value.schemaVersion !== 'finding-access-v1' || value.findingId !== findingId || value.organisationId !== organisationId) return null;
  const permissions = value.permissions;
  if (typeof permissions !== 'object' || permissions === null || Array.isArray(permissions) || Object.keys(permissions).length !== FINDING_PERMISSIONS.length) return null;
  if (!FINDING_PERMISSIONS.every(key => Object.hasOwn(permissions, key) && typeof (permissions as Record<string, unknown>)[key] === 'boolean')) return null;
  return { ...(permissions as FindingPermissions) };
}
