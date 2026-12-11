/** Retention ledger state only. No state here verifies current raw bytes. */
export interface EvidenceAvailability {
  schemaVersion: 'evidence-raw-availability-v1'; organisationId: string; evidenceId: string;
  rawAvailability: 'not_checked' | 'retiring' | 'retired';
}
function uuid(v: unknown): v is string { return typeof v === 'string' && v.length === 36 && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v); }
export function evidenceAvailabilityPath(evidenceId: unknown): string | null { return uuid(evidenceId) ? `/api/v1/evidence/${evidenceId}/availability` : null; }
export function readEvidenceAvailability(raw: unknown, organisationId: string, evidenceId: string): EvidenceAvailability | null {
  if (!uuid(organisationId) || !uuid(evidenceId) || raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const v = raw as Record<string, unknown>, expected = ['schemaVersion', 'organisationId', 'evidenceId', 'rawAvailability'];
  if (Object.keys(v).length !== expected.length || !expected.every(k => Object.hasOwn(v, k)) || v.schemaVersion !== 'evidence-raw-availability-v1' || v.organisationId !== organisationId || v.evidenceId !== evidenceId || !(v.rawAvailability === 'not_checked' || v.rawAvailability === 'retiring' || v.rawAvailability === 'retired')) return null;
  return { schemaVersion: 'evidence-raw-availability-v1', organisationId, evidenceId, rawAvailability: v.rawAvailability };
}
