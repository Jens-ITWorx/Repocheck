'use client';

import { ApiError } from '../../lib/api';
import { evidenceAvailabilityPath, readEvidenceAvailability } from '../../lib/evidence-availability';
import { useApiQuery, useConnection } from '../connection-provider';
import { AsyncState } from '../ui';

/** Mount only after the parent has read this evidence's metadata successfully. */
export function EvidenceRawAvailability({ evidenceId }: { evidenceId: string }) {
  const { connection, sessionVersion } = useConnection();
  return <AvailabilityWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${connection?.actor.actor_type ?? ''}:${connection?.actor.actor_id ?? ''}:${connection?.actor.role ?? ''}:${evidenceId}`} evidenceId={evidenceId} />;
}
function AvailabilityWorkspace({ evidenceId }: { evidenceId: string }) {
  const { connection } = useConnection();
  const path = evidenceAvailabilityPath(evidenceId);
  const query = useApiQuery<unknown>(connection ? path : null);
  const value = !query.loading && !query.error && query.data !== null && connection ? readEvidenceAvailability(query.data, connection.organisation.id, evidenceId) : null;
  const error = path === null ? new ApiError('The evidence identity is invalid.', 400, 'INVALID_EVIDENCE_AVAILABILITY_TARGET') : query.error ?? (!query.loading && query.data !== null && !value ? new ApiError('The evidence retention status could not be verified.', 502, 'INVALID_EVIDENCE_AVAILABILITY_RESPONSE') : null);
  return <section className="section">
    <h2>Raw evidence retention status</h2>
    {!connection ? <p>Connect to inspect the evidence retention status.</p> : <>
      <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
      {error && <p>Raw availability is unknown in this view. An error does not establish that the bytes are available, intact or retired.</p>}
      {value?.rawAvailability === 'not_checked' && <><p role="status">Current raw bytes not checked</p><p>This metadata view has not checked current raw-byte availability or integrity. Retained identity and metadata do not establish that the original file can currently be read.</p></>}
      {value?.rawAvailability === 'retiring' && <><p role="status">Raw evidence retirement in progress</p><p>New actions that depend on these raw bytes are blocked. Original metadata and normalized findings remain retained. This status does not verify the current bytes or establish completion of retirement.</p></>}
      {value?.rawAvailability === 'retired' && <><p role="status">Raw evidence blob retired</p><p>Historical metadata and normalized findings remain readable under their existing permissions. This does not establish current byte availability or integrity, or physical-media wiping.</p></>}
      <button type="button" className="button button--quiet" disabled={query.loading} onClick={query.reload}>Refresh retention status</button>
    </>}
  </section>;
}
