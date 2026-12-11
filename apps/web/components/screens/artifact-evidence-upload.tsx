'use client';

import { useEffect, useRef, useState } from 'react';
import { ApiError } from '../../lib/api';
import { evidenceDigest, evidenceUuid, readArtifactEvidence, type ArtifactEvidence } from '../../lib/artifact-evidence';
import { ARTIFACT_EVIDENCE_UPLOAD_MAX_BYTES, artifactEvidenceUploadRequest, matchesArtifactEvidenceUpload, reviewArtifactEvidenceUpload, type ArtifactEvidenceUploadReview } from '../../lib/artifact-evidence-upload';
import { formatTimestamp } from '../../lib/view-models';
import { useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { AsyncState, ShortId } from '../ui';

interface Props { artifactDigest: string; provenanceId: string; onRegistered: (value: ArtifactEvidence) => void; disabled?: boolean; onBusyChange?: (busy: boolean) => void }
interface Reviewed { requestId: string; file: ArtifactEvidenceUploadReview }
export function ArtifactEvidenceUpload(props: Props) {
  const { connection, sessionVersion } = useConnection();
  return <UploadWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${connection?.actor.actor_type ?? ''}:${connection?.actor.actor_id ?? ''}:${connection?.actor.role ?? ''}:${props.artifactDigest}:${props.provenanceId}`} {...props} />;
}
function UploadWorkspace({ artifactDigest, provenanceId, onRegistered, disabled = false, onBusyChange }: Props) {
  const { connection, send } = useConnection();
  const allowed = connection?.actor.actor_type === 'user' && ['security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const validTarget = evidenceDigest(artifactDigest) && evidenceUuid(provenanceId);
  const [reviewed, setReviewed] = useState<Reviewed | null>(null), [locked, setLocked] = useState(false);
  const [error, setError] = useState<ApiError | null>(null), [message, setMessage] = useState<string | null>(null);
  const callback = useRef(onBusyChange), busy = useRef(false);
  callback.current = onBusyChange;
  useEffect(() => () => { if (busy.current) { busy.current = false; callback.current?.(false); } }, []);
  const markBusy = () => { busy.current = true; callback.current?.(true); setLocked(true); };
  const release = () => { busy.current = false; callback.current?.(false); setLocked(false); };
  const { pending, run } = useApiOperation();
  const loadFile = (file: File | undefined) => {
    if (!file || pending || disabled || !allowed || !connection || !validTarget || reviewed) return;
    markBusy(); setReviewed(null); setError(null); setMessage(null);
    const binding = { organisationId: connection.organisation.id, artifactDigest, provenanceId };
    void run(async () => {
      if (file.size < 1 || file.size > ARTIFACT_EVIDENCE_UPLOAD_MAX_BYTES) throw new ApiError('Choose one artifact-test-evidence-v1 JSON file, at most 1048576 bytes.', 400, 'INVALID_ARTIFACT_EVIDENCE_FILE');
      const value = await reviewArtifactEvidenceUpload(new Uint8Array(await file.arrayBuffer()), binding);
      if (!value) throw new ApiError('The JSON must match this artifact and provenance, contain valid UTC source/test claims and at most 10000 unique bounded cases.', 400, 'INVALID_ARTIFACT_EVIDENCE_FILE');
      return value;
    }, { onSuccess: value => { markBusy(); setReviewed({ requestId: crypto.randomUUID(), file: value }); }, onError: setError });
  };
  const upload = () => {
    if (!allowed || !connection || !validTarget || !reviewed || pending || disabled) return;
    markBusy(); setError(null); setMessage(null);
    const intent = reviewed, actorId = connection.actor.actor_id, binding = { organisationId: connection.organisation.id, artifactDigest, provenanceId };
    void run(async signal => {
      const body = artifactEvidenceUploadRequest(intent.requestId, provenanceId, intent.file);
      const raw = await send<unknown>('/api/v1/artifact-evidence/uploads', body, signal);
      const value = readArtifactEvidence(raw, binding);
      if (!value || !matchesArtifactEvidenceUpload(value, intent.file, binding, actorId)) throw new ApiError('The registered record did not match the reviewed file, source, counts, issuer or statement digest. Retry preserves the original request.', 502, 'INVALID_ARTIFACT_EVIDENCE_UPLOAD_RESPONSE');
      return value;
    }, { onSuccess: value => { setReviewed(null); setMessage('The attributed record was registered. Select and review it separately before issuing a Passport supplement. Its source and execution claims remain independently unverified.'); release(); onRegistered(value); }, onError: setError });
  };
  const discard = () => { if (pending) return; setReviewed(null); setError(null); setMessage(null); release(); };
  return <div className="stack" aria-busy={pending}>
    <h3>Upload an artifact-test attestation</h3>
    <p>Register a JSON claim against this Passport’s exact artifact and retained provenance. Uploading does not issue a supplement, prove independent test execution or change the release decision.</p>
    {!connection ? <p>Connect to upload an attestation.</p> : !allowed ? <p>Human security analysts and administrators can upload artifact-test attestations.</p> : !validTarget ? <AsyncState loading={false} error={new ApiError('The retained artifact or provenance identity is invalid.', 400, 'INVALID_ARTIFACT_EVIDENCE_TARGET')} /> : <>
      <label className="field"><span>artifact-test-evidence-v1 JSON · UTF-8 · maximum 1 MiB</span><input type="file" accept="application/json,.json" disabled={pending || disabled || reviewed !== null} onChange={event => { loadFile(event.target.files?.[0]); event.target.value = ''; }} /></label>
      <p>Local review preserves the original file text for strict server validation, including duplicate-key checks. Repository ownership and the retained source/artifact relationship are checked by the registration service. A local preview has not yet registered evidence.</p>
      {reviewed && <div className="card"><h4>Review exact attestation upload</h4>
        <dl className="key-values"><div><dt>Artifact / provenance</dt><dd><code className="code">{artifactDigest}</code><ShortId value={provenanceId} /></dd></div><div><dt>Repository / revision</dt><dd><ShortId value={reviewed.file.document.repositoryId} /> / <ShortId value={reviewed.file.document.repositoryRevisionId} /></dd></div><div><dt>Claimed execution</dt><dd><ShortId value={reviewed.file.document.executionId} /></dd></div><div><dt>Claimed started / finished</dt><dd>{formatTimestamp(reviewed.file.normalizedStartedAt)} / {formatTimestamp(reviewed.file.normalizedFinishedAt)}</dd></div><div><dt>Suite version SHA-256</dt><dd><code className="code">{reviewed.file.document.suiteVersionDigest}</code></dd></div><div><dt>Locally parsed case counts</dt><dd>{reviewed.file.counts.total} total · {reviewed.file.counts.passed} passed · {reviewed.file.counts.failed} failed · {reviewed.file.counts.error} errors · {reviewed.file.counts.skipped} skipped</dd></div><div><dt>Local file bytes / SHA-256</dt><dd>{reviewed.file.bytes}<code className="code">{reviewed.file.rawDigest}</code></dd></div><div><dt>Locally parsed canonical statement SHA-256</dt><dd><code className="code">{reviewed.file.statementDigest}</code></dd></div></dl>
        <p>These hashes describe the local review intent. Registration must accept the exact text and return matching retained metadata before success is shown. They do not assert current object storage availability.</p>
        <p>Request <ShortId value={reviewed.requestId} /> stays fixed for retries after an uncertain response. Discarding this intent permits selecting another file and creates a new request on review.</p>
        <ul><li>The source-to-artifact link is not independently verified.</li><li>Test execution is not independently verified; passing claims do not establish a clean release.</li></ul>
        <button type="button" className="button button--primary" disabled={pending || disabled} onClick={upload}>Register reviewed attestation</button>
      </div>}
      {locked && <button type="button" className="button button--quiet" disabled={pending} onClick={discard}>Discard upload intent</button>}
      <AsyncState loading={pending} error={error} />
      {message && <p role="status">{message}</p>}
    </>}
  </div>;
}
