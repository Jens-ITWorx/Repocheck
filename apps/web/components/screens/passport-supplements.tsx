'use client';

import Link from 'next/link';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError } from '../../lib/api';
import { artifactEvidenceListPath, artifactEvidenceRequest, evidenceUuid, readArtifactEvidence, readArtifactEvidenceList, type ArtifactEvidence } from '../../lib/artifact-evidence';
import { passportSupplementListPath, passportSupplementPage, passportSupplementPath, passportSupplementRequest, readPassportSupplement, readPassportSupplementList, verifyPassportSupplement, verifyPassportSupplementExport, type PassportSupplement, type PassportSupplementBinding, type PassportSupplementSelection } from '../../lib/passport-supplements';
import { formatTimestamp } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { AsyncState, ShortId } from '../ui';
import { ArtifactEvidenceUpload } from './artifact-evidence-upload';
import { ArtifactEvidenceFacts } from './artifact-evidence-facts';
import { RetainedEvidenceLink } from './retained-evidence-link';

type Props = Omit<PassportSupplementBinding, 'organisationId'> & { initialSelection?: PassportSupplementSelection | null };
function invalid() { return new ApiError('The retained attribution or its Passport binding could not be verified.', 502, 'INVALID_PASSPORT_SUPPLEMENT'); }

export function PassportSupplements({ initialSelection, ...props }: Props) {
  const { connection, sessionVersion } = useConnection();
  if (!connection) return null;
  const selectionKey = initialSelection === null ? 'invalid' : initialSelection ? `${initialSelection.supplementId}:${initialSelection.manifestDigest}` : '';
  return <SupplementWorkspace key={`${sessionVersion}:${connection.organisation.id}:${connection.actor.actor_id}:${connection.actor.role}:${props.passportId}:${props.passportManifestDigest}:${props.artifactDigest}:${props.provenanceId}:${selectionKey}`}
    binding={{ ...props, organisationId: connection.organisation.id }} initialSelection={initialSelection} />;
}

function SupplementWorkspace({ binding, initialSelection }: { binding: PassportSupplementBinding; initialSelection?: PassportSupplementSelection | null }) {
  const { connection, send, downloadPassportSupplement } = useConnection();
  const editable = connection?.actor.actor_type === 'user' && ['administrator', 'security_analyst'].includes(connection.actor.role ?? '');
  const { pending, run } = useApiOperation();
  const [offsets, setOffsets] = useState([0]);
  const [recordOffsets, setRecordOffsets] = useState([0]);
  const offset = offsets[offsets.length - 1];
  const recordOffset = recordOffsets[recordOffsets.length - 1];
  const list = useApiQuery<unknown>(passportSupplementListPath(binding.passportId, offset));
  const history = list.data === null || list.loading ? null : readPassportSupplementList(list.data, binding, offset);
  const records = useApiQuery<unknown>(editable && binding.provenanceId !== null ? artifactEvidenceListPath(binding.artifactDigest, recordOffset, binding.provenanceId) : null);
  const recordList = records.data === null || records.loading || binding.provenanceId === null ? null : readArtifactEvidenceList(records.data, { organisationId: binding.organisationId, artifactDigest: binding.artifactDigest, provenanceId: binding.provenanceId }, recordOffset);
  const matching = recordList?.items ?? [];
  const [selection, setSelection] = useState<ArtifactEvidence | null>(null);
  const [evidenceId, setEvidenceId] = useState('');
  const [registrationReview, setRegistrationReview] = useState<{ requestId: string; evidenceId: string } | null>(null);
  const [review, setReview] = useState<{ requestId: string; record: ArtifactEvidence } | null>(null);
  const [selected, setSelected] = useState<PassportSupplementSelection | null>(binding.provenanceId === null ? null : initialSelection ?? null);
  const detail = useApiQuery<unknown>(selected ? passportSupplementPath(binding.passportId, selected.supplementId) : null);
  const [verified, setVerified] = useState<{ selection: PassportSupplementSelection; raw: unknown; value: PassportSupplement | null } | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [uploadBusy, setUploadBusy] = useState(false);
  const uploadBusyRef = useRef(false);
  const changeUploadBusy = useCallback((busy: boolean) => { uploadBusyRef.current = busy; setUploadBusy(busy); }, []);
  const parentLocked = pending || review !== null || registrationReview !== null;
  const locked = parentLocked || uploadBusy;
  useEffect(() => {
    let cancelled = false;
    if (detail.data === null || selected === null) return;
    const raw = detail.data;
    const value = readPassportSupplement(raw, binding, selected.supplementId, selected.manifestDigest);
    void (async () => { const valid = value !== null && await verifyPassportSupplement(value); if (!cancelled) setVerified({ selection: selected, raw, value: valid ? value : null }); })();
    return () => { cancelled = true; };
  }, [detail.data, selected, binding.passportId, binding.passportManifestDigest, binding.artifactDigest, binding.organisationId, binding.provenanceId, binding.evaluationId]);
  const current = verified?.selection === selected && verified?.raw === detail.data ? verified : null;
  const data = !detail.loading ? current?.value ?? null : null;
  const checking = selected !== null && detail.data !== null && current === null;
  const clearMessage = () => { setError(null); setMessage(null); };
  const refresh = () => { clearMessage(); list.reload(); detail.reload(); records.reload(); };
  const register = () => {
    if (!editable || pending || uploadBusyRef.current || !registrationReview || !binding.provenanceId || !connection) return;
    const expected = registrationReview;
    const actorId = connection.actor.actor_id;
    clearMessage();
    void run(async signal => {
      const raw = await send<unknown>('/api/v1/artifact-evidence', artifactEvidenceRequest(expected.requestId, expected.evidenceId, binding.provenanceId!), signal);
      const value = readArtifactEvidence(raw, { organisationId: binding.organisationId, artifactDigest: binding.artifactDigest, provenanceId: binding.provenanceId! });
      if (!value || value.evidenceId !== expected.evidenceId || value.createdBy.actorType !== 'user' || value.createdBy.actorId !== actorId) throw invalid();
      return value;
    }, { onSuccess: value => { setSelection(value); setRegistrationReview(null); setEvidenceId(''); records.reload(); setMessage('The attributed record was registered and explicitly selected. Review it before creating a Passport supplement.'); }, onError: setError });
  };
  const create = () => {
    if (!editable || pending || uploadBusyRef.current || !review || !connection) return;
    const expected = review;
    const actorId = connection.actor.actor_id;
    clearMessage();
    void run(async signal => {
      const raw = await send<unknown>(passportSupplementPath(binding.passportId), passportSupplementRequest(expected.requestId, expected.record.recordId), signal);
      const value = readPassportSupplement(raw, binding);
      if (!value || value.createdBy.actorId !== actorId || value.manifest.artifactEvidence.recordId !== expected.record.recordId || value.manifest.artifactEvidence.metadataDigest !== expected.record.metadataDigest || !await verifyPassportSupplement(value)) throw invalid();
      return value;
    }, { onSuccess: value => { setSelected({ supplementId: value.supplementId, manifestDigest: value.manifestDigest }); setReview(null); setOffsets([0]); list.reload(); detail.reload(); setMessage('The supplement was retained. Its evidence bytes were verified at issuance; its execution claims remain unverified.'); }, onError: setError });
  };
  const download = () => {
    if (!data || pending) return;
    const expected = data;
    clearMessage();
    void run(async signal => {
      const bytes = await downloadPassportSupplement(`${passportSupplementPath(binding.passportId, expected.supplementId)}/export`, signal);
      if (!await verifyPassportSupplementExport(bytes, expected, binding)) throw new ApiError('The supplement export could not be verified.', 502, 'INVALID_PASSPORT_SUPPLEMENT_EXPORT');
      return bytes;
    }, { onSuccess: bytes => { const url = URL.createObjectURL(new Blob([bytes], { type: 'application/json;charset=utf-8' })); const link = document.createElement('a'); link.href = url; link.download = `passport-supplement-${expected.supplementId}.json`; document.body.append(link); link.click(); link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 0); setMessage('The canonical envelope and manifest SHA-256 matched; the supplement download was prepared.'); }, onError: setError });
  };
  return <section className="section" aria-labelledby="passport-supplements-title" aria-busy={pending}>
    <h2 id="passport-supplements-title">Attributed source and test supplements</h2>
    {initialSelection === null && <p role="alert">The supplement link must specify one supplement ID and one manifest SHA-256.</p>}
    <p>Attach a selected artifact evidence record to this Passport’s exact retained provenance. Attribution and passing test cases do not independently prove the source-to-artifact relationship, execution or a clean release. The original Passport and release decision stay unchanged.</p>
    {binding.provenanceId === null ? <p>This Passport has no retained provenance binding. A supplement cannot substitute a newer statement.</p> : editable ? <div className="stack">
      <ArtifactEvidenceUpload artifactDigest={binding.artifactDigest} provenanceId={binding.provenanceId} disabled={parentLocked} onBusyChange={changeUploadBusy} onRegistered={value => { setSelection(value); setRegistrationReview(null); setEvidenceId(''); records.reload(); setMessage('The uploaded attribution was registered and explicitly selected. Review it before creating a Passport supplement.'); setError(null); }} />
      <h3>Select retained attribution</h3>
      <p>Only records for this artifact and provenance <ShortId value={binding.provenanceId} /> can be selected. No record is selected automatically.</p>
      <AsyncState loading={records.loading} error={records.error ?? (records.data !== null && !recordList ? invalid() : null)} onRetry={records.reload} empty={recordList !== null && matching.length === 0} emptyMessage="No matching attributed records on this page." />
      {recordList && <><div className="table-wrap"><table><caption>Matching records on the current bounded page</caption><thead><tr><th scope="col">Record</th><th scope="col">Source revision</th><th scope="col">Cases</th><th scope="col">Select</th></tr></thead><tbody>{matching.map(item => <tr key={item.recordId}><td><ShortId value={item.recordId} /></td><td><code>{item.commitSha}</code></td><td>{item.counts.passed} passed · {item.counts.failed} failed · {item.counts.error} errors · {item.counts.skipped} skipped</td><td><button type="button" className="button button--quiet" disabled={locked} aria-pressed={selection?.recordId === item.recordId} onClick={() => { setSelection(item); clearMessage(); }}>Select record</button></td></tr>)}</tbody></table></div><div className="button-row"><button type="button" className="button button--quiet" disabled={locked || recordOffsets.length === 1} onClick={() => { setSelection(null); setRecordOffsets(current => current.slice(0, -1)); }}>Previous records</button><button type="button" className="button button--quiet" disabled={locked || recordList.nextOffset === null} onClick={() => { if (recordList.nextOffset !== null) { setSelection(null); setRecordOffsets(current => [...current, recordList.nextOffset!]); } }}>Next records</button></div></>}
      <details><summary>Register an uploaded attestation</summary><p>The producer API uploads the bounded artifact-test attestation first. Enter its existing evidence UUID to bind it to this Passport’s retained provenance; raw source, logs and uploads are not accepted here.</p><label className="field"><span>Attestation evidence ID</span><input className="control-input" value={evidenceId} onChange={event => setEvidenceId(event.target.value)} disabled={locked} autoComplete="off" spellCheck={false} /></label><button type="button" className="button button--quiet" disabled={locked || !evidenceUuid(evidenceId.trim())} onClick={() => { setRegistrationReview({ requestId: crypto.randomUUID(), evidenceId: evidenceId.trim() }); clearMessage(); }}>Review attribution registration</button></details>
      {registrationReview && <div className="card"><h3>Review attribution registration</h3><p>Register evidence <ShortId value={registrationReview.evidenceId} /> for artifact <code>{binding.artifactDigest}</code> and provenance <ShortId value={binding.provenanceId} />. This records authenticated claims only.</p><p>Request <ShortId value={registrationReview.requestId} /> is preserved for retries after an uncertain response.</p><button type="button" className="button button--primary" disabled={pending} onClick={register}>Register attribution record</button><button type="button" className="button button--quiet" disabled={pending} onClick={() => { setRegistrationReview(null); clearMessage(); }}>Discard registration request</button></div>}
      {selection && <div className="card"><h3>Selected attribution record</h3><ArtifactEvidenceFacts value={selection} linkToRecord /><button type="button" className="button button--quiet" disabled={locked} onClick={() => { setReview({ requestId: crypto.randomUUID(), record: selection }); clearMessage(); }}>Review Passport supplement</button></div>}
      {review && <div className="card"><h3>Review supplement request</h3><p>Retain record <ShortId value={review.record.recordId} /> and verify its one additional attestation object, at most 1 MiB. Missing or changed bytes refuse creation. The two independent-verification gaps stay explicit.</p><p>Request <ShortId value={review.requestId} /> is preserved for retries. Creation adds a separate record and leaves the original Passport unchanged.</p><button type="button" className="button button--primary" disabled={pending} onClick={create}>Create Passport supplement</button><button type="button" className="button button--quiet" disabled={pending} onClick={() => { setReview(null); clearMessage(); }}>Discard supplement request</button></div>}
    </div> : <p>Human security analysts and administrators can register attribution and create supplements. Existing Passport readers can inspect retained supplements.</p>}
    <h3>Retained supplements</h3>
    <AsyncState loading={list.loading} error={list.error ?? (list.data !== null && !history ? invalid() : null)} onRetry={list.reload} empty={history?.items.length === 0} emptyMessage="No supplements have been retained for this Passport." />
    {history && <><div className="table-wrap"><table><caption>Immutable Passport supplements</caption><thead><tr><th scope="col">Supplement</th><th scope="col">Created</th><th scope="col">Detail</th></tr></thead><tbody>{history.items.map(item => <tr key={item.supplementId}><td><ShortId value={item.supplementId} /></td><td>{formatTimestamp(item.createdAt)}</td><td><button type="button" className="button button--quiet" disabled={pending} onClick={() => { setSelected({ supplementId: item.supplementId, manifestDigest: item.manifestDigest }); clearMessage(); }}>Open supplement</button></td></tr>)}</tbody></table></div><div className="button-row"><button type="button" className="button button--quiet" disabled={pending || offsets.length === 1} onClick={() => setOffsets(current => current.slice(0, -1))}>Previous supplements</button><button type="button" className="button button--quiet" disabled={pending || history.nextOffset === null} onClick={() => { if (history.nextOffset !== null) setOffsets(current => [...current, history.nextOffset!]); }}>Next supplements</button></div></>}
    <button type="button" className="button button--quiet" disabled={pending} onClick={refresh}>Refresh supplements</button>
    {selected && <><AsyncState loading={detail.loading || checking} error={detail.error ?? (!detail.loading && detail.data !== null && current !== null && !data ? invalid() : null)} onRetry={detail.reload} />{data && <div className="card"><h3>Retained attributed evidence</h3><p>Additional object verified at issuance on {formatTimestamp(data.createdAt)} by <ShortId value={data.createdBy.actorId} />. Current object availability and independent execution remain unverified.</p><ArtifactEvidenceFacts value={data.manifest.artifactEvidence} linkToRecord /><dl className="key-values"><div><dt>Supplement manifest SHA-256</dt><dd><code>{data.manifestDigest}</code></dd></div><div><dt>Original Passport manifest SHA-256</dt><dd><code>{data.passportManifestDigest}</code></dd></div></dl><h4>Additional retained object</h4>{data.manifest.evidenceReferences.map(ref => <p key={ref.evidenceId}><RetainedEvidenceLink evidenceId={ref.evidenceId} digest={ref.digest} /> · {ref.sizeBytes} bytes · <code>{ref.digest}</code></p>)}<button type="button" className="button button--primary" disabled={pending} onClick={download}>Download supplement JSON</button><Link href={passportSupplementPage({ passportId: data.passportId, manifestDigest: data.passportManifestDigest }, data)} prefetch={false}>Open supplement link</Link></div>}</>}
    {message && <p role="status">{message}</p>}{error?.code === 'INVALID_PASSPORT_SUPPLEMENT_EXPORT' ? <p role="alert">The supplement export could not be verified.</p> : <AsyncState loading={false} error={error} />}
  </section>;
}
