'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { ApiError } from '../../lib/api';
import { passportEvidenceListPath, passportEvidencePage, passportEvidencePath, passportEvidenceRequest, readPassportEvidenceList, readPassportEvidenceSnapshot, verifyPassportEvidenceExport, verifyPassportEvidenceSnapshot, type PassportEvidenceBinding, type PassportEvidenceSelection, type PassportEvidenceSnapshot } from '../../lib/passport-evidence';
import { formatTimestamp, humanize } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { AsyncState, ShortId } from '../ui';
import { RetainedEvidenceLink } from './retained-evidence-link';

type Props = Omit<PassportEvidenceBinding, 'organisationId'> & { initialSelection?: PassportEvidenceSelection | null };
function invalid() { return new ApiError('The evidence snapshot response or its retained Passport binding could not be verified.', 502, 'INVALID_PASSPORT_EVIDENCE_RESPONSE'); }
export function PassportEvidenceSnapshots({ initialSelection, ...props }: Props) {
  const { connection, sessionVersion } = useConnection();
  if (!connection) return null;
  const selectedKey = initialSelection === null ? 'invalid' : initialSelection ? `${initialSelection.snapshotId}:${initialSelection.manifestDigest}` : '';
  return <EvidenceWorkspace key={`${sessionVersion}:${connection.organisation.id}:${connection.actor.actor_id}:${connection.actor.role}:${props.passportId}:${props.passportManifestDigest}:${props.artifactDigest}:${props.evaluationId}:${selectedKey}`} binding={{ ...props, organisationId: connection.organisation.id }} initialSelection={initialSelection} />;
}
function EvidenceWorkspace({ binding, initialSelection }: { binding: PassportEvidenceBinding; initialSelection?: PassportEvidenceSelection | null }) {
  const { connection, send, downloadPassportEvidence } = useConnection();
  const editable = connection?.actor.actor_type === 'user' && (connection.actor.role === 'security_analyst' || connection.actor.role === 'administrator');
  const [offsets, setOffsets] = useState([0]);
  const offset = offsets[offsets.length - 1];
  const [selected, setSelected] = useState<PassportEvidenceSelection | null>(initialSelection ?? null);
  const [requestId, setRequestId] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const list = useApiQuery<unknown>(passportEvidenceListPath(binding.passportId, offset));
  const history = list.data === null ? null : readPassportEvidenceList(list.data, binding, offset);
  const detail = useApiQuery<unknown>(selected ? passportEvidencePath(binding.passportId, selected.snapshotId) : null);
  const [verified, setVerified] = useState<{ selection: PassportEvidenceSelection; raw: unknown; value: PassportEvidenceSnapshot | null } | null>(null);
  useEffect(() => {
    let cancelled = false;
    if (detail.data === null || selected === null) return;
    const raw = detail.data;
    const value = readPassportEvidenceSnapshot(raw, binding, selected.snapshotId, selected.manifestDigest);
    void (async () => {
      const valid = value !== null && await verifyPassportEvidenceSnapshot(value);
      if (!cancelled) setVerified({ selection: selected, raw, value: valid ? value : null });
    })();
    return () => { cancelled = true; };
  }, [detail.data, selected, binding.passportId, binding.passportManifestDigest, binding.artifactDigest, binding.organisationId, binding.evaluationId]);
  const current = verified?.selection === selected && verified?.raw === detail.data ? verified : null;
  const data = !detail.loading ? current?.value ?? null : null;
  const checking = detail.data !== null && current === null;
  const refresh = () => { setError(null); setMessage(null); list.reload(); detail.reload(); };
  const create = () => {
    if (!editable || !requestId || pending || !connection) return;
    const actorId = connection.actor.actor_id;
    setError(null); setMessage(null);
    void run(async signal => {
      const raw = await send<unknown>(passportEvidencePath(binding.passportId), passportEvidenceRequest(requestId), signal);
      const value = readPassportEvidenceSnapshot(raw, binding);
      if (!value || value.createdBy.actorId !== actorId || !await verifyPassportEvidenceSnapshot(value)) throw invalid();
      return value;
    }, {
      onSuccess: value => { setSelected({ snapshotId: value.snapshotId, manifestDigest: value.manifestDigest }); setRequestId(null); list.reload(); detail.reload(); setMessage('The retained evidence snapshot was created. Its detail is checked before display.'); },
      onError: setError,
    });
  };
  const download = () => {
    if (!data || pending) return;
    const expected = data;
    setError(null); setMessage(null);
    void run(async signal => {
      const bytes = await downloadPassportEvidence(`${passportEvidencePath(binding.passportId, expected.snapshotId)}/export`, signal);
      if (!await verifyPassportEvidenceExport(bytes, expected, binding)) throw new ApiError('The evidence snapshot export could not be verified.', 502, 'INVALID_PASSPORT_EVIDENCE_EXPORT');
      return bytes;
    }, {
      onSuccess: bytes => {
        const url = URL.createObjectURL(new Blob([bytes], { type: 'application/json;charset=utf-8' }));
        const link = document.createElement('a'); link.href = url; link.download = `passport-evidence-${expected.snapshotId}.json`;
        document.body.append(link); link.click(); link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 0);
        setMessage('The canonical envelope and manifest digest matched; the download was prepared.');
      }, onError: setError,
    });
  };
  return <section className="section" aria-labelledby="passport-evidence-title" aria-busy={pending}>
    <h2 id="passport-evidence-title">Verified evidence snapshots</h2>
    {initialSelection === null && <p role="alert">The evidence snapshot link must specify one snapshot ID, its manifest SHA-256 and the Passport manifest SHA-256.</p>}
    <p>Retain a point-in-time check of this Passport’s exact evidence references. This leaves the original Passport and release decision unchanged. No source file, raw evidence, repository URL or test result is exported.</p>
    {editable ? <div className="stack">
      <button type="button" className="button button--quiet" disabled={pending || requestId !== null} onClick={() => { setRequestId(crypto.randomUUID()); setError(null); setMessage(null); }}>Review evidence snapshot</button>
      {requestId && <div className="card"><h3>Review snapshot request</h3><p>Passport <ShortId value={binding.passportId} /> · artifact <code>{binding.artifactDigest}</code></p><p>Verify up to three retained objects, at most 16 MiB total. Creation fails if required bytes are unavailable or changed. It does not fetch URLs, extend raw retention, authorize execution or establish a clean release.</p><p>Request <ShortId value={requestId} />. Retrying preserves this request ID and returns the same admitted record after a lost response.</p><button type="button" className="button button--primary" disabled={pending} onClick={create}>{pending ? 'Checking retained evidence…' : 'Create evidence snapshot'}</button><button type="button" className="button button--quiet" disabled={pending} onClick={() => { setRequestId(null); setError(null); }}>Discard reviewed request</button></div>}
    </div> : <p>Human security analysts and administrators may create a snapshot. Existing Passport readers can inspect retained metadata.</p>}
    <AsyncState loading={list.loading} error={list.error ?? (!list.loading && list.data !== null && !history ? invalid() : null)} empty={history?.items.length === 0} emptyMessage="No verified evidence snapshots have been retained for this Passport." onRetry={refresh} />
    {history && <><div className="table-wrap"><table><caption>Retained evidence snapshots</caption><thead><tr><th>Snapshot</th><th>Created</th><th>Verified objects at issue</th><th>Explicit gaps</th><th>Detail</th></tr></thead><tbody>{history.items.map(item => <tr key={item.snapshotId}><td><ShortId value={item.snapshotId} /></td><td>{formatTimestamp(item.createdAt)}</td><td>{item.verifiedEvidenceCount}</td><td>{item.gapCount}</td><td><button type="button" className="button button--quiet" disabled={pending} onClick={() => { setSelected({ snapshotId: item.snapshotId, manifestDigest: item.manifestDigest }); setError(null); setMessage(null); }}>Open evidence snapshot</button></td></tr>)}</tbody></table></div><div className="button-row"><button type="button" className="button button--quiet" disabled={pending || list.loading || offsets.length === 1} onClick={() => setOffsets(current => current.slice(0, -1))}>Previous snapshots</button><button type="button" className="button button--quiet" disabled={pending || list.loading || history.nextOffset === null} onClick={() => { if (history.nextOffset !== null) setOffsets(current => [...current, history.nextOffset!]); }}>Next snapshots</button></div></>}
    <button type="button" className="button button--quiet" disabled={pending} onClick={refresh}>Refresh evidence snapshots</button>
    {selected && <><AsyncState loading={detail.loading || checking} error={detail.error ?? (!detail.loading && detail.data !== null && current !== null && !data ? invalid() : null)} onRetry={detail.reload} />{data && <EvidenceDetails data={data} pending={pending} download={download} />}</>}
    {message && <p role="status">{message}</p>}{error?.code === 'INVALID_PASSPORT_EVIDENCE_EXPORT' ? <p role="alert">The evidence snapshot export could not be verified.</p> : error?.code === 'INVALID_PASSPORT_EVIDENCE_RESPONSE' ? <p role="alert">The evidence snapshot response could not be verified.</p> : <AsyncState loading={false} error={error} />}
  </section>;
}
function EvidenceDetails({ data, pending, download }: { data: PassportEvidenceSnapshot; pending: boolean; download: () => void }) {
  const m = data.manifest;
  return <section className="card" aria-labelledby="passport-evidence-detail-title">
    <h3 id="passport-evidence-detail-title">Verified at issuance</h3>
    <p>Verified at {formatTimestamp(data.createdAt)} by human user <ShortId value={data.createdBy.actorId} />. Current object availability is unknown; this record does not recheck storage or current key state.</p>
    <dl className="key-values"><div><dt>Snapshot</dt><dd><ShortId value={data.snapshotId} /></dd></div><div><dt>Manifest SHA-256</dt><dd><code>{data.manifestDigest}</code></dd></div><div><dt>Original Passport manifest</dt><dd><code>{data.passportManifestDigest}</code></dd></div></dl>
    <h4>Verified evidence references ({m.evidenceReferences.length})</h4>
    {m.evidenceReferences.length === 0 ? <p>No retained evidence references were available in the original Passport. This is an explicit coverage gap.</p> : <div className="table-wrap"><table><thead><tr><th>Evidence</th><th>Class</th><th>Bytes verified</th><th>SHA-256</th></tr></thead><tbody>{m.evidenceReferences.map(ref => <tr key={ref.evidenceId}><td><RetainedEvidenceLink evidenceId={ref.evidenceId} digest={ref.digest} /></td><td>{humanize(ref.evidenceClass)}</td><td>{ref.sizeBytes}</td><td><code>{ref.digest}</code></td></tr>)}</tbody></table></div>}
    <h4>Build and materials</h4><p>Retained build and material metadata are provenance claims. A signature authenticates the claim; it does not independently prove that a build ran. Source/revision binding and attributable artifact tests remain unknown. Lab challenge scores do not fill those gaps.</p>
    {m.provenance && <dl className="key-values"><div><dt>Exact provenance</dt><dd><ShortId value={m.provenance.provenanceId} /> · <code>{m.provenance.statementDigest}</code></dd></div><div><dt>Subject binding</dt><dd>{humanize(m.provenance.subjectBinding)}</dd></div><div><dt>Historical signature result</dt><dd>{typeof m.provenance.trust.verificationResult === 'string' ? humanize(m.provenance.trust.verificationResult) : 'Not verified'}</dd></div></dl>}
    {m.build.state === 'unknown' ? <p>Build: unknown — no retained provenance.</p> : <dl className="key-values"><div><dt>Builder identifier hash</dt><dd>{m.build.builderIdDigest ?? 'Unknown'}</dd></div><div><dt>Build type hash</dt><dd>{m.build.buildTypeDigest ?? 'Unknown'}</dd></div><div><dt>Invocation identifier hash</dt><dd>{m.build.invocationIdDigest ?? 'Unknown'}</dd></div><div><dt>Declared start</dt><dd>{m.build.startedAt ?? 'Unknown'}</dd></div><div><dt>Declared finish</dt><dd>{m.build.finishedAt ?? 'Unknown'}</dd></div></dl>}
    {m.materials.state === 'unknown' ? <p>Materials: unknown — no retained provenance.</p> : <><p>Retained material claims: {m.materials.count}. {m.materials.truncated ? 'The source material list was truncated; absence is unknown.' : 'The bounded retained list is not truncated.'} URI hashes identify declarations and are not repository bindings or fetch targets.</p><div className="table-wrap"><table><thead><tr><th>Declared position</th><th>URI identity SHA-256</th><th>Material SHA-256</th></tr></thead><tbody>{m.materials.items.map((item, index) => <tr key={index}><td>{index + 1}</td><td>{item.uriDigest ?? 'Unknown'}</td><td>{item.sha256 ?? 'Unknown'}</td></tr>)}</tbody></table></div></>}
    <h4>Explicit gaps ({m.gaps.length})</h4><ul>{m.gaps.map(gap => <li key={`${gap.section}:${gap.reason}`}>{humanize(gap.section)}: {humanize(gap.reason)}</li>)}</ul>
    <p>The metadata-only JSON is checked for canonical bytes, exact envelope bindings and its manifest SHA-256 before download.</p>
    <div className="button-row"><button type="button" className="button button--primary" disabled={pending} onClick={download}>Download evidence snapshot JSON</button><Link href={passportEvidencePage({ passportId: data.passportId, manifestDigest: data.passportManifestDigest }, data)} prefetch={false}>Open evidence snapshot link</Link></div>
  </section>;
}
