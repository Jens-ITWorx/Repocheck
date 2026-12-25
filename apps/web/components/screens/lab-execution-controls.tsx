'use client';

import { useEffect, useMemo, useState } from 'react';
import { ApiError } from '../../lib/api';
import { readLabExecutionProfile, readLabExecutionProfiles, verifyLabExecutionProfile, type LabExecutionProfile } from '../../lib/lab-execution';
import { decodeLabAdminJSON, LAB_NATIVE_CHECKS, LAB_NATIVE_PURPOSE, labQualificationRevokePath, matchesLabQualificationImport, matchesLabQualificationRevocation, readLabQualifications, reviewLabProfileJSON, reviewLabQualificationJSON, type LabProfileReview, type LabQualification, type LabQualificationReview } from '../../lib/lab-qualification';
import { canActivate } from '../../lib/policy';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { formatTimestamp } from '../../lib/view-models';
import { AsyncState, ShortId, StateBadge } from '../ui';

function invalid() { return new ApiError('The Lab execution administration response could not be verified. Refresh before retrying.', 502, 'INVALID_LAB_QUALIFICATION_RESPONSE'); }
export function LabExecutionControls() {
  const { connection, sessionVersion } = useConnection();
  return <ExecutionWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${connection?.actor.actor_id ?? ''}:${connection?.actor.role ?? ''}`} />;
}
function ExecutionWorkspace() {
  const { connection, send } = useConnection();
  const organisationId = connection?.organisation.id ?? '';
  const human = connection?.actor.actor_type === 'user' && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const admin = canActivate(connection?.actor.role, connection?.actor.actor_type);
  const [profileOffset, setProfileOffset] = useState(0), [qualificationOffset, setQualificationOffset] = useState(0);
  const profilesQuery = useApiQuery<unknown>(human ? `/api/v1/lab/execution-profiles?limit=25&offset=${profileOffset}` : null);
  const qualificationsQuery = useApiQuery<unknown>(human ? `/api/v1/lab/execution-qualifications?limit=25&offset=${qualificationOffset}` : null);
  const parsedProfiles = useMemo(() => profilesQuery.data === null ? null : readLabExecutionProfiles(profilesQuery.data, organisationId, profileOffset), [profilesQuery.data, organisationId, profileOffset]);
  const qualifications = useMemo(() => qualificationsQuery.data === null ? null : readLabQualifications(qualificationsQuery.data, organisationId, qualificationOffset), [qualificationsQuery.data, organisationId, qualificationOffset]);
  const [verified, setVerified] = useState<{ raw: unknown; profiles: LabExecutionProfile[] | null } | null>(null);
  useEffect(() => { let current = true; if (parsedProfiles) void Promise.all(parsedProfiles.items.map(verifyLabExecutionProfile)).then(values => { if (current) setVerified({ raw: profilesQuery.data, profiles: values.every(Boolean) ? parsedProfiles.items : null }); }).catch(() => { if (current) setVerified({ raw: profilesQuery.data, profiles: null }); }); return () => { current = false; }; }, [parsedProfiles, profilesQuery.data]);
  const checking = parsedProfiles !== null && verified?.raw !== profilesQuery.data;
  const profiles = verified?.raw === profilesQuery.data ? verified?.profiles ?? null : null;
  const [profileJSON, setProfileJSON] = useState(''), [qualificationJSON, setQualificationJSON] = useState('');
  const [profileReview, setProfileReview] = useState<LabProfileReview | null>(null), [qualificationReview, setQualificationReview] = useState<LabQualificationReview | null>(null);
  const [revokeId, setRevokeId] = useState('');
  const [issued, setIssued] = useState<{ token: string; qualificationId: string; expiresAt: string } | null>(null), [revealed, setRevealed] = useState(false);
  const [error, setError] = useState<ApiError | null>(null), [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const clearCredential = () => { setIssued(null); setRevealed(false); };
  useEffect(() => { if (!issued) return; const timer = setInterval(() => { if (Date.now() >= Date.parse(issued.expiresAt)) { setIssued(null); setRevealed(false); } }, 1000); return () => clearInterval(timer); }, [issued]);
  useEffect(() => { const hide = () => { if (document.hidden) setRevealed(false); }; document.addEventListener('visibilitychange', hide); return () => document.removeEventListener('visibilitychange', hide); }, []);
  const reload = () => { clearCredential(); setProfileReview(null); setQualificationReview(null); setProfileJSON(''); setQualificationJSON(''); setRevokeId(''); setError(null); setMessage(null); profilesQuery.reload(); qualificationsQuery.reload(); };
  const readFile = (file: File | undefined, kind: 'profile' | 'qualification') => {
    if (!file || pending || issued) return;
    setError(null); setMessage(null);
    if (kind === 'profile') { setProfileJSON(''); setProfileReview(null); } else { setQualificationJSON(''); setQualificationReview(null); }
    void run(async () => { if (file.size < 1 || file.size > 65536) throw new ApiError('Choose a UTF-8 JSON file no larger than 65536 bytes.', 400, 'INVALID_LAB_ADMIN_JSON'); const text = decodeLabAdminJSON(new Uint8Array(await file.arrayBuffer())); if (text === null) throw new ApiError('Choose valid UTF-8 JSON within the 65536-byte limit.', 400, 'INVALID_LAB_ADMIN_JSON'); return text; }, { onSuccess: text => { if (kind === 'profile') setProfileJSON(text); else setQualificationJSON(text); }, onError: setError });
  };
  const reviewProfile = () => {
    if (!admin || pending || issued) return;
    setError(null); setMessage(null); setProfileReview(null);
    void run(async () => { const value = await reviewLabProfileJSON(profileJSON); if (!value) throw new ApiError('Enter the fixed executor manifest or registration body, with distinct pinned candidate/evaluator images and exact bounded limits. Do not include credentials or keys.', 400, 'INVALID_LAB_PROFILE_JSON'); return value; }, { onSuccess: setProfileReview, onError: setError });
  };
  const register = () => {
    if (!admin || !profileReview || pending || issued) return;
    const intent = profileReview;
    setError(null); setMessage(null);
    void run(async signal => { const raw = await send<unknown>('/api/v1/lab/execution-profiles', intent.body, signal); const value = readLabExecutionProfile(raw, organisationId); if (!value || value.manifestDigest !== intent.manifestDigest || !await verifyLabExecutionProfile(value)) throw invalid(); return value; }, { onSuccess: value => { setProfileJSON(''); setProfileReview(null); setMessage(`Profile ${value.profileId} was registered. Registration does not supply native qualification or enable a disabled operator switch.`); profilesQuery.reload(); }, onError: setError });
  };
  const reviewQualification = () => {
    if (!admin || pending || issued) return;
    const value = reviewLabQualificationJSON(qualificationJSON, organisationId);
    setQualificationReview(value); setError(value ? null : new ApiError('Enter a bounded signed native-qualification envelope for this organisation, with the exact required checks and evidence references. Do not paste issuer private keys.', 400, 'INVALID_LAB_QUALIFICATION_JSON')); setMessage(null);
  };
  const importQualification = () => {
    if (!admin || !qualificationReview || pending || issued) return;
    const intent = qualificationReview;
    setError(null); setMessage(null);
    void run(async signal => { const raw = await send<unknown>('/api/v1/lab/execution-qualifications', intent.body, signal); const value = matchesLabQualificationImport(raw, intent); if (!value) throw invalid(); return value; }, {
      onSuccess: value => { setQualificationJSON(''); setQualificationReview(null); if (value.executorCredential) setIssued({ token: value.executorCredential, qualificationId: value.qualification.qualificationId, expiresAt: value.qualification.expiresAt }); setMessage('The server accepted the qualification import. Current execution availability remains separately checked against operator settings, expiry, revocation and purpose-specific issuer trust.'); profilesQuery.reload(); qualificationsQuery.reload(); }, onError: setError,
    });
  };
  const revoke = (value: LabQualification) => {
    if (!admin || revokeId !== value.qualificationId || pending || issued || value.revokedAt !== null) return;
    setError(null); setMessage(null);
    void run(async signal => { const raw = await send<unknown>(labQualificationRevokePath(value.qualificationId)!, { schemaVersion: 'lab-execution-qualification-revoke-v1' }, signal); if (!matchesLabQualificationRevocation(raw, value)) throw invalid(); return value; }, { onSuccess: () => { setRevokeId(''); setMessage('The qualification was revoked. Its executor credential cannot authorise new work; retained run evidence remains readable.'); profilesQuery.reload(); qualificationsQuery.reload(); }, onError: setError });
  };
  const copyCredential = () => {
    if (!issued || !revealed || pending || document.hidden || !document.hasFocus() || Date.now() >= Date.parse(issued.expiresAt)) return;
    const value = issued;
    void run(async () => { await navigator.clipboard.writeText(value.token); return true; }, { onSuccess: () => { clearCredential(); setMessage('Executor credential copied once and cleared from this page. Store it privately for its qualification-scoped machine enrollment.'); }, onError: setError });
  };
  return <section className="section" aria-labelledby="lab-execution-controls-title" aria-busy={pending}>
    <h2 id="lab-execution-controls-title">Lab execution administration</h2><p>Profiles define a fixed isolated candidate/evaluator contract. Execution requires separate signed native proof and purpose-specific operator trust. These controls do not run Docker, generate qualification evidence, call models or configure providers.</p>
    {!human ? <p>Human project owners, security analysts and administrators may inspect execution metadata.</p> : <>
      <AsyncState loading={profilesQuery.loading || checking} error={profilesQuery.error ?? (!profilesQuery.loading && !checking && profilesQuery.data !== null && !profiles ? invalid() : null)} onRetry={reload} />
      {profiles && <><h3>Registered execution profiles</h3>{profiles.length === 0 ? <p>No registered execution profiles.</p> : <div className="table-wrap"><table className="data-table"><caption>At most 25 verified manifest metadata records.</caption><thead><tr><th scope="col">Profile</th><th scope="col">Availability</th><th scope="col">Retained manifest</th></tr></thead><tbody>{profiles.map(value => <tr key={value.profileId}><th scope="row">{value.manifest.profileName}<div><ShortId value={value.profileId} /></div></th><td><StateBadge state={value.executionStatus} />{value.executionStatus === 'disabled' && <p>Execution is disabled by the operator; a registered profile does not override that switch.</p>}{value.executionStatus === 'unqualified' && <p>Currently acceptable native execution proof is required.</p>}</td><td><code className="code">{value.manifestDigest}</code><details><summary>Inspect fixed manifest</summary><pre className="code">{JSON.stringify(value.manifest, null, 2)}</pre></details></td></tr>)}</tbody></table></div>}<Pages label="Execution profile pages" offset={profileOffset} nextOffset={parsedProfiles?.nextOffset ?? null} disabled={pending || !!issued || profilesQuery.loading || checking} onPage={value => { clearCredential(); setProfileOffset(value); }} /></>}
      <AsyncState loading={qualificationsQuery.loading} error={qualificationsQuery.error ?? (!qualificationsQuery.loading && qualificationsQuery.data !== null && !qualifications ? invalid() : null)} onRetry={reload} />
      {qualifications && <><h3>Native execution qualifications</h3>{qualifications.items.length === 0 ? <p>No retained native qualifications.</p> : <div className="table-wrap"><table className="data-table"><caption>Historical qualifications remain inspectable after expiry or revocation; current active status is a separate server decision.</caption><thead><tr><th scope="col">Qualification / profile</th><th scope="col">Native interval</th><th scope="col">Current authority</th>{admin && <th scope="col">Revoke</th>}</tr></thead><tbody>{qualifications.items.map(value => <tr key={value.qualificationId}><th scope="row"><ShortId value={value.qualificationId} /><div>Profile <ShortId value={value.profileId} /></div><code className="code">{value.manifestDigest}</code></th><td>Executed {value.executedAt}<div>Expires {value.expiresAt}</div></td><td>{value.revokedAt ? `Revoked ${value.revokedAt}` : value.active ? 'Currently active' : 'Currently inactive; expiry, trust and operator settings remain authoritative'}</td>{admin && <td>{value.revokedAt === null && <><label><input type="checkbox" checked={revokeId === value.qualificationId} disabled={pending || !!issued} onChange={event => setRevokeId(event.target.checked ? value.qualificationId : '')} /> Confirm revoke <ShortId value={value.qualificationId} /></label><button type="button" className="button button--quiet" disabled={pending || !!issued || revokeId !== value.qualificationId} onClick={() => revoke(value)}>Revoke qualification</button></>}</td>}</tr>)}</tbody></table></div>}<Pages label="Qualification pages" offset={qualificationOffset} nextOffset={qualifications.nextOffset} disabled={pending || !!issued || qualificationsQuery.loading} onPage={value => { clearCredential(); setQualificationOffset(value); setRevokeId(''); }} /></>}
      {admin ? <><details><summary>Register an execution profile</summary><p>Paste the manifest or registration JSON. Only the fixed provider-free Python candidate/evaluator contract is accepted.</p><label className="field"><span>Execution profile JSON file</span><input type="file" accept="application/json,.json" disabled={pending || !!issued} onChange={event => { readFile(event.target.files?.[0], 'profile'); event.target.value = ''; }} /></label><label className="field"><span>Execution profile JSON</span><textarea className="control-input" rows={7} maxLength={65536} disabled={pending || !!issued} autoComplete="off" spellCheck={false} value={profileJSON} onChange={event => { setProfileJSON(event.target.value); setProfileReview(null); setError(null); }} /></label><button type="button" className="button button--quiet" disabled={pending || !!issued || !profileJSON.trim()} onClick={reviewProfile}>Review execution profile</button>{profileReview && <div className="card"><h4>Review immutable profile</h4><code className="code">{profileReview.manifestDigest}</code><pre className="code">{JSON.stringify(profileReview.body.manifest, null, 2)}</pre><button type="button" className="button button--primary" disabled={pending || !!issued} onClick={register}>Register reviewed profile</button></div>}</details>
        <details><summary>Import signed native qualification</summary><p>Use a signed envelope from the separate native qualification process. Purpose: {LAB_NATIVE_PURPOSE}. Paste public signed metadata only, never an issuer private key. Local review does not validate its signature or attest that any check actually ran.</p><label className="field"><span>Native qualification JSON file</span><input type="file" accept="application/json,.json" disabled={pending || !!issued} onChange={event => { readFile(event.target.files?.[0], 'qualification'); event.target.value = ''; }} /></label><label className="field"><span>Native qualification JSON</span><textarea className="control-input" rows={7} maxLength={65536} disabled={pending || !!issued} autoComplete="off" spellCheck={false} value={qualificationJSON} onChange={event => { setQualificationJSON(event.target.value); setQualificationReview(null); setError(null); }} /></label><button type="button" className="button button--quiet" disabled={pending || !!issued || !qualificationJSON.trim()} onClick={reviewQualification}>Review native qualification</button>{qualificationReview && <div className="card"><h4>Review qualification metadata</h4><p>Qualification <ShortId value={qualificationReview.body.envelope.payload.qualificationId} /> · organisation <ShortId value={organisationId} /></p><p>Key ID {qualificationReview.body.envelope.keyId} · algorithm ed25519 · linux-amd64 · docker-runsc-separated-v1</p><p>Executed {qualificationReview.body.envelope.payload.executedAt} · expires {qualificationReview.body.envelope.payload.expiresAt}</p><p>Profile/manifest <code className="code">{qualificationReview.body.envelope.payload.manifestDigest}</code></p><details><summary>Artifact digests and retained evidence references</summary><pre className="code">{JSON.stringify(qualificationReview.body.envelope.payload, null, 2)}</pre></details><p>Required reported checks: {LAB_NATIVE_CHECKS.join(', ')}. The server must independently validate issuer purpose, signature and retained evidence before acceptance.</p><button type="button" className="button button--primary" disabled={pending || !!issued} onClick={importQualification}>Import reviewed qualification</button></div>}</details></> : <p>Only human administrators register profiles, import qualifications or revoke executor authority.</p>}
      {issued && <div className="token-reveal" role="status"><h3>One-time qualification-scoped executor credential</h3><p>Qualification <ShortId value={issued.qualificationId} /> · expires <time dateTime={issued.expiresAt} title={issued.expiresAt}>{formatTimestamp(issued.expiresAt)}</time>. This machine credential authorises only the dedicated Lab executor protocol. It is not a workspace API token.</p>{revealed ? <><code className="code">{issued.token}</code><button className="button button--quiet" type="button" disabled={pending} onClick={copyCredential}>Copy executor credential once</button></> : <button className="button button--quiet" type="button" disabled={pending} onClick={() => { if (!document.hidden && document.hasFocus() && Date.now() < Date.parse(issued.expiresAt)) setRevealed(true); }}>Reveal executor credential</button>}<button className="button button--quiet" type="button" disabled={pending} onClick={clearCredential}>I stored the executor credential</button><p>The credential is cleared on copy, refresh, leaving this view or changing session. It cannot be retrieved by a later human read.</p></div>}
      <button className="button button--quiet" type="button" disabled={pending} onClick={reload}>Refresh execution administration</button>
    </>}{message && <p role="status">{message}</p>}<AsyncState loading={false} error={error} />
  </section>;
}
function Pages({ label, offset, nextOffset, disabled, onPage }: { label: string; offset: number; nextOffset: number | null; disabled: boolean; onPage: (value: number) => void }) { return <div className="pagination" aria-label={label}><button className="button button--quiet" type="button" disabled={disabled || offset === 0} onClick={() => onPage(Math.max(0, offset - 25))}>Previous page</button><button className="button button--quiet" type="button" disabled={disabled || nextOffset === null} onClick={() => { if (nextOffset !== null) onPage(nextOffset); }}>Next page</button></div>; }
