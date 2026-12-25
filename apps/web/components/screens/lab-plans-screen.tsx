'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useMemo, useState } from 'react';
import { readLabChallenge, readLabChallenges, verifyLabChallenge, type LabChallenge } from '../../lib/agent-lab';
import { ApiError } from '../../lib/api';
import { isLabExecutionId, readLabExecutionProfiles, reviewLabCandidate, verifyLabExecutionProfile, type LabCandidateReview, type LabExecutionProfile } from '../../lib/lab-execution';
import { labPlanCreateRequest, matchesLabPlanCreate, readLabPlan, readLabPlans, verifyLabPlan, type LabPlanCreate } from '../../lib/lab-plans';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { formatTimestamp } from '../../lib/view-models';
import { AsyncState, PageHeader, ShortId, StateBadge } from '../ui';

function invalid() { return new ApiError('The candidate plan, challenge or profile identity could not be verified.', 502, 'INVALID_LAB_PLAN_RESPONSE'); }
interface Reviewed { body: LabPlanCreate; challengeDigest: string; profileDigest: string }
export function LabPlansScreen() {
  const { connection, sessionVersion } = useConnection();
  return <PlansWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${connection?.actor.actor_id ?? ''}:${connection?.actor.role ?? ''}`} />;
}
function PlansWorkspace() {
  const { connection, send } = useConnection(), router = useRouter();
  const org = connection?.organisation.id ?? '';
  const allowed = connection?.actor.actor_type === 'user' && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const canCreate = allowed && ['security_analyst', 'administrator'].includes(connection!.actor.role ?? '');
  const [offset, setOffset] = useState(0), [challengeOffset, setChallengeOffset] = useState(0), [profileOffset, setProfileOffset] = useState(0);
  const [selectedChallenge, setSelectedChallenge] = useState(''), [selectedProfile, setSelectedProfile] = useState('');
  const [replications, setReplications] = useState<1 | 2>(1), [labels, setLabels] = useState<[string, string]>(['Baseline', 'Variant']);
  const [candidates, setCandidates] = useState<[LabCandidateReview | null, LabCandidateReview | null]>([null, null]);
  const [reviewed, setReviewed] = useState<Reviewed | null>(null), [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const listQuery = useApiQuery<unknown>(allowed ? `/api/v1/lab/candidate-plans?limit=25&offset=${offset}` : null);
  const challengesQuery = useApiQuery<unknown>(canCreate ? `/api/v1/lab/challenges?limit=25&offset=${challengeOffset}` : null);
  const profilesQuery = useApiQuery<unknown>(canCreate ? `/api/v1/lab/execution-profiles?limit=25&offset=${profileOffset}` : null);
  const challengeQuery = useApiQuery<unknown>(canCreate && isLabExecutionId(selectedChallenge) ? `/api/v1/lab/challenges/${selectedChallenge}` : null);
  const listing = useMemo(() => listQuery.data === null ? null : readLabPlans(listQuery.data, org, offset), [listQuery.data, org, offset]);
  const challenges = useMemo(() => challengesQuery.data === null ? null : readLabChallenges(challengesQuery.data, challengeOffset), [challengesQuery.data, challengeOffset]);
  const parsedProfiles = useMemo(() => profilesQuery.data === null ? null : readLabExecutionProfiles(profilesQuery.data, org, profileOffset), [profilesQuery.data, org, profileOffset]);
  const parsedChallenge = useMemo(() => challengeQuery.data === null ? null : readLabChallenge(challengeQuery.data, org, selectedChallenge), [challengeQuery.data, org, selectedChallenge]);
  const [checkedProfiles, setCheckedProfiles] = useState<{ raw: unknown; items: LabExecutionProfile[] | null } | null>(null);
  const [checkedChallenge, setCheckedChallenge] = useState<{ raw: unknown; value: LabChallenge | null } | null>(null);
  useEffect(() => { let current = true; if (parsedProfiles) void Promise.all(parsedProfiles.items.map(verifyLabExecutionProfile)).then(ok => { if (current) setCheckedProfiles({ raw: profilesQuery.data, items: ok.every(Boolean) ? parsedProfiles.items : null }); }).catch(() => { if (current) setCheckedProfiles({ raw: profilesQuery.data, items: null }); }); return () => { current = false; }; }, [parsedProfiles, profilesQuery.data]);
  useEffect(() => { let current = true; if (parsedChallenge) void verifyLabChallenge(parsedChallenge).then(ok => { if (current) setCheckedChallenge({ raw: challengeQuery.data, value: ok ? parsedChallenge : null }); }).catch(() => { if (current) setCheckedChallenge({ raw: challengeQuery.data, value: null }); }); return () => { current = false; }; }, [parsedChallenge, challengeQuery.data]);
  const profilesChecking = parsedProfiles !== null && checkedProfiles?.raw !== profilesQuery.data, challengeChecking = parsedChallenge !== null && checkedChallenge?.raw !== challengeQuery.data;
  const profiles = !profilesQuery.loading && checkedProfiles?.raw === profilesQuery.data ? checkedProfiles?.items ?? null : null;
  const challenge = !challengeQuery.loading && checkedChallenge?.raw === challengeQuery.data ? checkedChallenge?.value ?? null : null;
  const profile = profiles?.find(p => p.profileId === selectedProfile);
  const change = () => { setReviewed(null); setError(null); };
  const loadFile = (index: 0 | 1, file: File | undefined) => {
    if (!file || pending) return;
    change(); setCandidates(values => index === 0 ? [null, values[1]] : [values[0], null]);
    void run(async () => { if (file.name !== 'app.py' || file.size < 1 || file.size > 262144) throw new ApiError('Choose a UTF-8 app.py file, at most 262144 bytes.', 400, 'INVALID_LAB_CANDIDATE'); const value = await reviewLabCandidate(new Uint8Array(await file.arrayBuffer())); if (!value) throw new ApiError('app.py must be valid UTF-8 without NUL characters.', 400, 'INVALID_LAB_CANDIDATE'); return value; }, { onSuccess: value => setCandidates(values => index === 0 ? [value, values[1]] : [values[0], value]), onError: setError });
  };
  const review = () => {
    if (!canCreate || !challenge || challenge.withdrawnAt !== null || !profile || !candidates[0] || !candidates[1] || pending || reviewed) return;
    const body = labPlanCreateRequest(challenge.challengeVersionId, profile.profileId, crypto.randomUUID(), replications, candidates[0], candidates[1], labels);
    if (!body) { setError(new ApiError('Use two distinct candidate files and plain, trimmed labels of 1 to 80 characters.', 400, 'INVALID_LAB_PLAN_REQUEST')); return; }
    setError(null); setReviewed({ body, challengeDigest: challenge.manifestDigest, profileDigest: profile.profileDigest });
  };
  const create = () => {
    if (!canCreate || !reviewed || !challenge || challenge.withdrawnAt !== null || !profile || pending || reviewed.body.challengeVersionId !== challenge.challengeVersionId || reviewed.challengeDigest !== challenge.manifestDigest || reviewed.body.profileId !== profile.profileId || reviewed.profileDigest !== profile.profileDigest) return;
    const intent = reviewed, actorId = connection!.actor.actor_id;
    setError(null);
    void run(async signal => { const raw = await send<unknown>('/api/v1/lab/candidate-plans', intent.body, signal); const value = readLabPlan(raw, org); if (!value || !matchesLabPlanCreate(value, intent.body, actorId, intent.challengeDigest, intent.profileDigest) || !await verifyLabPlan(value)) throw invalid(); return value; }, { onSuccess: value => { setCandidates([null, null]); setReviewed(null); router.push(`/lab/plans/${value.planId}`); }, onError: setError });
  };
  return <div className="workspace-page"><PageHeader eyebrow="Agent Lab · prospective provided candidates" title="Candidate plans" description="Declare two candidate identities and a fixed execution order before submitting their source. No model or provider is called." actions={<Link className="button button--quiet" href="/lab/runs">Lab runs</Link>} />
    {!connection ? <p>Connect to inspect candidate plans.</p> : !allowed ? <p>Human project owners, security analysts and administrators may inspect candidate plans.</p> : <>
      <section className="section"><h2>Plan two supplied candidates</h2><p>A plan fixes identities and an assigned order. It does not establish a controlled experiment, instrument candidate generation or authorise execution. Provider, model, context, lessons, seed, usage and costs remain unknown.</p>
        {canCreate ? <>
          <AsyncState loading={challengesQuery.loading} error={challengesQuery.error ?? (!challengesQuery.loading && challengesQuery.data !== null && !challenges ? invalid() : null)} onRetry={challengesQuery.reload} />
          <label className="field"><span>Registered challenge version</span><select className="control-input" disabled={pending} value={selectedChallenge} onChange={e => { setSelectedChallenge(e.target.value); change(); }}><option value="">Select a challenge</option>{selectedChallenge && !challenges?.items.some(c => c.challengeVersionId === selectedChallenge) && <option value={selectedChallenge}>{selectedChallenge}</option>}{!challengesQuery.loading && challenges?.items.map(c => <option key={c.challengeVersionId} value={c.challengeVersionId}>{c.title} · version {c.version}{c.withdrawnAt ? ' · withdrawn' : ''}</option>)}</select></label>
          <Pages label="Challenge pages" offset={challengeOffset} nextOffset={challenges?.nextOffset ?? null} disabled={pending || challengesQuery.loading} onPage={setChallengeOffset} />
          <AsyncState loading={challengeQuery.loading || challengeChecking} error={challengeQuery.error ?? (!challengeQuery.loading && !challengeChecking && challengeQuery.data !== null && !challenge ? invalid() : null)} onRetry={challengeQuery.reload} />
          {challenge && <p><Link href={`/lab/challenges/${challenge.challengeVersionId}`}>{challenge.manifest.title}</Link>{challenge.withdrawnAt && ' · Withdrawn; new planning is disabled.'}</p>}
          <AsyncState loading={profilesQuery.loading || profilesChecking} error={profilesQuery.error ?? (!profilesQuery.loading && !profilesChecking && profilesQuery.data !== null && !profiles ? invalid() : null)} onRetry={profilesQuery.reload} />
          <label className="field"><span>Retained execution profile</span><select className="control-input" disabled={pending} value={selectedProfile} onChange={e => { setSelectedProfile(e.target.value); change(); }}><option value="">Select a profile</option>{profiles?.map(p => <option key={p.profileId} value={p.profileId}>{p.manifest.profileName} · {p.executionStatus} · {p.profileId}</option>)}</select></label>
          <Pages label="Profile pages" offset={profileOffset} nextOffset={parsedProfiles?.nextOffset ?? null} disabled={pending || profilesQuery.loading || profilesChecking} onPage={value => { setProfileOffset(value); setSelectedProfile(''); change(); }} />
          {profile && <p>Current execution status: <StateBadge state={profile.executionStatus} />. Planning is allowed without an available executor; submission checks current execution authority separately.</p>}
          <label className="field"><span>Replications per candidate</span><select className="control-input" disabled={pending} value={replications} onChange={e => { setReplications(e.target.value === '2' ? 2 : 1); change(); }}><option value="1">1 · 2 assigned slots</option><option value="2">2 · 4 assigned slots</option></select></label>
          {([0, 1] as const).map(index => <div key={index} className="card"><h3>{index === 0 ? 'Baseline' : 'Variant'}</h3><label className="field"><span>Declared label (not generation provenance)</span><input className="control-input" maxLength={80} disabled={pending} value={labels[index]} onChange={e => { const text = e.target.value; setLabels(values => index === 0 ? [text, values[1]] : [values[0], text]); change(); }} /></label><label className="field"><span>app.py · UTF-8 · maximum 262144 bytes</span><input type="file" accept=".py,text/x-python" disabled={pending} onChange={e => { loadFile(index, e.target.files?.[0]); e.target.value = ''; }} /></label>{candidates[index] && <p>{candidates[index].bytes} bytes<code className="code">{candidates[index].sha256}</code><code className="code">{candidates[index].candidateDigest}</code></p>}</div>)}
          <p>Files are reviewed locally. Creation sends only labels, byte counts and hashes. Source is uploaded separately for each slot.</p>
          <button type="button" className="button button--quiet" disabled={pending || !!reviewed || !challenge || challenge.withdrawnAt !== null || !profile || !candidates[0] || !candidates[1]} onClick={review}>Review candidate plan</button>
          {reviewed && <div className="card"><h3>Review prospective plan</h3><p>Challenge <ShortId value={reviewed.body.challengeVersionId} /> · profile <ShortId value={reviewed.body.profileId} /></p><code className="code">{reviewed.challengeDigest}</code><code className="code">{reviewed.profileDigest}</code><ol>{reviewed.body.variants.map(v => <li key={v.variantKey}>{v.variantKey}: {v.label} · {v.candidate.bytes} bytes<code className="code">{v.candidate.candidateDigest}</code></li>)}</ol><p>Assigned order: baseline, variant{reviewed.body.replications === 2 ? ', variant, baseline' : ''}. Request <ShortId value={reviewed.body.requestId} />. An uncertain response can be retried with this same request. Editing the selection or files requires a new review.</p><button type="button" className="button button--primary" disabled={pending || !challenge || !profile || challenge.withdrawnAt !== null} onClick={create}>Create reviewed plan</button></div>}
          <AsyncState loading={pending} error={error} />
        </> : <p>Human security analysts and administrators can create plans and submit slot source.</p>}
      </section>
      <section className="section"><h2>Retained plans</h2><AsyncState loading={listQuery.loading} error={listQuery.error ?? (!listQuery.loading && listQuery.data !== null && !listing ? invalid() : null)} onRetry={listQuery.reload} />{!listQuery.loading && listing && <>{listing.items.length === 0 ? <p>No candidate plans on this page.</p> : <div className="table-wrap"><table className="data-table"><caption>At most 25 metadata records; open a plan to verify its canonical manifest and all assigned slots</caption><thead><tr><th scope="col">Plan</th><th scope="col">Challenge / profile</th><th scope="col">Replications / slots</th><th scope="col">Created</th></tr></thead><tbody>{listing.items.map(item => <tr key={item.planId}><th scope="row"><Link href={`/lab/plans/${item.planId}`}><ShortId value={item.planId} /></Link></th><td><ShortId value={item.challengeVersionId} /> / <ShortId value={item.profileId} /></td><td>{item.replications} / {item.slotCount}</td><td><time dateTime={item.createdAt} title={item.createdAt}>{formatTimestamp(item.createdAt)}</time></td></tr>)}</tbody></table></div>}<Pages label="Plan history pages" offset={offset} nextOffset={listing.nextOffset} disabled={pending || listQuery.loading} onPage={setOffset} /></>}<button type="button" className="button button--quiet" disabled={pending || listQuery.loading} onClick={listQuery.reload}>Refresh plans</button></section>
    </>}
  </div>;
}
function Pages({ label, offset, nextOffset, disabled, onPage }: { label: string; offset: number; nextOffset: number | null; disabled: boolean; onPage: (n: number) => void }) { return <div className="pagination" aria-label={label}><button type="button" className="button button--quiet" disabled={disabled || offset === 0} onClick={() => onPage(Math.max(0, offset - 25))}>Previous page</button><button type="button" className="button button--quiet" disabled={disabled || nextOffset === null} onClick={() => { if (nextOffset !== null) onPage(nextOffset); }}>Next page</button></div>; }
