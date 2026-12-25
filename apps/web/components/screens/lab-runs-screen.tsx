'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useMemo, useState } from 'react';
import { readLabChallenge, readLabChallenges, verifyLabChallenge, type LabChallenge } from '../../lib/agent-lab';
import { ApiError } from '../../lib/api';
import { isLabExecutionId, labRunRequest, matchesLabRunRequest, readLabExecutionProfiles, readLabRun, readLabRuns, reviewLabCandidate, verifyLabExecutionProfile, verifyLabRun, type LabCandidateReview, type LabExecutionProfile, type LabRun, type LabRunRequest } from '../../lib/lab-execution';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { formatTimestamp } from '../../lib/view-models';
import { AsyncState, PageHeader, ShortId, StateBadge } from '../ui';
import { useLabRunPolling } from './lab-run-screen';

function invalid() { return new ApiError('The Lab challenge, profile or run response could not be verified. Refresh before continuing.', 502, 'INVALID_LAB_EXECUTION_RESPONSE'); }
interface Reviewed { body: LabRunRequest; candidate: LabCandidateReview; challenge: LabChallenge; profile: LabExecutionProfile }
export function LabRunsScreen({ challengeVersionId }: { challengeVersionId?: string }) {
  const { sessionVersion, connection } = useConnection();
  return <RunsWorkspace key={`${sessionVersion}:${connection?.organisation.id ?? ''}:${challengeVersionId ?? ''}`} challengeVersionId={challengeVersionId} />;
}
function RunsWorkspace({ challengeVersionId }: { challengeVersionId?: string }) {
  const router = useRouter();
  const { connection, send } = useConnection();
  const org = connection?.organisation.id ?? '';
  const canSubmit = connection?.actor.actor_type === 'user' && ['security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  const [offset, setOffset] = useState(0), [challengeOffset, setChallengeOffset] = useState(0), [profileOffset, setProfileOffset] = useState(0);
  const [selectedChallenge, setSelectedChallenge] = useState(challengeVersionId ?? ''), [selectedProfile, setSelectedProfile] = useState('');
  const runsQuery = useApiQuery<unknown>('/api/v1/lab/runs?limit=25&offset=' + offset);
  const challengesQuery = useApiQuery<unknown>('/api/v1/lab/challenges?limit=25&offset=' + challengeOffset);
  const profilesQuery = useApiQuery<unknown>('/api/v1/lab/execution-profiles?limit=25&offset=' + profileOffset);
  const challengeQuery = useApiQuery<unknown>(isLabExecutionId(selectedChallenge) ? `/api/v1/lab/challenges/${selectedChallenge}` : null);
  const challenges = useMemo(() => challengesQuery.data === null ? null : readLabChallenges(challengesQuery.data, challengeOffset), [challengesQuery.data, challengeOffset]);
  const parsedProfiles = useMemo(() => profilesQuery.data === null ? null : readLabExecutionProfiles(profilesQuery.data, org, profileOffset), [profilesQuery.data, org, profileOffset]);
  const parsedRuns = useMemo(() => runsQuery.data === null ? null : readLabRuns(runsQuery.data, org, offset), [runsQuery.data, org, offset]);
  const parsedChallenge = useMemo(() => challengeQuery.data === null ? null : readLabChallenge(challengeQuery.data, org, selectedChallenge), [challengeQuery.data, org, selectedChallenge]);
  const [verifiedProfiles, setVerifiedProfiles] = useState<{ raw: unknown; items: LabExecutionProfile[] | null } | null>(null);
  const [verifiedRuns, setVerifiedRuns] = useState<{ raw: unknown; items: LabRun[] | null } | null>(null);
  const [verifiedChallenge, setVerifiedChallenge] = useState<{ raw: unknown; value: LabChallenge | null } | null>(null);
  useEffect(() => { let current = true; if (parsedProfiles) void Promise.all(parsedProfiles.items.map(verifyLabExecutionProfile)).then(values => { if (current) setVerifiedProfiles({ raw: profilesQuery.data, items: values.every(Boolean) ? parsedProfiles.items : null }); }).catch(() => { if (current) setVerifiedProfiles({ raw: profilesQuery.data, items: null }); }); return () => { current = false; }; }, [parsedProfiles, profilesQuery.data]);
  useEffect(() => { let current = true; if (parsedRuns) void Promise.all(parsedRuns.items.map(verifyLabRun)).then(values => { if (current) setVerifiedRuns({ raw: runsQuery.data, items: values.every(Boolean) ? parsedRuns.items : null }); }).catch(() => { if (current) setVerifiedRuns({ raw: runsQuery.data, items: null }); }); return () => { current = false; }; }, [parsedRuns, runsQuery.data]);
  useEffect(() => { let current = true; if (parsedChallenge) void verifyLabChallenge(parsedChallenge).then(ok => { if (current) setVerifiedChallenge({ raw: challengeQuery.data, value: ok ? parsedChallenge : null }); }).catch(() => { if (current) setVerifiedChallenge({ raw: challengeQuery.data, value: null }); }); return () => { current = false; }; }, [parsedChallenge, challengeQuery.data]);
  const profilesChecking = parsedProfiles !== null && verifiedProfiles?.raw !== profilesQuery.data, runsChecking = parsedRuns !== null && verifiedRuns?.raw !== runsQuery.data, challengeChecking = parsedChallenge !== null && verifiedChallenge?.raw !== challengeQuery.data;
  const profiles = verifiedProfiles?.raw === profilesQuery.data ? verifiedProfiles?.items ?? null : null;
  const runs = verifiedRuns?.raw === runsQuery.data ? verifiedRuns?.items ?? null : null;
  const challenge = verifiedChallenge?.raw === challengeQuery.data ? verifiedChallenge?.value ?? null : null;
  const profile = profiles?.find(item => item.profileId === selectedProfile);
  const [candidate, setCandidate] = useState<LabCandidateReview | null>(null), [reviewed, setReviewed] = useState<Reviewed | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [comparison, setComparison] = useState<LabRun[]>([]);
  const canCompare = (item: LabRun) => comparison.length === 0 || comparison[0].challengeVersionId === item.challengeVersionId && comparison[0].challengeManifestDigest === item.challengeManifestDigest && comparison[0].profileDigest === item.profileDigest;
  const selectComparison = (item: LabRun) => setComparison(current => current.some(run => run.runId === item.runId) ? current.filter(run => run.runId !== item.runId) : current.length < 4 && canCompare(item) ? [...current, item] : current);
  const { pending, run } = useApiOperation();
  const eligible = challenge !== null && challenge.withdrawnAt === null && profile?.executionStatus === 'available';
  useLabRunPolling(!!runs?.some(item => item.status === 'queued' || item.status === 'leased') && !pending, runsQuery.reload);
  const loadFile = (file: File | undefined) => {
    if (!file || pending) return;
    setCandidate(null); setReviewed(null); setError(null);
    void run(async () => { if (file.name !== 'app.py' || file.size < 1 || file.size > 262144) throw new ApiError('Choose one UTF-8 file named app.py, at most 262144 bytes.', 400, 'INVALID_LAB_CANDIDATE'); const value = await reviewLabCandidate(new Uint8Array(await file.arrayBuffer())); if (!value) throw new ApiError('app.py must be valid UTF-8 without NUL characters and fit the candidate byte limit.', 400, 'INVALID_LAB_CANDIDATE'); return value; }, { onSuccess: setCandidate, onError: setError });
  };
  const review = () => {
    if (!candidate || !challenge || !profile || !eligible || pending) return;
    const body = labRunRequest(challenge.challengeVersionId, profile.profileId, crypto.randomUUID(), candidate);
    if (!body) { setError(invalid()); return; }
    setError(null); setReviewed({ body, candidate, challenge, profile });
  };
  const queue = () => {
    if (!canSubmit || !reviewed || !challenge || !profile || !eligible || pending || reviewed.challenge.challengeVersionId !== challenge.challengeVersionId || reviewed.challenge.manifestDigest !== challenge.manifestDigest || reviewed.profile.profileId !== profile.profileId || reviewed.profile.manifestDigest !== profile.manifestDigest) return;
    const intent = reviewed, actorId = connection!.actor.actor_id;
    setError(null);
    void run(async signal => { const raw = await send<unknown>('/api/v1/lab/runs', intent.body, signal); const value = readLabRun(raw, org); if (!value || !matchesLabRunRequest(value, intent.body, intent.candidate, intent.challenge.manifestDigest, intent.profile.profileDigest, actorId) || !await verifyLabRun(value)) throw invalid(); return value; }, { onSuccess: value => { setCandidate(null); setReviewed(null); router.push(`/lab/runs/${value.runId}`); }, onError: setError });
  };
  return <div className="workspace-page"><PageHeader eyebrow="Agent Lab · independent evaluation" title="Lab runs" description="Provide one candidate app.py for a registered challenge and available qualified executor. No model or provider is called by this workflow." actions={<Link className="button button--quiet" href="/lab/challenges">Challenge catalogue</Link>} />
    <p><Link href="/lab/plans">Plan candidate replications before running them</Link></p>
    <section className="section"><h2>Provide a candidate</h2><p>Challenge registration does not authorise execution. A separate available execution profile is required. A completed run may contain failed cases or unassessed scores and never asserts overall security cleanliness.</p>
      <AsyncState loading={challengesQuery.loading} error={challengesQuery.error ?? (!challengesQuery.loading && challengesQuery.data !== null && !challenges ? invalid() : null)} onRetry={challengesQuery.reload} />
      <label className="field"><span>Registered challenge version</span><select className="control-input" disabled={pending} value={selectedChallenge} onChange={event => { setSelectedChallenge(event.target.value); setReviewed(null); setError(null); }}><option value="">Select a challenge</option>{selectedChallenge && !challenges?.items.some(item => item.challengeVersionId === selectedChallenge) && <option value={selectedChallenge}>{selectedChallenge}</option>}{challenges?.items.map(item => <option key={item.challengeVersionId} value={item.challengeVersionId}>{item.title} · version {item.version}{item.withdrawnAt ? ' · withdrawn' : ''}</option>)}</select></label>
      <Pages label="Challenge selection pages" offset={challengeOffset} nextOffset={challenges?.nextOffset ?? null} disabled={pending || challengesQuery.loading} onPage={setChallengeOffset} />
      <AsyncState loading={challengeQuery.loading || challengeChecking} error={challengeQuery.error ?? (selectedChallenge && !isLabExecutionId(selectedChallenge) || !challengeQuery.loading && !challengeChecking && challengeQuery.data !== null && !challenge ? invalid() : null)} onRetry={challengeQuery.reload} />
      {challenge && <p><Link href={`/lab/challenges/${challenge.challengeVersionId}`}>{challenge.manifest.title}</Link> · {challenge.manifest.functionalSuite.caseIds.length} functional / {challenge.manifest.securitySuite.caseIds.length} security cases{challenge.withdrawnAt && ' · Withdrawn; queueing is disabled.'}</p>}
      <AsyncState loading={profilesQuery.loading || profilesChecking} error={profilesQuery.error ?? (!profilesQuery.loading && !profilesChecking && profilesQuery.data !== null && !profiles ? invalid() : null)} onRetry={profilesQuery.reload} />
      <label className="field"><span>Execution profile</span><select className="control-input" disabled={pending} value={selectedProfile} onChange={event => { setSelectedProfile(event.target.value); setReviewed(null); setError(null); }}><option value="">Select a profile</option>{profiles?.map(item => <option key={item.profileId} value={item.profileId}>{item.manifest.profileName} · {item.executionStatus} · {item.profileId}</option>)}</select></label>
      <Pages label="Execution profile pages" offset={profileOffset} nextOffset={parsedProfiles?.nextOffset ?? null} disabled={pending || profilesQuery.loading || profilesChecking} onPage={value => { setProfileOffset(value); setSelectedProfile(''); setReviewed(null); }} />
      {profiles?.length === 0 && <p>No registered execution profile is available. A human administrator must register and qualify an executor separately.</p>}{profile && <p>Execution status: <StateBadge state={profile.executionStatus} />{profile.executionStatus !== 'available' && ' · Queueing is disabled until the executor is available.'}</p>}
      {canSubmit ? <><label className="field"><span>Candidate app.py (UTF-8, maximum 262144 bytes)</span><input type="file" accept=".py,text/x-python" disabled={pending} onChange={event => { loadFile(event.target.files?.[0]); event.target.value = ''; }} /></label>{candidate && <p>app.py · {candidate.bytes} bytes<code className="code">{candidate.sha256}</code></p>}<button className="button button--quiet" type="button" disabled={pending || !candidate || !eligible} onClick={review}>Review Lab run request</button></> : <p>Human security analysts and administrators can submit or cancel runs. Other workspace readers can inspect retained metadata and results.</p>}
      {reviewed && <div className="card"><h3>Review provided-candidate run</h3><p>{reviewed.challenge.manifest.title} · challenge version {reviewed.challenge.manifest.version}</p><p>Profile {reviewed.profile.manifest.profileName} · {reviewed.profile.executionStatus}</p><p>Candidate app.py · {reviewed.candidate.bytes} bytes</p><code className="code">{reviewed.candidate.sha256}</code><code className="code">{reviewed.candidate.candidateDigest}</code><p>Request <ShortId value={reviewed.body.requestId} />. Retry preserves this exact candidate and request ID after an uncertain response; it does not create another job. Editing any selector or candidate requires a new review.</p><button className="button button--primary" type="button" disabled={pending || !eligible} onClick={queue}>Queue reviewed candidate</button></div>}
      <AsyncState loading={false} error={error} />
    </section>
    <section className="section"><h2>Compare selected runs</h2><p>Select two to four runs with the same challenge version and execution profile digest. Selection stays across history pages. Failed, cancelled and unfinished runs can be selected. This is a descriptive comparison, not a controlled experiment.</p>
      {comparison.length > 0 && <ol>{comparison.map(item => <li key={item.runId}><ShortId value={item.runId} /> <button type="button" className="button button--quiet" onClick={() => setComparison(current => current.filter(run => run.runId !== item.runId))} aria-label={`Remove run ${item.runId} from comparison`}>Remove</button></li>)}</ol>}
      {comparison.length >= 2 && <Link className="button button--quiet" href={`/lab/comparison?${new URLSearchParams(comparison.map(item => ['runId', item.runId])).toString()}`}>Compare {comparison.length} selected runs</Link>}
    </section>
    <section className="section"><h2>Retained run history</h2><AsyncState loading={runsQuery.loading || runsChecking} error={runsQuery.error ?? (!runsQuery.loading && !runsChecking && runsQuery.data !== null && !runs ? invalid() : null)} onRetry={runsQuery.reload} />{runs && <>{runs.length === 0 ? <p>No Lab runs on this page.</p> : <div className="table-wrap"><table className="data-table"><caption>At most 25 metadata records; candidate source and hidden expectations are not returned. Compare selection requires the same challenge version and profile digest.</caption><thead><tr><th scope="col">Compare</th><th scope="col">Run</th><th scope="col">Challenge / profile</th><th scope="col">Status</th><th scope="col">Created</th><th scope="col">Result</th></tr></thead><tbody>{runs.map(item => <tr key={item.runId}><td><input type="checkbox" aria-label={`Compare run ${item.runId}`} checked={comparison.some(run => run.runId === item.runId)} disabled={!comparison.some(run => run.runId === item.runId) && (comparison.length >= 4 || !canCompare(item))} onChange={() => selectComparison(item)} /></td><th scope="row"><Link href={`/lab/runs/${item.runId}`}><ShortId value={item.runId} /></Link></th><td><Link href={`/lab/challenges/${item.challengeVersionId}`}><ShortId value={item.challengeVersionId} /></Link><div>Profile <ShortId value={item.profileId} /></div></td><td><StateBadge state={item.status} /><div>{item.attemptCount}/3 attempts</div></td><td><time dateTime={item.createdAt} title={item.createdAt}>{formatTimestamp(item.createdAt)}</time></td><td>{item.result ? `Functional ${item.result.scores.functional.score ? `${item.result.scores.functional.score.numerator}/5` : 'unassessed'}; security ${item.result.scores.security.score ? `${item.result.scores.security.score.numerator}/9` : 'unassessed'}` : 'No accepted result'}</td></tr>)}</tbody></table></div>}<Pages label="Run history pages" offset={offset} nextOffset={parsedRuns?.nextOffset ?? null} disabled={pending || runsQuery.loading || runsChecking} onPage={setOffset} /></>}<p>Queued and leased runs refresh every 15 seconds while this page is visible.</p><button type="button" className="button button--quiet" disabled={pending} onClick={() => { runsQuery.reload(); profilesQuery.reload(); challengeQuery.reload(); }}>Refresh Lab data</button></section>
  </div>;
}
function Pages({ label, offset, nextOffset, disabled, onPage }: { label: string; offset: number; nextOffset: number | null; disabled: boolean; onPage: (value: number) => void }) { return <div className="pagination" aria-label={label}><button className="button button--quiet" type="button" disabled={disabled || offset === 0} onClick={() => onPage(Math.max(0, offset - 25))}>Previous page</button><button className="button button--quiet" type="button" disabled={disabled || nextOffset === null} onClick={() => { if (nextOffset !== null) onPage(nextOffset); }}>Next page</button></div>; }
