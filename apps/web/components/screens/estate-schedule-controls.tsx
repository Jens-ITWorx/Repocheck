'use client';

import Link from 'next/link';
import { useState } from 'react';
import { ApiError } from '../../lib/api';
import { estateDecisionPage } from '../../lib/estate';
import { estateScheduleRequest, matchesEstateJobEvaluation, matchesEstateScheduleUpdate, readEstateJobs, readEstateSchedule, type EstateJob, type EstateSchedule } from '../../lib/estate-schedule';
import { canActivate } from '../../lib/policy';
import { useApiQuery, useConnection } from '../connection-provider';
import { useApiOperation } from '../use-api-operation';
import { useEstateDetail } from '../use-estate-detail';
import { formatTimestamp } from '../../lib/view-models';
import { AsyncState, ShortId, StateBadge } from '../ui';

function invalid() { return new ApiError('The estate schedule or job response could not be verified. Refresh before retrying.', 502, 'INVALID_ESTATE_SCHEDULE_RESPONSE'); }
interface Props { collectorId: string; hostIdentity: string; onChanged: () => void }
export function EstateScheduleControls(props: Props) {
  const { sessionVersion } = useConnection();
  return <ScheduleWorkspace key={`${sessionVersion}:${props.collectorId}:${props.hostIdentity}`} {...props} />;
}
function ScheduleWorkspace({ collectorId, hostIdentity, onChanged }: Props) {
  const { connection, send } = useConnection();
  const validScope = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(collectorId);
  const base = `/api/v1/collectors/${collectorId}`;
  const scheduleQuery = useApiQuery<unknown>(validScope ? `${base}/estate-schedule` : null);
  const [offset, setOffset] = useState(0);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const jobsQuery = useApiQuery<unknown>(validScope ? `${base}/estate-jobs?limit=25&offset=${offset}` : null);
  const schedule = scheduleQuery.data === null ? null : readEstateSchedule(scheduleQuery.data, collectorId);
  const jobs = jobsQuery.data === null ? null : readEstateJobs(jobsQuery.data, collectorId, offset);
  const allowed = canActivate(connection?.actor.role, connection?.actor.actor_type);
  const [draft, setDraft] = useState<{ base: EstateSchedule; enabled: boolean; interval: string } | null>(null);
  const [conflict, setConflict] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const enabled = draft?.enabled ?? schedule?.enabled ?? false;
  const interval = draft?.interval ?? String(schedule?.intervalSeconds ?? 3600);
  const changed = !!schedule && (enabled !== schedule.enabled || interval !== String(schedule.intervalSeconds));
  const refresh = () => { setDraft(null); setConflict(false); setError(null); setMessage(null); scheduleQuery.reload(); jobsQuery.reload(); };
  const save = () => {
    if (!allowed || !schedule || pending || conflict || !changed) return;
    const previous = draft?.base ?? schedule;
    const body = /^\d{4,6}$/.test(interval) ? estateScheduleRequest(previous.revision, enabled, Number(interval)) : null;
    setError(null); setMessage(null);
    if (!body) { setError(new ApiError('Choose an integer interval from 3600 to 604800 seconds.', 400, 'ESTATE_SCHEDULE_INVALID_INTERVAL')); return; }
    void run(async signal => {
      const raw = await send<unknown>(`${base}/estate-schedule`, body, signal);
      const updated = matchesEstateScheduleUpdate(raw, previous, body);
      if (!updated || updated.updatedBy?.actorId !== connection?.actor.actor_id) throw invalid();
      return updated;
    }, {
      onSuccess: updated => { setDraft(null); setMessage(updated.enabled ? 'Periodic estate evaluations are enabled. The next evaluation uses retained server evidence; no scan or workload operation was requested.' : 'Periodic estate evaluations are disabled. Retained evaluations remain available.'); scheduleQuery.reload(); jobsQuery.reload(); onChanged(); },
      onError: cause => { setError(cause); if (cause.status === 409 && cause.code === 'ESTATE_SCHEDULE_REVISION_CONFLICT') setConflict(true); },
    });
  };
  return <section className="section" aria-labelledby="estate-schedule-title" aria-busy={pending}>
    <h2 id="estate-schedule-title">Periodic estate evaluations</h2>
    <p>Opt in to bounded server policy evaluations for {hostIdentity}. This does not start scans, change workloads or grant Collector execution rights. Missing and stale evidence remains explicit.</p>
    <AsyncState loading={scheduleQuery.loading} error={!validScope ? invalid() : scheduleQuery.error ?? (!scheduleQuery.loading && scheduleQuery.data !== null && !schedule ? invalid() : null)} onRetry={refresh} />
    {schedule && <><p><StateBadge state={schedule.enabled ? 'enabled' : 'disabled'} /> · revision {schedule.revision} · every {schedule.intervalSeconds} seconds</p><p>Next due: {schedule.nextDueAt ? <time dateTime={schedule.nextDueAt} title={schedule.nextDueAt}>{formatTimestamp(schedule.nextDueAt)}</time> : 'Not scheduled'}{schedule.updatedAt && <> · Last changed <time dateTime={schedule.updatedAt} title={schedule.updatedAt}>{formatTimestamp(schedule.updatedAt)}</time> by human user <ShortId value={schedule.updatedBy!.actorId} /></>}</p>
      {allowed ? <form onSubmit={event => { event.preventDefault(); save(); }}>
        <label className="field"><span>Enable periodic evaluations</span><input type="checkbox" checked={enabled} disabled={pending || conflict || scheduleQuery.loading} onChange={event => { setDraft({ base: draft?.base ?? schedule, enabled: event.target.checked, interval }); setError(null); setMessage(null); }} /></label>
        <label className="field"><span>Evaluation interval (seconds)</span><input className="control-input" type="number" min={3600} max={604800} step={1} value={interval} disabled={pending || conflict || scheduleQuery.loading} onChange={event => { setDraft({ base: draft?.base ?? schedule, enabled, interval: event.target.value }); setError(null); setMessage(null); }} /></label>
        <p>The first evaluation is due one interval after enabling. Schedule changes cancel pending jobs and fence running attempts; they preserve recorded decisions.</p>
        <button className="button button--primary" type="submit" disabled={pending || conflict || scheduleQuery.loading || !changed}>Save estate schedule</button>
      </form> : <p>Only human administrators enable, disable or change this schedule.</p>}
    </>}
    {conflict && <p role="alert">Another administrator changed this schedule. Refresh the schedule, review the latest configuration and apply your change again. Your older revision cannot overwrite it.</p>}
    <button className="button button--quiet" type="button" disabled={pending} onClick={refresh}>Refresh schedule</button>
    {message && <p role="status">{message}</p>}<AsyncState loading={false} error={error} />
    <h3>Recent estate jobs</h3>
    <AsyncState loading={jobsQuery.loading} error={jobsQuery.error ?? (!jobsQuery.loading && jobsQuery.data !== null && !jobs ? invalid() : null)} onRetry={jobsQuery.reload} />
    {jobs && <>{jobs.items.length === 0 ? <p>No scheduled estate jobs on this page.</p> : <div className="table-wrap"><table className="data-table"><caption>At most 25 server evaluation jobs for this host. These are policy evaluations, not scanner executions.</caption><thead><tr><th scope="col">Job / due time</th><th scope="col">Policy / schedule</th><th scope="col">State / attribution</th><th scope="col">Result</th></tr></thead><tbody>{jobs.items.map(job => <JobRow key={job.jobId} job={job} hostIdentity={hostIdentity} selected={selectedJobId === job.jobId} onSelect={() => setSelectedJobId(job.jobId)} />)}</tbody></table></div>}<div className="pagination" aria-label="Estate job pages"><button className="button button--quiet" type="button" disabled={pending || jobsQuery.loading || offset === 0} onClick={() => setOffset(Math.max(0, offset - 25))}>Previous job page</button><button className="button button--quiet" type="button" disabled={pending || jobsQuery.loading || jobs.nextOffset === null} onClick={() => { if (jobs.nextOffset !== null) setOffset(jobs.nextOffset); }}>Next job page</button></div></>}
  </section>;
}
function JobRow({ job, hostIdentity, selected, onSelect }: { job: EstateJob; hostIdentity: string; selected: boolean; onSelect: () => void }) {
  const { connection } = useConnection();
  const resultQuery = useEstateDetail(selected && job.status === 'completed' && job.evaluationId ? `/api/v1/collectors/${job.collectorId}/estate-evaluations/${job.evaluationId}` : null,
    { collectorId: job.collectorId, hostIdentity, organisationId: connection?.organisation.id ?? '', evaluationId: job.evaluationId ?? undefined });
  const summary = resultQuery.data;
  const verified = summary && matchesEstateJobEvaluation(job, summary) ? summary : null;
  return <tr><th scope="row"><ShortId value={job.jobId} /><div>Due <time dateTime={job.scheduledFor} title={job.scheduledFor}>{formatTimestamp(job.scheduledFor)}</time></div><div>Enqueued <time dateTime={job.enqueuedAt} title={job.enqueuedAt}>{formatTimestamp(job.enqueuedAt)}</time></div></th><td>{job.policy.version}<div>Schedule <ShortId value={job.scheduleId} /> · revision {job.scheduleRevision}</div><div>Policy activation {job.activationSequence}</div></td><td><StateBadge state={job.status} /><div>Attempts: {job.attemptCount}</div>{job.workerId && <div>System worker <ShortId value={job.workerId} /></div>}{job.startedAt && <div>Started <time dateTime={job.startedAt} title={job.startedAt}>{formatTimestamp(job.startedAt)}</time></div>}{job.finishedAt && <div>Finished <time dateTime={job.finishedAt} title={job.finishedAt}>{formatTimestamp(job.finishedAt)}</time></div>}{job.errorCode && <p>{job.errorCode}</p>}</td><td>{job.evaluationId ? <>{!selected && <button type="button" className="button button--quiet" onClick={onSelect}>Verify recorded result</button>}<AsyncState loading={resultQuery.loading} error={resultQuery.error ?? (summary && !verified ? invalid() : null)} onRetry={resultQuery.reload} />{verified && <><StateBadge state={verified.decision} /><div><Link href={estateDecisionPage(job.collectorId, verified)}>Open recorded evaluation</Link></div></>}</> : 'No recorded evaluation'}</td></tr>;
}
