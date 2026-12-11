"use client";

import Link from 'next/link';
import { useState } from 'react';
import { ApiError } from '../../lib/api';
import { agentOutcomeComparisonPage, agentTaskOutcomesPath, canReadAgentTaskOutcomes, readAgentTaskOutcomes } from '../../lib/agent-task-outcomes';
import { OUTCOME_REASON_TEXT } from '../../lib/agent-tasks';
import { formatTimestamp, humanize } from '../../lib/view-models';
import { useApiQuery, useConnection } from '../connection-provider';
import { AsyncState, ShortId, StateBadge } from '../ui';

export function AgentTaskOutcomeHistory({ taskId, findingId }: { taskId: string; findingId: string }) {
  const { connection, sessionVersion } = useConnection();
  return <OutcomeHistory key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type, connection?.actor.actor_id, connection?.actor.role, taskId, findingId])} taskId={taskId} findingId={findingId} />;
}

function OutcomeHistory({ taskId, findingId }: { taskId: string; findingId: string }) {
  const { connection } = useConnection();
  const allowed = canReadAgentTaskOutcomes(connection?.actor.role, connection?.actor.actor_type);
  let path: string | null = null;
  try { if (allowed) path = agentTaskOutcomesPath(taskId); } catch { /* Invalid identities never become requests. */ }
  const query = useApiQuery<unknown>(path);
  const history = query.data !== null && !query.error ? readAgentTaskOutcomes(query.data, taskId, findingId) : null;
  const [selected, setSelected] = useState<string | null>(null);
  const oldest = history?.items.at(-1)?.sequence ?? null;
  const selectedAttempt = history?.items.find(attempt => attempt.outcomeId === selected);
  const selectedComparison = selectedAttempt ? agentOutcomeComparisonPage(selectedAttempt) : null;
  return <section className="stack" aria-label="Agent task verification history">
    <h3>Recorded verification attempts</h3>
    <p>Newest 50 attempts at most, in recorded sequence order. These are historical decisions for the recorded pull request head; they do not describe today's head, merge a change or resolve the Finding.</p>
    {!allowed ? <p>Connect with a human identity to inspect recorded verification attempts.</p> : <>
      <button type="button" className="button button--quiet" disabled={query.loading} onClick={query.reload}>Refresh verification history</button>
      <AsyncState loading={query.loading} error={query.error ?? (allowed && !path || !query.loading && query.data !== null && !history ? new ApiError('The retained verification history could not be bound to this task.', 502, 'INVALID_TASK_OUTCOME_HISTORY') : null)} onRetry={query.reload} empty={history?.items.length === 0} emptyMessage="No recorded verification attempt for this task." />
      {history && oldest !== null && oldest > 1 && <p role="status">Sequences before {oldest} are not included in this bounded response. This is not a complete audit history.</p>}
      {history && <ol className="stack">{history.items.map(attempt => <li key={attempt.outcomeId}>
        <h4>Attempt {attempt.sequence} · <StateBadge state={attempt.result} /></h4>
        <p>{attempt.reason ? OUTCOME_REASON_TEXT[attempt.reason] ?? humanize(attempt.reason) : 'Decided by the retained comparison of the recorded scans.'} · {formatTimestamp(attempt.recordedAt)}</p>
        <p>Recorded head: <code className="code">{attempt.headSha ?? 'No linked pull request head'}</code>. Recorded by {attempt.recordedBy.actorType} <ShortId value={attempt.recordedBy.actorId} />.</p>
        <p className="inline-links">{attempt.baselineScanId ? <Link href={`/scans/${attempt.baselineScanId}`}>Baseline scan</Link> : <span>Baseline scan not recorded</span>}{attempt.targetScanId ? <Link href={`/scans/${attempt.targetScanId}`}>Target scan</Link> : <span>Target scan not recorded</span>}{attempt.policyCheckId ? <Link href={`/checks/${attempt.policyCheckId}`}>Recorded policy check</Link> : <span>No policy check recorded</span>}</p>
        <button type="button" className="button button--quiet" aria-expanded={selected === attempt.outcomeId} onClick={() => setSelected(value => value === attempt.outcomeId ? null : attempt.outcomeId)}>Inspect attempt {attempt.sequence} comparison</button>
        {selected === attempt.outcomeId && <div className="stack">
          <p>Comparison: {attempt.delta.comparisonStatus ?? 'Not reached or not recorded'} · task Finding: {attempt.delta.taskFinding ?? 'Unknown'}. {attempt.delta.comparisonReasons?.map(humanize).join(', ')}</p>
          {selectedComparison && <p><Link href={selectedComparison}>Open historical scan comparison</Link></p>}
          <p>Resolved: {attempt.delta.resolvedCount ?? 'Unknown'} · introduced or regressed: {attempt.delta.introducedCount ?? 'Unknown'} · remaining: {attempt.delta.remainingCount ?? 'Unknown'} · unproven: {attempt.delta.unprovenCount ?? 'Unknown'}.</p>
          <p>Policy at that head: {attempt.delta.policyCheck ? `${attempt.delta.policyCheck.status} · ${attempt.delta.policyCheck.decision ?? 'no decision'}` : 'No check recorded'}. A task outcome is not a release decision. Links open current canonical records.</p>
          {(['resolved', 'introduced'] as const).map(kind => attempt.delta[kind] && <div key={kind}><h5>{humanize(kind)} Finding references</h5><p>{attempt.delta[kind]!.length} shown of {attempt.delta[kind === 'resolved' ? 'resolvedCount' : 'introducedCount'] ?? 'unknown'} recorded, at most 100 references per category.</p><ul>{attempt.delta[kind]!.map(id => <li key={id}><Link href={`/findings/${id}`}><ShortId value={id} /></Link></li>)}</ul></div>)}
        </div>}
      </li>)}</ol>}
    </>}
  </section>;
}
