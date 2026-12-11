"use client";

import { useId, useState } from "react";

import { ApiError } from "../../lib/api";
import {
  NOTE_LIMIT, WORK_STATUS_LABELS, describeWorkEvent, nextStatuses, readFindingWork, readWorkChangeConfirmation, readWorkTimeline,
  workChangeBody, type WorkChange,
} from "../../lib/finding-work";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState } from "../ui";
import { useFindingAccess } from "../finding-access-provider";
import { WorkAssigneePicker } from "./work-assignee-picker";

function invalidResponse(): ApiError {
  return new ApiError("The work response could not be verified.", 502, "INVALID_WORK_RESPONSE");
}

export function FindingWorkPanel({ findingId }: { findingId: string }) {
  const { connection, request, send } = useConnection();
  const access = useFindingAccess();
  const workPath = `/api/v1/findings/${findingId}/work`;
  const work = useApiQuery<unknown>(workPath);
  const [timelineBefore, setTimelineBefore] = useState<number | null>(null);
  const timeline = useApiQuery<unknown>(
    `/api/v1/findings/${findingId}/work/timeline${timelineBefore === null ? "" : `?before=${timelineBefore}`}`,
  );
  const data = work.data === null ? null : readFindingWork(work.data, findingId);
  const history = timeline.data === null ? null : readWorkTimeline(timeline.data, findingId, timelineBefore);
  const olderTimeline = history?.truncated ? history.items.at(-1)?.sequence ?? null : null;
  const workError = work.error ?? (!work.loading && work.data !== null && !data ? invalidResponse() : null);
  const noteId = useId();
  const dueId = useId();
  const [showAssignees, setShowAssignees] = useState(false);
  const [note, setNote] = useState("");
  const [dueOn, setDueOn] = useState("");
  const { pending, run } = useApiOperation();
  const [result, setResult] = useState<{ tone: "ok" | "error"; message: string; requiresReview: boolean } | null>(null);

  const actorId = connection?.actor.actor_id ?? null;
  const editable = access.permissions.canTriage && access.permissions.canAssign;
  const writeDisabled = pending || work.loading || Boolean(result?.requiresReview);
  const names = new Map<string, string>();
  if (data?.assignee?.displayName) names.set(data.assignee.userId, data.assignee.displayName);
  if (actorId) names.set(actorId, "you");

  const apply = (change: WorkChange, label: string) => {
    if (!data || writeDisabled || !editable) return;
    setResult(null);
    void run(signal => send(workPath, workChangeBody(change, data.version, note), signal), {
      onSuccess: response => {
        if (!readWorkChangeConfirmation(response, findingId, data.version, change)) throw invalidResponse();
        if (change.action === "assign") setShowAssignees(false);
        setTimelineBefore(null);
        setNote("");
        setResult({ tone: "ok", message: `${label} saved.`, requiresReview: false });
      },
      onError: error => setResult({
        tone: "error",
        message: error.message,
        requiresReview: error.code === "WORK_VERSION_CONFLICT" || error.status === 0 || error.status >= 500,
      }),
      onSettled: () => { work.reload(); timeline.reload(); access.reload(); },
    });
  };

  const reviewCurrentWork = () => {
    if (!data || pending || work.loading || !editable || !result?.requiresReview) return;
    void run(signal => request<unknown>(workPath, signal), {
      onSuccess: response => {
        const latest = readFindingWork(response, findingId);
        if (!latest) throw invalidResponse();
        if (latest.version !== data.version) {
          throw new ApiError("Work changed again. Check the updated state.", 409, "WORK_VERSION_CONFLICT");
        }
        setResult(null);
      },
      onError: error => {
        setResult({ tone: "error", message: error.message, requiresReview: true });
        work.reload();
      },
    });
  };

  const owner = data?.assignee
    ? data.assignee.userId === actorId
      ? "You"
      : data.assignee.displayName ?? (data.assignee.member ? "Member" : "Former member")
    : "Unassigned";

  return <section className="section" aria-labelledby="finding-work-title" aria-busy={work.loading || pending}>
    <div className="section-heading"><h2 id="finding-work-title">Work</h2>{data && <span className="state-badge" data-work-status={data.status}>{WORK_STATUS_LABELS[data.status]}</span>}</div>
    <p className="muted">Work status records who handles this Finding and how far the fix is. Only new scan evidence resolves or reopens it.</p>
    <AsyncState loading={work.loading} error={workError} onRetry={work.reload} />
    {data && <>
      <dl className="key-values">
        <div><dt>Status</dt><dd>{WORK_STATUS_LABELS[data.status]}</dd></div>
        <div><dt>Owner</dt><dd>{owner}</dd></div>
        <div><dt>Due date</dt><dd>{data.dueOn ?? "Not planned"}</dd></div>
        <div><dt>Last change</dt><dd>{data.updatedAt ? formatTimestamp(data.updatedAt) : "No changes yet"}</dd></div>
      </dl>
      {editable ? <div className="panel stack" aria-label="Change work">
        <div className="field"><label htmlFor={noteId}>Note for the timeline (optional)</label>
          <input id={noteId} className="control-input" maxLength={NOTE_LIMIT} value={note} onChange={(event) => setNote(event.target.value)} disabled={pending} />
        </div>
        <div className="stack">
          {nextStatuses(data.status).map((status) => (
            <button key={status} type="button" className="button" disabled={writeDisabled}
              onClick={() => apply({ action: "set_status", status }, WORK_STATUS_LABELS[status])}>
              Mark {WORK_STATUS_LABELS[status].toLowerCase()}
            </button>
          ))}
          {data.status === "closed" && <span className="muted">Closed work reopens only when a scan shows a regression.</span>}
        </div>
        <div className="stack">
          {actorId && data.assignee?.userId !== actorId &&
            <button type="button" className="button button--quiet" disabled={writeDisabled}
              onClick={() => apply({ action: "assign", assigneeUserId: actorId }, "Owner")}>Assign to me</button>}
          {data.assignee &&
            <button type="button" className="button button--quiet" disabled={writeDisabled}
              onClick={() => apply({ action: "assign", assigneeUserId: null }, "Owner")}>Unassign</button>}
          <button type="button" className="button button--quiet" aria-expanded={showAssignees}
            disabled={writeDisabled} onClick={() => setShowAssignees(!showAssignees)}>
            {showAssignees ? "Close member picker" : "Assign to a member"}
          </button>
        </div>
        {showAssignees && <WorkAssigneePicker findingId={findingId} pending={writeDisabled}
          currentAssigneeId={data.assignee?.userId} onAssign={assigneeUserId => apply({ action: "assign", assigneeUserId }, "Owner")} />}
        <form className="stack" onSubmit={(event) => { event.preventDefault(); if (dueOn) void apply({ action: "plan", dueOn }, "Due date"); }}>
          <div className="field"><label htmlFor={dueId}>Due date</label>
            <input id={dueId} className="control-input" type="date" value={dueOn} onChange={(event) => setDueOn(event.target.value)} disabled={pending} />
          </div>
          <button type="submit" className="button button--quiet" disabled={writeDisabled || !dueOn}>Set due date</button>
          {data.dueOn && <button type="button" className="button button--quiet" disabled={writeDisabled}
            onClick={() => apply({ action: "plan", dueOn: null }, "Due date")}>Clear due date</button>}
        </form>
      </div> : <p className="muted">Changing work requires assignment and triage permissions for this Finding.</p>}
    </>}
    {result && <p role={result.tone === "error" ? "alert" : "status"}>
      {result.message}{result.requiresReview ? " Review the current work before trying again." : ""}
    </p>}
    {result?.requiresReview && data && editable &&
      <button type="button" className="button button--quiet" disabled={pending || work.loading} onClick={reviewCurrentWork}>
        I reviewed the current work
      </button>}

    <h3>Timeline</h3>
    <AsyncState loading={timeline.loading} error={timeline.error ?? (!timeline.loading && timeline.data !== null && !history ? invalidResponse() : null)}
      onRetry={timeline.reload} empty={history?.items.length === 0}
      emptyMessage={timelineBefore === null ? "No work changes recorded yet." : "No older work changes on this page."} />
    {history && history.items.length > 0 && <ol className="stack" aria-label="Work timeline">
      {history.items.map((item) => <li key={item.sequence}>
        <strong>{describeWorkEvent(item, names)}</strong>
        <span className="muted"> · {item.actorType === "system" ? "Repocheck" : item.actorId === actorId ? "you" : "a member"} · {formatTimestamp(item.occurredAt)}</span>
        {item.note && <p>{item.note}</p>}
      </li>)}
    </ol>}
    {(timelineBefore !== null || olderTimeline !== null) && <nav className="pagination" aria-label="Work timeline pages">
      {timelineBefore !== null && <button type="button" className="button button--quiet" onClick={() => setTimelineBefore(null)}>Newest changes</button>}
      {olderTimeline !== null && <button type="button" className="button button--quiet" disabled={pending || timeline.loading}
        onClick={() => setTimelineBefore(olderTimeline)}>Older changes</button>}
    </nav>}
  </section>;
}
