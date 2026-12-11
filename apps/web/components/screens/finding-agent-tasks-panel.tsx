"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";

import { ApiError } from "../../lib/api";
import { canViewAgents, readAgentAccess } from "../../lib/agents";
import { OUTCOME_REASON_TEXT, TASK_CAPABILITIES, cancelBody, newIdempotencyKey, prepareBody, readTasks, readTaskSelection, verifyBody, type TaskCapability } from "../../lib/agent-tasks";
import { lessonVersionPage, parseTags } from "../../lib/lessons";
import { appendQuery, formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, ShortId, StateBadge } from "../ui";
import { AgentTaskOutcomeHistory } from "./agent-task-outcome-history";

function invalid(): ApiError {
  return new ApiError("The agent task response could not be verified.", 502, "INVALID_TASK_RESPONSE");
}

export function FindingAgentTasksPanel({ findingId }: { findingId: string }) {
  const { connection, sessionVersion } = useConnection();
  const pathname = usePathname();
  const search = useSearchParams();
  const selection = readTaskSelection(search);
  const historyParams = new URLSearchParams(search.toString());
  historyParams.delete("agentTaskId");
  return <AgentTasksWorkspace key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type, connection?.actor.actor_id, connection?.actor.role, findingId, selection.id, selection.invalid])}
    findingId={findingId} selection={selection} historyHref={`${appendQuery(pathname, historyParams)}#agent-tasks-${findingId}`} />;
}

function AgentTasksWorkspace({ findingId, selection, historyHref }: { findingId: string; selection: ReturnType<typeof readTaskSelection>; historyHref: string }) {
  const { connection, send } = useConnection();
  const selected = selection.id !== null || selection.invalid;
  const curate = !selected && canViewAgents(connection?.actor.role, connection?.actor.actor_type);
  const query = new URLSearchParams({ findingId });
  if (selection.id) query.set("taskId", selection.id);
  const tasks = useApiQuery<unknown>(selection.invalid ? null : `/api/v1/agent-tasks?${query}`);
  const data = tasks.data === null ? null : readTasks(tasks.data, findingId, selection.id);
  const access = useApiQuery<unknown>(curate ? "/api/v1/agents" : null);
  const agents = (access.data === null ? null : readAgentAccess(access.data))?.identities.filter((item) => !item.revokedAt && item.canUseTools) ?? [];
  const [agent, setAgent] = useState("");
  const [capabilities, setCapabilities] = useState<TaskCapability[]>(["read_repository", "create_change_branch", "open_pull_request"]);
  const [tags, setTags] = useState("");
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [historyTask, setHistoryTask] = useState<string | null>(selection.id);
  const { pending, run: operate } = useApiOperation();

  const run = (path: string, body: Record<string, unknown>, done: string) => {
    if (pending) return;
    setMessage(null);
    void operate(signal => send<unknown>(path, body, signal), {
      onSuccess: () => setMessage({ tone: "ok", text: done }),
      onError: error => setMessage({ tone: "error", text: error.message }),
      onSettled: tasks.reload,
    });
  };

  const prepare = () => {
    const tagList = tags.trim() ? parseTags(tags) : [];
    if (!agent || tagList === null || capabilities.length === 0) {
      setMessage({ tone: "error", text: "Choose an agent, at least one capability and valid lesson tags." });
      return;
    }
    void run("/api/v1/agent-tasks", prepareBody(findingId, agent, capabilities, tagList, newIdempotencyKey()),
      "Prepared. The agent can read the context and act only within the listed capabilities for 72 hours.");
  };

  return <section className="section" aria-labelledby={`agent-tasks-${findingId}`}>
    <div className="section-heading"><h2 id={`agent-tasks-${findingId}`}>{selected ? "Retained agent task" : "Agent remediation"}</h2>
      {selected ? <Link href={historyHref}>All agent tasks</Link> : <span className="muted">A task prepares bounded context; only a rescan proves a fix</span>}
    </div>
    {selection.invalid && <p role="alert">The link must identify exactly one valid agent task.</p>}
    <AsyncState loading={tasks.loading} error={tasks.error ?? (!tasks.loading && tasks.data !== null && !data ? invalid() : null)} onRetry={tasks.reload}
      empty={data?.length === 0} emptyMessage="No agent task for this finding." />
    {data && data.length > 0 && <ul className="stack">
      {data.map((task) => <li key={task.taskId}>
        <StateBadge state={task.status} /> Task <ShortId value={task.taskId} /> for agent <ShortId value={task.agentIdentityId} /> at <code className="code">{task.baseRevision.slice(0, 10)}</code>
        <p className="muted">{task.capabilities.map(humanize).join(", ")} · until {formatTimestamp(task.expiresAt)} · {task.lessonCount} lesson{task.lessonCount === 1 ? "" : "s"}</p>
        {task.attribution && <p className="muted">Worked on by {task.attribution.provider} {task.attribution.model} via {task.attribution.harness}{task.attribution.harnessVersion ? ` ${task.attribution.harnessVersion}` : ""}</p>}
        {(task.branchName || task.pullRequest) && <p>{task.branchName && <>Branch <code className="code">{task.branchName}</code> </>}{task.pullRequest && <>{task.branchName ? "· " : ""}PR {task.pullRequest.fullName} #{task.pullRequest.number}</>}</p>}
        {selected && task.lessonReferences !== null && <div>
          <h3>Lesson versions supplied to this task</h3>
          {task.lessonReferences.length === 0 ? <p>No attributed lesson use was recorded.</p> : <ul>
            {task.lessonReferences.map(reference => {
              const href = lessonVersionPage(reference.lessonId, reference.version);
              return href && <li key={`${reference.lessonId}:${reference.version}:${reference.purpose}`}>
                <Link href={href} prefetch={false}>Lesson <ShortId value={reference.lessonId} /> v{reference.version}</Link>
                {reference.purpose === "task_preparation" ? " · Task preparation" : " · Agent request"}
              </li>;
            })}
          </ul>}
        </div>}
        {task.latestOutcome && <p>Outcome: <StateBadge state={task.latestOutcome.result} />
          <span className="muted"> — {task.latestOutcome.reason ? OUTCOME_REASON_TEXT[task.latestOutcome.reason] ?? humanize(task.latestOutcome.reason) : "decided by the rescan of the pull request head"} · {formatTimestamp(task.latestOutcome.recordedAt)}</span></p>}
        <button type="button" className="button button--quiet" aria-expanded={historyTask === task.taskId} onClick={() => setHistoryTask(value => value === task.taskId ? null : task.taskId)}>{historyTask === task.taskId ? 'Hide verification history' : 'Show verification history'}</button>
        {historyTask === task.taskId && <AgentTaskOutcomeHistory taskId={task.taskId} findingId={findingId} />}
        {curate && task.status !== "prepared" && <button type="button" className="button button--quiet" disabled={pending}
          onClick={() => void run(`/api/v1/agent-tasks/${task.taskId}/outcomes`, verifyBody(), "Verified from retained scans; the attempt is recorded.")}>Verify from evidence</button>}
        {curate && (task.status === "prepared" || task.status === "started") && <button type="button" className="button button--quiet" disabled={pending}
          onClick={() => void run(`/api/v1/agent-tasks/${task.taskId}/cancel`, cancelBody(task.version), "Cancelled. Linked branches and pull requests stay as they are.")}>Cancel task</button>}
      </li>)}
    </ul>}
    {message && <p role={message.tone === "error" ? "alert" : "status"}>{message.text}</p>}
    {curate && <form className="stack" onSubmit={(event) => { event.preventDefault(); prepare(); }}>
      <div className="field"><label htmlFor={`agent-${findingId}`}>Agent identity</label>
        <select id={`agent-${findingId}`} className="control-input" value={agent} disabled={pending} onChange={(event) => setAgent(event.target.value)}>
          <option value="">Choose…</option>
          {agents.map((item) => <option key={item.identityId} value={item.identityId}>{item.name}</option>)}
        </select></div>
      <fieldset className="stack" disabled={pending}><legend>Capabilities</legend>
        {TASK_CAPABILITIES.map((item) => <label key={item}><input type="checkbox" checked={capabilities.includes(item)}
          onChange={(event) => setCapabilities(event.target.checked ? [...capabilities, item] : capabilities.filter((value) => value !== item))} /> {humanize(item)}</label>)}
        <p className="muted">Merging, approving exceptions and changing policy are never granted.</p>
      </fieldset>
      <div className="field"><label htmlFor={`agent-tags-${findingId}`}>Lesson tags (optional)</label>
        <input id={`agent-tags-${findingId}`} className="control-input" value={tags} disabled={pending} onChange={(event) => setTags(event.target.value)} placeholder="python, docker" /></div>
      <button type="submit" className="button button--primary" disabled={pending}>Prepare agent task</button>
    </form>}
  </section>;
}
