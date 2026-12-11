"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { findingAgentTaskPage } from "../../lib/agent-tasks";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import { CAVEAT_TEXT, DEPRECATION_REASONS, canCurate, deprecateBody, lessonVersionPage, readConvergence, readLesson, readLessonVersionDetail, readLessonVersionSelection, readLessonVersionTaskPage, readOutcomes, reviewBody } from "../../lib/lessons";
import type { ConvergenceScene, LessonOutcomes } from "../../lib/lessons";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, Pagination, ShortId, StateBadge } from "../ui";
import { LessonVersionEditor } from "./lesson-version-editor";

function invalid(): ApiError {
  return new ApiError("The lesson response could not be verified.", 502, "INVALID_LESSON_RESPONSE");
}

export function LessonScreen({ lessonId }: { lessonId: string }) {
  const { connection, sessionVersion } = useConnection();
  return <LessonWorkspace key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type, connection?.actor.actor_id, connection?.actor.role, lessonId])} lessonId={lessonId} />;
}

function LessonWorkspace({ lessonId }: { lessonId: string }) {
  const { connection, send } = useConnection();
  const selection = readLessonVersionSelection(useSearchParams());
  const selected = selection.version !== null || selection.invalid;
  const lessonPath = `/api/v1/lessons/${lessonId}`;
  const query = useApiQuery<unknown>(selection.invalid ? null : selection.version === null ? lessonPath : `${lessonPath}?version=${selection.version}`);
  const data = !selected ? readLesson(query.data, lessonId) : null;
  const retained = selection.version === null ? null : readLessonVersionDetail(query.data, lessonId, selection.version);
  const details = retained ?? data;
  const outcomesQuery = useApiQuery<unknown>(selected ? null : `/api/v1/lessons/${lessonId}/outcomes`);
  const outcomes = outcomesQuery.data === null ? null : readOutcomes(outcomesQuery.data, lessonId);
  const sceneQuery = useApiQuery<unknown>(selected ? null : `/api/v1/lessons/${lessonId}/convergence`);
  const scene = sceneQuery.data === null ? null : readConvergence(sceneQuery.data, lessonId);
  const curate = !selected && canCurate(connection?.actor.role, connection?.actor.actor_type);
  const me = connection?.actor.actor_id ?? null;
  const [reason, setReason] = useState<(typeof DEPRECATION_REASONS)[number]>("practice_changed");
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const { pending, run } = useApiOperation();

  const act = (path: string, body: Record<string, unknown>, done: string, validate?: (response: unknown) => boolean, reloadOnFailure = true) => {
    if (pending) return;
    setMessage(null);
    let completed = false;
    void run(signal => send<unknown>(path, body, signal), {
      onSuccess: response => { if (validate && !validate(response)) throw invalid(); completed = true; setMessage({ tone: "ok", text: done }); },
      onError: error => setMessage({ tone: "error", text: error.message }),
      onSettled: () => { if (completed || reloadOnFailure) query.reload(); },
    });
  };

  const proposed = data?.versions.find((item) => item.status === "proposed") ?? null;
  const versions = retained ? [retained.version] : data?.versions ?? [];
  return <div className="workspace-page">
    <PageHeader eyebrow="Security lesson" title={details?.key ?? "Lesson"}
      description={selected ? undefined : "A reviewed recommendation with its full version history. Earlier versions stay visible with how often they were served."}
      actions={selected ? <Link className="button button--quiet" href={`/lessons/${lessonId}`}>All versions</Link> : <><button type="button" className="button button--quiet" disabled={pending} onClick={() => { setMessage(null); query.reload(); }}>Reload lesson</button><Link className="button button--quiet" href={`/nexus/learning?lesson=${lessonId}`}>Explore Learning Convergence</Link><Link className="button button--quiet" href="/lessons">All lessons</Link></>} />
    {selection.invalid && <p role="alert">The link must identify one valid lesson version.</p>}
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !details ? invalid() : null)} onRetry={query.reload} />
    {data && <>
      {message && <p role={message.tone === "error" ? "alert" : "status"}>{message.text}</p>}
      {curate && <LessonVersionEditor lesson={data} pending={pending} onPropose={(body, expectedVersion) => act(`/api/v1/lessons/${lessonId}/versions`, body, 'New version proposed. The existing active version remains in use until independent approval.', response => {
        const updated = readLesson(response, lessonId), next = updated?.versions.at(-1);
        return !!updated && updated.key === data.key && updated.projectId === data.projectId && next?.version === expectedVersion + 1 && next.status === 'proposed' && next.authorUserId === me && next.reviewedByUserId === null;
      }, false)} />}
      {curate && proposed && <section className="section" aria-labelledby="lesson-review-title">
        <div className="section-heading"><h2 id="lesson-review-title">Review version {proposed.version}</h2></div>
        {proposed.authorUserId === me ? <p className="muted">You proposed this version, so someone else must review it.</p> : <div className="stack">
          {proposed.evidence.length === 0 && <p role="note">This version has no evidence and can only be rejected.</p>}
          <button type="button" className="button button--primary" disabled={pending || proposed.evidence.length === 0}
            onClick={() => void act(`/api/v1/lessons/${lessonId}/review`, reviewBody(proposed.version, true), "Approved: this version is now served.")}>Approve and activate</button>
          <button type="button" className="button button--quiet" disabled={pending}
            onClick={() => void act(`/api/v1/lessons/${lessonId}/review`, reviewBody(proposed.version, false), "Rejected.")}>Reject</button>
        </div>}
      </section>}
      {curate && data.activeVersion && <section className="section" aria-labelledby="lesson-deprecate-title">
        <div className="section-heading"><h2 id="lesson-deprecate-title">Deprecate</h2><span className="muted">Stops serving it; history stays</span></div>
        <form className="filter-bar" onSubmit={(event) => { event.preventDefault(); void act(`/api/v1/lessons/${lessonId}/deprecate`, deprecateBody(reason), "Deprecated."); }}>
          <div className="field"><label htmlFor="lesson-reason">Reason</label>
            <select id="lesson-reason" className="control-input" value={reason} onChange={(event) => setReason(event.target.value as (typeof DEPRECATION_REASONS)[number])}>
              {DEPRECATION_REASONS.map((item) => <option key={item} value={item}>{humanize(item)}</option>)}
            </select></div>
          <button type="submit" className="button button--quiet" disabled={pending}>Deprecate active version</button>
        </form>
      </section>}
      <section className="section" aria-labelledby="lesson-outcomes-title">
        <div className="section-heading"><h2 id="lesson-outcomes-title">Outcomes</h2><span className="muted">Descriptive, not causal</span></div>
        <AsyncState loading={outcomesQuery.loading} error={outcomesQuery.error ?? (!outcomesQuery.loading && outcomesQuery.data !== null && !outcomes ? invalidOutcomes() : null)} onRetry={outcomesQuery.reload} />
        {outcomes && <OutcomesView outcomes={outcomes} lessonId={lessonId} />}
      </section>
      <section className="section" aria-labelledby="lesson-convergence-title">
        <div className="section-heading"><h2 id="lesson-convergence-title">Learning convergence</h2><span className="muted">History, lesson and later agent tasks</span></div>
        <AsyncState loading={sceneQuery.loading} error={sceneQuery.error ?? (!sceneQuery.loading && sceneQuery.data !== null && !scene ? invalidOutcomes() : null)} onRetry={sceneQuery.reload} />
        {scene && <ConvergenceView scene={scene} />}
      </section>
    </>}
    {details && <section className="section" aria-labelledby="lesson-versions-title">
        <div className="section-heading"><h2 id="lesson-versions-title">{selected ? "Retained version" : "Versions"}</h2><span className="muted">{details.scope === "project" ? "Project lesson" : "Organisation lesson"}</span></div>
        <ol className="stack" reversed>
          {[...versions].reverse().map((item) => <li key={item.version}>
            <h3>v{item.version} · {item.title} <StateBadge state={item.status} /></h3>
            <p><strong>Problem.</strong> {item.problem}</p>
            <p><strong>Instruction.</strong> {item.instruction}</p>
            <p className="muted">Applies to {item.appliesTo.join(", ")} · {item.confidence} confidence · served {item.uses} time{item.uses === 1 ? "" : "s"}
              {item.contradicts.length > 0 ? ` · contradicts ${item.contradicts.join(", ")}` : ""}</p>
            {Object.keys(item.feedback).length > 0 && <p className="muted">Feedback: {Object.entries(item.feedback).map(([kind, total]) => `${total} ${humanize(kind).toLowerCase()}`).join(" · ")} (never changes the lesson by itself)</p>}
            {item.evidence.length > 0 && <p className="inline-links">{item.evidence.map((ref) => ref.kind === "finding"
              ? <Link key={ref.id} href={`/findings/${ref.id}`}>Finding <ShortId value={ref.id} /></Link>
              : <span key={ref.id}>{humanize(ref.kind)} <ShortId value={ref.id} /></span>)}</p>}
            <p className="muted">Proposed {formatTimestamp(item.createdAt)}; {item.status} since {formatTimestamp(item.statusChangedAt)}</p>
          </li>)}
        </ol>
      </section>}
    {retained && <LessonVersionTasks key={`${lessonId}:${retained.version.version}`} lessonId={lessonId} version={retained.version.version} />}
  </div>;
}

function LessonVersionTasks({ lessonId, version }: { lessonId: string; version: number }) {
  const [open, setOpen] = useState(false);
  const [before, setBefore] = useState<string | null>(null);
  const params = new URLSearchParams({ version: String(version) });
  if (before) params.set("before", before);
  const tasks = useApiQuery<unknown>(open ? `/api/v1/lessons/${lessonId}/outcomes?${params}` : null);
  const page = readLessonVersionTaskPage(tasks.data, lessonId, version, before);
  const error = tasks.error ?? (tasks.data !== null && !page ? invalidOutcomes() : null);
  return <details className="section" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Tasks that received version {version}</summary>
    {open && <>
      <AsyncState loading={tasks.loading} error={error} onRetry={tasks.reload}
        empty={page?.items.length === 0} emptyMessage="No attributed tasks on this page." />
      {page && <ul className="stack">{page.items.map(task => {
          const href = findingAgentTaskPage(task.findingId, task.taskId);
          return <li key={task.taskId}>
            {href && <Link href={href} prefetch={false}>Task <ShortId value={task.taskId} /></Link>}
            <span className="muted"> · Created {formatTimestamp(task.createdAt)} · {task.purposes.map(purpose => purpose === "task_preparation" ? "Task preparation" : "Agent request").join(", ")}</span>
          </li>;
        })}</ul>}
      {(page || before) && <Pagination nextCursor={page?.nextBefore ?? null} loading={tasks.loading}
        onNext={() => { if (page?.nextBefore) setBefore(page.nextBefore); }} onReset={before ? () => setBefore(null) : undefined} />}
    </>}
  </details>;
}

function invalidOutcomes(): ApiError {
  return new ApiError("The lesson outcomes could not be verified.", 502, "INVALID_LESSON_RESPONSE");
}

const RESULT_TEXT = { fixed: "Fixed (verified)", not_fixed: "Not fixed", inconclusive: "Inconclusive" } as const;

function plural(total: number, word: string): string {
  return `${total} ${word}${total === 1 ? "" : "s"}`;
}

function OutcomesView({ outcomes, lessonId }: { outcomes: LessonOutcomes; lessonId: string }) {
  const recurrence = outcomes.recurrence;
  return <div className="stack">
    <p role="note">{outcomes.notice}</p>
    <ul className="muted">{outcomes.caveats.map((caveat) => <li key={caveat}>{CAVEAT_TEXT[caveat]}</li>)}</ul>
    <p className="muted">Patterns: {outcomes.patterns.length === 0 ? "none (no rule pattern in the evidence)" : outcomes.patterns.map((item) => `${item.patternKey} (from ${item.source})`).join(", ")}</p>
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Outcomes per lesson version"><table className="data-table">
      <caption>Use and verified outcome per lesson version</caption>
      <thead><tr><th scope="col">Version</th><th scope="col">Uses</th><th scope="col">Served tasks</th><th scope="col">Verified fixed</th><th scope="col">Not fixed</th><th scope="col">Inconclusive or none</th><th scope="col">Pattern reintroduced</th></tr></thead>
      <tbody>{outcomes.versions.map((item) => <tr key={item.version}>
        <th scope="row">v{item.version} · {humanize(item.status)}</th>
        <td>{item.uses.total} ({item.uses.taskPreparation} in task context, {item.uses.agentRequest} requested by agents, {item.uses.unattributedUser + item.uses.unattributedService} not tied to a task)</td>
        <td>{item.tasks.total}{item.tasks.notStarted ? ` (${item.tasks.notStarted} not started)` : ""}</td>
        <td>{item.tasks.fixed}</td>
        <td>{item.tasks.notFixed}</td>
        <td>{item.tasks.inconclusive + item.tasks.noOutcome}</td>
        <td>{item.tasks.patternReintroduced}</td>
      </tr>)}</tbody>
    </table></div>
    {outcomes.versions.some((item) => item.byAttribution.length > 0) && <div className="table-wrap" tabIndex={0} role="region" aria-label="Outcomes by agent attribution"><table className="data-table">
      <caption>By provider, model and harness (counts only below 10 tasks)</caption>
      <thead><tr><th scope="col">Version</th><th scope="col">Provider · model · harness</th><th scope="col">Tasks</th><th scope="col">Fixed</th><th scope="col">Not fixed</th><th scope="col">Inconclusive or none</th></tr></thead>
      <tbody>{outcomes.versions.flatMap((item) => item.byAttribution.map((group) => <tr key={`${item.version}:${group.provider}:${group.model}:${group.harness}`}>
        <td>v{item.version}</td>
        <th scope="row">{group.provider} · {group.model} · {group.harness}{group.smallSample ? " (small sample)" : ""}</th>
        <td>{group.tasks}</td><td>{group.fixed}</td><td>{group.notFixed}</td><td>{group.inconclusive + group.noOutcome}</td>
      </tr>))}</tbody>
    </table></div>}
    {recurrence.status === "measured"
      ? <p>Recurrence of these patterns in two equal windows around first activation: {formatTimestamp(recurrence.windowStart)} to {formatTimestamp(recurrence.activatedAt)}, and from then to {formatTimestamp(recurrence.windowEnd)}:
        {" "}before {plural(recurrence.before.newFindings, "new finding")} and {plural(recurrence.before.regressions, "regression")};
        {" "}after {plural(recurrence.after.newFindings, "new finding")} and {plural(recurrence.after.regressions, "regression")}.
        {recurrence.smallSample ? " Too few to compare." : ""}</p>
      : <p className="muted">Recurrence is not measured: {recurrence.reason === "no_pattern" ? "the lesson has no rule pattern" : "the lesson was never active"}.</p>}
    <p className="muted">Prevented recurrences are not shown: only a controlled experiment could show that.</p>
    {outcomes.tasks.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Agent tasks that received this lesson"><table className="data-table">
      <caption>Recent agent tasks that received this lesson{outcomes.tasksTruncated ? " (latest 50)" : ""}</caption>
      <thead><tr><th scope="col">Task</th><th scope="col">Version</th><th scope="col">How</th><th scope="col">Agent</th><th scope="col">Latest verified outcome</th><th scope="col">Pattern reintroduced</th></tr></thead>
      <tbody>{outcomes.tasks.map((task) => <tr key={`${task.taskId}:${task.version}`}>
        <th scope="row"><Link href={findingAgentTaskPage(task.findingId, task.taskId) ?? `/findings/${task.findingId}`} prefetch={false}>Task <ShortId value={task.taskId} /></Link></th>
        <td><Link href={lessonVersionPage(lessonId, task.version) ?? `/lessons/${lessonId}`} prefetch={false}>v{task.version}</Link></td>
        <td>{task.purpose === "task_preparation" ? "Task context" : "Agent request"}</td>
        <td>{task.attribution ? `${task.attribution.provider} · ${task.attribution.model} · ${task.attribution.harness}` : "Not started"}</td>
        <td>{task.result ? RESULT_TEXT[task.result] : "None yet"}</td>
        <td>{task.patternReintroduced === null ? "Unknown" : task.patternReintroduced ? "Yes" : "No"}</td>
      </tr>)}</tbody>
    </table></div>}
  </div>;
}

const CLUSTER_TEXT = { "cluster:history": "Historical findings", "cluster:knowledge": "Candidate and lesson", "cluster:uses": "Later agent tasks" } as const;
const EDGE_TEXT = { derived_from: "is derived from", supersedes: "supersedes", supplied_to: "was supplied to", remediates: "remediates" } as const;

function ConvergenceView({ scene }: { scene: ConvergenceScene }) {
  const labels = new Map(scene.nodes.map((node) => [node.id, node.label]));
  return <div className="stack">
    {scene.partial && <p role="note">This is a bounded part of the history, not the full set.</p>}
    {(Object.keys(CLUSTER_TEXT) as (keyof typeof CLUSTER_TEXT)[]).map((cluster) => {
      const members = scene.nodes.filter((node) => node.clusterId === cluster);
      return <div key={cluster}>
        <h3>{CLUSTER_TEXT[cluster]} ({members.length})</h3>
        {members.length === 0 ? <p className="muted">None.</p> : <ul>{members.map((node) => {
          const taskHref = node.kind === "agent_run" && node.id.startsWith("node:agent_run:") && node.detailHref?.startsWith("/findings/")
            ? findingAgentTaskPage(node.detailHref.slice("/findings/".length), node.id.slice("node:agent_run:".length)) : null;
          const href = taskHref ?? node.detailHref;
          return <li key={node.id}>
          {href ? <Link href={href} prefetch={taskHref ? false : undefined}>{node.label}</Link> : node.label}
          {" "}<span className="muted">· {humanize(node.semanticState)}{node.flags.length ? ` · ${node.flags.map(humanize).join(", ")}` : ""}</span>
          </li>;
        })}</ul>}
      </div>;
    })}
    <details><summary>{plural(scene.edges.length, "verified relationship")}</summary>
      <ul>{scene.edges.map((edge) => <li key={`${edge.kind}:${edge.source}:${edge.target}`}>{labels.get(edge.source)} {EDGE_TEXT[edge.kind]} {labels.get(edge.target)}</li>)}</ul>
    </details>
  </div>;
}
