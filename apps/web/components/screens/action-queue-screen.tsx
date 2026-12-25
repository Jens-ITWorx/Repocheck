"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";

import { ApiError } from "../../lib/api";
import { downloadCsv } from "../../lib/csv";
import type { FindingScopeOption } from "../../lib/finding-scope";
import { riskEvaluationPage } from "../../lib/risk-evaluation";
import {
  actionQueueApiPath, actionQueueCursorParams, actionQueueFindingParams, actionQueueFindingPath, actionQueueFindingsPage, actionQueuePageCsv, actionQueuePostureReturnPath, actionQueueSelectionParams, findingSlaQueuePage, formatSlaAge,
  readActionQueue, readActionQueueSearch, readFindingSla, SLA_QUEUE_RISK_BANDS, SLA_QUEUE_STATUSES, slaClock, slaRemainingText, slaStatusDescription, slaStatusLabel,
  verifyRetainedSlaPolicy,
  type ActionQueueSearch,
} from "../../lib/sla";
import type { ActionQueueDTO, SlaPolicyReferenceDTO, SlaStatus } from "../../lib/types";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { ScopeFilter, scopeOption } from "../scope-filter";
import { AsyncState, PageHeader, Pagination, RiskBadge, ShortId } from "../ui";
import { RiskBandHelp } from "../getting-started";

function invalidResponse(): ApiError {
  return new ApiError("The SLA response could not be verified.", 502, "INVALID_SLA_RESPONSE");
}

function downloadQueuePage(data: ActionQueueDTO) {
  const stamp = data.assessedAt.slice(0, 19).replaceAll(':', '').replace('T', '-');
  downloadCsv(actionQueuePageCsv(data), `repocheck-action-queue-page-${stamp}Z.csv`);
}

function SlaStatusBadge({ status }: { status: SlaStatus }) {
  const tone = status === "overdue" ? "severe" : status === "due" ? "warning" : status === "on_track" ? "verified" : "neutral";
  return <span className="state-badge" data-state-tone={tone}>{slaStatusLabel(status)}</span>;
}

function PolicyReference({ policy, projectId }: { policy: SlaPolicyReferenceDTO | null; projectId: string | null }) {
  const { connection, sessionVersion } = useConnection();
  if (!policy) return <span className="muted">No active SLA policy</span>;
  return <>
    <strong>{policy.version}</strong><p>Policy criticality: {humanize(policy.criticality)}</p>
    <p>Version <ShortId value={policy.versionId} /></p>
    <code className="code">{policy.contentDigest}</code>
    {projectId && connection && <RetainedPolicyTargets key={JSON.stringify([sessionVersion, connection.organisation.id, projectId, policy])}
      organisationId={connection.organisation.id} projectId={projectId} policy={policy} />}
  </>;
}

function RetainedPolicyTargets({ organisationId, projectId, policy }: { organisationId: string; projectId: string; policy: SlaPolicyReferenceDTO }) {
  const { request } = useConnection();
  const { pending, run } = useApiOperation();
  const [targets, setTargets] = useState<Awaited<ReturnType<typeof verifyRetainedSlaPolicy>>>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const verify = () => {
    setError(null);
    void run(async signal => {
      const result = await request<unknown>(`/api/v1/projects/${projectId}/sla-policy/versions/${policy.versionId}`, signal);
      const days = await verifyRetainedSlaPolicy(result, organisationId, projectId, policy);
      if (!days) throw invalidResponse();
      return days;
    }, { onSuccess: setTargets, onError: setError });
  };
  return <div>
    <button type="button" className="button button--quiet" disabled={pending}
      onClick={() => targets ? setTargets(null) : verify()}>{targets ? 'Hide recorded SLA targets' : 'Verify recorded SLA targets'}</button>
    <AsyncState loading={pending} error={error} onRetry={verify} />
    {targets && <dl className="key-values" aria-label="Verified recorded SLA targets">{Object.entries(targets).map(([band, days]) => (
      <div key={band}><dt>{humanize(band)}</dt><dd>{days} {days === 1 ? 'day' : 'days'}</dd></div>
    ))}</dl>}
  </div>;
}

function RecordedRiskLink({ findingId, evaluationId, origin }: {
  findingId: string; evaluationId: string | null; origin?: Pick<URLSearchParams, "getAll">;
}) {
  const href = riskEvaluationPage(findingId, evaluationId, null, origin);
  return href && evaluationId
    ? <Link href={href} target="_blank" rel="noopener" prefetch={false}>Recorded risk evaluation <ShortId value={evaluationId} /> (opens in a new tab)</Link>
    : <span>No evaluation available</span>;
}

/** Elapsed share of the SLA window at the server's assessment time; the status badge stays the authority. */
function SlaClockBar({ firstSeenAt, deadlineAt, assessedAt, status }: { firstSeenAt: string; deadlineAt: string | null; assessedAt: string; status: SlaStatus }) {
  const clock = slaClock(firstSeenAt, deadlineAt, assessedAt);
  if (!clock) return null;
  return <span className="sla-clock" data-sla={status}>
    <span className="sla-clock__track" aria-hidden="true"><span style={{ width: `${Math.min(100, clock.used * 100)}%` }} /></span>
    <span className="sla-clock__text">{slaRemainingText(clock)}</span>
  </span>;
}

const queueColumns = {
  finding: "Finding / project",
  status: "SLA status",
  age: "Age at assessment",
  deadline: "Deadline",
  risk: "Evaluated risk",
  policy: "SLA policy reference",
};

function MobileLabel({ column }: { column: keyof typeof queueColumns }) {
  return <span className="action-table__label" aria-hidden="true">{queueColumns[column]}</span>;
}

/** Presentational rows receive only the validated server projection. */
function ActionQueueResults({ data, search }: { data: ActionQueueDTO; search: ActionQueueSearch }) {
  const origin = actionQueueFindingParams(search);
  return <>
    <p className="muted">Assessed {formatTimestamp(data.assessedAt)}. All pages in this cursor sequence use this server assessment time. Finding links open current detail.</p>
    <AsyncState loading={false} error={null} empty={data.items.length === 0}
      emptyMessage={data.nextCursor ? "No matches in this bounded page. Continue to the next page to check remaining findings." : "No matching active findings were returned for this page."} />
    {data.items.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Finding action queue">
      <table className="data-table record-table action-table" role="table">
        <caption>Server-assessed active findings, ordered by first seen and finding identifier</caption>
        <thead role="rowgroup"><tr role="row">
          {Object.values(queueColumns).map(label => <th key={label} role="columnheader" scope="col">{label}</th>)}
        </tr></thead>
        <tbody role="rowgroup">{data.items.map((item) => <tr role="row" key={item.findingId} data-sla={item.status}>
          <th role="rowheader" scope="row">
            <MobileLabel column="finding" />
            <Link href={actionQueueFindingPath(item.findingId, search)} prefetch={false}><ShortId value={item.findingId} /></Link>
            <p>{item.projectId ? <Link href={`/projects/${item.projectId}`}>Project <ShortId value={item.projectId} /></Link> : "No project scope"}</p></th>
          <td role="cell">
            <MobileLabel column="status" />
            <SlaStatusBadge status={item.status} /><p className="muted">{slaStatusDescription(item.status)}</p></td>
          <td role="cell">
            <MobileLabel column="age" />
            {formatSlaAge(item.ageSeconds)}<p className="muted">First seen {formatTimestamp(item.firstSeenAt)}</p></td>
          <td role="cell">
            <MobileLabel column="deadline" />
            {item.deadlineAt ? formatTimestamp(item.deadlineAt) : "No deadline available"}
            <SlaClockBar firstSeenAt={item.firstSeenAt} deadlineAt={item.deadlineAt} assessedAt={data.assessedAt} status={item.status} /></td>
          <td role="cell">
            <MobileLabel column="risk" />
            {item.risk.status === "evaluated" ? <><RiskBadge band={item.risk.band} score={item.risk.score} /><p><RecordedRiskLink findingId={item.findingId} evaluationId={item.risk.evaluationId} origin={origin} /></p></> : "Risk not evaluated"}</td>
          <td role="cell">
            <MobileLabel column="policy" />
            <PolicyReference policy={item.policy} projectId={item.projectId} /></td>
        </tr>)}</tbody>
      </table>
    </div>}
  </>;
}

export function FindingSlaPanel({ findingId, origin }: { findingId: string; origin?: Pick<URLSearchParams, "getAll"> }) {
  const query = useApiQuery<unknown>(`/api/v1/findings/${findingId}/sla`);
  const data = query.loading || query.error || query.data === null ? null : readFindingSla(query.data, findingId);
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalidResponse() : null);
  return <section className="section" aria-labelledby="finding-sla-title" aria-busy={query.loading}>
    <div className="section-heading"><h2 id="finding-sla-title">Finding age and SLA</h2>
      <Link href={data ? findingSlaQueuePage(data) : "/actions"}>{data?.projectId ? 'Project action queue' : 'Action queue'}</Link>
    </div>
    <p className="muted">SLA uses an explicitly configured project policy and the original first-seen time. Reading or reloading this panel does not change risk, lifecycle or policy.</p>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && <>
      <SlaStatusBadge status={data.status} /><p>{slaStatusDescription(data.status)}</p>
      <dl className="key-values">
        <div><dt>Assessed</dt><dd>{formatTimestamp(data.assessedAt)}</dd></div>
        <div><dt>First seen</dt><dd>{formatTimestamp(data.firstSeenAt)}</dd></div>
        <div><dt>Age at assessment</dt><dd>{formatSlaAge(data.ageSeconds)}</dd></div>
        <div><dt>Deadline</dt><dd>{data.deadlineAt ? formatTimestamp(data.deadlineAt) : "No deadline available"}</dd></div>
        <div><dt>Operational state</dt><dd>{humanize(data.operationalState)}</dd></div>
        <div><dt>Evaluated risk</dt><dd>{data.risk.status === "evaluated" ? <RiskBadge band={data.risk.band} score={data.risk.score} /> : "Risk not evaluated"}</dd></div>
        <div><dt>Risk evaluation</dt><dd><RecordedRiskLink findingId={findingId} evaluationId={data.risk.evaluationId} origin={origin} /></dd></div>
        <div><dt>SLA policy reference</dt><dd><PolicyReference policy={data.policy} projectId={data.projectId} /></dd></div>
      </dl>
      <p className="muted">Policy criticality is SLA context; this panel does not recalculate the stored risk score.</p>
    </>}
  </section>;
}

export function ActionQueuePreview() {
  const search = readActionQueueSearch("status=overdue&limit=5");
  const query = useApiQuery<unknown>(actionQueueApiPath("status=overdue&limit=5"));
  const data = query.loading || query.error || query.data === null ? null : readActionQueue(query.data, search);
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalidResponse() : null);
  return <section className="section" aria-labelledby="overview-sla-title">
    <div className="section-heading"><h2 id="overview-sla-title">Overdue SLA actions</h2><Link href="/actions?status=overdue">Open action queue</Link></div>
    <p className="muted">A bounded preview of explicitly configured SLA deadlines. This page is not a total overdue count.</p>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && <>
      <p className="muted">Assessed {formatTimestamp(data.assessedAt)}</p>
      <AsyncState loading={false} error={null} empty={data.items.length === 0}
        emptyMessage={data.nextCursor ? "No matches in this preview page. Open the action queue to continue." : "No overdue findings were returned in this preview."} />
      {data.items.length > 0 && <ul className="stack">{data.items.map((item) => <li key={item.findingId}>
        <Link href={`/findings/${item.findingId}`}><ShortId value={item.findingId} /></Link>
        <span className="muted"> · deadline {formatTimestamp(item.deadlineAt)} · age {formatSlaAge(item.ageSeconds)}</span>
      </li>)}</ul>}
      {data.nextCursor && <p className="muted">More candidates remain. Continue in the <Link href="/actions?status=overdue">action queue</Link>.</p>}
    </>}
  </section>;
}

/** Project picker by name; the form is keyed by the URL, so a new search restores the selection. */
function QueueProjectFilter({ projectId }: { projectId: string }) {
  const { connection } = useConnection();
  const [selection, setSelection] = useState<FindingScopeOption | null>(() => scopeOption("projects", projectId));
  return <ScopeFilter resource="projects" organisationId={connection?.organisation.id} selection={selection} onSelect={setSelection} />;
}

export function ActionQueueScreen() {
  const router = useRouter();
  const rawSearch = useSearchParams().toString();
  const search = readActionQueueSearch(rawSearch);
  const query = useApiQuery<unknown>(actionQueueApiPath(rawSearch));
  const data = query.loading || query.error || query.data === null ? null : readActionQueue(query.data, search);
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalidResponse() : null);
  const navigate = (params: URLSearchParams) => router.push(`/actions?${params.toString()}`);
  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    navigate(actionQueueSelectionParams({ posture: search.error ? null : search.posture, projectId: String(form.get("projectId") ?? "").trim(),
      status: String(form.get("status") ?? ""), riskBand: String(form.get("riskBand") ?? ""), limit: String(form.get("limit") ?? "50") }));
  };
  const rejected = error?.status === 400 || error?.status === 422;
  const findingsPage = actionQueueFindingsPage(search);
  const posturePage = search.error ? null : actionQueuePostureReturnPath(search.posture);
  return <div className="workspace-page">
    <PageHeader compact title="Action queue"
      description="See which findings need attention and when they are due. Deadlines depend on the project’s SLA policy."
      actions={<>{posturePage && <Link className="button button--quiet" href={posturePage} prefetch={false}>Back to posture</Link>}
        <Link className="button button--quiet" href={findingsPage}>{findingsPage === '/findings' ? 'Findings' : 'Project findings'}</Link></>} />
    <section className="section" aria-labelledby="action-queue-filters-title">
      <div className="section-heading"><h2 id="action-queue-filters-title">Queue filters</h2></div>
      <form key={rawSearch} className="filter-bar" onSubmit={apply}>
        <QueueProjectFilter projectId={search.projectId} />
        <label className="field"><span>SLA status</span><select name="status" defaultValue={search.status}>
          <option value="">All active findings</option>{SLA_QUEUE_STATUSES.map((status) => <option key={status} value={status}>{slaStatusLabel(status)}</option>)}
        </select></label>
        <label className="field"><span>Current risk</span><select name="riskBand" defaultValue={search.riskBand}>
          <option value="">Any risk band</option>{SLA_QUEUE_RISK_BANDS.map((band) => <option key={band} value={band}>{band === "not_evaluated" ? "Risk not evaluated" : humanize(band)}</option>)}
        </select></label>
        <label className="field"><span>Rows per page</span><select name="limit" defaultValue={String(search.limit)}>
          {![25, 50, 100, 250].includes(search.limit) && <option value={search.limit}>{search.limit} (current)</option>}
          <option value="25">25</option><option value="50">50</option><option value="100">100</option><option value="250">250</option>
        </select></label>
        <button className="button button--primary" type="submit">Apply filters</button>
      </form>
      <p className="muted" id="action-queue-filter-help">Applying filters refreshes the queue. Each deadline is based on when the finding was first seen.</p>
      {search.error && <p role="alert">{search.error}</p>}
    </section>
    <nav className="sla-chips" aria-label="Filter by SLA status">
      {(["", ...SLA_QUEUE_STATUSES] as const).map((status) => {
        const active = search.status === status;
        return <Link key={status || "all"} className="sla-chip" data-sla={status || "all"} data-active={active ? "true" : undefined} aria-current={active ? "true" : undefined}
          href={`/actions?${actionQueueSelectionParams({ ...search, status }).toString()}`}>
          <span className="sla-chip__dot" aria-hidden="true" />{status ? slaStatusLabel(status) : "All active"}
        </Link>;
      })}
    </nav>
    <section className="section" aria-labelledby="action-queue-results-title" aria-busy={query.loading}>
      <div className="section-heading"><h2 id="action-queue-results-title">Queue</h2><div>
        {data && data.items.length > 0 && <button className="button button--quiet" type="button" onClick={() => downloadQueuePage(data)}>Download this page (CSV)</button>}
        <button className="button button--quiet" type="button" onClick={query.reload} disabled={query.loading || !!search.error}>Reload page</button>
      </div></div>
      <RiskBandHelp />
      {rejected ? <div className="async-state async-state--error" role="alert">
        <div><h3>The queue request was rejected</h3><p>Apply the filters to discard an expired, stale or incompatible cursor and start a new assessment.</p></div>
        <button className="button button--quiet" type="button" onClick={() => navigate(actionQueueCursorParams(search, null))}>First page</button>
      </div> : <AsyncState loading={query.loading} error={error} onRetry={query.reload} />}
      {data && <ActionQueueResults data={data} search={search} />}
      <Pagination nextCursor={data?.nextCursor ?? null}
        onNext={() => { if (data?.nextCursor) navigate(actionQueueCursorParams(search, data.nextCursor)); }}
        onReset={search.cursor && !search.error && !rejected ? () => navigate(actionQueueCursorParams(search, null)) : undefined}
        loading={query.loading} />
    </section>
  </div>;
}
