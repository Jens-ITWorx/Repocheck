"use client";

import Link from "next/link";

import { ApiError } from "../../lib/api";
import { downloadCsv } from "../../lib/csv";
import {
  POSTURE_WINDOWS, freshnessDescription, postureApiPath, postureTrendCsv, postureTrendFindingPage,
  readSecurityPosture,
} from "../../lib/posture";
import type { PostureWindowDays, SecurityPostureDTO } from "../../lib/types";
import { actionQueuePage } from "../../lib/sla";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState } from "../ui";

function invalidResponse(): ApiError {
  return new ApiError("The posture response could not be verified.", 502, "INVALID_POSTURE_RESPONSE");
}

export function usePosture(windowDays: PostureWindowDays, projectId?: string) {
  const { connection } = useConnection();
  const query = useApiQuery<unknown>(postureApiPath(windowDays, projectId));
  const data = !connection || query.loading || query.error || query.data === null ? null : readSecurityPosture(query.data, projectId ?? null, connection.organisation.id, windowDays);
  const error = query.error ?? (connection && !query.loading && query.data !== null && !data ? invalidResponse() : null);
  return { query, data, error };
}

export function WindowLinks({ current, hrefFor }: { current: PostureWindowDays; hrefFor: (days: PostureWindowDays) => string }) {
  return <nav aria-label="Posture window" className="inline-links">
    {POSTURE_WINDOWS.map((days) => days === current
      ? <strong key={days} aria-current="true">{days} days</strong>
      : <Link key={days} href={hrefFor(days)}>{days} days</Link>)}
  </nav>;
}

export function QueueCount({ label, value, href, unknown = "Unknown" }: {
  label: string; value: number | null; href?: string; unknown?: string;
}) {
  const display = value === null ? unknown : value.toLocaleString();
  return href && value !== null && value > 0
    ? <Link href={href} prefetch={false} aria-label={`${label}: ${display}. Open action queue`}>{display}</Link>
    : display;
}

function Metric({ label, value, href }: { label: string; value: number | null; href?: string }) {
  return <div className="metric"><span className="muted">{label}</span><strong>
    <QueueCount label={label} value={value} href={href} />
  </strong></div>;
}

function Basis({ data }: { data: SecurityPostureDTO }) {
  return <p className="muted">
    Assessed {formatTimestamp(data.assessedAt)}. Changes count distinct findings since {formatTimestamp(data.windowStart)} (UTC days).
    Each active finding counts once. Queue links open a new assessment with the matching filters.
  </p>;
}

function Incomplete({ data }: { data: SecurityPostureDTO }) {
  if (data.status === "complete") return null;
  const findings = new URLSearchParams({ state: 'active' });
  if (data.projectId) findings.set('projectId', data.projectId);
  return <p role="status" className="muted">
    Too many active findings to aggregate in one request. Active, risk and SLA counts are withheld rather than shown partially;
    use the <Link href={actionQueuePage(data.projectId, '', '', data)}>action queue</Link> and <Link href={`/findings?${findings}`}>Findings Explorer</Link>.
  </p>;
}

export function TrendTable({ data }: { data: SecurityPostureDTO }) {
  const peak = Math.max(1, ...data.trend.map((point) => Math.max(point.new, point.resolved, point.regressed)));
  const active = data.trend.filter((point) => point.new || point.resolved || point.regressed);
  return <details>
    <summary>Daily changes ({active.length} of {data.trend.length} days with changes)</summary>
    <button className="button button--quiet" type="button" onClick={() => {
      const scope = data.projectId ? 'project' : 'portfolio';
      downloadCsv(postureTrendCsv(data), `vulnweave-${scope}-trend-${data.assessedAt.slice(0, 10)}.csv`);
    }}>Download daily changes (CSV)</button>
    <div className="table-wrap"><table className="data-table posture-trend-table">
      <caption className="muted">Distinct findings per transition and UTC day</caption>
      <thead><tr><th scope="col">Day</th><th scope="col">New</th><th scope="col">Resolved</th><th scope="col">Regressed</th></tr></thead>
      <tbody>{data.trend.map((point) => <tr key={point.date}>
        <th scope="row">{point.date}</th>
        {(["new", "resolved", "regressed"] as const).map((kind) => <td key={kind}>
          {point[kind] > 0 ? <Link href={postureTrendFindingPage(data, point.date, kind)}
            prefetch={false} aria-label={`${point[kind]} ${kind} findings on ${point.date} UTC`}>{point[kind]}</Link> : 0}
          <span aria-hidden="true" className="trend-bar" style={{ inlineSize: `${(point[kind] / peak) * 4}rem` }} />
        </td>)}
      </tr>)}</tbody>
    </table></div>
  </details>;
}

export function ProjectPosture({ projectId, windowDays, hrefFor }: {
  projectId: string;
  windowDays: PostureWindowDays;
  hrefFor: (days: PostureWindowDays) => string;
}) {
  const { query, data, error } = usePosture(windowDays, projectId);
  const row = data?.projects[0] ?? null;
  return <section className="section" aria-labelledby="project-posture-title">
    <div className="section-heading">
      <h2 id="project-posture-title">Project posture</h2>
      <WindowLinks current={windowDays} hrefFor={hrefFor} />
    </div>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && row && <>
      <Incomplete data={data} />
      <section className="metrics-strip" aria-label="Project posture">
        <Metric label="Active findings" value={row.activeFindings} href={actionQueuePage(row.projectId, '', '', data)} />
        <Metric label="Immediate risk" value={row.byRiskBand?.immediate ?? null} href={actionQueuePage(row.projectId, '', 'immediate', data)} />
        <Metric label="Overdue" value={row.slaStatus?.overdue ?? null} href={actionQueuePage(row.projectId, 'overdue', '', data)} />
        <Metric label="Due within 24 hours" value={row.slaStatus?.due ?? null} href={actionQueuePage(row.projectId, 'due', '', data)} />
        <Metric label="No SLA policy" value={row.slaStatus?.not_configured ?? null} href={actionQueuePage(row.projectId, 'not_configured', '', data)} />
        <Metric label={`New (${data.windowDays} days)`} value={row.changes.new} />
        <Metric label={`Resolved (${data.windowDays} days)`} value={row.changes.resolved} />
      </section>
      <Basis data={data} />
      <p className="muted">
        {row.latestCompletedScanAt ? `Last completed scan ${formatTimestamp(row.latestCompletedScanAt)}. ` : ""}
        {freshnessDescription(row, data.staleAfterDays)}.
        {row.slaStatus && row.slaStatus.not_evaluated > 0 && ` ${row.slaStatus.not_evaluated} active findings have no risk evaluation yet.`}
        {" "}<Link href={actionQueuePage(row.projectId, '', '', data)}>Open the action queue</Link>.
      </p>
      <TrendTable data={data} />
    </>}
  </section>;
}
