"use client";

import Link from "next/link";

import { ApiError } from "../../lib/api";
import {
  ATTENTION_COPY, ATTENTION_SECTIONS, attentionApiPath, attentionItemHref, attentionTone, formatUtc,
  readOverviewAttention, summarizeAttention,
  type AttentionSectionName, type OverviewAttentionDTO,
} from "../../lib/overview-attention";
import type { PostureWindowDays } from "../../lib/types";
import { humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState } from "../ui";

function invalidResponse(): ApiError {
  return new ApiError("The overview response could not be verified.", 502, "INVALID_OVERVIEW_RESPONSE");
}

function UtcTime({ value }: { value: string }) {
  return <time dateTime={value}>{formatUtc(value)}</time>;
}

function ItemText({ name, item }: { name: AttentionSectionName; item: Record<string, unknown> }) {
  switch (name) {
    case "expiredExceptions":
      return <>{humanize(String(item.kind))} exception expired <UtcTime value={String(item.expiresAt)} /></>;
    case "failedGates":
      return <>{String(item.repositoryFullName)} #{String(item.number)} blocked
        {item.status === "evidence_missing" ? " (evidence missing)" : ""}
        {typeof item.decidedAt === "string" && <> · <UtcTime value={item.decidedAt} /></>}</>;
    case "failedScans":
      return <>Scan failed{typeof item.stage === "string" ? ` at ${humanize(item.stage)}` : ""} · <UtcTime value={String(item.createdAt)} /></>;
    case "verifiedFixes":
      return <>Fix verified <UtcTime value={String(item.verifiedAt)} /></>;
  }
}

function SignalCard({ name, data }: { name: AttentionSectionName; data: OverviewAttentionDTO }) {
  const copy = ATTENTION_COPY[name];
  const section = data[name];
  const summary = summarizeAttention(name, section, data.staleAfterDays);
  const titleId = `overview-signal-${name}`;
  return <section className="overview-signal" data-status={summary.status} aria-labelledby={titleId}>
    <h3 id={titleId}>{copy.title}</h3>
    <p className="overview-signal__value">
      <span className="overview-signal__count" aria-hidden={summary.status === "unknown" ? true : undefined}>{summary.value}</span>
      {summary.status === "unknown" && <span className="sr-only">Count unknown</span>}
      <span className="state-badge" data-state-tone={attentionTone(name, summary.status)}>
        <span className="state-badge__marker" aria-hidden="true" />{summary.label}
      </span>
    </p>
    <p className="overview-signal__scope muted">{copy.scope(data.windowDays)}</p>
    <p className="overview-signal__detail">{summary.detail}</p>
    {section.sourceAt !== null && summary.status !== "unknown" && name !== "expiredExceptions" &&
      <p className="overview-signal__source muted">Newest {copy.staleSource}: <UtcTime value={section.sourceAt} /></p>}
    {section.items.length > 0 && <ul className="overview-signal__items" aria-label={`Newest ${copy.title.toLowerCase()}`}>
      {section.items.map((item) => {
        const row = item as unknown as Record<string, unknown>;
        return <li key={attentionItemHref(name, row)}><Link href={attentionItemHref(name, row)}><ItemText name={name} item={row} /></Link></li>;
      })}
    </ul>}
    <Link className="overview-signal__list" href={copy.listHref}>{copy.listLabel} <span aria-hidden="true">→</span></Link>
  </section>;
}

export function OverviewSignals({ windowDays }: { windowDays: PostureWindowDays }) {
  const { connection } = useConnection();
  const query = useApiQuery<unknown>(attentionApiPath(windowDays));
  const data = !connection || query.loading || query.error || query.data === null
    ? null : readOverviewAttention(query.data, connection.organisation.id, windowDays);
  const error = query.error ?? (connection && !query.loading && query.data !== null && !data ? invalidResponse() : null);

  return <section className="section" aria-labelledby="overview-signals-title">
    <div className="section-heading">
      <h2 id="overview-signals-title">Exceptions, gates, scans and fixes</h2>
      {data && <span className="muted">Assessed <time dateTime={data.assessedAt}>{formatUtc(data.assessedAt)}</time> · stale after {data.staleAfterDays} days</span>}
    </div>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && <div className="overview-signals">
      {ATTENTION_SECTIONS.map((name) => <SignalCard key={name} name={name} data={data} />)}
    </div>}
  </section>;
}
