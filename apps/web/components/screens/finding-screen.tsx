"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";

import type { FindingDetailDTO, FindingEventDTO, FindingEvidenceDTO, Page, RiskDTO, ScanDTO } from "../../lib/types";
import { useApiQuery, useConnection } from "../connection-provider";
import { canReadAudit } from "../../lib/audit";
import { ApiError } from "../../lib/api";
import { intelligenceProviderRows, readFindingIntelligence } from "../../lib/intelligence";
import { readRiskContextSources, riskContextProviderRows } from "../../lib/risk-context-sources";
import { matchesRiskEvaluation, readRiskEvaluationSelection } from "../../lib/risk-evaluation";
import { readFindingComparison } from "../../lib/scan-comparison";
import { actionQueueReturnPath } from "../../lib/sla";
import { appendQuery, findingQueueReturnPath, formatTimestamp, humanize, readFindingResolutionProof, safeExternalHref } from "../../lib/view-models";
import { AsyncState, PageHeader, Pagination, RiskBadge, ShortId, StateBadge } from "../ui";
import { RiskBandHelp } from "../getting-started";
import { FindingSlaPanel } from "./action-queue-screen";
import { FindingExceptionsPanel } from "./finding-exceptions-panel";
import { FindingAgentTasksPanel } from "./finding-agent-tasks-panel";
import { FindingAccessProvider } from "../finding-access-provider";
import { FindingRemediationsPanel } from "./finding-remediations-panel";
import { FindingWorkPanel } from "./finding-work-panel";
import { FixPath, LifecycleTrack, ScoreComposition, ScoreGauge, eventTone } from "./finding-investigation";
import { composeRisk } from "../../lib/risk-composition";
import { FindingRiskHistory } from "./finding-risk-history";
import { RiskIntelligenceSnapshot } from "./risk-intelligence-snapshot";
import { RetainedFindingEvent } from "./retained-finding-event";

function readableValue(value: unknown): string {
  if (value === null || value === undefined) return "Unknown";
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  try { return JSON.stringify(value) ?? "Unknown"; } catch { return "Available"; }
}

export function FindingScreen({ findingId }: { findingId: string }) {
  const { connection, sessionVersion } = useConnection();
  const [showRiskHistory, setShowRiskHistory] = useState(false);
  const auditAllowed = canReadAudit(connection?.actor.role, connection?.actor.actor_type);
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const queueReturn = findingQueueReturnPath(searchParams);
  const actionReturn = queueReturn ? null : actionQueueReturnPath(searchParams);
  const returnHref = queueReturn ?? actionReturn ?? "/findings";
  const backLabel = actionReturn ? "Back to action queue" : queueReturn ? "Back to filtered Findings" : "Back to Findings";
  const params = searchParams.toString();
  const comparison = readFindingComparison(searchParams);
  const eventCursor = searchParams.get("eventCursor");
  const evidenceCursor = searchParams.get("evidenceCursor");
  const scanCursor = searchParams.get("scanCursor");
  const setCursor = (key: "eventCursor" | "evidenceCursor" | "scanCursor", cursor: string | null) => {
    const next = new URLSearchParams(params);
    if (cursor) next.set(key, cursor);
    else next.delete(key);
    const query = next.toString();
    router.push(query ? `${pathname}?${query}` : pathname);
  };

  const detail = useApiQuery<FindingDetailDTO>(`/api/v1/findings/${findingId}`);
  const eventsParams = new URLSearchParams({ limit: "20" });
  if (eventCursor) eventsParams.set("cursor", eventCursor);
  const events = useApiQuery<Page<FindingEventDTO>>(
    appendQuery(`/api/v1/findings/${findingId}/events`, eventsParams),
  );
  const evidenceParams = new URLSearchParams({ limit: "20" });
  if (evidenceCursor) evidenceParams.set("cursor", evidenceCursor);
  const evidence = useApiQuery<Page<FindingEvidenceDTO>>(
    appendQuery(`/api/v1/findings/${findingId}/evidence`, evidenceParams),
  );
  const riskSelection = readRiskEvaluationSelection(searchParams);
  const riskParams = new URLSearchParams();
  if (riskSelection.evaluationId) riskParams.set("evaluationId", riskSelection.evaluationId);
  const riskPath = !riskSelection.invalid && detail.data
    && (riskSelection.evaluationId || detail.data.currentRisk.status === "evaluated")
    ? appendQuery(`/api/v1/findings/${findingId}/risk`, riskParams) : null;
  const risk = useApiQuery<RiskDTO>(riskPath);
  const riskData = risk.data && detail.data
    && matchesRiskEvaluation(risk.data, findingId, detail.data.organisationId, riskSelection.evaluationId, riskSelection.evaluationDigest)
    ? risk.data : null;
  const riskError = risk.error ?? (!risk.loading && risk.data !== null && !riskData
    ? new ApiError("The risk evaluation response could not be verified.", 502, "INVALID_RISK_RESPONSE")
    : null);
  const riskSources = riskData ? readRiskContextSources(riskData) : null;
  const currentRiskParams = new URLSearchParams(params);
  currentRiskParams.delete("riskEvaluationId");
  currentRiskParams.delete("riskEvaluationDigest");
  const intelligence = useApiQuery<unknown>(detail.data ? `/api/v1/findings/${findingId}/intelligence` : null);
  const intelligenceData = detail.data ? readFindingIntelligence(intelligence.data, { findingId, organisationId: detail.data.organisationId }) : null;
  const intelligenceError = intelligence.error ?? (intelligence.data !== null && !intelligenceData
    ? new ApiError("The intelligence response could not be verified.", 502, "INVALID_INTELLIGENCE_RESPONSE")
    : null);
  const scanParams = new URLSearchParams({ findingId, limit: "8" });
  if (scanCursor) scanParams.set("cursor", scanCursor);
  const scans = useApiQuery<Page<ScanDTO>>(appendQuery("/api/v1/scans", scanParams));
  const refresh = () => {
    detail.reload();
    events.reload();
    evidence.reload();
    risk.reload();
    intelligence.reload();
    scans.reload();
  };

  return (
    <div className="workspace-page finding-page">
      {detail.data ? (
        <section className="finding-hero" aria-labelledby="finding-hero-title" data-band={detail.data.currentRisk.band ?? "none"}>
          <div className="finding-hero__copy">
            <nav className="finding-hero__crumbs" aria-label="Breadcrumb"><Link href={returnHref}>{actionReturn ? "Action queue" : "Findings"}</Link><span aria-hidden="true">/</span><ShortId value={detail.data.findingId} /></nav>
            <p className="eyebrow">Finding investigation · {humanize(detail.data.type)}</p>
            <h1 id="finding-hero-title">{detail.data.title}</h1>
            <p className="finding-hero__rule"><code className="code">{detail.data.ruleId}</code></p>
            <div className="finding-hero__badges">
              <StateBadge state={detail.data.state} />
              <span className="finding-hero__meta">Scanner</span><StateBadge state={detail.data.scannerSeverity} />
              <span className="finding-hero__meta">{humanize(detail.data.operationalState)}</span>
              {detail.data.work.overdue && <span className="state-badge" data-state-tone="severe">Overdue</span>}
              {detail.data.exception && <span className="state-badge" data-state-tone="warning">{humanize(detail.data.exception.kind)} until {formatTimestamp(detail.data.exception.expiresAt)}</span>}
            </div>
            <FixPath finding={detail.data} />
            <LifecycleTrack finding={detail.data} />
            <div className="finding-hero__actions"><button type="button" className="button button--quiet" onClick={refresh} disabled={detail.loading && !detail.refreshing}>{detail.refreshing ? "Refreshing finding…" : "Refresh finding and evidence"}</button><Link className="button button--quiet" href={returnHref}>{backLabel}</Link><Link className="button button--quiet" href={`/scans?findingId=${encodeURIComponent(findingId)}`}>Scan history</Link><Link className="button button--quiet" href={`/nexus?focus=${encodeURIComponent(`finding:${findingId}`)}`}>Show in Nexus</Link>{auditAllowed && <Link className="button button--quiet" href={`/audit?${new URLSearchParams({ targetId: findingId })}`}>Audit history</Link>}</div>
          </div>
          <ScoreGauge score={detail.data.currentRisk.score} band={detail.data.currentRisk.band} />
        </section>
      ) : (
        <PageHeader
          eyebrow="Finding investigation"
          title="Finding"
          description="Current canonical state, risk explanation, lifecycle, and retained evidence."
          actions={<div className="stack"><Link className="button button--quiet" href={returnHref}>{backLabel}</Link><Link className="button button--quiet" href={`/scans?findingId=${encodeURIComponent(findingId)}`}>Scan history</Link>{auditAllowed && <Link className="button button--quiet" href={`/audit?${new URLSearchParams({ targetId: findingId })}`}>Audit history</Link>}</div>}
        />
      )}
      {/* A refresh keeps the current finding on screen; only a first load shows the loading state. */}
      <AsyncState loading={detail.loading && !detail.refreshing} error={detail.error} onRetry={detail.reload} />
      {detail.refreshing && <p className="visually-hidden" role="status">Refreshing finding and evidence…</p>}

      {comparison && detail.data?.findingId === findingId && <section className="section" aria-labelledby="finding-comparison-title">
        <div className="section-heading">
          <h2 id="finding-comparison-title">Scan comparison context</h2>
          <Link href={comparison.href} prefetch={false}>Return to scan comparison</Link>
        </div>
        <div className="inline-links">
          <Link href={`/scans/${comparison.baselineScanId}`}>Baseline scan <ShortId value={comparison.baselineScanId} /></Link>
          <Link href={`/scans/${comparison.targetScanId}`}>Target scan <ShortId value={comparison.targetScanId} /></Link>
        </div>
        {comparison.eventId && <RetainedFindingEvent
          key={`${comparison.baselineScanId}:${comparison.targetScanId}:${comparison.eventId}`}
          findingId={findingId} eventId={comparison.eventId} scanId={comparison.targetScanId}
        />}
      </section>}

      {detail.data && (
        <div className="finding-layout">
          <div className="finding-layout__main">
              <section className="section" aria-labelledby="risk-explanation-title">
                <div className="section-heading">
                  <h2 id="risk-explanation-title">{riskSelection.evaluationId || riskSelection.invalid ? "Recorded risk evaluation" : "Current risk explanation"}</h2>
                  {(riskSelection.evaluationId || riskSelection.invalid) &&
                    <Link href={appendQuery(pathname, currentRiskParams)}>View current risk</Link>}
                </div>
                {riskSelection.invalid ? (
                  <p role="alert">The recorded risk link must identify one valid evaluation and may include one valid SHA-256.</p>
                ) : !riskSelection.evaluationId && detail.data.currentRisk.status === "not_evaluated" ? (
                  <div className="empty-state"><p>Risk has not been evaluated for this finding. No score or band is available yet.</p></div>
                ) : (
                  <>
                    <AsyncState loading={risk.loading} error={riskError} onRetry={risk.reload} />
                    {riskData && (
                      <>
                        <dl className="key-values">
                          <div><dt>Stored score and band</dt><dd><RiskBadge band={riskData.band} score={riskData.score} /></dd></div>
                          <div><dt>Model</dt><dd>{riskData.modelVersion}</dd></div>
                          <div><dt>Evaluated</dt><dd>{formatTimestamp(riskData.evaluatedAt)}</dd></div>
                          <div><dt>Evaluation</dt><dd><ShortId value={riskData.evaluationId} /></dd></div>
                          <div><dt>Current evaluation</dt><dd>{riskData.isCurrent ? "Verified current" : "Retained historical evaluation"}</dd></div>
                        </dl>
                        <ScoreComposition composition={composeRisk(riskData.contributions)} score={riskData.score} band={riskData.band} />
                        <details className="panel"><summary>Stored contribution records</summary>
                        <div className="table-wrap" tabIndex={0} role="region" aria-label="Stored risk contributions"><table className="data-table">
                          <caption className="muted">The API's stored risk contribution records</caption>
                          <thead><tr><th scope="col">Factor</th><th scope="col">Input</th><th scope="col">Contribution</th><th scope="col">Source / confidence</th></tr></thead>
                          <tbody>{riskData.contributions.map((contribution, index) => (
                            <tr key={`${readableValue(contribution.key)}-${index}`}>
                              <th scope="row">{humanize(readableValue(contribution.key))}</th>
                              <td>{readableValue(contribution.input)}</td>
                              <td>{readableValue(contribution.value)}</td>
                              <td>{humanize(readableValue(contribution.source))} · {humanize(readableValue(contribution.status))}</td>
                            </tr>
                          ))}</tbody>
                        </table></div>
                        </details>
                        <section className="panel" aria-labelledby="risk-context-sources-title">
                          <h3 id="risk-context-sources-title">Intelligence inputs for this evaluation</h3>
                          {riskSources?.status === "legacy" && <p>This legacy evaluation has no pinned intelligence source references. Its stored score and contributions remain the retained explanation.</p>}
                          {riskSources?.status === "invalid" && <p role="alert">The intelligence source references could not be verified against this evaluation. Source details are unavailable; the stored score and contributions are shown above.</p>}
                          {riskSources?.status === "bound" && (
                            <>
                              <p className="muted">These are the exact retained intelligence inputs for this evaluation. Freshness describes when each input was selected, separately from the current feeds below.</p>
                              <dl className="key-values">
                                <div><dt>Captured CVE</dt><dd>{riskSources.sources.cveId}</dd></div>
                                <div><dt>Context version</dt><dd><ShortId value={riskSources.sources.contextId} /></dd></div>
                                <div><dt>Context created</dt><dd>{formatTimestamp(riskSources.sources.createdAt)}</dd></div>
                                <div><dt>Context digest</dt><dd><code className="code">{riskSources.sources.contentDigest}</code></dd></div>
                                <div><dt>Base source digest</dt><dd><code className="code">{riskSources.sources.baseSourceDigest ?? "No retained base source digest"}</code></dd></div>
                              </dl>
                              <div className="detail-grid">{riskContextProviderRows(riskSources.sources).map((row) => (
                                <section className="panel" key={row.provider} aria-labelledby={`risk-source-${row.provider}`}>
                                  <div className="section-heading"><h4 id={`risk-source-${row.provider}`}>{row.label}</h4><span className="state-badge" data-state-tone={row.source.statusAtSelection === "fresh" ? "verified" : "stale"}>{row.statusLabel}</span></div>
                                  <dl className="key-values">
                                    <div><dt>{row.provider === "cisa-kev" ? "Known exploitation" : "Exploitation probability"}</dt><dd>{row.value}</dd></div>
                                    {row.provider === "first-epss" && <div><dt>EPSS percentile</dt><dd>{row.percentile}</dd></div>}
                                    <div><dt>Source time</dt><dd>{formatTimestamp(row.source.sourceTime)}</dd></div>
                                    <div><dt>Fetched</dt><dd>{formatTimestamp(row.source.fetchedAt)}</dd></div>
                                    <div><dt>Last successful refresh</dt><dd>{formatTimestamp(row.source.lastSuccessfulRefreshAt)}</dd></div>
                                    <div><dt>Snapshot</dt><dd><ShortId value={row.source.snapshotId} /></dd></div>
                                    <div><dt>Content digest</dt><dd><code className="code">{row.source.contentDigest}</code></dd></div>
                                  </dl>
                                  {row.source.statusAtSelection === "stale_retained" && <p>This evaluation retained an earlier trusted input when fresh intelligence was unavailable.</p>}
                                  <RiskIntelligenceSnapshot key={`${sessionVersion}:${riskData.evaluationId}:${row.source.snapshotId}`}
                                    findingId={findingId} organisationId={riskData.organisationId} cveId={riskSources.sources.cveId} source={row.source} />
                                </section>
                              ))}</div>
                            </>
                          )}
                        </section>
                      </>
                    )}
                  </>
                )}
              </section>

              <section className="section" aria-labelledby="finding-risk-history-title">
                <div className="section-heading">
                  <h2 id="finding-risk-history-title">Risk history</h2>
                  <button className="button button--quiet" type="button" aria-expanded={showRiskHistory}
                    onClick={() => setShowRiskHistory(value => !value)}>{showRiskHistory ? "Hide risk history" : "Show risk history"}</button>
                </div>
                {showRiskHistory && <FindingRiskHistory key={`${sessionVersion}:${findingId}`} findingId={findingId} organisationId={detail.data.organisationId} origin={searchParams} />}
              </section>

              <section className="section" aria-labelledby="finding-current-title">
                <div className="section-heading"><h2 id="finding-current-title">Current state</h2><RiskBadge band={detail.data.currentRisk.band} score={detail.data.currentRisk.score} /></div>
                <RiskBandHelp />
                <dl className="key-values">
                  <div><dt>Finding identifier</dt><dd><ShortId value={detail.data.findingId} /></dd></div>
                  <div><dt>Rule</dt><dd><code className="code">{detail.data.ruleId}</code></dd></div>
                  <div><dt>Finding type</dt><dd>{humanize(detail.data.type)}</dd></div>
                  <div><dt>Operational state</dt><dd>{humanize(detail.data.operationalState)}</dd></div>
                  <div><dt>Scanner severity</dt><dd><StateBadge state={detail.data.scannerSeverity} /></dd></div>
                  <div><dt>Project</dt><dd>{detail.data.projectId ? <Link href={`/projects/${detail.data.projectId}`}><ShortId value={detail.data.projectId} /></Link> : "No project relationship"}</dd></div>
                  <div><dt>Repository</dt><dd>{detail.data.repositoryId ? <Link href={`/findings?repositoryId=${encodeURIComponent(detail.data.repositoryId)}`}><ShortId value={detail.data.repositoryId} /></Link> : "No repository relationship"}</dd></div>
                </dl>
                {detail.data.description && <p>{detail.data.description}</p>}
                <details className="panel"><summary>Safe finding location metadata</summary><pre className="code">{JSON.stringify(detail.data.location, null, 2)}</pre></details>
              </section>

              <section className="section" aria-labelledby="finding-intelligence-title">
                <div className="section-heading"><h2 id="finding-intelligence-title">Current threat intelligence</h2><button className="button button--quiet" type="button" onClick={intelligence.reload} disabled={intelligence.loading}>Reload intelligence</button></div>
                <p className="muted">Current feed snapshots are separate from the retained risk explanation above. Reloading does not refresh the external feeds or recalculate the stored score. An explicit server operation can create a new risk evaluation from trusted intelligence.</p>
                <AsyncState loading={intelligence.loading} error={intelligenceError} onRetry={intelligence.reload} />
                {intelligenceData && (
                  <>
                    <p>{intelligenceData.cveId ?? "Not applicable: this finding has no CVE identifier."} <span className="muted">· Checked {formatTimestamp(intelligenceData.asOf)}</span></p>
                    {intelligenceData.cveId && intelligenceData.providers.every((provider) => provider.status === "missing") && <div className="empty-state"><p>No intelligence values are available for this CVE. Missing data means unknown.</p></div>}
                    <div className="detail-grid">{intelligenceProviderRows(intelligenceData).map((row) => (
                      <section className="panel" key={row.provider} aria-labelledby={`intelligence-${row.provider}`}>
                        <div className="section-heading"><h3 id={`intelligence-${row.provider}`}>{row.label}</h3><StateBadge state={row.status} /></div>
                        <dl className="key-values">
                          <div><dt>{row.provider === "cisa-kev" ? "Known exploitation" : "Exploitation probability"}</dt><dd>{row.value}</dd></div>
                          {row.provider === "first-epss" && intelligenceData.cveId && <div><dt>EPSS percentile</dt><dd>{row.percentile}</dd></div>}
                          <div><dt>Source time</dt><dd>{formatTimestamp(row.source?.sourceTime)}</dd></div>
                          <div><dt>Fetched</dt><dd>{formatTimestamp(row.source?.fetchedAt)}</dd></div>
                          <div><dt>Last successful refresh</dt><dd>{formatTimestamp(row.source?.lastSuccessfulRefreshAt)}</dd></div>
                          <div><dt>Next attempt</dt><dd>{formatTimestamp(row.source?.nextAttemptAt)}</dd></div>
                          <div><dt>Snapshot</dt><dd>{row.source?.snapshotId ? <ShortId value={row.source.snapshotId} /> : "No retained snapshot"}</dd></div>
                          <div><dt>Content digest</dt><dd><code className="code">{row.source?.contentDigest ?? "Unavailable"}</code></dd></div>
                        </dl>
                        {row.status === "stale" && <p>Stale snapshot: these retained values may no longer describe the current feed.</p>}
                        {row.source?.lastErrorCode && <p>Latest refresh failed ({humanize(row.source.lastErrorCode)}). Any retained values remain labeled with their freshness.</p>}
                      </section>
                    ))}</div>
                  </>
                )}
              </section>

              <section className="section" aria-labelledby="finding-history-title">
                <div className="section-heading"><h2 id="finding-history-title">Lifecycle history</h2><span className="muted">Retained events, newest sequence first</span></div>
                <AsyncState loading={events.loading} error={events.error} empty={events.data?.items.length === 0} emptyMessage="No retained lifecycle events are available." onRetry={events.reload} />
                {events.data && events.data.items.length > 0 && (
                  <ol className="timeline">{events.data.items.map((event) => {
                    const proof = readFindingResolutionProof(event, findingId);
                    return <li key={event.eventId} className="finding-event" data-tone={eventTone(event.kind)}><span className="timeline__marker" aria-hidden="true" />
                      <div><strong>{humanize(event.kind)}</strong><span className="muted"> · sequence {event.sequence} · {formatTimestamp(event.createdAt)}</span>
                        {proof && <div><Link href={`/scans/${proof.scanId}`}>Verification scan</Link> · <Link href={`/evidence/${proof.evidenceId}`}>Resolution evidence</Link></div>}
                        <div className="muted">{event.scanId ? <Link href={`/scans/${event.scanId}`}>{proof ? "Same-profile rescan" : "Scan"} <ShortId value={event.scanId} /></Link> : "No linked scan"}{!proof && event.assessmentId ? ` · Assessment ${event.assessmentId}` : ""}</div>
                      </div>
                    </li>;
                  })}</ol>
                )}
                {events.data && <Pagination nextCursor={events.data.nextCursor} onNext={() => setCursor("eventCursor", events.data?.nextCursor ?? null)} onReset={eventCursor ? () => setCursor("eventCursor", null) : undefined} loading={events.loading} />}
              </section>

              <div className="detail-grid">
                <section className="section" aria-labelledby="finding-evidence-title">
                  <div className="section-heading"><h2 id="finding-evidence-title">Observed evidence</h2><span className="muted">Exact linked scan observations</span></div>
                  <AsyncState loading={evidence.loading} error={evidence.error} empty={evidence.data?.items.length === 0} emptyMessage="No retained evidence links are available for this finding." onRetry={evidence.reload} />
                  {evidence.data && evidence.data.items.length > 0 && (
                    <ul className="stack">{evidence.data.items.map((item) => (
                      <li key={`${item.observationId}-${item.evidenceId}`}>
                        <Link href={`/evidence/${item.evidenceId}`}>Evidence <ShortId value={item.evidenceId} /></Link>
                        <span className="muted"> · observed {formatTimestamp(item.createdAt)}</span>
                        <div><Link href={`/scans/${item.scanId}`}>Scan <ShortId value={item.scanId} /></Link></div>
                      </li>
                    ))}</ul>
                  )}
                  {evidence.data && <Pagination nextCursor={evidence.data.nextCursor} onNext={() => setCursor("evidenceCursor", evidence.data?.nextCursor ?? null)} onReset={evidenceCursor ? () => setCursor("evidenceCursor", null) : undefined} loading={evidence.loading} />}
                </section>

                <section className="section" aria-labelledby="finding-scans-title">
                  <div className="section-heading"><h2 id="finding-scans-title">Linked scan history</h2></div>
                  <AsyncState loading={scans.loading} error={scans.error} empty={scans.data?.items.length === 0} emptyMessage="No linked scans are available." onRetry={scans.reload} />
                  {scans.data && scans.data.items.length > 0 && (
                    <div className="table-wrap" tabIndex={0} role="region" aria-label="Linked scan records"><table className="data-table">
                      <caption className="muted">Scans with an exact retained Finding observation</caption>
                      <thead><tr><th scope="col">Scan</th><th scope="col">State</th><th scope="col">Created</th><th scope="col">Evidence</th></tr></thead>
                      <tbody>{scans.data.items.map((scan) => (
                        <tr key={scan.scanId}><th scope="row"><Link href={`/scans/${scan.scanId}`}><ShortId value={scan.scanId} /></Link></th><td><StateBadge state={scan.state} /></td><td>{formatTimestamp(scan.createdAt)}</td><td><Link href={`/evidence/${scan.evidenceId}`}>Metadata</Link></td></tr>
                      ))}</tbody>
                    </table></div>
                  )}
                  {scans.data && <Pagination nextCursor={scans.data.nextCursor} onNext={() => setCursor("scanCursor", scans.data?.nextCursor ?? null)} onReset={scanCursor ? () => setCursor("scanCursor", null) : undefined} loading={scans.loading} />}
                </section>
              </div>

              <section className="section" aria-labelledby="references-title">
                <div className="section-heading"><h2 id="references-title">References</h2></div>
                {detail.data.references.length === 0 ? <p className="muted">No references were supplied.</p> : <ul>{detail.data.references.map((reference, index) => {
                  const safeHref = safeExternalHref(reference);
                  return <li key={`${reference}-${index}`}>{safeHref ? <a href={safeHref} target="_blank" rel="noreferrer">{reference}</a> : reference}</li>;
                })}</ul>}
                <dl className="key-values"><div><dt>Lineage kind</dt><dd>{humanize(detail.data.lineage.kind)}</dd></div><div><dt>Subject</dt><dd>{detail.data.lineage.subjectType ? `${detail.data.lineage.subjectType} · ${detail.data.lineage.subjectIdentity ?? "No identity"}` : "No linked lineage subject"}</dd></div></dl>
              </section>
          </div>
          <aside className="finding-layout__rail" aria-label="Response">
            <FindingAccessProvider findingId={findingId}>
            <FindingSlaPanel findingId={findingId} origin={searchParams} />
            <FindingWorkPanel key={`work:${sessionVersion}:${findingId}`} findingId={findingId} />
            <FindingRemediationsPanel key={`remediation:${sessionVersion}:${findingId}`} findingId={findingId} />
            <FindingAgentTasksPanel findingId={findingId} />
            <FindingExceptionsPanel key={`exceptions:${sessionVersion}:${findingId}`} findingId={findingId} />
            </FindingAccessProvider>
          </aside>
        </div>
      )}
    </div>
  );
}
