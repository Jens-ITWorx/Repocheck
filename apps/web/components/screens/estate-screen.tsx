"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Fragment, useState } from "react";
import { ApiError } from "../../lib/api";
import { auditRecordHistoryHref } from "../../lib/audit";
import { ESTATE_RULE_LABELS, estateActionEvidence, estateDecisionPage, estateSelection, readEstateActions, readEstateHistory, readEstateReadiness, readEstateReplay, readVerifiedEstateDetail, type EstateAction, type EstateFacts, type EstateFindingFact, type EstateInventoryRef, type EstateResult, type EstateSummary } from "../../lib/estate";
import { matchesEstateJobEvaluation, readEstateJob } from "../../lib/estate-schedule";
import { findingExceptionPath } from "../../lib/finding-exceptions";
import { riskEvaluationPage } from "../../lib/risk-evaluation";
import { readCollector } from "../../lib/runtime";
import { runtimeArtifactPage, runtimeInventoryPage } from "../../lib/runtime-artifact-links";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { useEstateDetail } from "../use-estate-detail";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";
import { EstatePolicyControls } from "./estate-policy-controls";
import { EstateScheduleControls } from "./estate-schedule-controls";

function invalid() { return new ApiError("The estate decision could not be verified. Refresh before continuing.", 502, "INVALID_ESTATE_RESPONSE"); }
export function EstateScreen({ collectorId }: { collectorId: string }) {
  const search = useSearchParams().toString();
  const { sessionVersion } = useConnection();
  return <EstateWorkspace key={`${sessionVersion}\u0000${collectorId}\u0000${search}`} collectorId={collectorId} search={search} />;
}
function EstateWorkspace({ collectorId, search }: { collectorId: string; search: string }) {
  const router = useRouter();
  const selected = estateSelection(search);
  const { connection, send, request } = useConnection();
  const allowed = connection?.actor.actor_type === "user" && ["administrator", "security_analyst"].includes(connection.actor.role ?? "");
  const base = `/api/v1/collectors/${collectorId}`;
  const hostQuery = useApiQuery<unknown>(base);
  const rawHost = hostQuery.data === null ? null : readCollector(hostQuery.data);
  const host = rawHost?.collectorId === collectorId ? rawHost : null;
  const enabled = host !== null && !selected.invalid;
  const readinessQuery = useApiQuery<unknown>(enabled ? `${base}/estate-readiness` : null);
  const readiness = readinessQuery.data === null || !host ? null : readEstateReadiness(readinessQuery.data, collectorId, host.hostIdentity);
  const historyQuery = useApiQuery<unknown>(enabled ? `${base}/estate-evaluations?limit=25&offset=${selected.historyOffset}` : null);
  const historyValue = historyQuery.data === null || !host ? null : readEstateHistory(historyQuery.data, collectorId, host.hostIdentity);
  const history = historyValue && (historyValue.nextOffset === null || historyValue.nextOffset === selected.historyOffset + 25) ? historyValue : null;
  const actionsQuery = useApiQuery<unknown>(enabled ? `${base}/estate-actions?limit=25&offset=${selected.actionOffset}` : null);
  const actionsValue = actionsQuery.data === null || !host ? null : readEstateActions(actionsQuery.data, collectorId, host.hostIdentity);
  const actions = actionsValue && (actionsValue.nextOffset === null || actionsValue.nextOffset === selected.actionOffset + 25) ? actionsValue : null;
  const binding = { collectorId, hostIdentity: host?.hostIdentity ?? "", organisationId: connection?.organisation.id ?? "" };
  const detailQuery = useEstateDetail(enabled && selected.evaluationId ? `${base}/estate-evaluations/${selected.evaluationId}` : null,
    { ...binding, evaluationId: selected.evaluationId ?? undefined, evaluationDigest: selected.evaluationDigest });
  const detail = detailQuery.data;
  const auditHref = auditRecordHistoryHref(detail?.evaluationId, connection?.actor.role, connection?.actor.actor_type);
  const [error, setError] = useState<ApiError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { pending, run } = useApiOperation();
  const refresh = () => { readinessQuery.reload(); actionsQuery.reload(); historyQuery.reload(); detailQuery.reload(); };
  const url = (key: string, value: string | number | null) => { const params = new URLSearchParams(search); if (value === null) params.delete(key); else params.set(key, String(value)); return `/runtime/${collectorId}/estate${params.size ? `?${params}` : ""}`; };
  const record = () => {
    if (!allowed || !host || !readiness || pending) return;
    setError(null); setMessage(null);
    void run(async signal => {
      const raw = await send<unknown>(`${base}/estate-evaluations`, { schemaVersion: "estate-evaluation-request-v1" }, signal);
      const value = await readVerifiedEstateDetail(raw, binding);
      if (!value || value.evaluatedBy.actorType !== "user" || value.evaluatedBy.actorId !== connection?.actor.actor_id) throw invalid();
      return value;
    }, { onSuccess: value => { router.push(estateDecisionPage(collectorId, value, search)); }, onError: setError, onSettled: refresh });
  };
  const replay = () => {
    if (!detail || pending) return;
    setError(null); setMessage(null);
    void run(signal => request<unknown>(`${base}/estate-evaluations/${detail.evaluationId}/replay`, signal), {
      onSuccess: raw => { const value = readEstateReplay(raw, detail); if (value === null) throw invalid(); setMessage(value ? `Reproduced: ${humanize(detail.decision)} with an identical decision digest.` : "The recorded decision could not be reproduced. Its evidence must be investigated."); }, onError: setError,
    });
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="Runtime governance" title="Host estate policy" description="Explain current vulnerability policy actions for this host and retain reproducible decisions." />
    <p><Link href={`/runtime/${collectorId}`}>Back to host inventory</Link></p>
    <AsyncState loading={hostQuery.loading} error={hostQuery.error ?? (!hostQuery.loading && hostQuery.data !== null && !host ? invalid() : null)} onRetry={hostQuery.reload} />
    {selected.invalid ? <p role="alert">This estate URL has an invalid identifier or page. <Link href={`/runtime/${collectorId}/estate`}>Open current host policy</Link>.</p> : host && <>
      <p><strong>{host.displayName}</strong> · <code className="code">{host.hostIdentity}</code></p>
      <p>Only vulnerability evidence is assessed. Production context, internet exposure, secrets, configuration, licenses, upgrades and workload exclusions remain unassessed. A policy pass does not establish a clean host.</p>
      <section className="section" aria-labelledby="estate-preview-title">
        <div className="section-heading"><h2 id="estate-preview-title">Current estate readiness</h2><button className="button button--quiet" type="button" disabled={pending || readinessQuery.loading} onClick={refresh}>Refresh estate readiness</button></div>
        <AsyncState loading={readinessQuery.loading} error={readinessQuery.error ?? (!readinessQuery.loading && readinessQuery.data !== null && !readiness ? invalid() : null)} onRetry={readinessQuery.reload} />
        {readiness && <><p>Current preview <StateBadge state={readiness.result.decision} /> · assessed {formatTimestamp(readiness.assessedAt)} · policy <code className="code">{readiness.policy.version}</code></p>
          <EstateCoverage facts={readiness.facts} />
          <p>{readiness.recorded ? readiness.changedSinceRecorded ? "Evidence or policy changed since the latest recorded decision. Record a new decision to retain the current explanation." : "The current evidence and policy match the latest recorded decision." : "No estate decision has been recorded for this host."}</p>
          {readiness.recorded && <p><Link href={estateDecisionPage(collectorId, readiness.recorded, search)}>Open latest recorded estate decision</Link></p>}
          <EstateRules result={readiness.result} />
          {allowed && <button className="button button--primary" type="button" disabled={pending || readinessQuery.loading} onClick={record}>{pending ? "Recording…" : "Record current estate decision"}</button>}
        </>}
      </section>
      <AsyncState loading={false} error={error} />{message && <p role="status">{message}</p>}
      {selected.evaluationId && <section className="section" aria-labelledby="estate-retained-title"><div className="section-heading"><h2 id="estate-retained-title">Retained estate decision</h2><Link href={estateDecisionPage(collectorId, null, search)}>Close retained decision</Link></div>
        <AsyncState loading={detailQuery.loading} error={detailQuery.error} onRetry={detailQuery.reload} />
        {detail && <><EstateIdentity summary={detail} inventory={detail.facts} />
          {auditHref && <p><Link href={auditHref} prefetch={false}>View audit events for this decision</Link></p>}
          {detail.scheduledProvenance && <ScheduledExecution key={detail.evaluationId} decision={detail} />}
          <p>This record retains the policy, input and exception state at evaluation time. Its reproduction does not establish current freshness.</p><EstateCoverage facts={detail.facts} />
          <RetainedConfigurations key={detail.evaluationDigest} collectorId={collectorId} facts={detail.facts} />
          <EstateRules result={detail.result} />
          <button type="button" className="button button--quiet" disabled={pending} onClick={replay}>Replay estate decision</button>
          <details><summary>Retained recommendations and waivers ({detail.result.actions.length})</summary>
            <ul className="stack">{detail.result.actions.map(item =>
              <EstateActionCard key={item.actionId} item={item} collectorId={collectorId} inventory={detail.facts} />)}</ul>
          </details>
        </>}
      </section>}
      <section className="section" aria-labelledby="estate-actions-title"><div className="section-heading"><h2 id="estate-actions-title">Current estate action queue</h2></div><p>Recommendations are recalculated from current evidence. They never modify workloads or start scans automatically. Approved waivers are retained in decision details.</p>
        <AsyncState loading={actionsQuery.loading} error={actionsQuery.error ?? (!actionsQuery.loading && actionsQuery.data !== null && !actions ? invalid() : null)} onRetry={actionsQuery.reload} empty={actions?.items.length === 0} emptyMessage="No unwaived recommendations on this page. Other assessment scopes remain unassessed." />
        {actions && <>
          <p>Queue assessed {formatTimestamp(actions.assessedAt)} · <StateBadge state={actions.decision} />{actions.policy && <> · policy <code className="code">{actions.policy.version}</code></>}</p>
          <ul className="stack">{actions.items.map(item =>
            <EstateActionCard key={item.actionId} item={item} collectorId={collectorId} inventory={actions} />)}</ul>
          <EstatePages label="estate actions" offset={selected.actionOffset} next={actions.nextOffset} busy={actionsQuery.loading || pending} navigate={value => router.push(url("actionOffset", value))} />
        </>}
      </section>
      <EstateScheduleControls collectorId={collectorId} hostIdentity={host.hostIdentity} onChanged={refresh} />
      <EstatePolicyControls onChanged={refresh} />
      <section className="section" aria-labelledby="estate-history-title"><div className="section-heading"><h2 id="estate-history-title">Estate decision history</h2></div>
        <AsyncState loading={historyQuery.loading} error={historyQuery.error ?? (!historyQuery.loading && historyQuery.data !== null && !history ? invalid() : null)} onRetry={historyQuery.reload} empty={history?.items.length === 0} emptyMessage="No retained estate decisions on this page." />
        {history && <><ul className="stack">{history.items.map(item => <li key={item.evaluationId}><Link href={estateDecisionPage(collectorId, item, search)}>Decision <ShortId value={item.evaluationId} /></Link> · <StateBadge state={item.decision} /> · {formatTimestamp(item.evaluatedAt)} · {item.policy.version} · {item.actionCount} actions</li>)}</ul><EstatePages label="estate decisions" offset={selected.historyOffset} next={history.nextOffset} busy={historyQuery.loading || pending} navigate={value => router.push(url("historyOffset", value))} /></>}
      </section>
    </>}
  </div>;
}
function ScheduledExecution({ decision }: { decision: EstateSummary }) {
  const [open, setOpen] = useState(false);
  const jobId = decision.scheduledProvenance?.jobId;
  const path = open && jobId ? `/api/v1/collectors/${decision.collectorId}/estate-jobs/${jobId}` : null;
  const request = useApiQuery<unknown>(path);
  const job = readEstateJob(request.data, decision.collectorId);
  const verified = job && matchesEstateJobEvaluation(job, decision) ? job : null;
  return <div>
    <button type="button" className="button button--quiet" aria-expanded={open} aria-controls="estate-verified-execution"
      onClick={() => setOpen(value => !value)}>{open ? 'Hide scheduled execution' : 'Verify scheduled execution'}</button>
    <div id="estate-verified-execution" hidden={!open}>
      {open && <AsyncState loading={request.loading} error={request.error ?? (!request.loading && request.data !== null && !verified ? invalid() : null)} onRetry={request.reload} />}
      {open && verified && !request.loading && !request.error && <dl className="key-values">
        <div><dt>Matched job</dt><dd><ShortId value={verified.jobId} /> · <StateBadge state={verified.status} /></dd></div>
        <div><dt>Attempts</dt><dd>{verified.attemptCount}</dd></div>
        <div><dt>Execution started</dt><dd>{formatTimestamp(verified.startedAt)}</dd></div>
        <div><dt>Execution finished</dt><dd>{formatTimestamp(verified.finishedAt)}</dd></div>
      </dl>}
    </div>
  </div>;
}

function EstateIdentity({ summary, inventory }: { summary: EstateSummary; inventory: EstateInventoryRef }) {
  const href = inventory.snapshotId && runtimeInventoryPage(summary.collectorId, inventory.snapshotId, null, null, null, inventory.manifestDigest);
  return <dl className="key-values"><div><dt>Decision</dt><dd><StateBadge state={summary.decision} /> · before exceptions <StateBadge state={summary.preExceptionDecision} /></dd></div>
    <div><dt>Recorded</dt><dd>{formatTimestamp(summary.evaluatedAt)} · {summary.evaluatedBy.actorType} <ShortId value={summary.evaluatedBy.actorId} /></dd></div>
    {summary.scheduledProvenance && <>
      <div><dt>Scheduled execution</dt><dd>Job <ShortId value={summary.scheduledProvenance.jobId} /> · schedule revision {summary.scheduledProvenance.scheduleRevision}<div>Due {formatTimestamp(summary.scheduledProvenance.scheduledFor)} · queued {formatTimestamp(summary.scheduledProvenance.enqueuedAt)}</div></dd></div>
      <div><dt>Worker attribution</dt><dd>Instance <ShortId value={summary.scheduledProvenance.workerId} /> · attempt <ShortId value={summary.scheduledProvenance.attemptId} /><p>The recorded assessment time is the actual execution time. This system job does not represent a human approval.</p></dd></div>
    </>}
    <div><dt>Policy</dt><dd>{summary.policy.version} · activation {summary.activationSequence}<div><code className="code">{summary.policy.definitionDigest}</code></div></dd></div>
    <div><dt>Inventory snapshot</dt><dd>{href && inventory.snapshotId ? <Link href={href}><ShortId value={inventory.snapshotId} /></Link> : "No complete snapshot at evaluation time"}</dd></div>
    <div><dt>Evidence digest</dt><dd><code className="code">{summary.evidenceDigest}</code></dd></div><div><dt>Decision digest</dt><dd><code className="code">{summary.evaluationDigest}</code></dd></div></dl>;
}
function EstateRules({ result }: { result: EstateResult }) {
  return <ul className="card-grid" aria-label="Estate policy rule outcomes">{result.rules.map(item => <li className="card" key={item.ruleId}><h3>{ESTATE_RULE_LABELS[item.ruleId] ?? humanize(item.ruleId)}</h3><p><StateBadge state={item.outcome} /> · policy effect <StateBadge state={item.effect} /></p><p>{item.violationCount} violations · {item.waivedCount} waived · before exceptions <StateBadge state={item.preExceptionOutcome} /></p></li>)}</ul>;
}
function EstateCoverage({ facts }: { facts: EstateFacts }) {
  return <dl className="key-values"><div><dt>Collector</dt><dd><StateBadge state={facts.collectorStatus} /> · inventory <StateBadge state={facts.inventoryFreshness} /></dd></div><div><dt>Running observations</dt><dd>{facts.workloadCount} workloads · {facts.configCount} unique local image configurations</dd></div><div><dt>Retained scans in this generation</dt><dd>{facts.scannedCount} of {facts.configCount} configurations have a retained scan. Policy rules assess its freshness and coverage separately.</dd></div><div><dt>Credential generation</dt><dd>{facts.credentialGeneration ? <ShortId value={facts.credentialGeneration} /> : "No inventory generation"}</dd></div></dl>;
}
function RetainedConfigurations({ collectorId, facts }: { collectorId: string; facts: EstateFacts }) {
  const [offset, setOffset] = useState(0);
  const [selectedDigest, setSelectedDigest] = useState<string | null>(null);
  const { snapshotId, manifestDigest, configs } = facts;
  if (!snapshotId || !manifestDigest || configs.length === 0) return null;
  const end = Math.min(offset + 25, configs.length);
  const detailLink = { prefetch: false, target: "_blank", rel: "noopener" } as const;
  return <details>
    <summary>Configurations used in this decision ({configs.length})</summary>
    <p>Detail links open in a new tab.</p>
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Retained estate configurations">
      <table className="data-table">
        <thead><tr><th scope="col">Configuration</th><th scope="col">Running workloads</th><th scope="col">Retained scan</th><th scope="col">Vulnerability coverage</th><th scope="col">Recorded findings</th></tr></thead>
        <tbody>{configs.slice(offset, end).map(({ configDigest, workloadCount, scan }) => {
          const expanded = selectedDigest === configDigest;
          return <Fragment key={configDigest}>
            <tr>
              <th scope="row"><Link href={runtimeArtifactPage(collectorId, snapshotId, configDigest, null, null, manifestDigest)} {...detailLink}><code className="code">{configDigest}</code></Link></th>
              <td>{workloadCount}</td>
              <td>{scan ? <><Link href={`/scans/${scan.scanId}`} {...detailLink}>Scan <ShortId value={scan.scanId} /></Link><div>{formatTimestamp(scan.completedAt)}</div></> : "No scan retained"}</td>
              <td>{scan ? <StateBadge state={scan.vulnerabilityCoverage} /> : "Unknown"}</td>
              <td>{scan === null ? "Unknown" : scan.findings.length === 0 ? "0" :
                <button className="button button--quiet" type="button" aria-expanded={expanded}
                  aria-controls={expanded ? "retained-configuration-findings" : undefined}
                  onClick={() => setSelectedDigest(expanded ? null : configDigest)}>
                  {scan.findings.length} {scan.findings.length === 1 ? "finding" : "findings"}
                </button>}</td>
            </tr>
            {expanded && scan && <tr><td colSpan={5}><RetainedConfigFindings digest={configDigest} findings={scan.findings} /></td></tr>}
          </Fragment>;
        })}</tbody>
      </table>
    </div>
    {configs.length > 25 && <><span role="status">{offset + 1}–{end} of {configs.length}</span>
      <EstatePages label="configurations" offset={offset} next={end < configs.length ? end : null} busy={false}
        navigate={value => { setOffset(value); setSelectedDigest(null); }} />
    </>}
  </details>;
}
function RetainedConfigFindings({ digest, findings }: { digest: string; findings: EstateFindingFact[] }) {
  const [offset, setOffset] = useState(0);
  const end = Math.min(offset + 25, findings.length);
  const detailLink = { prefetch: false, target: "_blank", rel: "noopener" } as const;
  return <section id="retained-configuration-findings" aria-labelledby="retained-configuration-findings-title">
    <h3 id="retained-configuration-findings-title">Recorded configuration findings</h3>
    <p><code className="code">{digest}</code></p>
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Recorded configuration findings">
      <table className="data-table">
        <thead><tr><th scope="col">Finding</th><th scope="col">Scanner severity</th><th scope="col">Recorded risk</th><th scope="col">Known exploitation</th><th scope="col">Recorded exception</th></tr></thead>
        <tbody>{findings.slice(offset, end).map(item => {
          const riskHref = item.riskEvaluationDigest
            ? riskEvaluationPage(item.findingId, item.riskEvaluationId, item.riskEvaluationDigest) : null;
          const risk = item.riskBand === null ? "Unknown" : humanize(item.riskBand);
          return <tr key={item.findingId}>
            <th scope="row"><Link href={`/findings/${item.findingId}`} {...detailLink}>Finding <ShortId value={item.findingId} /></Link></th>
            <td><StateBadge state={item.severity} /></td>
            <td>{riskHref ? <Link href={riskHref} {...detailLink}>{risk} · Risk evaluation</Link> : risk}
              {item.riskBand !== null && !item.riskCurrent && <div>Stale at assessment time</div>}</td>
            <td>{item.knownExploited === null ? "Unknown" : item.knownExploited ? "Known exploited" : "Not recorded as exploited"}</td>
            <td>{item.exception ? <><Link href={findingExceptionPath(item.findingId, item.exception.exceptionId)} {...detailLink}>Exception <ShortId value={item.exception.exceptionId} /></Link><div>Expires {formatTimestamp(item.exception.expiresAt)}</div></> : "None recorded"}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>
    {findings.length > 25 && <><span role="status">{offset + 1}–{end} of {findings.length}</span>
      <EstatePages label="configuration findings" offset={offset} next={end < findings.length ? end : null} busy={false} navigate={setOffset} />
    </>}
  </section>;
}
function EstateActionCard({ item, collectorId, inventory }: { item: EstateAction; collectorId: string; inventory: EstateInventoryRef }) {
  const evidence = estateActionEvidence(collectorId, inventory, item);
  return <li className="card"><h3>{humanize(item.recommendation)}</h3><p>{humanize(item.code)} · {ESTATE_RULE_LABELS[item.ruleId] ?? humanize(item.ruleId)} · <StateBadge state={item.effect} />{item.waived && " · waived at evaluation time"}</p>
    {item.configDigest && <p>Local image configuration <code className="code">{item.configDigest}</code></p>}
    {item.workloadIds.length > 0 && <p>{item.workloadIds.length} workloads reported running: {item.workloadIds.map(id => <span key={id}><ShortId value={id} />{" "}</span>)}</p>}
    <p className="inline-links">
      {evidence.inventory && <Link href={evidence.inventory}>Inventory used for this assessment</Link>}
      {evidence.config && <Link href={evidence.config}>Open assessed image configuration</Link>}
      {item.findingId && <Link href={`/findings/${item.findingId}`}>Open Finding <ShortId value={item.findingId} /></Link>}
      {item.scanId && <Link href={`/scans/${item.scanId}`}>Open scan <ShortId value={item.scanId} /></Link>}
      {evidence.exception && item.exceptionId && <Link href={evidence.exception}>Open exception <ShortId value={item.exceptionId} /></Link>}
      <Link href={`/runtime/${collectorId}`}>Current host inventory and scan controls</Link>
    </p>
  </li>;
}
function EstatePages({ label, offset, next, busy, navigate }: { label: string; offset: number; next: number | null; busy: boolean; navigate: (value: number) => void }) {
  return <div className="pagination" aria-label={`${label} pages`}>{offset > 0 && <button className="button button--quiet" type="button" disabled={busy} onClick={() => navigate(Math.max(0, offset - 25))}>Previous {label}</button>}{next !== null && <button className="button button--quiet" type="button" disabled={busy} onClick={() => navigate(next)}>Next {label}</button>}</div>;
}
