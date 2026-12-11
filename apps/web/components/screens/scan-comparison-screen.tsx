"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";

import {
  comparisonApiPath,
  comparisonCursorParams,
  comparisonFindingPage,
  comparisonSelectionParams,
  readComparisonSearch,
  readScanComparison,
  type ScanComparisonCoverageDTO,
  type ScanComparisonSnapshotDTO,
} from "../../lib/scan-comparison";
import { ApiError } from "../../lib/api";
import { DECISION_TEXT, canEvaluate, evaluateBody, evaluationsPath, policyEvaluationPage, readEvaluationList, readVerifiedEvaluation } from "../../lib/policy";
import type { Page, ScanDTO } from "../../lib/types";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, Pagination, ShortId, StateBadge } from "../ui";
import { RetainedFindingEvent } from "./retained-finding-event";

function Reasons({ reasons }: { reasons: string[] }) {
  if (reasons.length === 0) return null;
  return <ul className="muted">{reasons.map((reason, index) => (
    <li key={`${reason}-${index}`}>{humanize(reason)}</li>
  ))}</ul>;
}

function Coverage({ coverage }: { coverage: ScanComparisonCoverageDTO }) {
  return <>
    <StateBadge state={coverage.status} />
    <p>{coverage.authoritative ? "Authoritative coverage" : "Coverage not authoritative"}</p>
    <Reasons reasons={coverage.reasons} />
  </>;
}

function ObservationSnapshot({ snapshot }: { snapshot: ScanComparisonSnapshotDTO | null }) {
  if (!snapshot) return <p className="muted">No retained observation in this scan. Absence alone does not prove resolution.</p>;
  return <>
    <p><strong>{snapshot.ruleId}</strong></p>
    <p>Scanner severity: {humanize(snapshot.scannerSeverity)}</p>
    <p>Component: {snapshot.componentIdentity ? <code className="code">{snapshot.componentIdentity}</code> : "Not recorded"}</p>
    <p>Installed version: {snapshot.installedVersion ? <code className="code">{snapshot.installedVersion}</code> : "Not recorded"}</p>
    <div className="inline-links">
      <Link href={`/scans/${encodeURIComponent(snapshot.scanId)}`}>Scan <ShortId value={snapshot.scanId} /></Link>
      <Link href={`/evidence/${encodeURIComponent(snapshot.evidenceId)}`}>Evidence metadata <ShortId value={snapshot.evidenceId} /></Link>
    </div>
    <details>
      <summary>Retained observations ({snapshot.observationCount})</summary>
      {snapshot.observationIdsTruncated && <p className="muted">Showing the first {snapshot.observationIds.length} IDs. All {snapshot.observationCount} observations were checked for this comparison.</p>}
      <ul>{snapshot.observationIds.map((id) => <li key={id}><ShortId value={id} /></li>)}</ul>
    </details>
  </>;
}

function PolicyCheck({ baselineScanId, targetScanId }: { baselineScanId: string; targetScanId: string }) {
  const router = useRouter();
  const { connection, send } = useConnection();
  const [offset, setOffset] = useState(0);
  const previous = useApiQuery<unknown>(evaluationsPath(targetScanId, offset, baselineScanId));
  const list = readEvaluationList(previous.data, { baselineScanId, targetScanId, offset });
  const historyError = previous.error ?? (previous.data !== null && !list
    ? new ApiError("The policy history could not be verified for this scan pair.", 502, "INVALID_POLICY_RESPONSE")
    : null);
  const nextOffset = list?.nextOffset ?? null;
  const { pending, run: operate } = useApiOperation();
  const [error, setError] = useState<string | null>(null);
  const allowed = canEvaluate(connection?.actor.role, connection?.actor.actor_type);

  const run = () => {
    if (pending) return;
    setError(null);
    void operate(async signal => {
      const response = await send<unknown>("/api/v1/policy-evaluations", evaluateBody(targetScanId, baselineScanId), signal);
      const created = await readVerifiedEvaluation(response);
      if (!created || created.baselineScanId !== baselineScanId || created.targetScanId !== targetScanId) throw new ApiError("The policy decision could not be verified.", 502, "INVALID_POLICY_RESPONSE");
      return created;
    }, {
      onSuccess: created => router.push(policyEvaluationPage(created)),
      onError: error => setError(error.message),
    });
  };

  return <section className="section" aria-labelledby="policy-check-title">
    <div className="section-heading"><h2 id="policy-check-title">Policy check</h2><Link href="/policies">Policies</Link></div>
    <p className="muted">Judge what the target introduces compared with the baseline against the active pull request policy. Each run is recorded with its exact policy version.</p>
    {allowed ? <button type="button" className="button button--primary" disabled={pending} onClick={() => void run()}>{pending ? "Evaluating…" : "Evaluate policy"}</button>
      : <p className="muted">Security analysts and administrators can run a policy check.</p>}
    {error && <p role="alert">{error}</p>}
    <h3>Decisions for this scan pair</h3>
    <AsyncState loading={previous.loading} error={historyError} onRetry={previous.reload}
      empty={list?.items.length === 0} emptyMessage="No policy decisions on this page." />
    {list && list.items.length > 0 && <ul className="stack" aria-label="Decisions for this scan pair">
      {list.items.map((item) => <li key={item.evaluationId}><Link href={policyEvaluationPage(item)}>{DECISION_TEXT[item.decision]}</Link>
        <span className="muted"> · {item.policy.version} · {formatTimestamp(item.evaluatedAt)}</span></li>)}
    </ul>}
    <div className="inline-links">
      {offset > 0 && <button type="button" className="button button--quiet" disabled={previous.loading} onClick={() => setOffset(0)}>Newest decisions</button>}
      {nextOffset !== null && <button type="button" className="button button--quiet" disabled={previous.loading} onClick={() => setOffset(nextOffset)}>Older decisions</button>}
    </div>
  </section>;
}

export function ScanComparisonScreen() {
  const router = useRouter();
  const { sessionVersion } = useConnection();
  const rawSearch = useSearchParams().toString();
  const search = readComparisonSearch(rawSearch);
  const comparison = useApiQuery<unknown>(comparisonApiPath(rawSearch));
  const data = readScanComparison(comparison.data, search);
  const comparisonError = comparison.error ?? (comparison.data !== null && !data
    ? new ApiError("The comparison response could not be verified for the selected scans.", 502, "INVALID_COMPARISON_RESPONSE")
    : null);
  const suggestions = useApiQuery<Page<ScanDTO>>("/api/v1/scans?state=completed&limit=100");
  const swapHref = search.ready ? `/scans/compare?${comparisonSelectionParams({
    baselineScanId: search.targetScanId,
    targetScanId: search.baselineScanId,
    limit: search.limit,
  })}` as const : null;
  const navigate = (params: URLSearchParams) => router.push(`/scans/compare?${params.toString()}`);
  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    navigate(comparisonSelectionParams({
      baselineScanId: String(form.get("baselineScanId") ?? "").trim(),
      targetScanId: String(form.get("targetScanId") ?? "").trim(),
      limit: String(form.get("limit") ?? "50"),
    }));
  };
  const invalidRequest = comparison.error?.status === 400 || comparison.error?.status === 422;

  return <div className="workspace-page">
    <PageHeader
      eyebrow="Scan history"
      title="Compare scans"
      description="Compare retained observations from a baseline and a later target scan. Review the supporting coverage before interpreting lifecycle changes."
      actions={<Link className="button button--quiet" href="/scans">Scan history</Link>}
    />
    <section className="section" aria-labelledby="comparison-selection-title">
      <div className="section-heading"><h2 id="comparison-selection-title">Choose two scans</h2>
        {swapHref && <Link href={swapHref} prefetch={false} className="button button--quiet">Swap baseline and target</Link>}
      </div>
      <form key={rawSearch} className="filter-bar" onSubmit={apply}>
        <label className="field"><span>Baseline scan ID</span><input name="baselineScanId" required autoComplete="off" list="comparison-scan-options" defaultValue={search.baselineScanId} placeholder="Earlier scan UUID" aria-describedby="comparison-selection-help" /></label>
        <label className="field"><span>Target scan ID</span><input name="targetScanId" required autoComplete="off" list="comparison-scan-options" defaultValue={search.targetScanId} placeholder="Later scan UUID" aria-describedby="comparison-selection-help" /></label>
        <datalist id="comparison-scan-options">{suggestions.data?.items.map((scan) => (
          <option key={scan.scanId} value={scan.scanId} label={`${formatTimestamp(scan.createdAt)} · ${scan.sourceKind} ${scan.scannerVersion}`} />
        ))}</datalist>
        <label className="field"><span>Rows per page</span><select name="limit" defaultValue={String(search.limit)}>
          {![25, 50, 100, 250].includes(search.limit) && <option value={search.limit}>{search.limit} (current)</option>}
          <option value="25">25</option><option value="50">50</option><option value="100">100</option><option value="250">250</option>
        </select></label>
        <button className="button button--primary" type="submit">Compare scans</button>
      </form>
      <p className="muted" id="comparison-selection-help">Suggestions show the first 100 completed scans, newest first. Enter any accessible scan UUID directly. Applying the selection returns to the first page.</p>
      {suggestions.loading && <p className="muted" role="status">Loading scan suggestions…</p>}
      {suggestions.error && <p className="muted" role="status">Scan suggestions could not be loaded. You can enter scan IDs directly. <button className="button button--quiet" type="button" onClick={suggestions.reload}>Retry suggestions</button></p>}
      {suggestions.data?.items.length === 0 && <p className="muted">No completed scans are available as suggestions.</p>}
      {search.error && <p role="alert">{search.error}</p>}
      {!search.ready && !search.error && <p role="status">Choose a baseline and a different target scan to load their comparison.</p>}
    </section>

    {data && <PolicyCheck key={`${sessionVersion}\u0000${data.baselineScanId}\u0000${data.targetScanId}`} baselineScanId={data.baselineScanId} targetScanId={data.targetScanId} />}

    <section className="section" aria-labelledby="comparison-results-title" aria-busy={comparison.loading}>
      <div className="section-heading"><h2 id="comparison-results-title">Historical comparison</h2><span className="muted">{search.limit} rows per page</span></div>
      {invalidRequest ? <div className="async-state async-state--error" role="alert">
        <div><h3>The comparison request was rejected</h3><p>Check the scan IDs and choose a distinct pair of completed scans. Apply the selection to discard an expired or incompatible page cursor.</p>
          {comparison.error?.requestId && <p>Request reference <ShortId value={comparison.error.requestId} /></p>}
        </div>
        <button className="button button--quiet" type="button" onClick={comparison.reload}>Try again</button>
      </div> : <AsyncState loading={comparison.loading} error={comparisonError} onRetry={comparison.reload} />}
      {data && <>
        <div className="section-heading"><h3>Comparison authority</h3><StateBadge state={data.status} /></div>
        <div className="inline-links">
          <Link href={`/scans/${encodeURIComponent(data.baselineScanId)}`}>Baseline <ShortId value={data.baselineScanId} /></Link>
          <Link href={`/scans/${encodeURIComponent(data.targetScanId)}`}>Target <ShortId value={data.targetScanId} /></Link>
        </div>
        <p className="muted">{data.status === "observed_only"
          ? "This pair is observed only overall. Check each type below: some types may still be comparable. Unknown coverage does not prove a finding is new or resolved."
          : "This pair has authoritative comparison coverage. Each row retains its classification and supporting evidence."}</p>
        <Reasons reasons={data.reasons} />
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Coverage by finding type">
          <table className="data-table">
            <caption>Coverage by finding type for the selected scans</caption>
            <thead><tr><th scope="col">Finding type</th><th scope="col">Baseline coverage</th><th scope="col">Target coverage</th><th scope="col">Comparable</th></tr></thead>
            <tbody>{data.coverage.map((coverage) => <tr key={coverage.type}>
              <th scope="row">{humanize(coverage.type)}</th>
              <td><Coverage coverage={coverage.baseline} /></td>
              <td><Coverage coverage={coverage.target} /></td>
              <td>{coverage.comparable ? "Yes" : "No — observed only"}</td>
            </tr>)}</tbody>
          </table>
        </div>
        <p className="muted">Values below are retained observation snapshots. Finding links open the current finding detail; current risk and state are not historical comparison values.</p>
        <AsyncState loading={false} error={null} empty={data.items.length === 0} emptyMessage="No finding rows were returned for this page. Review coverage before interpreting an empty comparison." />
        {data.items.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Historical finding comparison">
          <table className="data-table">
            <caption>Finding classifications and retained baseline / target observations</caption>
            <thead><tr><th scope="col">Finding</th><th scope="col">Classification / reasons</th><th scope="col">Baseline snapshot</th><th scope="col">Target snapshot</th></tr></thead>
            <tbody>{data.items.map((item) => <tr key={item.findingId}>
              <th scope="row"><Link href={comparisonFindingPage(item.findingId, item.eventId, search) ?? `/findings/${encodeURIComponent(item.findingId)}`} prefetch={false}><ShortId value={item.findingId} /></Link><p className="muted">{humanize(item.type)}</p></th>
              <td><StateBadge state={item.classification} /><Reasons reasons={item.reasons} />
                {item.classification === "observed_only" && <p className="muted">Lifecycle change is unproven.</p>}
                {item.eventId && <RetainedFindingEvent key={`${data.baselineScanId}:${item.eventId}`} findingId={item.findingId} eventId={item.eventId} scanId={data.targetScanId} />}
              </td>
              <td><ObservationSnapshot snapshot={item.baseline} /></td>
              <td><ObservationSnapshot snapshot={item.target} /></td>
            </tr>)}</tbody>
          </table>
        </div>}
        <Pagination
          nextCursor={data.nextCursor}
          onNext={() => { if (data.nextCursor) navigate(comparisonCursorParams(search, data.nextCursor)); }}
          onReset={search.cursor ? () => navigate(comparisonCursorParams(search, null)) : undefined}
          loading={comparison.loading}
        />
      </>}
    </section>
  </div>;
}
