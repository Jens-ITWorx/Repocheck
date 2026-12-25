"use client";

import Link from "next/link";
import { useState } from "react";

import { ApiError } from "../../lib/api";
import { CHECK_TEXT, DELIVERY_TEXT, REASON_TEXT, checkDeliveryHistoryPath, checksHref, readCheckDeliveryHistory, readCheckDetail, shortSha, type CheckDetail } from "../../lib/gitea-checks";
import { policyEvaluationPage } from "../../lib/policy";
import { scanComparisonPage } from "../../lib/scan-comparison";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, ShortId, StateBadge } from "../ui";

function invalid(): ApiError {
  return new ApiError("The check response could not be verified.", 502, "INVALID_CHECK_RESPONSE");
}

function CommitStatuses({ check, organisationId }: { check: CheckDetail; organisationId: string }) {
  const [open, setOpen] = useState(false);
  const [anchors, setAnchors] = useState<string[]>([]);
  const before = anchors.at(-1) ?? null;
  const query = useApiQuery<unknown>(open ? checkDeliveryHistoryPath(check.checkId, before) : null);
  const page = !query.loading && !query.error ? readCheckDeliveryHistory(query.data, organisationId, check, before) : null;
  const rows = open ? page?.items ?? [] : check.statuses;
  return <section className="section" aria-labelledby="statuses-title">
    <div className="section-heading"><h2 id="statuses-title">Commit statuses</h2>
      <button type="button" className="button button--quiet" aria-expanded={open} aria-controls="commit-status-entries"
        onClick={() => { setOpen(value => !value); setAnchors([]); }}>{open ? 'Show recent deliveries' : 'Browse delivery history'}</button>
    </div>
    <div id="commit-status-entries">
      <p>Gitea acknowledgements record previous delivery responses. The current provider status may have changed.</p>
      {open && <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !page ? invalid() : null)}
        onRetry={query.reload} empty={page?.items.length === 0} emptyMessage="No deliveries on this page." />}
      {!open && rows.length === 0 && <p>No commit statuses recorded.</p>}
      {rows.length > 0 && <ul className="stack">{rows.map(item => <li key={item.deliveryId}>
        <StateBadge state={item.state} /> {item.description}
        <p className="muted">{DELIVERY_TEXT[item.status]}{item.attempts > 0 ? ` · ${item.attempts} attempt${item.attempts === 1 ? "" : "s"}` : ""}{item.lastError ? ` · last error ${item.lastError}` : ""} · {formatTimestamp(item.deliveredAt ?? item.createdAt)}</p>
      </li>)}</ul>}
      {open && <nav className="pagination" aria-label="Commit status delivery pages">
        <button type="button" className="button button--quiet" disabled={query.loading || before === null}
          onClick={() => setAnchors(current => current.slice(0, -1))}>Newer deliveries</button>
        <button type="button" className="button button--quiet" disabled={query.loading || page?.nextBefore == null}
          onClick={() => { if (page?.nextBefore) setAnchors(current => current.at(-1) === page.nextBefore ? current : [...current, page.nextBefore!]); }}>Older deliveries</button>
      </nav>}
    </div>
  </section>;
}

export function CheckScreen({ checkId, offset }: { checkId: string; offset: number }) {
  const { connection, sessionVersion } = useConnection();
  const query = useApiQuery<unknown>(`/api/v1/policy-checks/${checkId}`);
  const data = query.data === null ? null : readCheckDetail(query.data, checkId);
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalid() : null);
  const evidence = data?.scanEvidence;
  const comparison = evidence ? scanComparisonPage(evidence.baselineScanId, evidence.targetScanId) : null;
  const evaluationId = data?.policyEvaluationId;
  const explanation = evaluationId
    ? evidence?.evaluationDigest
      ? policyEvaluationPage({ evaluationId, evaluationDigest: evidence.evaluationDigest })
      : `/policy-evaluations/${evaluationId}`
    : null;

  return <div className="workspace-page">
    <PageHeader eyebrow="Pull request check" title={data ? `${data.pullRequest.fullName} #${data.pullRequest.number}` : "Pull request check"}
      description="The Repocheck policy status (Gitea context vulnweave/policy) for one exact head commit and merge base."
      actions={<>
        {data && <Link className="button button--quiet" href={checksHref(offset, `/checks/pull-requests/${data.pullRequest.pullRequestId}`)} prefetch={false}>Pull request history</Link>}
        <Link className="button button--quiet" href={checksHref(offset)}>Back to pull requests</Link>
      </>} />
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && <>
      <section className="section" aria-labelledby="check-title">
        <div className="section-heading"><h2 id="check-title">{CHECK_TEXT[data.status]}</h2>{data.decision && <StateBadge state={data.decision} />}</div>
        {!data.current && <p role="status">The pull request now uses head <code className="code">{shortSha(data.pullRequest.headSha)}</code> and merge base <code className="code">{shortSha(data.pullRequest.baselineSha)}</code>.</p>}
        <dl className="key-values">
          <div><dt>Head commit</dt><dd><code className="code">{data.headSha}</code></dd></div>
          <div><dt>Compared with</dt><dd>merge base <code className="code">{data.baselineSha}</code> of {data.pullRequest.baseRef}</dd></div>
          {data.pullRequest.fromFork && <div><dt>Source</dt><dd>A fork. Only commits registered and scanned in this repository count as evidence.</dd></div>}
          <div><dt>Opened</dt><dd>{formatTimestamp(data.createdAt)}</dd></div>
          {data.status === "waiting" && <div><dt>Evidence deadline</dt><dd>{formatTimestamp(data.waitUntil)}; after that the policy decides on missing evidence</dd></div>}
          {data.decidedAt && <div><dt>Decided</dt><dd>{formatTimestamp(data.decidedAt)}</dd></div>}
          {data.reason && <div><dt>Why</dt><dd>{REASON_TEXT[data.reason]}</dd></div>}
          {explanation && <div><dt>Explanation</dt><dd><Link href={explanation} prefetch={false}>Rules, evidence and exceptions behind this decision</Link></dd></div>}
          {evidence && <div><dt>Scans used for this decision</dt><dd className="inline-links">
            <Link href={`/scans/${evidence.baselineScanId}`} prefetch={false}>Merge base scan <ShortId value={evidence.baselineScanId} /></Link>
            <Link href={`/scans/${evidence.targetScanId}`} prefetch={false}>Head scan <ShortId value={evidence.targetScanId} /></Link>
            {comparison && <Link href={comparison} prefetch={false}>Open scan comparison</Link>}
          </dd></div>}
        </dl>
      </section>
      {connection && <CommitStatuses key={`${sessionVersion}:${data.checkId}`} check={data} organisationId={connection.organisation.id} />}
    </>}
  </div>;
}
