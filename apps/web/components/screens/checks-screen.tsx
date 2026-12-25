"use client";

import Link from "next/link";

import { ApiError } from "../../lib/api";
import {
  CHECK_TEXT, DELIVERY_TEXT, PULL_REQUEST_PAGE_SIZE, checksHref, pullRequestsPath, readBindings, readIntegrationStatus, readPullRequests, shortSha,
} from "../../lib/gitea-checks";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery } from "../connection-provider";
import { AsyncState, PageHeader, StateBadge } from "../ui";

function invalid(): ApiError {
  return new ApiError("The check response could not be verified.", 502, "INVALID_CHECK_RESPONSE");
}

export function ChecksScreen({ offset }: { offset: number }) {
  const status = useApiQuery<unknown>("/api/v1/integrations/gitea");
  const bindings = useApiQuery<unknown>("/api/v1/integrations/gitea/bindings");
  const pulls = useApiQuery<unknown>(pullRequestsPath(offset));
  const config = status.data === null ? null : readIntegrationStatus(status.data);
  const bound = bindings.data === null ? null : readBindings(bindings.data);
  const page = pulls.data === null ? null : readPullRequests(pulls.data, offset);

  return <div className="workspace-page">
    <PageHeader eyebrow="Governance" title="Pull request checks"
      description="Policy decisions posted to Gitea as the Repocheck policy commit status (context vulnweave/policy). Each check belongs to one exact head commit." />

    <section className="section" aria-labelledby="integration-title">
      <div className="section-heading"><h2 id="integration-title">Gitea integration</h2></div>
      <AsyncState loading={status.loading} error={status.error ?? (!status.loading && status.data !== null && !config ? invalid() : null)} onRetry={status.reload} />
      {config && <dl className="key-values">
        <div><dt>Status</dt><dd>{config.enabled ? "On" : "Off — webhooks are refused and nothing is posted"}</dd></div>
        <div><dt>Webhook secret</dt><dd>{config.webhookConfigured ? "Configured" : "Not configured"}</dd></div>
        <div><dt>Publishing</dt><dd>{!config.publishingConfigured ? "Not configured" : config.publishingPaused ? "Paused — statuses stay queued, none turn green" : "Active"}</dd></div>
        <div><dt>Evidence wait</dt><dd>{config.evidenceWaitMinutes} minutes, then missing evidence is decided by policy</dd></div>
        <div><dt>Statuses</dt><dd>{config.delivered} accepted by Gitea · {config.queued} queued · {config.failed} failed</dd></div>
      </dl>}
      {bound && <p className="muted">{bound.length === 0 ? "No Gitea repository is bound yet; an administrator binds one through the API."
        : `Bound: ${bound.map((item) => `${item.fullName}${item.disabledAt ? " (disabled)" : ""}`).join(", ")}`}</p>}
    </section>

    <section className="section" aria-labelledby="pulls-title">
      <div className="section-heading"><h2 id="pulls-title">Pull requests</h2><span className="muted">Newest first</span></div>
      <AsyncState loading={pulls.loading} error={pulls.error ?? (!pulls.loading && pulls.data !== null && !page ? invalid() : null)} onRetry={pulls.reload}
        empty={page?.items.length === 0} emptyMessage={offset ? "No pull requests on this page." : "No pull request events received yet."} />
      {page && page.items.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Pull request checks">
        <table className="data-table">
          <caption>Latest check per pull request head</caption>
          <thead><tr><th scope="col">Pull request</th><th scope="col">Head</th><th scope="col">Check</th><th scope="col">In Gitea</th></tr></thead>
          <tbody>{page.items.map((pull) => <tr key={pull.pullRequestId}>
            <th scope="row"><Link href={checksHref(offset, `/checks/pull-requests/${pull.pullRequestId}`)} prefetch={false}>{pull.fullName} #{pull.number}</Link><p className="muted">into {pull.baseRef}{pull.fromFork ? " · from a fork" : ""}{pull.state === "closed" ? " · closed" : ""}</p></th>
            <td><code className="code">{shortSha(pull.headSha)}</code><p className="muted">{formatTimestamp(pull.updatedAt)}</p></td>
            <td>{pull.check ? <>
              <Link href={checksHref(offset, `/checks/${pull.check.checkId}`)}>{pull.check.decision ? <StateBadge state={pull.check.decision} /> : CHECK_TEXT[pull.check.status]}</Link>
              {pull.check.decision && <p className="muted">{CHECK_TEXT[pull.check.status]}</p>}
            </> : <span className="muted">No check (closed)</span>}</td>
            <td>{pull.check?.latestStatus ? <>{DELIVERY_TEXT[pull.check.latestStatus.status]}<p className="muted">{pull.check.latestStatus.state}</p></> : <span className="muted">—</span>}</td>
          </tr>)}</tbody>
        </table>
      </div>}
      {(offset > 0 || page?.nextOffset != null) && <nav className="stack" aria-label="Pull request pages">
        {offset > PULL_REQUEST_PAGE_SIZE && <Link className="button button--quiet" href={checksHref(0)}>Newest pull requests</Link>}
        {offset > 0 && <Link className="button button--quiet" href={checksHref(offset - PULL_REQUEST_PAGE_SIZE)}>Newer pull requests</Link>}
        {page?.nextOffset != null && <Link className="button button--quiet" href={checksHref(page.nextOffset)}>Older pull requests</Link>}
      </nav>}
    </section>
  </div>;
}
