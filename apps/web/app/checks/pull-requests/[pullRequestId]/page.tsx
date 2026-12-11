"use client";

import Link from "next/link";
import { use, useState } from "react";
import { useApiQuery } from "../../../../components/connection-provider";
import { AsyncState, PageHeader, Pagination, StateBadge } from "../../../../components/ui";
import { ApiError } from "../../../../lib/api";
import { CHECK_TEXT, checksHref, matchesPullCheck, parsePullRequestOffset, pullCheckHistoryPath, readPullCheckHistory } from "../../../../lib/gitea-checks";
import { formatTimestamp } from "../../../../lib/view-models";

export default function Page({ params, searchParams }: PageProps<"/checks/pull-requests/[pullRequestId]">) {
  const { pullRequestId } = use(params);
  const { offset } = use(searchParams);
  return <CheckHistory key={pullRequestId} pullRequestId={pullRequestId} offset={parsePullRequestOffset(offset)} />;
}

function CheckHistory({ pullRequestId, offset }: { pullRequestId: string; offset: number }) {
  const [before, setBefore] = useState<string | null>(null);
  const path = pullCheckHistoryPath(pullRequestId, before);
  const history = useApiQuery<unknown>(path);
  const page = readPullCheckHistory(history.data, pullRequestId, before);
  const error = history.error ?? (history.data !== null && !page
    ? new ApiError("The check history could not be verified for this pull request.", 502, "INVALID_CHECK_HISTORY")
    : null);
  return <div className="workspace-page">
    <PageHeader eyebrow="Governance" title={page ? `${page.pull.fullName} #${page.pull.number}` : "Pull request history"}
      actions={<Link className="button button--quiet" href={checksHref(offset)}>Back to pull requests</Link>} />
    {!path && <p role="alert">The link must identify one valid pull request.</p>}
    <section className="section" aria-labelledby="head-checks-title">
      <div className="section-heading"><h2 id="head-checks-title">Recorded head checks</h2></div>
      <AsyncState loading={history.loading} error={error} onRetry={history.reload}
        empty={page?.items.length === 0} emptyMessage="No checks were recorded on this page." />
      {page && page.items.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Recorded head checks">
        <table className="data-table">
          <thead><tr><th scope="col">Head commit</th><th scope="col">Merge base</th><th scope="col">Decision</th><th scope="col">Opened</th></tr></thead>
          <tbody>{page.items.map(item => <tr key={item.checkId}>
            <th scope="row"><Link href={checksHref(offset, `/checks/${item.checkId}`)} prefetch={false}><code className="code">{item.headSha}</code></Link>
              <div className="muted">{matchesPullCheck(item, page.pull) ? "Current comparison" : "Earlier comparison"}</div>
            </th>
            <td><code className="code">{item.baselineSha}</code></td>
            <td>{item.decision && <StateBadge state={item.decision} />}<div>{CHECK_TEXT[item.status]}</div></td>
            <td>{formatTimestamp(item.createdAt)}</td>
          </tr>)}</tbody>
        </table>
      </div>}
      {(page || before) && <Pagination nextCursor={page?.nextBefore ?? null} loading={history.loading}
        onNext={() => { if (page?.nextBefore) setBefore(page.nextBefore); }} onReset={before ? () => setBefore(null) : undefined} />}
    </section>
  </div>;
}
