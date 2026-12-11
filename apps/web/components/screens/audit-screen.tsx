"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import type { FormEvent } from "react";

import { ApiError } from "../../lib/api";
import { auditApiPath, auditDrilldownHref, auditFilterParams, auditPageExport, auditPageParams, auditRefreshParams, auditTargetHref, auditTokenIssuanceHref, canReadAudit, readAuditPage, readAuditSearch } from "../../lib/audit";
import { formatTimestamp, humanize } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, Pagination, ShortId } from "../ui";

export function AuditScreen() {
  const router = useRouter();
  const raw = useSearchParams().toString();
  const search = readAuditSearch(raw);
  const { connection } = useConnection();
  const allowed = canReadAudit(connection?.actor.role, connection?.actor.actor_type);
  const query = useApiQuery<unknown>(allowed ? auditApiPath(search) : null);
  const data = !allowed || !search.valid || query.loading || query.error || query.data === null ? null : readAuditPage(query.data, search);
  const error = query.error ?? (allowed && search.valid && !query.loading && query.data !== null && !data ? new ApiError("The audit response could not be verified.", 502, "INVALID_AUDIT_RESPONSE") : null);
  const navigate = (params: URLSearchParams) => router.push(params.size ? `/audit?${params}` : "/audit");
  const refresh = () => {
    const params = auditRefreshParams(raw);
    if (params.toString() === raw) query.reload();
    else navigate(params);
  };
  const download = () => {
    if (!data || !connection) return;
    const record = auditPageExport(query.data, search, connection.organisation.id);
    if (!record) return;
    const href = URL.createObjectURL(new Blob([JSON.stringify(record, null, 2)], { type: "application/json;charset=utf-8" }));
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.download = `audit-page-${record.assessedAt.slice(0, 19).replaceAll(":", "-")}Z.json`;
    document.body.append(anchor);
    try { anchor.click(); }
    finally {
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(href), 0);
    }
  };
  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    navigate(auditFilterParams({ action: String(form.get("action") ?? ""), actorId: String(form.get("actorId") ?? ""),
      targetId: String(form.get("targetId") ?? ""), requestId: String(form.get("requestId") ?? ""), since: String(form.get("since") ?? "") }, Number(form.get("limit"))));
  };

  return <div className="workspace-page">
    <PageHeader eyebrow="Administration" title="Audit log" description="Who changed what, when, and which retained object the action concerned. Events are organisation-scoped; a recorded action does not prove a verified fix or live deployment."
      actions={allowed ? <button className="button button--quiet" type="button" disabled={query.loading || !search.valid} onClick={refresh}>Refresh audit log</button> : undefined} />
    {!allowed ? <p role="status">Only human administrators can read the organisation audit log.</p> : <>
      <section className="section" aria-labelledby="audit-filters-title">
        <div className="section-heading"><h2 id="audit-filters-title">Filters</h2></div>
        <form key={raw} className="filter-bar" onSubmit={apply}>
          <label className="field"><span>Action (exact code)</span><input name="action" defaultValue={search.action} maxLength={120} autoComplete="off" placeholder="release.evaluated" /></label>
          <label className="field"><span>Actor ID</span><input name="actorId" defaultValue={search.actorId} autoComplete="off" /></label>
          <label className="field"><span>Target ID</span><input name="targetId" defaultValue={search.targetId} autoComplete="off" /></label>
          <label className="field"><span>Request ID</span><input name="requestId" defaultValue={search.requestId} autoComplete="off" /></label>
          <label className="field"><span>From date (UTC)</span><input name="since" type="date" defaultValue={search.since} /></label>
          <label className="field"><span>Rows per page</span><select name="limit" defaultValue={String(search.limit)}>
            {![25, 50, 100].includes(search.limit) && <option value={search.limit}>{search.limit} (current)</option>}
            <option value="25">25</option><option value="50">50</option><option value="100">100</option>
          </select></label>
          <div className="stack"><button className="button button--primary" type="submit">Apply audit filters</button><button className="button button--quiet" type="button" onClick={() => navigate(new URLSearchParams({ limit: String(search.limit) }))}>Clear audit filters</button></div>
        </form>
        <p className="muted">Identifiers are exact UUIDs. Raw payloads, notes, token values and before/after objects are not included.</p>
        {!search.valid && <p role="alert">The audit link contains invalid filters or pagination. Correct the filters or clear them.</p>}
      </section>
      <section className="section" aria-labelledby="audit-results-title">
        <div className="section-heading"><h2 id="audit-results-title">Retained events</h2><span className="muted">Newest first · {search.limit} per page</span>
          {data && <button className="button button--quiet" type="button" onClick={download}>Download this audit page</button>}
        </div>
        <AsyncState loading={query.loading} error={error} onRetry={query.reload} empty={data?.items.length === 0} emptyMessage="No audit events match this view." />
        {data && <>
          <p className="muted">Through {formatTimestamp(data.assessedAt)}. Pagination keeps this assessment time; Refresh includes newer events.</p>
          {data.items.length > 0 && <div className="table-wrap" tabIndex={0} role="region" aria-label="Audit events">
            <table className="data-table"><caption>Retained audit metadata in descending occurrence time and event identifier order</caption>
              <thead><tr><th scope="col">When</th><th scope="col">Actor</th><th scope="col">Action</th><th scope="col">Target</th><th scope="col">Trace</th></tr></thead>
              <tbody>{data.items.map(item => {
                const href = auditTargetHref(item);
                const issuanceHref = auditTokenIssuanceHref(item);
                return <tr key={item.eventId}>
                  <th scope="row">{formatTimestamp(item.occurredAt)}</th>
                  <td>{humanize(item.actorType)}{item.actorId ? <div><Link href={auditDrilldownHref('actorId', item.actorId, data.assessedAt, search.limit)} prefetch={false} title="Audit events for this actor ID"><ShortId value={item.actorId} /></Link></div> : <div className="muted">Actor reference unavailable</div>}</td>
                  <td><code className="code">{item.action}</code>{issuanceHref && <div><Link href={issuanceHref} prefetch={false}>View issued token metadata</Link></div>}</td>
                  <td>{humanize(item.targetType)}{item.targetId ? <>
                    <div>{href ? <Link href={href} prefetch={["finding_remediation", "collector_enrollment", "organisation_membership", "service_identity", "runtime_scan_job", "runtime_scan_attempt", "runtime_inventory_retirement", "estate_evaluation"].includes(item.targetType) ? false : undefined}><ShortId value={item.targetId} /></Link> : <ShortId value={item.targetId} />}</div>
                    <Link href={auditDrilldownHref('targetId', item.targetId, data.assessedAt, search.limit)} prefetch={false}
                      aria-label={`Audit events for target ID ${item.targetId}`}>Events for this target ID</Link>
                  </> : <div className="muted">Target reference unavailable</div>}</td>
                  <td><div>Event <ShortId value={item.eventId} /></div>{item.requestId ? <div>Request <Link href={auditDrilldownHref('requestId', item.requestId, data.assessedAt, search.limit)} prefetch={false} title="Audit events for this request"><ShortId value={item.requestId} /></Link></div> : <span className="muted">No canonical request reference</span>}</td>
                </tr>;
              })}</tbody>
            </table>
          </div>}
          <Pagination nextCursor={data.nextCursor} loading={query.loading}
            onNext={() => { if (data.nextCursor) navigate(auditPageParams(raw, data.assessedAt, data.nextCursor)); }}
            onReset={search.cursor ? () => navigate(auditPageParams(raw, data.assessedAt, null)) : undefined} />
        </>}
      </section>
    </>}
  </div>;
}
