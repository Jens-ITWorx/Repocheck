"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import type { FormEvent } from "react";

import type { Page, ProjectDTO, RepositoryDTO, ScanDTO } from "../../lib/types";
import { useApiQuery } from "../connection-provider";
import { appendQuery, formatTimestamp, humanize } from "../../lib/view-models";
import { baselinePickerPage, readBaselinePickerTarget, scanComparisonPage } from "../../lib/scan-comparison";
import { AsyncState, PageHeader, Pagination, ShortId, StateBadge } from "../ui";

const SCAN_STATES = ["accepted", "processing", "completed", "failed"] as const;

function readScanFilters(search: string) {
  const params = new URLSearchParams(search);
  const state = params.get("state");
  const rawLimit = Number(params.get("limit") ?? 50);
  return {
    projectId: params.get("projectId") ?? "",
    repositoryId: params.get("repositoryId") ?? "",
    findingId: params.get("findingId") ?? "",
    state: state && SCAN_STATES.includes(state as (typeof SCAN_STATES)[number]) ? state : "",
    cursor: params.get("cursor") || null,
    limit: Number.isInteger(rawLimit) && rawLimit >= 1 && rawLimit <= 250 ? rawLimit : 50,
  };
}

export function ScansScreen() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const rawSearch = searchParams.toString();
  const filters = readScanFilters(rawSearch);
  const historyParams = new URLSearchParams(rawSearch);
  const comparisonTarget = readBaselinePickerTarget(historyParams);
  historyParams.delete("targetScanId");
  const scanParams = new URLSearchParams({ limit: String(filters.limit) });
  if (filters.projectId) scanParams.set("projectId", filters.projectId);
  if (filters.repositoryId) scanParams.set("repositoryId", filters.repositoryId);
  if (filters.findingId) scanParams.set("findingId", filters.findingId);
  if (filters.state) scanParams.set("state", filters.state);
  if (filters.cursor) scanParams.set("cursor", filters.cursor);
  const scans = useApiQuery<Page<ScanDTO>>(appendQuery("/api/v1/scans", scanParams));
  const projects = useApiQuery<Page<ProjectDTO>>("/api/v1/projects?limit=100");
  const scopedProject = projects.data?.items.find(project => project.projectId === filters.projectId);
  const repositoriesPath = filters.projectId
    ? appendQuery("/api/v1/repositories", new URLSearchParams({ projectId: filters.projectId, limit: "100" }))
    : "/api/v1/repositories?limit=100";
  const repositories = useApiQuery<Page<RepositoryDTO>>(repositoriesPath);

  const navigate = (params: URLSearchParams) => {
    if (comparisonTarget) params.set("targetScanId", comparisonTarget);
    const query = params.toString();
    router.push(query ? `${pathname}?${query}` : pathname);
  };
  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const params = new URLSearchParams();
    const projectId = String(form.get("projectId") ?? "");
    const repositoryId = String(form.get("repositoryId") ?? "");
    const findingId = String(form.get("findingId") ?? "");
    const state = String(form.get("state") ?? "");
    const limit = String(form.get("limit") ?? "50");
    if (projectId) params.set("projectId", projectId);
    if (repositoryId) params.set("repositoryId", repositoryId);
    if (findingId) params.set("findingId", findingId);
    if (state) params.set("state", state);
    params.set("limit", limit);
    navigate(params);
  };

  return (
    <div className="workspace-page">
      <PageHeader compact title={comparisonTarget ? "Choose a baseline scan" : "Scans"} description={comparisonTarget ? "Select a completed scan to compare with the target." : "Track scan progress and open a scan to review its findings and evidence."} actions={comparisonTarget
        ? <Link className="button button--quiet" href={`/scans/compare?${new URLSearchParams({ targetScanId: comparisonTarget })}`}>Enter baseline ID</Link>
        : <Link className="button button--quiet" href="/scans/compare">Compare scans</Link>} />
      {comparisonTarget && <div className="inline-links">
        <Link href={`/scans/${comparisonTarget}`}>Target scan <ShortId value={comparisonTarget} /></Link>
        <Link href={appendQuery(pathname, historyParams)}>Cancel baseline selection</Link>
      </div>}
      {scopedProject && <p className="scan-project-context">
        Showing scans for <Link href={`/projects/${scopedProject.projectId}`}>{scopedProject.name}</Link>.
      </p>}
      <section className="section" aria-labelledby="scan-filters-title">
        <div className="section-heading"><h2 id="scan-filters-title">Filters</h2><span className="muted">Project, repository and scan state</span></div>
        <form key={rawSearch} className="filter-bar" onSubmit={apply}>
          <label className="field"><span>Project ID</span><input name="projectId" type="text" list="scan-project-options" autoComplete="off" placeholder="Any project" defaultValue={filters.projectId} /></label>
          <datalist id="scan-project-options">{projects.data?.items.map((project) => <option key={project.projectId} value={project.projectId} label={project.name} />)}</datalist>
          <label className="field"><span>Repository ID</span><input name="repositoryId" type="text" list="scan-repository-options" autoComplete="off" placeholder="Any repository" defaultValue={filters.repositoryId} /></label>
          <datalist id="scan-repository-options">{repositories.data?.items.map((repository) => <option key={repository.repositoryId} value={repository.repositoryId} label={repository.displayUri ?? repository.repositoryId} />)}</datalist>
          <label className="field"><span>Finding ID</span><input name="findingId" type="text" autoComplete="off" placeholder="Any finding" defaultValue={filters.findingId} /></label>
          <label className="field"><span>State</span><select name="state" defaultValue={filters.state}>
            <option value="">All states</option>{SCAN_STATES.map((state) => <option value={state} key={state}>{humanize(state)}</option>)}
          </select></label>
          <label className="field"><span>Rows per page</span><select name="limit" defaultValue={String(filters.limit)}>
            {![25, 50, 100, 250].includes(filters.limit) && <option value={filters.limit}>{filters.limit} (current)</option>}
            <option value="25">25</option><option value="50">50</option><option value="100">100</option><option value="250">250</option>
          </select></label>
          <div className="stack"><button className="button button--primary" type="submit">Apply filters</button><button className="button button--quiet" type="button" onClick={() => navigate(new URLSearchParams({ limit: String(filters.limit) }))}>Clear filters</button>{filters.findingId && <button className="button button--quiet" type="button" onClick={() => { const next = new URLSearchParams(rawSearch); next.delete("findingId"); next.delete("cursor"); navigate(next); }}>Clear finding scope</button>}</div>
        </form>
        <p className="muted">Project and repository suggestions show the first 100 records; any canonical UUID can be entered directly.</p>
        {filters.findingId && <p className="muted">Scan history is scoped to scans with an exact retained observation for Finding <ShortId value={filters.findingId} />.</p>}
        {(projects.error || repositories.error) && <p className="muted" role="status">Filter options could not be loaded. Existing scan filters remain available.</p>}
      </section>

      <section className="section" aria-labelledby="scan-results-title">
        <div className="section-heading"><h2 id="scan-results-title">Scan records</h2><span className="muted">Newest first · {filters.limit} per page</span></div>
        <AsyncState loading={scans.loading} error={scans.error} empty={scans.data?.items.length === 0} emptyMessage="No scans match these filters." onRetry={scans.reload} />
        {scans.data && scans.data.items.length > 0 && (
          <div className="table-wrap"><table className="data-table record-table" role="table">
            <caption className="muted">Scan records sorted by creation time, newest first</caption>
            <thead role="rowgroup"><tr role="row">
              <th scope="col" role="columnheader">Scan</th><th scope="col" role="columnheader">Status / stage</th>
              <th scope="col" role="columnheader" className="record-table__desktop">Target context</th>
              <th scope="col" role="columnheader" className="record-table__desktop">Scanner</th>
              <th scope="col" role="columnheader">Created</th><th scope="col" role="columnheader">Trace</th>
            </tr></thead>
            <tbody role="rowgroup">{scans.data.items.map((scan) => {
              const comparisonHref = comparisonTarget
                ? scan.state === "completed" && scanComparisonPage(scan.scanId, comparisonTarget)
                : baselinePickerPage(scan);
              const targetContext = <>{scan.projectId ? <Link href={`/projects/${scan.projectId}`}>Project <ShortId value={scan.projectId} /></Link> : <span className="muted">No project relationship</span>}{scan.repositoryId && <div><Link href={`/findings?repositoryId=${encodeURIComponent(scan.repositoryId)}`}>Repository <ShortId value={scan.repositoryId} /></Link></div>}</>;
              const scanner = <>{scan.sourceKind} <span className="muted">{scan.scannerVersion}</span></>;
              return (
                <tr key={scan.scanId} role="row">
                  <th scope="row" role="rowheader"><Link href={`/scans/${scan.scanId}`}><ShortId value={scan.scanId} /></Link></th>
                  <td role="cell" className="record-table__status"><StateBadge state={scan.state} />{scan.stage && <div className="muted">{humanize(scan.stage)}</div>}</td>
                  <td role="cell" className="record-table__desktop">{targetContext}</td>
                  <td role="cell" className="record-table__desktop">{scanner}</td>
                  <td role="cell" className="record-table__date"><time dateTime={scan.createdAt}>{formatTimestamp(scan.createdAt)}</time></td>
                  <td role="cell" className="record-table__actions">
                    <div className="inline-links"><Link href={`/evidence/${scan.evidenceId}`}>Evidence metadata</Link><Link href={`/findings?scanId=${encodeURIComponent(scan.scanId)}`}>Observed Findings</Link>
                    {comparisonHref && <Link href={comparisonHref} prefetch={false} aria-label={`${comparisonTarget ? "Choose baseline" : "Compare with baseline for scan"} ${scan.scanId}`}>{comparisonTarget ? "Choose baseline" : "Compare with baseline"}</Link>}
                    </div>
                    <details className="record-table__mobile"><summary>Scan metadata</summary><dl className="key-values"><div><dt>Target</dt><dd>{targetContext}</dd></div><div><dt>Scanner</dt><dd>{scanner}</dd></div></dl></details>
                  </td>
                </tr>
              );
            })}</tbody>
          </table></div>
        )}
        {scans.data && <Pagination
          nextCursor={scans.data.nextCursor}
          onNext={() => {
            if (!scans.data?.nextCursor) return;
            const params = new URLSearchParams(rawSearch);
            params.set("limit", String(filters.limit));
            params.set("cursor", scans.data.nextCursor);
            navigate(params);
          }}
          onReset={filters.cursor ? () => {
            const params = new URLSearchParams(rawSearch);
            params.delete("cursor");
            navigate(params);
          } : undefined}
          loading={scans.loading}
        />}
      </section>
    </div>
  );
}
