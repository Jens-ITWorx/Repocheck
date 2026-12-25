"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";

import type { FindingScopeOption } from "../../lib/finding-scope";
import { identifierError, scanNameLookup, scanRowLabel } from "../../lib/scan-labels";
import type { Page, ProjectDTO, RepositoryDTO, ScanDTO } from "../../lib/types";
import { useApiQuery, useConnection } from "../connection-provider";
import { ScopeFilter, scopeOption } from "../scope-filter";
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
  // Names for the rows on this page (first 250 of each); filters use the paged ScopeFilter pickers.
  const projects = useApiQuery<Page<ProjectDTO>>("/api/v1/projects?limit=250");
  const scopedProject = projects.data?.items.find(project => project.projectId === filters.projectId);
  const repositoriesPath = filters.projectId
    ? appendQuery("/api/v1/repositories", new URLSearchParams({ projectId: filters.projectId, limit: "250" }))
    : "/api/v1/repositories?limit=250";
  const repositories = useApiQuery<Page<RepositoryDTO>>(repositoriesPath);
  const names = scanNameLookup(projects.data?.items, repositories.data?.items);
  const organisationId = useConnection().connection?.organisation.id;
  const [selectedProject, setSelectedProject] = useState<FindingScopeOption | null>(() => scopeOption("projects", filters.projectId));
  const [selectedRepository, setSelectedRepository] = useState<FindingScopeOption | null>(() => scopeOption("repositories", filters.repositoryId));
  const [findingError, setFindingError] = useState<string | null>(null);
  const [searchContext, setSearchContext] = useState(rawSearch);
  if (searchContext !== rawSearch) {
    setSearchContext(rawSearch);
    setSelectedProject(scopeOption("projects", filters.projectId));
    setSelectedRepository(scopeOption("repositories", filters.repositoryId));
    setFindingError(null);
  }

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
    const findingId = String(form.get("findingId") ?? "").trim();
    const invalidFinding = identifierError(findingId, "finding");
    setFindingError(invalidFinding);
    if (invalidFinding) return;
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
          <ScopeFilter resource="projects" organisationId={organisationId} selection={selectedProject}
            onSelect={option => { setSelectedProject(option); setSelectedRepository(null); }} />
          <ScopeFilter key={selectedProject?.id ?? ""} resource="repositories" organisationId={organisationId}
            projectId={selectedProject?.id} selection={selectedRepository} onSelect={setSelectedRepository} />
          <label className="field"><span>Finding ID</span><input name="findingId" type="text" autoComplete="off" spellCheck={false} placeholder="Any finding"
            aria-describedby="scan-finding-hint" aria-invalid={findingError ? true : undefined} defaultValue={filters.findingId} /></label>
          <label className="field"><span>State</span><select name="state" defaultValue={filters.state}>
            <option value="">All states</option>{SCAN_STATES.map((state) => <option value={state} key={state}>{humanize(state)}</option>)}
          </select></label>
          <label className="field"><span>Rows per page</span><select name="limit" defaultValue={String(filters.limit)}>
            {![25, 50, 100, 250].includes(filters.limit) && <option value={filters.limit}>{filters.limit} (current)</option>}
            <option value="25">25</option><option value="50">50</option><option value="100">100</option><option value="250">250</option>
          </select></label>
          <div className="stack"><button className="button button--primary" type="submit">Apply filters</button><button className="button button--quiet" type="button" onClick={() => navigate(new URLSearchParams({ limit: String(filters.limit) }))}>Clear filters</button>{filters.findingId && <button className="button button--quiet" type="button" onClick={() => { const next = new URLSearchParams(rawSearch); next.delete("findingId"); next.delete("cursor"); navigate(next); }}>Clear finding scope</button>}</div>
        </form>
        <p className="muted" id="scan-finding-hint">Pick a project or repository by name. To see the scans that observed one finding, use Scan history on the finding page, or paste its full finding ID.</p>
        {findingError && <p role="alert">{findingError}</p>}
        {filters.findingId && <p className="muted">Scan history is scoped to scans with an exact retained observation for Finding <ShortId value={filters.findingId} />.</p>}
        {(projects.error || repositories.error) && <p className="muted" role="status">Project and repository names could not be loaded, so scan rows show short IDs. Filters still work.</p>}
      </section>

      <section className="section" aria-labelledby="scan-results-title">
        <div className="section-heading"><h2 id="scan-results-title">Scan records</h2><span className="muted">Newest first · {filters.limit} per page</span></div>
        <AsyncState loading={scans.loading} error={scans.error} empty={scans.data?.items.length === 0} {...(filters.projectId || filters.repositoryId || filters.findingId || filters.state || filters.cursor
          ? { emptyMessage: "No scans match these filters." }
          : { emptyTitle: "No scans yet", emptyMessage: "Each scan is one scanner report received for a repository, image or artifact. This page will show its processing state, scanner and evidence. Scans arrive from CI or the source poller through the scan ingest API, from a Collector, or from a public repository assessment.",
            emptyAction: <span className="inline-links"><Link href="/help#getting-started">How to send a first scan</Link><Link href="/settings?section=access">Create a service token</Link><Link href="/assessments">Assess a public repository</Link></span> })} onRetry={scans.reload} />
        {scans.data && scans.data.items.length > 0 && (
          <div className="table-wrap"><table className="data-table record-table" role="table">
            <caption className="muted">Scan records sorted by creation time, newest first</caption>
            <thead role="rowgroup"><tr role="row">
              <th scope="col" role="columnheader">Scan</th><th scope="col" role="columnheader">Status / stage</th>
              <th scope="col" role="columnheader" className="record-table__desktop">Target context</th>
              <th scope="col" role="columnheader" className="record-table__desktop">Scanner</th>
              <th scope="col" role="columnheader">Created</th><th scope="col" role="columnheader">Links</th>
            </tr></thead>
            <tbody role="rowgroup">{scans.data.items.map((scan) => {
              const comparisonHref = comparisonTarget
                ? scan.state === "completed" && scanComparisonPage(scan.scanId, comparisonTarget)
                : baselinePickerPage(scan);
              const label = scanRowLabel(scan, names);
              const projectName = scan.projectId ? names.projects.get(scan.projectId) : undefined;
              const repositoryName = scan.repositoryId ? names.repositories.get(scan.repositoryId) : undefined;
              const targetContext = <>{scan.projectId ? <Link href={`/projects/${scan.projectId}`}>{projectName ?? <>Project <ShortId value={scan.projectId} /></>}</Link> : <span className="muted">No project</span>}{scan.repositoryId && <div><Link href={`/findings?repositoryId=${encodeURIComponent(scan.repositoryId)}`}>{repositoryName ?? <>Repository <ShortId value={scan.repositoryId} /></>}</Link></div>}</>;
              const scanner = <>{scan.sourceKind} <span className="muted">{scan.scannerVersion}</span></>;
              return (
                <tr key={scan.scanId} role="row">
                  <th scope="row" role="rowheader"><Link href={`/scans/${scan.scanId}`} className="scan-row__title">{label.title}</Link>
                    <div className="muted scan-row__meta">{label.project && <span>{label.project} · </span>}{label.scanner} · scan <ShortId value={scan.scanId} /></div></th>
                  <td role="cell" className="record-table__status"><StateBadge state={scan.state} />{scan.stage && <div className="muted">{humanize(scan.stage)}</div>}</td>
                  <td role="cell" className="record-table__desktop">{targetContext}</td>
                  <td role="cell" className="record-table__desktop">{scanner}</td>
                  <td role="cell" className="record-table__date"><time dateTime={scan.createdAt} title={scan.createdAt}>{formatTimestamp(scan.createdAt)}</time></td>
                  <td role="cell" className="record-table__actions">
                    <div className="inline-links"><Link href={`/evidence/${scan.evidenceId}`}>Evidence</Link><Link href={`/findings?scanId=${encodeURIComponent(scan.scanId)}`}>Findings in this scan</Link>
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
