"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useRef, useState, type FormEvent } from "react";

import { ApiError } from "../../lib/api";
import { findingScopePath, readFindingScopePage, type FindingScopeOption, type FindingScopeResource } from "../../lib/finding-scope";
import { canChangeWork, WORK_STATUS_LABELS } from "../../lib/finding-work";
import { BULK_LIMIT, bulkBody, bulkSummary, readBulkResult, refusalText, type BulkChange, type BulkResult } from "../../lib/triage-bulk";
import type { FindingDTO, Page } from "../../lib/types";
import { useApiQuery, useConnection } from "../connection-provider";
import {
  appendQuery,
  applyFindingFilters,
  clearFindingFilters,
  findingApiPath,
  findingQueueContext,
  findingQueueDetailPath,
  findingTransitionDetails,
  formatTimestamp,
  humanize,
  readFindingSearch,
  updateFindingCursor,
  updateFindingLimit,
} from "../../lib/view-models";
import { AsyncState, PageHeader, Pagination, RiskBadge, ShortId, StateBadge } from "../ui";
import { FindingViewsPanel } from "./finding-views-panel";
import { FindingTypeGlyph, RiskBandStrip, ScoreMeter, rowBand } from "./findings-triage";
import { WorkAssigneePicker } from "./work-assignee-picker";

export function FindingsScreen() {
  const { sessionVersion } = useConnection();
  // A new connection starts a fresh interaction context. Filter and page
  // changes keep the workspace (and its table) mounted; see FindingsWorkspace.
  return <FindingsWorkspace key={String(sessionVersion)} />;
}

function projectOption(projectId: string | undefined): FindingScopeOption | null {
  return projectId ? { id: projectId, label: `Project ${projectId.slice(0, 8)}` } : null;
}

function repositoryOption(repositoryId: string | undefined): FindingScopeOption | null {
  return repositoryId ? { id: repositoryId, label: `Repository ${repositoryId.slice(0, 8)}` } : null;
}

function FindingScopeFilter({ resource, organisationId, projectId = "", selection, onSelect }: {
  resource: FindingScopeResource;
  organisationId?: string;
  projectId?: string;
  selection: FindingScopeOption | null;
  onSelect: (option: FindingScopeOption | null) => void;
}) {
  const [cursor, setCursor] = useState<string | null>(null);
  const query = useApiQuery<unknown>(organisationId ? findingScopePath(resource, cursor, projectId) : null);
  const page = organisationId ? readFindingScopePage(query.data, resource, organisationId, cursor, projectId) : null;
  const label = resource === "projects" ? "Project" : "Repository";
  const selected = page?.items.some(item => item.id === selection?.id) ? null : selection;
  const failed = query.error || (!query.loading && query.data !== null && !page);
  return <div className="field">
    <label className="field"><span>{label}</span>
      <select name={resource === "projects" ? "projectId" : "repositoryId"} value={selection?.id ?? ""}
        onChange={event => { onSelect(page?.items.find(item => item.id === event.currentTarget.value) ?? null); }}>
        <option value="">All {resource}</option>
        {page?.items.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
        {selected && <option value={selected.id}>{selected.label}</option>}
      </select>
    </label>
    {(page?.nextCursor || cursor !== null) && <div role="group" aria-label={`${label} filter pages`}>
      <Pagination nextCursor={page?.nextCursor ?? null} loading={query.loading}
        onNext={() => { if (page?.nextCursor) setCursor(page.nextCursor); }}
        onReset={cursor !== null ? () => setCursor(null) : undefined} />
    </div>}
    {failed && <button className="button button--quiet" type="button" onClick={query.reload}>Retry {resource}</button>}
  </div>;
}

function FindingsWorkspace() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const rawSearch = searchParams.toString();
  const search = readFindingSearch(rawSearch);
  const queueContext = findingQueueContext(search);
  const transition = findingTransitionDetails(search.transition);
  const { connection, send } = useConnection();
  const actorId = connection?.actor.actor_id ?? null;
  const queryPath = findingApiPath(search, actorId);
  // Previous results stay visible (marked busy) while a new filter or page loads.
  const findings = useApiQuery<Page<FindingDTO>>(queryPath, { keepPrevious: true });
  const [selectedProject, setSelectedProject] = useState<FindingScopeOption | null>(() => projectOption(search.projectId));
  const [selectedRepository, setSelectedRepository] = useState<FindingScopeOption | null>(() => repositoryOption(search.repositoryId));
  const organisationId = connection?.organisation.id;

  const navigate = (query: string) => router.push(query ? `${pathname}?${query}` : pathname);
  const applyFilters = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const query = applyFindingFilters(rawSearch, {
      state: String(form.get("state") ?? "") as typeof search.state,
      severity: String(form.get("severity") ?? "") as typeof search.severity,
      type: String(form.get("type") ?? "") as typeof search.type,
      projectId: String(form.get("projectId") ?? ""),
      repositoryId: String(form.get("repositoryId") ?? ""),
      scanId: String(form.get("scanId") ?? ""),
      change: String(form.get("change") ?? "") as typeof search.change,
      riskBand: String(form.get("riskBand") ?? "") as typeof search.riskBand,
      workStatus: String(form.get("workStatus") ?? "") as typeof search.workStatus,
      assignee: String(form.get("assignee") ?? ""),
      overdue: form.get("overdue") === "true" ? "true" : "",
      exception: String(form.get("exception") ?? "") as typeof search.exception,
    });
    navigate(query);
  };

  // Selection is per page and per load: versions shown here are what bulk sends.
  const rows = findings.data?.items ?? [];
  const projectScoped = connection?.actor.actor_type === "user" && ["developer", "project_owner"].includes(connection.actor.role ?? "");
  const canBulk = canChangeWork(connection?.actor.role, connection?.actor.actor_type) || projectScoped;
  const [selection, setSelection] = useState<{ page: Page<FindingDTO> | null; ids: ReadonlySet<string> }>({ page: null, ids: new Set() });
  const [memberLookup, setMemberLookup] = useState<{ page: Page<FindingDTO>; findingId: string } | null>(null);
  const [bulkDue, setBulkDue] = useState("");
  const [bulkPending, setBulkPending] = useState(false);
  const [bulkResult, setBulkResult] = useState<BulkResult | null>(null);
  const [bulkError, setBulkError] = useState<string | null>(null);
  const bulkController = useRef<AbortController | null>(null);
  // A new page or filter starts a fresh interaction context without remounting
  // the table: reset per-search state here and cancel an unfinished bulk change.
  const [searchContext, setSearchContext] = useState(rawSearch);
  if (searchContext !== rawSearch) {
    setSearchContext(rawSearch);
    setSelectedProject(projectOption(search.projectId));
    setSelectedRepository(repositoryOption(search.repositoryId));
    setSelection({ page: null, ids: new Set() });
    setMemberLookup(null);
    setBulkDue("");
    setBulkPending(false);
    setBulkResult(null);
    setBulkError(null);
  }
  useEffect(() => () => {
    bulkController.current?.abort();
    bulkController.current = null;
  }, [rawSearch]);
  const visibleSelected = new Set(rows.filter((row) => selection.page === findings.data && selection.ids.has(row.findingId)).map((row) => row.findingId));
  const lookupFinding = memberLookup && memberLookup.page === findings.data && visibleSelected.has(memberLookup.findingId)
    ? memberLookup.findingId : null;
  const validSelection = visibleSelected.size > 0 && visibleSelected.size <= BULK_LIMIT;
  const titles = new Map(rows.map((row) => [row.findingId, row.title]));
  const toggle = (findingId: string) => {
    setMemberLookup(null);
    setSelection((current) => {
      const next = new Set(current.page === findings.data ? current.ids : []);
      if (next.has(findingId)) next.delete(findingId);
      else next.add(findingId);
      return { page: findings.data, ids: next };
    });
  };
  const runBulk = async (change: BulkChange) => {
    const body = bulkBody(change, rows, visibleSelected);
    if (!body || bulkController.current || findings.loading) return;
    const controller = new AbortController();
    bulkController.current = controller;
    const sent = (body.items as { findingId: string }[]).map((item) => item.findingId);
    setBulkPending(true);
    setBulkResult(null);
    setBulkError(null);
    try {
      const result = readBulkResult(await send<unknown>("/api/v1/finding-work/bulk", body, controller.signal), sent);
      if (controller.signal.aborted) return;
      if (!result || result.action !== change.action) throw new ApiError("The bulk response could not be verified.", 502, "INVALID_BULK_RESPONSE");
      setBulkResult(result);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setBulkError(cause instanceof ApiError ? cause.message : "The bulk change could not be completed.");
    } finally {
      if (!controller.signal.aborted) {
        bulkController.current = null;
        setBulkPending(false);
        setSelection({ page: null, ids: new Set() });
        setMemberLookup(null);
        findings.reload();
      }
    }
  };

  const secondaryFilters = [search.type, search.repositoryId, search.scanId, search.change, search.workStatus, search.assignee, search.exception, search.overdue === "true" ? "1" : ""]
    .filter(Boolean).length;

  return (
    <div className="workspace-page findings-page">
      <PageHeader compact title="Findings Explorer" description="Open a finding to review its risk, evidence and next steps." />

      <section className="section finding-filters" aria-labelledby="finding-filters-title">
        <h2 id="finding-filters-title" className="visually-hidden">Filters</h2>
        {search.transition !== undefined && <div className="inline-links">
          <span>{transition
            ? `${humanize(transition.kind)} on ${transition.day} UTC through ${formatTimestamp(transition.assessedAt)}`
            : "Invalid daily transition filter."}</span>
          <button className="button button--quiet" type="button" onClick={() =>
            navigate(applyFindingFilters(rawSearch, { transition: undefined }))}>Clear daily transition</button>
        </div>}
        <form key={rawSearch} className="filter-panel" onSubmit={applyFilters}>
          <div className="filter-panel__primary">
            <label className="field"><span>State</span><select name="state" defaultValue={search.state}>
              <option value="">All states</option><option value="active">Active</option><option value="resolved">Resolved</option><option value="historical">Historical</option>
            </select></label>
            <label className="field"><span>Current risk</span><select name="riskBand" defaultValue={search.riskBand}>
              <option value="">All risk bands</option><option value="immediate">Immediate</option><option value="severe">Severe</option><option value="high">High</option><option value="moderate">Moderate</option><option value="low">Low</option><option value="not_evaluated">Not evaluated</option>
            </select></label>
            <label className="field"><span>Severity</span><select name="severity" defaultValue={search.severity}>
              <option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="unknown">Unknown</option>
            </select></label>
            <FindingScopeFilter resource="projects" organisationId={organisationId} selection={selectedProject}
              onSelect={option => { setSelectedProject(option); setSelectedRepository(null); }} />
            <div className="filter-panel__actions">
              <button className="button button--primary" type="submit">Apply</button>
              <button className="button button--quiet" type="button" onClick={() => navigate(clearFindingFilters(rawSearch))}>Clear</button>
            </div>
          </div>
          <details className="filter-panel__more" open={secondaryFilters > 0}>
            <summary>More filters{secondaryFilters > 0 ? ` (${secondaryFilters} active)` : ""}</summary>
            <div className="filter-panel__secondary">
            <label className="field"><span>Type</span><select name="type" defaultValue={search.type}>
              <option value="">All types</option><option value="vulnerability">Vulnerability</option><option value="misconfiguration">Misconfiguration</option><option value="secret">Secret</option><option value="license">License</option>
            </select></label>
              <FindingScopeFilter key={selectedProject?.id ?? ""} resource="repositories" organisationId={organisationId}
                projectId={selectedProject?.id} selection={selectedRepository} onSelect={setSelectedRepository} />
              <label className="field"><span>Observed by scan</span><input name="scanId" type="text" inputMode="text" autoComplete="off" placeholder="Scan ID" defaultValue={search.scanId} /></label>
              <label className="field"><span>Latest transition</span><select name="change" defaultValue={search.change}>
                <option value="">Any transition</option><option value="new">New</option><option value="regressed">Regressed</option>
              </select></label>
              <label className="field"><span>Work status</span><select name="workStatus" defaultValue={search.workStatus}>
                <option value="">Any work status</option>
                {Object.entries(WORK_STATUS_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select></label>
              <label className="field"><span>Owner</span><select name="assignee" defaultValue={search.assignee}>
                <option value="">Anyone</option><option value="me">Assigned to me</option><option value="unassigned">Unassigned</option>
                {search.assignee && search.assignee !== "me" && search.assignee !== "unassigned" && <option value={search.assignee}>Specific member</option>}
              </select></label>
              <label className="field"><span>Exception</span><select name="exception" defaultValue={search.exception}>
                <option value="">With or without</option><option value="effective">Exception in effect</option><option value="none">No exception</option>
              </select></label>
              <label className="checkbox-field"><input type="checkbox" name="overdue" value="true" defaultChecked={search.overdue === "true"} /><span>Only overdue work</span></label>
            </div>
            <p className="muted">“New” and “regressed” match the latest recorded change across all dates.</p>
          </details>
        </form>
        {search.scanId && <p className="muted">Showing the current status of findings seen in scan <ShortId value={search.scanId} />.</p>}
      </section>

      <section className="section" aria-labelledby="finding-results-title">
        <div className="section-heading"><h2 id="finding-results-title">Results</h2>{rows.length > 0 && <span className="muted">{rows.length} on this page · newest first</span>}</div>
        {queryPath === null && <p role="status">Reconnect to show findings assigned to you.</p>}
        <AsyncState loading={findings.loading && !findings.refreshing} error={findings.error} empty={!findings.refreshing && findings.data?.items.length === 0} emptyMessage="No findings match these filters. Adjust the filters or clear them to broaden the view." onRetry={findings.reload} />
        {findings.refreshing && <p className="muted" role="status">Updating results…</p>}
        {rows.length > 0 && <RiskBandStrip rows={rows} rawSearch={rawSearch} activeBand={search.riskBand} />}
        {canBulk && <span className="visually-hidden" role="status">{visibleSelected.size > 0 ? `${visibleSelected.size} selected. Bulk actions are available above the table.` : ""}</span>}
        {canBulk && visibleSelected.size > 0 && <div id="finding-bulk-actions" tabIndex={-1} className="bulk-bar" role="group" aria-label="Bulk changes for selected findings">
          <span className="bulk-bar__count">{visibleSelected.size} of {rows.length} selected{visibleSelected.size > BULK_LIMIT ? ` (at most ${BULK_LIMIT} per change)` : ""}</span>
          <button type="button" className="button button--quiet" disabled={bulkPending || !validSelection || !actorId}
            onClick={() => actorId && runBulk({ action: "assign", assigneeUserId: actorId })}>Assign to me</button>
          <button type="button" className="button button--quiet" disabled={bulkPending || !validSelection}
            aria-expanded={lookupFinding !== null} onClick={() => {
              const first = visibleSelected.values().next().value;
              setMemberLookup(lookupFinding === null && findings.data && first ? { page: findings.data, findingId: first } : null);
            }}>{lookupFinding === null ? "Assign selected to a member" : "Close member picker"}</button>
          <button type="button" className="button button--quiet" disabled={bulkPending || !validSelection}
            onClick={() => runBulk({ action: "assign", assigneeUserId: null })}>Unassign</button>
          <label className="field"><span>Due date</span><input type="date" aria-label="Due date for selected findings" value={bulkDue} disabled={bulkPending} onChange={(event) => setBulkDue(event.target.value)} /></label>
          <button type="button" className="button button--quiet" disabled={bulkPending || !validSelection || !bulkDue}
            onClick={() => runBulk({ action: "plan", dueOn: bulkDue })}>Set due date</button>
        </div>}
        {bulkResult && <div role="status">
          <p>{bulkSummary(bulkResult)}</p>
          {bulkResult.refused > 0 && <ul>{bulkResult.results.filter((item) => item.outcome === "refused").map((item) =>
            <li key={item.findingId}>{titles.get(item.findingId) ?? item.findingId}: {refusalText(item.code)}</li>)}</ul>}
        </div>}
        {bulkError && <p role="alert">{bulkError}</p>}
        {canBulk && validSelection && lookupFinding !== null && <div className="panel stack">
          {projectScoped && visibleSelected.size > 1 && <label className="field">
            <span>Finding used for member lookup</span>
            <select className="control-input" value={lookupFinding} disabled={bulkPending}
              onChange={event => {
                const findingId = event.target.value;
                if (findings.data && visibleSelected.has(findingId)) setMemberLookup({ page: findings.data, findingId });
              }}>
              {[...visibleSelected].map(id => <option key={id} value={id}>{titles.get(id)} · {id.slice(0, 8)}</option>)}
            </select>
          </label>}
          <WorkAssigneePicker key={lookupFinding} findingId={lookupFinding} pending={bulkPending}
            selectedCount={visibleSelected.size} onAssign={assigneeUserId => runBulk({ action: "assign", assigneeUserId })} />
        </div>}
        {findings.data && findings.data.items.length > 0 && (
          <div className="table-wrap" aria-busy={findings.refreshing}><table className="data-table findings-table" role="table">
            <caption className="visually-hidden">Findings by first seen date, newest first</caption>
            <thead role="rowgroup"><tr role="row">{canBulk && <th scope="col" role="columnheader" className="finding-select"><label><input type="checkbox" aria-label="Select all findings on this page"
              ref={input => { if (input) input.indeterminate = visibleSelected.size > 0 && visibleSelected.size < rows.length; }}
              checked={rows.length > 0 && visibleSelected.size === rows.length} disabled={bulkPending}
              onChange={(event) => {
                setMemberLookup(null);
                setSelection({ page: findings.data, ids: event.target.checked ? new Set(rows.map((row) => row.findingId)) : new Set() });
              }} /><span className="finding-mobile-label">Select page</span></label></th>}
              <th scope="col" role="columnheader">Finding</th>
              <th scope="col" role="columnheader">Current risk</th>
              <th scope="col" role="columnheader">State</th>
              <th scope="col" role="columnheader">Work</th>
              <th scope="col" role="columnheader" className="finding-card__desktop">Last seen</th>
            </tr></thead>
            <tbody role="rowgroup">{findings.data.items.map((finding) => {
              const identity = [finding.componentIdentity, finding.installedVersion].filter(Boolean).join(" · ");
              const owner = finding.work.assigneeUserId ? (finding.work.assigneeUserId === actorId ? "Owner: you" : "Owner: a member") : "Unassigned";
              const transition = finding.latestTransition
                ? `${humanize(finding.latestTransition.kind)} · ${formatTimestamp(finding.latestTransition.createdAt)}`
                : "No recorded change";
              return (
              <tr role="row" key={finding.findingId} data-band={rowBand(finding)} aria-selected={canBulk ? visibleSelected.has(finding.findingId) : undefined}>
                {canBulk && <td role="cell" className="finding-select"><input type="checkbox" aria-label={`Select ${finding.title}`} checked={visibleSelected.has(finding.findingId)} disabled={bulkPending} onChange={() => toggle(finding.findingId)} />
                </td>}
                <th scope="row" role="rowheader">
                  {canBulk && visibleSelected.has(finding.findingId) && <a className="finding-bulk-jump" href="#finding-bulk-actions">Bulk actions</a>}
                  <Link href={findingQueueDetailPath(finding.findingId, queueContext)}>{finding.title}</Link>
                  <div className="finding-meta muted">
                    <span className="type-cell"><FindingTypeGlyph type={finding.type} />{humanize(finding.type)}</span>
                    <ShortId value={finding.ruleId} />
                    {identity && <span>{identity}</span>}
                  </div>
                </th>
                <td role="cell" className="finding-card__risk"><span className="finding-mobile-label">Risk</span>
                  <RiskBadge band={finding.currentRisk.band} score={finding.currentRisk.score} /><ScoreMeter finding={finding} />
                  <div className="muted">Scanner severity · {humanize(finding.scannerSeverity)}</div>
                </td>
                <td role="cell" className="finding-card__state"><span className="finding-mobile-label">State</span><StateBadge state={finding.state} />
                  <div className="muted">{transition}</div>
                  {finding.work.overdue && <span className="finding-card__mobile state-badge" data-state-tone="stale">Overdue</span>}
                </td>
                <td role="cell" className="finding-card__work"><span className="finding-card__desktop">{WORK_STATUS_LABELS[finding.work.status]}
                  <span className="muted finding-card__owner">{owner}
                    {finding.work.dueOn ? ` · due ${finding.work.dueOn}` : ""}</span>
                  {finding.work.overdue && <span className="state-badge" data-state-tone="stale">Overdue</span>}
                  {finding.exception && <span className="state-badge" data-state-tone="stale">{humanize(finding.exception.kind)} until {formatTimestamp(finding.exception.expiresAt)}</span>}
                  </span>
                  <div className="finding-card__mobile">
                    <span>{WORK_STATUS_LABELS[finding.work.status]}</span>
                    <details>
                      <summary>Finding details</summary>
                      <dl className="key-values">
                        <div><dt>Source</dt><dd>{humanize(finding.type)} · {finding.ruleId}{identity && <><br />{identity}</>}</dd></div>
                        <div><dt>Scanner severity</dt><dd>{humanize(finding.scannerSeverity)}</dd></div>
                        <div><dt>Latest change</dt><dd>{transition}</dd></div>
                        <div><dt>Work</dt><dd>{owner}{finding.work.dueOn ? ` · due ${finding.work.dueOn}` : ""}</dd></div>
                        {finding.exception && <div><dt>Exception</dt><dd>{humanize(finding.exception.kind)} until {formatTimestamp(finding.exception.expiresAt)}</dd></div>}
                        <div><dt>Last seen</dt><dd>{formatTimestamp(finding.lastSeenAt)}</dd></div>
                      </dl>
                    </details>
                  </div>
                </td>
                <td role="cell" className="finding-card__desktop">{formatTimestamp(finding.lastSeenAt)}</td>
              </tr>
              );
            })}</tbody>
          </table></div>
        )}
        {findings.data && <Pagination
          nextCursor={findings.data.nextCursor}
          onNext={() => {
            if (findings.data?.nextCursor) navigate(updateFindingCursor(rawSearch, findings.data.nextCursor));
          }}
          onReset={search.cursor ? () => navigate(updateFindingCursor(rawSearch, null)) : undefined}
          loading={findings.loading}
        />}
        <label className="field rows-per-page"><span>Rows per page</span><select aria-label="Rows per page" value={search.limit} onChange={(event) => navigate(updateFindingLimit(rawSearch, Number(event.target.value)))}>
          {![25, 50, 100, 250].includes(search.limit) && <option value={search.limit}>{search.limit} (current)</option>}
          <option value={25}>25</option><option value={50}>50</option><option value={100}>100</option><option value={250}>250</option>
        </select></label>
      </section>

      <FindingViewsPanel rawSearch={rawSearch} onOpen={navigate} />
    </div>
  );
}
