"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import type { FindingDTO, Page, ProjectDTO, ProjectSummaryDTO, RepositoryDTO, ScanDTO } from "../../lib/types";
import { readPostureWindow } from "../../lib/posture";
import { scanNameLookup, scanRowLabel } from "../../lib/scan-labels";
import { canRegisterInventory } from "../../lib/inventory-registration";
import { humanAccessProjectHref } from "../../lib/human-access";
import { useApiQuery, useConnection } from "../connection-provider";
import { appendQuery, formatTimestamp, humanize, safeExternalHref } from "../../lib/view-models";
import { AsyncState, PageHeader, Pagination, RiskBadge, ShortId, StateBadge } from "../ui";
import { ProjectPosture } from "./posture-panel";
import { MiniUniverse } from "./overview-cockpit";
import { CreateRepositoryForm } from "./inventory-registration-forms";
import { RepositoryAdminControls } from "./repository-admin-controls";
import { RepositoryWatches } from "./repository-watches";
import { RiskBandHelp } from "../getting-started";

export function ProjectScreen({ projectId }: { projectId: string }) {
  const { connection } = useConnection();
  const canAdminister = canRegisterInventory(connection);
  const [managedRepositoryId, setManagedRepositoryId] = useState<string | null>(null);
  const inventoryHeading = useRef<HTMLHeadingElement>(null);
  const inventoryTrigger = useRef<HTMLButtonElement>(null);
  const [inventoryGeneration, setInventoryGeneration] = useState(0);
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const repositoryCursor = searchParams.get("repositoryCursor");
  const scanCursor = searchParams.get("scanCursor");
  const findingCursor = searchParams.get("findingCursor");
  const setSectionCursor = (key: string, cursor: string | null) => {
    const params = new URLSearchParams(searchParams.toString());
    if (cursor) params.set(key, cursor);
    else params.delete(key);
    const query = params.toString();
    router.push(query ? `${pathname}?${query}` : pathname);
  };
  const postureWindow = readPostureWindow(searchParams.get("window"));
  const postureHref = (days: number) => {
    const params = new URLSearchParams(searchParams.toString());
    params.set("window", String(days));
    return `${pathname}?${params.toString()}`;
  };
  const project = useApiQuery<ProjectDTO>(`/api/v1/projects/${projectId}`);
  const assignmentsHref = connection?.actor.actor_type === 'user' && connection.actor.role === 'administrator'
    && project.data?.projectId === projectId && project.data.organisationId === connection.organisation.id
    ? humanAccessProjectHref(projectId) : null;
  const summary = useApiQuery<ProjectSummaryDTO>(`/api/v1/projects/${projectId}/security-summary`);
  const repositoryParams = new URLSearchParams({ projectId, limit: "8" });
  if (repositoryCursor) repositoryParams.set("cursor", repositoryCursor);
  const repositories = useApiQuery<Page<RepositoryDTO>>(appendQuery("/api/v1/repositories", repositoryParams));
  const findingParams = new URLSearchParams({ projectId, state: "active", limit: "8" });
  if (findingCursor) findingParams.set("cursor", findingCursor);
  const findings = useApiQuery<Page<FindingDTO>>(appendQuery("/api/v1/findings", findingParams));
  const scanParams = new URLSearchParams({ projectId, limit: "8" });
  if (scanCursor) scanParams.set("cursor", scanCursor);
  const scans = useApiQuery<Page<ScanDTO>>(appendQuery("/api/v1/scans", scanParams));
  const managedRepository = repositories.data?.items.find(repository => repository.repositoryId === managedRepositoryId && repository.projectId === projectId && repository.organisationId === connection?.organisation.id) ?? null;
  const openRepositoryId = canAdminister ? managedRepository?.repositoryId : undefined;
  useEffect(() => {
    if (openRepositoryId) inventoryHeading.current?.focus();
  }, [openRepositoryId]);

  function closeInventory() {
    setManagedRepositoryId(null);
    inventoryTrigger.current?.focus();
  }

  const refreshRepositoryList = () => {
    setManagedRepositoryId(null);
    if (repositoryCursor) setSectionCursor("repositoryCursor", null);
    else repositories.reload();
  };

  return (
    <div className="workspace-page">
      {project.data ? (
        <section className="project-hero" aria-labelledby="project-hero-title">
          <div className="project-hero__copy">
            <nav className="finding-hero__crumbs" aria-label="Breadcrumb"><Link href="/projects">Projects</Link><span aria-hidden="true">/</span><code className="code">{project.data.slug}</code></nav>
            <p className="eyebrow">Project security summary</p>
            <h1 id="project-hero-title">{project.data.name}</h1>
            <p className="muted">{project.data.slug} · created {formatTimestamp(project.data.createdAt)}</p>
            {summary.data && !summary.data.latestScan && (
              <p className="project-hero__scan-status">No scan recorded yet. <a href="#repositories-title">View repository inventory</a></p>
            )}
            {summary.data && (summary.data.latestScan || summary.data.counts.total > 0) && (
              <dl className="project-hero__instruments">
                <div><dt>Findings in summary</dt><dd>{summary.data.counts.total.toLocaleString()}</dd></div>
                <div title="Findings whose canonical state is active. Project posture counts operationally active findings under the action queue rules."><dt>Active state</dt><dd>{summary.data.counts.byState.active ?? 0}</dd></div>
                <div data-alert={(summary.data.counts.byRiskBand.immediate ?? 0) > 0 ? "true" : undefined}><dt>Immediate risk</dt><dd>{summary.data.counts.byRiskBand.immediate ?? 0}</dd></div>
                <div><dt>Not evaluated</dt><dd>{summary.data.counts.byRiskBand.not_evaluated ?? 0}</dd></div>
                <div><dt>New</dt><dd>{summary.data.newFindings}</dd></div>
                <div data-alert={summary.data.regressedFindings > 0 ? "true" : undefined}><dt>Regressed</dt><dd>{summary.data.regressedFindings}</dd></div>
              </dl>
            )}
            <div className="finding-hero__actions">
              <Link className="button button--primary" href={`/findings?projectId=${encodeURIComponent(projectId)}`}>Open Findings Explorer</Link>
              <Link className="button button--quiet" href={`/scans?projectId=${encodeURIComponent(projectId)}`}>Project scans</Link>
              {assignmentsHref && <Link className="button button--quiet" href={assignmentsHref} prefetch={false}>View project assignments</Link>}
            </div>
          </div>
          <MiniUniverse key={`${projectId}:${inventoryGeneration}`} focus={{ type: "project", id: projectId }} caption="Show in Nexus" project={project.data} />
        </section>
      ) : (
        <PageHeader
          eyebrow="Project security summary"
          title="Project"
          description="Current project inventory, findings and scan history."
          actions={<Link className="button button--quiet" href={`/findings?projectId=${encodeURIComponent(projectId)}`}>Open Findings Explorer</Link>}
        />
      )}
      <AsyncState loading={project.loading} error={project.error} onRetry={project.reload} />
      <ProjectPosture key={`${projectId}:${inventoryGeneration}`} projectId={projectId} windowDays={postureWindow} hrefFor={postureHref} />

      {summary.data && (
        <>
          <section className="section" aria-labelledby="project-policy-title">
            <div className="section-heading"><h2 id="project-policy-title">Policy and remediation context</h2></div>
            <dl className="key-values">
              <div><dt>Release gate</dt><dd>{humanize(summary.data.releaseGate.status)}</dd></div>
              <div><dt>Overdue findings</dt><dd>See Project posture above; SLA status comes from the action queue.</dd></div>
              <div><dt>Latest scan</dt><dd>{summary.data.latestScan ? <Link href={`/scans/${summary.data.latestScan.scanId}`}>{humanize(summary.data.latestScan.state)} · {formatTimestamp(summary.data.latestScan.createdAt)}</Link> : "No scan recorded"}</dd></div>
              <div><dt>New / regressed</dt><dd>{summary.data.newFindings} new · {summary.data.regressedFindings} regressed latest transitions</dd></div>
            </dl>
          </section>

          <section className="section" aria-labelledby="project-priority-title">
            <div className="section-heading"><h2 id="project-priority-title">Top actionable findings</h2><Link href={`/findings?projectId=${encodeURIComponent(projectId)}&state=active`}>Browse active findings</Link></div>
            {summary.data.topActionableFindings.length > 0 && <RiskBandHelp />}
            {summary.data.topActionableFindings.length === 0 ? <p className="empty-state">No active actionable findings appear in this project summary.</p> : (
              <div className="table-wrap"><table className="data-table project-summary-table">
                <caption className="muted">Current canonical findings ordered by current risk, with unevaluated items retained</caption>
                <thead><tr><th scope="col">Finding</th><th scope="col">Type / state</th><th scope="col">Severity</th><th scope="col">Current risk</th></tr></thead>
                <tbody>{summary.data.topActionableFindings.map((finding) => (
                  <tr key={finding.findingId}>
                    <th scope="row"><Link href={`/findings/${finding.findingId}`}>{finding.title}</Link><div className="muted">{finding.componentIdentity ?? finding.ruleId}</div></th>
                    <td>{humanize(finding.type)} · {humanize(finding.state)}</td>
                    <td><StateBadge state={finding.scannerSeverity} /></td>
                    <td><RiskBadge band={finding.currentRisk.band} score={finding.currentRisk.score} /></td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </section>
        </>
      )}
      {!summary.loading && summary.error && <AsyncState loading={false} error={summary.error} onRetry={summary.reload} />}

      {project.data?.projectId === projectId && <RepositoryWatches projectId={projectId} />}

      <div className="detail-grid project-inventory">
        <section className="section" aria-labelledby="repositories-title">
          <div className="section-heading"><h2 id="repositories-title">Repository inventory</h2></div>
          {project.data?.projectId === projectId && <CreateRepositoryForm projectId={projectId} projectOrganisationId={project.data.organisationId} onCreated={refreshRepositoryList} onRefresh={refreshRepositoryList} />}
          <AsyncState loading={repositories.loading} error={repositories.error} empty={repositories.data?.items.length === 0} emptyMessage="No repositories are registered for this project. Scans and findings belong to a repository, so register one before sending scan evidence." onRetry={repositories.reload} />
          {repositories.data && repositories.data.items.length > 0 && (
            <ul className="project-repositories" aria-label="Repositories" role="list">
              {repositories.data.items.map((repository) => {
                const external = safeExternalHref(repository.displayUri);
                const selected = openRepositoryId === repository.repositoryId;
                return <li className="project-repository" key={repository.repositoryId}>
                  <div className="project-repository__identity">
                    <strong>{external ? <a href={external} target="_blank" rel="noreferrer">{repository.displayUri}</a> : repository.displayUri ?? "Repository"}</strong>
                    <div className="project-repository__meta"><ShortId value={repository.repositoryId} /><time dateTime={repository.createdAt}>{formatTimestamp(repository.createdAt)}</time></div>
                  </div>
                  {canAdminister && <button className="button button--quiet" type="button" aria-expanded={selected} aria-controls="repository-admin-controls" onClick={event => {
                    if (selected) { closeInventory(); return; }
                    inventoryTrigger.current = event.currentTarget;
                    setManagedRepositoryId(repository.repositoryId);
                  }}>{selected ? 'Close administration' : 'Manage inventory'}</button>}
                </li>;
              })}
            </ul>
          )}
          <div id="repository-admin-controls" hidden={!openRepositoryId}>
            {openRepositoryId && managedRepository && <section className="project-repository-admin" aria-labelledby="repository-admin-title">
              <header className="section-heading">
                <h3 id="repository-admin-title" ref={inventoryHeading} tabIndex={-1}>Repository inventory administration</h3>
                <button className="button button--quiet" type="button" onClick={closeInventory}>Close panel</button>
              </header>
              <RepositoryAdminControls binding={{ organisationId: managedRepository.organisationId, projectId, repositoryId: managedRepository.repositoryId }} onChanged={() => { summary.reload(); findings.reload(); setInventoryGeneration(value => value + 1); }} />
            </section>}
          </div>
          {repositories.data && <Pagination nextCursor={repositories.data.nextCursor} onNext={() => setSectionCursor("repositoryCursor", repositories.data?.nextCursor ?? null)} onReset={repositoryCursor ? () => setSectionCursor("repositoryCursor", null) : undefined} loading={repositories.loading} />}
        </section>

        <section className="section" aria-labelledby="scans-title">
          <div className="section-heading"><h2 id="scans-title">Scan history</h2><Link href={`/scans?projectId=${encodeURIComponent(projectId)}`}>All project scans</Link></div>
          <AsyncState loading={scans.loading} error={scans.error} empty={scans.data?.items.length === 0} emptyMessage="No scans are linked to this project yet. Scans arrive from CI or the source poller through the scan ingest API, or from a Collector." emptyAction={<Link href="/help#getting-started">How to send a first scan</Link>} onRetry={scans.reload} />
          {scans.data && scans.data.items.length > 0 && (
            <div className="table-wrap"><table className="data-table record-table" role="table">
              <caption className="muted">First 8 project scan records</caption>
              <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Scan</th><th scope="col" role="columnheader">Status</th><th scope="col" role="columnheader">Created</th><th scope="col" role="columnheader">Links</th></tr></thead>
              <tbody role="rowgroup">{scans.data.items.map((scan) => { const label = scanRowLabel(scan, scanNameLookup([], repositories.data?.items)); return (
                <tr key={scan.scanId} role="row">
                  <th scope="row" role="rowheader"><Link href={`/scans/${scan.scanId}`} className="scan-row__title">{label.title}</Link>
                    <div className="muted scan-row__meta">{label.scanner} · scan <ShortId value={scan.scanId} /></div></th>
                  <td role="cell" className="record-table__status"><StateBadge state={scan.state} />{scan.stage && <span className="muted"> · {humanize(scan.stage)}</span>}</td>
                  <td role="cell" className="record-table__date"><time dateTime={scan.createdAt} title={scan.createdAt}>{formatTimestamp(scan.createdAt)}</time></td>
                  <td role="cell" className="record-table__actions"><div className="inline-links"><Link href={`/evidence/${scan.evidenceId}`}>Evidence</Link><Link href={`/findings?scanId=${encodeURIComponent(scan.scanId)}`}>Findings in this scan</Link></div></td>
                </tr>
              ); })}</tbody>
            </table></div>
          )}
          {scans.data && <Pagination nextCursor={scans.data.nextCursor} onNext={() => setSectionCursor("scanCursor", scans.data?.nextCursor ?? null)} onReset={scanCursor ? () => setSectionCursor("scanCursor", null) : undefined} loading={scans.loading} />}
        </section>
      </div>

      <section className="section" aria-labelledby="project-active-findings-title">
        <div className="section-heading"><h2 id="project-active-findings-title">Active Findings</h2><Link href={`/findings?projectId=${encodeURIComponent(projectId)}&state=active`}>Explore filters</Link></div>
        <AsyncState loading={findings.loading} error={findings.error} empty={findings.data?.items.length === 0} emptyMessage="No active findings appear in the first page for this project." onRetry={findings.reload} />
        {findings.data && findings.data.items.length > 0 && (
          <div className="table-wrap"><table className="data-table project-summary-table">
            <caption className="muted">Current active canonical findings, first page</caption>
            <thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Risk</th><th scope="col">Last seen</th></tr></thead>
            <tbody>{findings.data.items.map((finding) => (
              <tr key={finding.findingId}><th scope="row"><Link href={`/findings/${finding.findingId}`}>{finding.title}</Link><div className="muted">{finding.componentIdentity ?? finding.ruleId}</div></th><td><StateBadge state={finding.scannerSeverity} /></td><td><RiskBadge band={finding.currentRisk.band} score={finding.currentRisk.score} /></td><td>{formatTimestamp(finding.lastSeenAt)}</td></tr>
            ))}</tbody>
          </table></div>
        )}
        {findings.data && <Pagination nextCursor={findings.data.nextCursor} onNext={() => setSectionCursor("findingCursor", findings.data?.nextCursor ?? null)} onReset={findingCursor ? () => setSectionCursor("findingCursor", null) : undefined} loading={findings.loading} />}
      </section>
    </div>
  );
}
