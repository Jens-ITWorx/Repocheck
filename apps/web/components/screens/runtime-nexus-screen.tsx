'use client';

import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useCallback, useMemo, useState, type FormEvent } from 'react';
import { findFocusedNode, nexusFocus } from '@repocheck/nexus/selection';
import type { NexusNode } from '@repocheck/nexus/types';
import { ApiError } from '../../lib/api';
import { buildRuntimeScene, readRuntimeFacts, readRuntimeSelection, runtimeNexusArtifactLinks, runtimeNexusConfigLinks, runtimeNexusProofReturn, runtimeScenePath, runtimeSnapshotIds, updateRuntimeScope, type RuntimeConfigObservation, type RuntimeSelection } from '../../lib/nexus-runtime';
import { buildRuntimeOverviewScene, readRuntimeOverview, runtimeOverviewApiPath, runtimeOverviewPagePath } from '../../lib/nexus-runtime-overview';
import { runtimeInventoryPage } from '../../lib/runtime-artifact-links';
import { COLLECTOR_PAGE_SIZE, collectorPagePath, readCollectorPage } from '../../lib/runtime';
import { useApiQuery, useConnection } from '../connection-provider';
import { AsyncState, ShortId, StateBadge } from '../ui';
import { useNexusLayout } from '../nexus/use-layout';
import { NexusViewport } from '../nexus/viewport';
import { NexusCaptureAction } from '../nexus/capture-action';
import { useViewPreferences } from '../nexus/use-view-preferences';

const ASSESSMENT_REASON_TEXT: Readonly<Record<string, string>> = {
  detail_budget: 'open host inventory for further detail', source_budget: 'scan detail exceeds the overview budget',
  unassessed: 'some configurations have no assessment', incomplete_coverage: 'some scans have incomplete coverage',
  no_verified_scan: 'no verified scan', historical_inventory: 'historical inventory only', not_running: 'configuration is not running',
};

function RuntimeObservationLinks({ links }: { links: ReturnType<typeof runtimeNexusConfigLinks> }) {
  return links && <span className="inline-links">
    <Link href={links.inventory} prefetch={false}>Open configuration in selected inventory</Link>
    <Link href={links.proof} prefetch={false}>Review artifact content proof</Link>
  </span>;
}

function RuntimeEntityLinks({ node, hosts }: { node: NexusNode; hosts: readonly RuntimeConfigObservation[] }) {
  const links = runtimeNexusArtifactLinks(hosts, node.entityRef);
  return links ? <RuntimeObservationLinks links={links} /> : node.detailHref && <Link href={node.detailHref}>Open details</Link>;
}

function hostInventoryHref(host: Pick<RuntimeConfigObservation, 'collectorId' | 'selectedSnapshot'> & { historical: boolean }) {
  const snapshot = host.historical ? host.selectedSnapshot : null;
  return runtimeInventoryPage(host.collectorId, snapshot?.snapshotId, null, null, null, snapshot?.manifestDigest)!;
}

export function RuntimeNexusScreen({ blast = false }: { blast?: boolean }) {
  const { connection, sessionVersion } = useConnection();
  if (!connection) return null;
  return <ConnectedRuntimeNexus key={`${sessionVersion}:${connection.organisation.id}:${connection.actor.actor_id}`} blast={blast} />;
}

function RuntimeScopePicker({ selection, blast, overview, onOpen }: {
  selection: RuntimeSelection; blast: boolean; overview: boolean; onOpen: (href: string) => void;
}) {
  const [offset, setOffset] = useState(0);
  const [hosts, setHosts] = useState(() => new Map<string, string | null>(selection.hosts.map(id => [id, null])));
  const [formError, setFormError] = useState<string | null>(null);
  const query = useApiQuery<unknown>(collectorPagePath(offset));
  const page = readCollectorPage(query.data, offset);
  const error = query.error ?? (query.data !== null && !page
    ? new ApiError('The Collector page could not be verified.', 502, 'INVALID_COLLECTOR_RESPONSE') : null);
  const offPage = [...hosts].filter(([id]) => !page?.items.some(item => item.collectorId === id));

  function toggle(id: string, label: string | null, checked: boolean) {
    setFormError(null);
    setHosts(previous => {
      const next = new Map(previous);
      if (!checked) next.delete(id);
      else if (next.size < 5) next.set(id, label);
      return next;
    });
  }
  function choose(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const findingId = blast ? String(new FormData(event.currentTarget).get('finding') ?? '').trim() || null : null;
    const next = updateRuntimeScope(selection, [...hosts.keys()], findingId);
    const href = overview ? runtimeOverviewPagePath(next) : runtimeScenePath(next, false, blast);
    if (href && hosts.size >= 1 && (!blast || findingId)) {
      setFormError(null);
      onOpen(href);
    } else setFormError(blast ? 'Choose one to five unique hosts, including a host using current inventory, and a valid Finding UUID.' : 'Choose one to five unique hosts.');
  }
  return <section className="section"><h2>Choose scope</h2>
    <form onSubmit={choose}>
      <fieldset><legend>Hosts</legend>
        <p aria-live="polite">{hosts.size} of 5 hosts selected</p>
        <AsyncState loading={query.loading} error={error} onRetry={query.reload} empty={page?.items.length === 0}
          emptyMessage="No Collector contacts on this page." />
        {page?.items.map(item => <label className="field" key={item.collectorId}>
          <span><input type="checkbox" checked={hosts.has(item.collectorId)}
            disabled={hosts.size === 5 && !hosts.has(item.collectorId)}
            onChange={event => toggle(item.collectorId, item.displayName, event.currentTarget.checked)} />
            {' '}{item.displayName} — {item.hostIdentity} ({item.status})</span>
        </label>)}
        {offPage.length > 0 && <div role="group" aria-label="Selected hosts from other pages">
          {offPage.map(([id, label]) => <label className="field" key={id}><span>
            <input type="checkbox" checked onChange={event => toggle(id, label, event.currentTarget.checked)} />
            {' '}{label ?? 'Selected contact'} <ShortId value={id} />
          </span></label>)}
        </div>}
      </fieldset>
      {(offset > 0 || page?.nextOffset != null) && <div className="pagination" aria-label="Collector pages">
        {offset > 0 && <button className="button button--quiet" type="button" disabled={query.loading}
          onClick={() => setOffset(value => Math.max(0, value - COLLECTOR_PAGE_SIZE))}>Previous Collectors</button>}
        {page?.nextOffset != null && <button className="button button--quiet" type="button" disabled={query.loading}
          onClick={() => setOffset(page.nextOffset ?? offset)}>Next Collectors</button>}
      </div>}
      {blast && <label className="field"><span>Finding UUID</span><input className="control-input" name="finding" required maxLength={36} pattern="[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" defaultValue={selection.findingId ?? ''} /></label>}
      <button className="button button--primary" type="submit">Open scene</button>
      {formError && <p role="alert">{formError}</p>}
    </form>
    {selection.invalid && <p role="alert">Invalid scene selection. Choose up to five unique hosts and valid references.</p>}
    {!selection.invalid && !selection.hosts.length && <p>Select hosts to load a bounded, tenant-scoped scene.</p>}
  </section>;
}

function ConnectedRuntimeNexus({ blast }: { blast: boolean }) {
  const { connection } = useConnection();
  const router = useRouter(), params = useSearchParams();
  const rawSearch = params.toString();
  const overviewMode = !blast && params.getAll('view').length === 1 && params.get('view') === 'overview';
  const search = useMemo(() => { const value = new URLSearchParams(rawSearch); if (overviewMode) value.delete('view'); return value.toString(); }, [rawSearch, overviewMode]);
  const selection = useMemo(() => readRuntimeSelection(search, blast), [search, blast]);
  const query = useApiQuery<unknown>(overviewMode ? runtimeOverviewApiPath(selection) : runtimeScenePath(selection, true, blast));
  const facts = useMemo(() => overviewMode || query.data === null ? null : readRuntimeFacts(query.data, connection!.organisation.id, selection), [query.data, connection, selection, overviewMode]);
  const overview = useMemo(() => !overviewMode || query.data === null ? null : readRuntimeOverview(query.data, connection!.organisation.id, selection), [query.data, connection, selection, overviewMode]);
  const observedHosts = facts?.hosts ?? overview?.hosts ?? [];
  const proofReturn = query.error ? null : runtimeNexusProofReturn(selection, observedHosts);
  const scene = useMemo(() => overview ? buildRuntimeOverviewScene(overview) : facts ? buildRuntimeScene(facts, blast) : null, [facts, overview, blast]);
  const layout = useNexusLayout(scene), preferences = useViewPreferences();
  const [failed, setFailed] = useState(false), [structured, setStructured] = useState(false);
  const [filter, setFilter] = useState(''), [page, setPage] = useState(0);
  const [configPage, setConfigPage] = useState(0);
  const onFailure = useCallback(() => setFailed(true), []);
  const selected = scene ? findFocusedNode(scene, selection.focus) : null;
  const filtered = useMemo(() => scene?.nodes.filter(n => `${n.label} ${n.kind} ${n.entityRef.id}`.toLowerCase().includes(filter.toLowerCase())) ?? [], [scene, filter]);
  const pageCount = Math.max(1, Math.ceil(filtered.length / 50)), currentPage = Math.min(page, pageCount - 1);
  const shownNodes = filtered.slice(currentPage * 50, currentPage * 50 + 50);
  const overviewRows = useMemo(() => overview?.hosts.flatMap(host => host.configs.map(config => ({ host, config }))) ?? [], [overview]);
  const configPages = Math.max(1, Math.ceil(overviewRows.length / 50)), shownConfigPage = Math.min(configPage, configPages - 1);
  function currentInventoryHref(collectorId: string) {
    const current = { ...selection, proof: undefined, snapshots: selection.snapshots.filter(pin => pin.collectorId !== collectorId), focus: null };
    return overviewMode ? runtimeOverviewPagePath(current) : runtimeScenePath(current, false, blast);
  }
  function select(id: string) {
    const node = scene?.nodes.find(n => n.id === id);
    if (!node) return;
    const focused = { ...selection, focus: nexusFocus(node.entityRef) };
    const path = overviewMode ? runtimeOverviewPagePath(focused) : runtimeScenePath(focused, false, blast);
    if (path) router.replace(path, { scroll: false });
  }
  const canDraw = !structured && !failed && !layout.failed && !preferences.reducedMotion;
  return <div className="workspace-page">
    <header className="page-header"><div><p className="eyebrow">Nexus</p><h1>{blast ? 'Runtime Blast Radius' : 'Runtime Constellation'}</h1>
      <p>Observed hosts, Docker configurations, workloads and verified vulnerability relationships.</p></div>
      <nav aria-label="Nexus scenes"><Link href="/nexus">Security Universe</Link> · <Link href="/nexus/runtime">Runtime</Link> · <Link href="/nexus/blast">Blast Radius</Link></nav></header>
    {blast && <p><Link href="/nexus/blast/component">Explore component / SBOM impact instead</Link></p>}
    {!blast && !selection.invalid && <nav aria-label="Runtime detail level"><Link href={runtimeScenePath({ ...selection, focus: null })!} aria-current={!overviewMode ? 'page' : undefined}>Detailed relationships</Link> · <Link href={runtimeOverviewPagePath({ ...selection, focus: null })!} aria-current={overviewMode ? 'page' : undefined}>Estate overview</Link></nav>}
    <RuntimeScopePicker key={rawSearch} selection={selection} blast={blast} overview={overviewMode} onOpen={href => router.push(href)} />
    <AsyncState loading={query.loading} error={query.error} onRetry={query.reload} />
    {proofReturn && <p><Link href={proofReturn} prefetch={false}>Return to the selected artifact proof scope</Link></p>}
    {query.data !== null && !facts && !overview && <p role="alert">The runtime response does not match the selected scope or evidence contract.</p>}
    {(facts || overview) && scene && <>
      {facts && <NexusCaptureAction sceneType={blast?'blast_radius':'runtime_constellation'} selector={blast?{kind:'runtime_blast',collectorIds:selection.hosts,findingId:selection.findingId!}:{kind:'runtime',collectorIds:selection.hosts}} disabledReason={selection.snapshots.length?'Pinned inventory is already a historical observation. Remove the inventory pin to capture the current canonical host scope.':undefined} />}
      {overview && <NexusCaptureAction sceneType="runtime_constellation" selector={{kind:'runtime_overview',schemaVersion:'nexus-runtime-overview-selector-v1',collectorIds:selection.hosts,snapshots:runtimeSnapshotIds(selection)}} label="Capture structural runtime overview" />}
      <section className="section"><h2>Assessment boundaries</h2>{facts ? <p>Assessed at <time>{facts.assessedAt}</time>. Loaded: {facts.bounds.loadedHostCount} hosts, {facts.bounds.loadedWorkloadCount} workloads, {facts.bounds.loadedImageCount} host/config observations and {facts.bounds.loadedFindingCount} host/config/Finding relationships.</p> : overview && <><p>Assessed at <time>{overview.assessedAt}</time>. Overview: {overview.bounds.loadedHostCount} hosts, {overview.bounds.knownWorkloadCount} observed workloads and {overview.bounds.knownImageCount} host/config observations; {overview.bounds.unknownInventoryHostCount} host(s) have no complete inventory.</p><p>Individual workloads and Findings are grouped into counts. {overview.aggregationLevel === 'host' ? 'Host-level aggregation is active; assessment remains unknown at this detail budget. Open paged host inventory for details.' : 'Configuration summaries retain the exact scan reference and scanner severity counts.'}</p>{overview.bounds.partialAssessment && <p role="status">Assessment is partial or unknown: {overview.bounds.reasons.map(reason => ASSESSMENT_REASON_TEXT[reason]).join(', ')}. Observed positive-record counts cover only retained scans.</p>}</>}
        <p>Vulnerability scope only. Risk, reachability, internet exposure and a Docker config → registry manifest / SBOM binding are not assessed. Published ports are observed bindings. Zero findings does not establish a clean host.</p>
        {blast && <p>This view follows only the selected Finding → exact Docker config → observed workload → host relationships. It does not imply network propagation.</p>}
      </section>
      <section className="section"><h2>Spatial relationships</h2><button type="button" className="button button--quiet" aria-pressed={structured} onClick={() => setStructured(v => !v)}>{structured ? 'Enable spatial view' : 'Use structured view'}</button>
        {canDraw && layout.layout ? <div className="nexus-stage" style={{ height: 'min(65vh, 640px)', minHeight: 340 }}><NexusViewport scene={scene} layout={layout.layout} selectedId={selected?.id ?? null} onSelect={select} onFailure={onFailure} {...preferences} ambient={false} /></div> : <p role="status">{failed || layout.failed ? 'The spatial view is unavailable.' : preferences.reducedMotion ? 'Reduced motion is active.' : structured ? 'Structured view is active.' : 'Preparing positions…'} All loaded facts and actions are available below.</p>}
      </section>
      <section className="section"><h2>Entities and relationships</h2>
        <label className="field"><span>Search loaded entities</span><input className="control-input" type="search" maxLength={160} value={filter} onChange={e => { setFilter(e.target.value); setPage(0); }} /></label>
        {selection.focus !== null && !selected && <p role="status">The requested entity is not present in this selected scene.</p>}
        <div className="table-wrap"><table className="data-table"><thead><tr><th>Entity</th><th>Identity</th><th>State</th><th>Actions</th></tr></thead><tbody>{shownNodes.map(n => <tr key={n.id} aria-selected={n.id === selected?.id}><td><button className="button button--quiet" type="button" onClick={() => select(n.id)}>{n.label}</button><br />{n.kind}</td><td><code>{n.entityRef.id}</code></td><td>{n.semanticState}</td><td><RuntimeEntityLinks node={n} hosts={observedHosts} /></td></tr>)}</tbody></table></div>
        {!filtered.length && <p>No loaded entities match this search.</p>}
        <p>{filtered.length} matching entities. Page {currentPage + 1} / {pageCount}.</p><button type="button" disabled={currentPage === 0} onClick={() => setPage(p => p - 1)}>Previous</button> <button type="button" disabled={currentPage + 1 >= pageCount} onClick={() => setPage(p => p + 1)}>Next</button>
        {selected && <aside aria-label="Selected entity"><h3>{selected.label}</h3><dl>{Object.entries(selected.metrics).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value === null ? 'Not assessed' : String(value)}</dd></div>)}</dl>
          {selected.flags.map(flag => <p key={flag}>{flag}</p>)}<p><RuntimeEntityLinks node={selected} hosts={observedHosts} /></p><h4>Verified relationships</h4><ul>{scene.edges.filter(e => e.source === selected.id || e.target === selected.id).map(e => { const peer = scene.nodes.find(n => n.id === (e.source === selected.id ? e.target : e.source))!; return <li key={e.id}><button type="button" onClick={() => select(peer.id)}>{peer.label}</button> — {e.source === selected.id ? 'outgoing' : 'incoming'} {e.kind}</li>; })}</ul></aside>}
      </section>
      {facts && facts.hosts.map(h => <section className="section" key={h.collectorId}><h2>{h.hostIdentity}</h2><p><StateBadge state={h.collectorStatus} /> · Inventory: {h.inventoryFreshness} · {h.historical ? 'Pinned historical inventory; vulnerability state unassessed' : 'Current vulnerability state'}</p>
        <p>Observed {h.selectedSnapshot?.observedAt ?? 'never'} · Received {h.selectedSnapshot?.receivedAt ?? 'never'} · Latest inventory attempt {h.lastAttempt?.complete === false ? `incomplete (${h.lastAttempt.gaps.join(', ')})` : h.lastAttempt?.observedAt ?? 'none'}.</p>
        <p><Link href={hostInventoryHref(h)}>Host inventory, history and scan controls</Link> · <Link href={`/runtime/${h.collectorId}/estate`}>Current estate readiness</Link></p>
        {h.historical && <p><Link href={currentInventoryHref(h.collectorId)!}>Use current inventory for this host</Link></p>}
        <div className="table-wrap"><table className="data-table"><thead><tr><th>Docker config</th><th>Latest attempt</th><th>Verified completed scan</th><th>Positive Finding records</th></tr></thead><tbody>{h.configs.filter(c => !blast || c.findings.some(f => f.findingId === facts.scope.findingId)).map(c => <tr key={c.configDigest}><td><code>{c.configDigest}</code><br />{c.workloadIds.length} workloads ({c.runningWorkloadIds.length} running)<RuntimeObservationLinks links={runtimeNexusConfigLinks(h, c.configDigest)} /></td><td>{c.latestAttempt ? <>{c.latestAttempt.status}<br />{c.latestAttempt.createdAt}</> : 'None'}</td><td>{c.scan ? <><Link href={`/scans/${c.scan.scanId}`}>{c.scan.scanId}</Link><br />{c.scan.completedAt}<br />Vulnerability coverage: {c.scan.vulnerabilityCoverage}<br /><code>{c.scan.provenanceDigest}</code></> : 'Unassessed'}</td><td>{c.findings.length ? c.findings.filter(f => !blast || f.findingId === facts.scope.findingId).map(f => <p key={f.findingId}><Link href={`/findings/${f.findingId}`}>{f.findingId}</Link> · Scanner: {f.severity} · {f.operationalState} {!blast && <Link href={runtimeScenePath({ ...selection, findingId: f.findingId, focus: null }, false, true)!}>Show runtime impact</Link>}</p>) : c.findingsComplete ? 'No positive records in this vulnerability assessment' : 'No positive records; coverage incomplete or unassessed'}</td></tr>)}</tbody></table></div>
        <details><summary>Observed workloads and port bindings</summary><div className="table-wrap"><table className="data-table"><thead><tr><th>Workload</th><th>State / Compose</th><th>Observed port bindings (not exposure)</th></tr></thead><tbody>{h.workloads.filter(w => !blast || h.configs.some(c => c.configDigest === w.imageConfigDigest && c.findings.some(f => f.findingId === facts.scope.findingId))).map(w => <tr key={w.containerId}><td>{w.name}<br /><code>{w.containerId}</code><RuntimeObservationLinks links={runtimeNexusConfigLinks(h, w.imageConfigDigest)} /></td><td>{w.state}<br />{w.compose.project ?? 'No Compose project'} / {w.compose.service ?? 'No service'}</td><td>{w.ports.map((p,i) => <p key={i}>{p.hostIp ?? 'Unspecified host address'}:{p.hostPort ?? 'unpublished'} → {p.containerPort}/{p.protocol}</p>)}{!w.ports.length && 'No bindings observed'}</td></tr>)}</tbody></table></div></details>
      </section>)}
      {overview && <section className="section"><h2>Estate summary</h2>
        {overview.hosts.map(host => <div key={host.collectorId}><h3>{host.hostIdentity}</h3><p><StateBadge state={host.collectorStatus} /> · Inventory: {host.inventoryFreshness} · {host.historical ? 'Pinned inventory; vulnerability state unassessed' : 'Current host/config selection'}</p><p>Observed {host.selectedSnapshot?.observedAt ?? 'never'} · Received {host.selectedSnapshot?.receivedAt ?? 'never'} · {host.workloadCount ?? 'Unknown'} workloads ({host.runningWorkloadCount ?? 'unknown'} running), {host.imageCount ?? 'unknown'} configurations.</p><p>{host.retainedConfigCount} retained scan summaries; {host.unassessedConfigCount} unassessed and {host.limitedConfigCount} limited configurations. {host.observedPositiveFindingRelationCount} positive vulnerability relations observed in the included retained scans.</p><p><Link href={hostInventoryHref(host)}>Paged host inventory and scan details</Link> · <Link href={`/runtime/${host.collectorId}/estate`}>Current estate readiness</Link></p>{host.historical && <p><Link href={currentInventoryHref(host.collectorId)!}>Use current inventory for this host</Link></p>}</div>)}
        {overview.aggregationLevel === 'host_config' && <><div className="table-wrap"><table className="data-table"><thead><tr><th>Host / Docker config</th><th>Workloads</th><th>Latest attempt</th><th>Retained scan</th><th>Positive records</th></tr></thead><tbody>{overviewRows.slice(shownConfigPage * 50, shownConfigPage * 50 + 50).map(({ host, config }) => <tr key={`${host.collectorId}/${config.configDigest}`}><td>{host.hostIdentity}<br /><code>{config.configDigest}</code><RuntimeObservationLinks links={runtimeNexusConfigLinks(host, config.configDigest)} /></td><td>{config.workloadCount} ({config.runningWorkloadCount} running)</td><td>{config.latestAttempt?.status ?? 'None'}</td><td>{config.scan ? <><Link href={`/scans/${config.scan.scanId}`}>Open retained scan</Link><br />{config.scan.completedAt}<br />Coverage: {config.scan.vulnerabilityCoverage}</> : 'Unassessed'}</td><td>{config.positiveFindingRelationCount ?? 'Unknown'}{config.severityCounts && <div>{Object.entries(config.severityCounts).map(([severity, count]) => `${severity}: ${count}`).join(' · ')}</div>}{config.assessmentReason && <div>{ASSESSMENT_REASON_TEXT[config.assessmentReason]}</div>}</td></tr>)}</tbody></table></div><p>{overviewRows.length} configuration summaries. Page {shownConfigPage + 1} / {configPages}.</p><button type="button" disabled={shownConfigPage === 0} onClick={() => setConfigPage(value => value - 1)}>Previous configurations</button> <button type="button" disabled={shownConfigPage + 1 >= configPages} onClick={() => setConfigPage(value => value + 1)}>Next configurations</button></>}
      </section>}
    </>}
  </div>;
}
