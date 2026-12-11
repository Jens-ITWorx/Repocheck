'use client';

import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useCallback, useMemo, useRef, useState } from 'react';
import { findFocusedNode, nexusFocus } from '@repocheck/nexus/selection';
import type { NexusNode, NexusScene } from '@repocheck/nexus/types';
import type { FindingDTO, Page, ProjectDTO, RepositoryDTO } from '../../lib/types';
import { buildNexusScene, nexusDetailPath, nexusDomains, nexusPagePath, readNexusFocus,
  type FocusRecord, type NexusDomain } from '../../lib/nexus-data';
import { foldedProjectIds, projectNameGroups } from '../../lib/nexus-portfolio';
import { useApiQuery, useConnection } from '../connection-provider';
import { AsyncState, RiskBadge, ShortId, StateBadge } from '../ui';
import { NexusViewport } from '../nexus/viewport';
import { useNexusLayout } from '../nexus/use-layout';
import { NexusCaptureAction } from '../nexus/capture-action';
import { useViewPreferences } from '../nexus/use-view-preferences';

type EntityKind = NexusNode['kind'];

const KIND_LABELS: Record<EntityKind, string> = {
  organisation: 'Organisation',
  project: 'Project',
  repository: 'Repository',
  finding: 'Finding',
  collector: 'Collector contact', runtime_host: 'Runtime host', runtime_image: 'Docker config', runtime_workload: 'Workload',
  artifact: 'Artifact manifest', component: 'Component', sbom: 'SBOM',
  remediation: 'Remediation', scan: 'Scan', lesson_version: 'Lesson version', lesson_candidate: 'Lesson candidate', agent_task: 'Agent task',
};

const PLURAL_LABELS: Record<EntityKind, string> = {
  organisation: 'Organisations',
  project: 'Projects',
  repository: 'Repositories',
  finding: 'Findings',
  collector: 'Collector contacts', runtime_host: 'Runtime hosts', runtime_image: 'Docker configs', runtime_workload: 'Workloads',
  artifact: 'Artifact manifests', component: 'Components', sbom: 'SBOMs',
  remediation: 'Remediations', scan: 'Scans', lesson_version: 'Lesson versions', lesson_candidate: 'Lesson candidates', agent_task: 'Agent tasks',
};

const SCENE_MODES = [
  { key: 'blast', label: 'Blast Radius' },
  { key: 'runtime', label: 'Runtime Constellation' },
  { key: 'remediation', label: 'Remediation Flow' },
  { key: 'learning', label: 'Learning Convergence' },
  { key: 'time', label: 'Security Time Machine' },
];

const RISK_LEGEND = [
  { band: 'immediate', label: 'Immediate' },
  { band: 'severe', label: 'Severe' },
  { band: 'high', label: 'High' },
  { band: 'moderate', label: 'Moderate' },
  { band: 'low', label: 'Low' },
] as const;

/** Flat glyphs matching each entity's 3D silhouette, so the legend reads the scene directly. */
export function KindGlyph({ kind }: { kind: EntityKind }) {
  const shape = kind === 'organisation' ? <polygon points="8,1.5 14,5 14,11 8,14.5 2,11 2,5" />
    : kind === 'project' ? <polygon points="8,1.5 14.5,8 8,14.5 1.5,8" />
    : kind === 'repository' ? <rect x="3" y="3" width="10" height="10" rx="1" />
    : <polygon points="8,2 14.5,13.5 1.5,13.5" />;
  return <svg className={`nexus-glyph nexus-glyph--${kind}`} viewBox="0 0 16 16" aria-hidden="true" focusable="false">{shape}</svg>;
}

function Inspector({ node, connections }: { node: NexusNode | null; connections: number }) {
  if (!node) return <div className="nexus-inspector__empty">
    <p>Select an entity on the map or in the list to see its details and connections.</p>
  </div>;
  const score = typeof node.metrics.score === 'number' ? node.metrics.score : null;
  return <div className="nexus-inspector__body" data-nexus-selected={node.id}>
    <div className="nexus-inspector__identity">
      <KindGlyph kind={node.kind} />
      <div><p className="eyebrow">{KIND_LABELS[node.kind]}</p><h3>{node.label}</h3></div>
    </div>
    {node.kind === 'finding' && <div className="nexus-inspector__badges"><StateBadge state={node.semanticState} />
      <RiskBadge band={node.riskBand} score={score} /></div>}
    <dl className="nexus-details">
      {node.kind === 'finding' && <><div><dt>Scanner severity</dt><dd>{node.metrics.scannerSeverity ?? 'Unknown'}</dd></div>
        <div><dt>Finding type</dt><dd>{node.metrics.findingType ?? 'Unknown'}</dd></div></>}
      <div><dt>Loaded relationships</dt><dd className="numeric">{connections}</dd></div>
      <div><dt>Canonical ID</dt><dd><code className="nexus-id">{node.entityRef.id}</code></dd></div>
    </dl>
    <div className="nexus-inspector__actions">
      {(node.kind === 'project' || node.kind === 'finding') && node.detailHref &&
        <Link className="button button--primary" href={node.detailHref}>Open {node.kind} details</Link>}
      {node.metrics.projectId && <Link className="button button--quiet" href={`/projects/${node.metrics.projectId}`}>View owning project</Link>}
    </div>
    <p className="muted nexus-inspector__note">Use the recorded risk score to assess priority. Map distance has no effect on risk.</p>
  </div>;
}

export function NexusScreen() {
  const { connection } = useConnection();
  if (!connection) return null;
  // A newly verified connection remounts this subtree through AppShell's connection gate.
  return <ConnectedNexus key={`${connection.organisation.id}:${connection.actor.actor_id}`} />;
}

function ConnectedNexus() {
  const { connection } = useConnection();
  const organisation = connection!.organisation;
  const searchParams = useSearchParams();
  const router = useRouter();
  const rawSearch = searchParams.toString();
  const focus = useMemo(() => readNexusFocus(rawSearch), [rawSearch]);
  const [cursorHistory, setCursorHistory] = useState<Record<NexusDomain, (string | null)[]>>({ projects: [null], repositories: [null], findings: [null] });
  const cursor = (domain: NexusDomain) => cursorHistory[domain].at(-1) ?? null;
  const projects = useApiQuery<Page<ProjectDTO>>(nexusPagePath('projects', cursor('projects')));
  const repositories = useApiQuery<Page<RepositoryDTO>>(nexusPagePath('repositories', cursor('repositories')));
  const findings = useApiQuery<Page<FindingDTO>>(nexusPagePath('findings', cursor('findings')));
  const focusIsLoaded = focus.requested?.type === 'project' ? projects.data?.items.some((row) => row.projectId === focus.requested?.id) :
    focus.requested?.type === 'repository' ? repositories.data?.items.some((row) => row.repositoryId === focus.requested?.id) :
    focus.requested?.type === 'finding' ? findings.data?.items.some((row) => row.findingId === focus.requested?.id) : focus.requested?.id === organisation.id;
  const detail = useApiQuery<FocusRecord>(focusIsLoaded ? null : nexusDetailPath(focus.requested, organisation.id));
  // Only an off-page detail response changes the records used for layout.
  const focusToAppend = detail.data === null ? null : focus.requested;
  const [search, setSearch] = useState('');
  const [listPage, setListPage] = useState(0);
  const [structured, setStructured] = useState(false);
  const [canvasFailed, setCanvasFailed] = useState(false);
  const [hiddenKinds, setHiddenKinds] = useState<ReadonlySet<EntityKind>>(new Set());
  const [showAllProjects, setShowAllProjects] = useState(false);
  const preferences = useViewPreferences();
  const onFailure = useCallback(() => setCanvasFailed(true), []);
  const projection = useMemo((): { scene: NexusScene | null; failed: boolean } => {
    if (!projects.data || !repositories.data || !findings.data) return { scene: null, failed: false };
    try {
      return { scene: buildNexusScene(organisation, { projects: projects.data, repositories: repositories.data,
        findings: findings.data }, focusToAppend, detail.data, new Date().toISOString()), failed: false };
    } catch { return { scene: null, failed: true }; }
  }, [organisation, projects.data, repositories.data, findings.data, focusToAppend, detail.data]);
  const { scene } = projection;
  const layout = useNexusLayout(scene);
  const selected = scene ? findFocusedNode(scene, focus.requested ? nexusFocus(focus.requested) : null) : null;
  const nameGroups = useMemo<ReturnType<typeof projectNameGroups>>(() => scene && repositories.data && cursorHistory.repositories.length === 1
    ? projectNameGroups(scene.nodes, repositories.data)
    : new Map(), [cursorHistory.repositories.length, repositories.data, scene]);
  const folded = useMemo(() => scene ? foldedProjectIds(nameGroups, scene.nodes, selected) : new Set<string>(),
    [nameGroups, scene, selected]);
  const selectedProjectId = selected?.kind === 'project' ? selected.entityRef.id : selected?.metrics.projectId;
  const selectedGroup = typeof selectedProjectId === 'string' ? nameGroups.get(selectedProjectId) : undefined;
  const foreignOrganisation = focus.requested?.type === 'organisation' && focus.requested.id !== organisation.id;
  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return scene?.nodes.filter((node) => !term || node.label.toLowerCase().includes(term) || node.entityRef.id.includes(term)) ?? [];
  }, [scene, search]);
  const visibleKinds = useMemo(() => new Set((['organisation', 'project', 'repository', 'finding'] as EntityKind[])
    .filter((kind) => !hiddenKinds.has(kind))), [hiddenKinds]);
  const counts = useMemo(() => {
    const result = { organisation: 0, project: 0, repository: 0, finding: 0, collector: 0, runtime_host: 0, runtime_image: 0, runtime_workload: 0, artifact: 0, component: 0, sbom: 0, remediation: 0, scan: 0, lesson_version: 0, lesson_candidate: 0, agent_task: 0, attention: 0 };
    for (const node of scene?.nodes ?? []) {
      result[node.kind] += 1;
      if (node.kind === 'finding' && (node.riskBand === 'severe' || node.riskBand === 'immediate')) result.attention += 1;
    }
    return result;
  }, [scene]);
  const effectivePage = Math.min(listPage, Math.max(0, Math.ceil(filtered.length / 25) - 1));
  const visible = filtered.slice(effectivePage * 25, (effectivePage + 1) * 25);
  const spatialActive = Boolean(scene && !structured && !canvasFailed && !layout.failed && layout.layout);
  const stageRef = useRef<HTMLElement>(null);
  const select = (nodeId: string) => {
    const node = scene?.nodes.find((candidate) => candidate.id === nodeId);
    if (!node) return;
    // A hidden layer would leave the camera flying to an invisible entity.
    if (hiddenKinds.has(node.kind)) setHiddenKinds((current) => { const next = new Set(current); next.delete(node.kind); return next; });
    const params = new URLSearchParams(rawSearch);
    params.set('focus', nexusFocus(node.entityRef));
    router.replace(`/nexus?${params}`, { scroll: false });
    // Choosing from the list below the stage would leave the camera move out of view.
    if (spatialActive) stageRef.current?.scrollIntoView({ block: 'start', behavior: 'auto' });
  };
  const clearSelection = () => {
    const params = new URLSearchParams(rawSearch);
    params.delete('focus');
    const query = params.toString();
    router.replace(query ? `/nexus?${query}` : '/nexus', { scroll: false });
  };
  const toggleKind = (kind: EntityKind) => setHiddenKinds((current) => {
    const next = new Set(current);
    if (next.has(kind)) next.delete(kind); else next.add(kind);
    return next;
  });
  const queries = { projects, repositories, findings };
  const loading = nexusDomains.some((domain) => queries[domain].loading);
  const error = nexusDomains.map((domain) => queries[domain].error).find(Boolean) ?? null;
  const partial = Boolean(scene && (scene.summary.partial || nexusDomains.some((domain) => cursorHistory[domain].length > 1)));
  const connections = selected && scene ? scene.edges.filter((edge) => edge.source === selected.id || edge.target === selected.id).length : 0;

  return <div className="workspace-page nexus-page">
    <section ref={stageRef} className={`nexus-stage${spatialActive ? '' : ' nexus-stage--flat'}`} aria-label="Spatial relationships"
      data-layout-milliseconds={layout.computeMilliseconds ?? undefined}>
      <div className="nexus-stage__canvas">
        {scene && layout.layout && spatialActive ?
          <NexusViewport scene={scene} layout={layout.layout} selectedId={selected?.id ?? null}
            onSelect={select} onFailure={onFailure} visibleKinds={visibleKinds}
            foldedProjects={showAllProjects ? undefined : folded} {...preferences} /> :
          <div className="nexus-stage__placeholder">
            <span className="nexus-stage__core" aria-hidden="true" />
            <p role="status">{!scene ? (loading ? 'Materialising the security universe…' : 'The security universe is not available yet.')
              : canvasFailed || layout.failed ? 'The spatial view is unavailable. Search, selection and details remain available below.'
              : structured ? 'Structured view is active. Use the entity list to explore relationships.' : 'Preparing entity positions…'}</p>
          </div>}
      </div>

      <header className="nexus-hud nexus-hud--top">
        <div className="nexus-hud__title">
          <h1>Nexus</h1>
        </div>
        {/* Search covers loaded entities only, so it appears once the scene is loaded. */}
        {scene ? <label className="field nexus-hud__search"><span>Search loaded entities</span><input className="control-input" type="search" maxLength={160}
          value={search} onChange={(event) => { setSearch(event.target.value); setListPage(0); }} placeholder="Name or canonical ID" /></label>
          : <div className="nexus-hud__search" aria-hidden="true" />}
        <div className="nexus-hud__actions">
          {nameGroups.size > 0 && spatialActive && <button type="button" className="button button--quiet"
            aria-pressed={showAllProjects} onClick={() => setShowAllProjects((value) => !value)}>Show all projects</button>}
          <button type="button" className="button button--quiet" aria-pressed={structured}
            onClick={() => setStructured((value) => !value)}>{structured ? 'Enable spatial view' : 'Use structured view'}</button>
          <Link className="button button--quiet" href="/findings">Findings Explorer</Link>
        </div>
      </header>

      <nav className="nexus-hud nexus-hud--left" aria-label="Scene modes and layers">
        <div className="nexus-hud__group">
          <p className="nexus-hud__label">Layers</p>
          <ul className="nexus-layers">
            {(['project', 'repository', 'finding'] as EntityKind[]).map((kind) => <li key={kind}>
              <button type="button" className="nexus-layer" aria-pressed={!hiddenKinds.has(kind)} onClick={() => toggleKind(kind)}
                disabled={!spatialActive}>
                <KindGlyph kind={kind} /><span>{PLURAL_LABELS[kind]}</span><span className="nexus-layer__count numeric">{counts[kind]}</span>
              </button>
            </li>)}
          </ul>
        </div>
        <div className="nexus-hud__group">
          <p className="nexus-hud__label">Scene</p>
          <ul className="nexus-modes">
            <li><span className="nexus-mode" aria-current="page">Security Universe</span></li>
            {SCENE_MODES.map((mode) => <li key={mode.key}>
              <Link className="nexus-mode" href={`/nexus/${mode.key}`}>{mode.label}<span aria-hidden="true">›</span></Link>
            </li>)}
          </ul>
        </div>
        <details className="nexus-hud__group nexus-risk-key">
          <summary>Risk legend</summary>
          <ul className="nexus-legend">
            {RISK_LEGEND.map((item) => <li key={item.band}><span className={`nexus-swatch nexus-swatch--${item.band}`} aria-hidden="true" />{item.label}</li>)}
            <li><span className="nexus-swatch nexus-swatch--unknown" aria-hidden="true" />Not evaluated</li>
          </ul>
          <p className="nexus-hud__hint">Glow marks severe and immediate risk. Flow follows high-risk relationships.</p>
        </details>
      </nav>

      {selected && <aside className="nexus-hud nexus-hud--right nexus-inspector" aria-labelledby="nexus-inspector-title">
        <div className="nexus-inspector__header">
          <h2 id="nexus-inspector-title">Entity inspector</h2>
          {selected && <button type="button" className="button button--quiet" onClick={clearSelection}>Clear</button>}
        </div>
        <Inspector node={selected} connections={connections} />
        {selectedGroup && <details className="nexus-name-group">
          <summary>{selectedGroup.primary.label} · {selectedGroup.variants.length + 1} projects</summary>
          <p className="muted">Grouped by repository name.</p>
          <ul>{[selectedGroup.primary, ...selectedGroup.variants].map((member) => <li key={member.id}>
            <button type="button" className="nexus-entity-button" aria-pressed={member.id === selected.id}
              onClick={() => select(member.id)}>{member.label}</button>
          </li>)}</ul>
        </details>}
      </aside>}

      <footer className="nexus-hud nexus-hud--bottom">
        <dl className="nexus-stats">
          <div><dt>Projects</dt><dd className="numeric">{counts.project}</dd></div>
          <div><dt>Repositories</dt><dd className="numeric">{counts.repository}</dd></div>
          <div><dt>Findings</dt><dd className="numeric">{counts.finding}</dd></div>
          <div className={counts.attention ? 'nexus-stats__attention' : undefined}><dt>Severe or immediate</dt><dd className="numeric">{counts.attention}</dd></div>
        </dl>
        <p className="muted">{!showAllProjects && folded.size > 0
          ? `${folded.size} projects grouped by repository name.` : ''}
          {partial ? ' Counts cover the loaded records only.' : ''}</p>
        <p className="muted nexus-stats__help">Drag to orbit · scroll to zoom · select a node. Keyboard navigation is available in the entity list.</p>
      </footer>
    </section>
    {scene && <NexusCaptureAction sceneType="security_universe" selector={{kind:'universe',projectId:null}} label="Capture canonical organisation view" />}

    <div className="nexus-below">
      <AsyncState loading={loading} error={error} onRetry={() => nexusDomains.forEach((domain) => queries[domain].reload())} />
      {projection.failed && <p role="alert">The scene could not be verified against the active organisation. Use the canonical browse pages and retry.</p>}
      {(focus.invalid || foreignOrganisation || (!selected && detail.error) || (scene && focus.requested && !selected && !detail.loading)) &&
        <p role="status" className="nexus-notice" data-nexus-focus-unavailable>The requested entity is unavailable in this workspace. Select an accessible entity to continue.</p>}
      {detail.loading && <p className="muted" role="status">Resolving the selected record…</p>}
      {scene && <>
        <section className="section" aria-labelledby="nexus-list-title">
          <div className="section-heading"><h2 id="nexus-list-title">Entities</h2><span className="muted">{filtered.length} matches in the loaded view</span></div>
          <div className="table-wrap"><table className="data-table"><caption>Accessible entities share selection with the spatial view and inspector</caption>
            <thead><tr><th scope="col">Entity</th><th scope="col">Type</th><th scope="col">State / risk</th><th scope="col">Relationships</th></tr></thead>
            <tbody>{visible.map((node) => <tr key={node.id} data-nexus-row={node.id} className={selected?.id === node.id ? 'is-selected' : undefined}>
              <th scope="row"><button className="nexus-entity-button" aria-pressed={selected?.id === node.id} onClick={() => select(node.id)}>{node.label}</button>
                <div className="muted"><ShortId value={node.entityRef.id} /></div></th>
              <td><span className="nexus-kind"><KindGlyph kind={node.kind} />{KIND_LABELS[node.kind]}</span></td>
              <td>{node.kind === 'finding' ? <><StateBadge state={node.semanticState} /> <RiskBadge band={node.riskBand} score={typeof node.metrics.score === 'number' ? node.metrics.score : null} /></> : '—'}</td>
              <td className="numeric">{scene.edges.filter((edge) => edge.source === node.id || edge.target === node.id).length} loaded connections</td>
            </tr>)}</tbody></table></div>
          {!filtered.length && <p role="status">No loaded entities match this search.</p>}
          <div className="nexus-pagination"><button className="button button--quiet" disabled={effectivePage === 0} onClick={() => setListPage(effectivePage - 1)}>Previous entities</button>
            <span>Page {effectivePage + 1} of {Math.max(1, Math.ceil(filtered.length / 25))}</span>
            <button className="button button--quiet" disabled={(effectivePage + 1) * 25 >= filtered.length} onClick={() => setListPage(effectivePage + 1)}>Next entities</button></div>
        </section>
        <section className="panel" aria-label="Load another inventory page"><h2>Browse more of the estate</h2>
          <p className="muted">Each domain loads up to 250 records per API page. Search covers these loaded records; a canonical deep link resolves its selected entity directly.</p>
          <div className="nexus-page-controls">{nexusDomains.map((domain) => <div key={domain}><strong>{domain}</strong>
            <button className="button button--quiet" disabled={cursorHistory[domain].length <= 1 || queries[domain].loading}
              onClick={() => { setListPage(0); setCursorHistory((old) => ({ ...old, [domain]: old[domain].slice(0, -1) })); }}>Previous {domain}</button>
            <button className="button button--quiet" disabled={!queries[domain].data?.nextCursor || queries[domain].loading}
              onClick={() => { const next = queries[domain].data?.nextCursor; if (next) { setListPage(0); setCursorHistory((old) => ({ ...old, [domain]: [...old[domain], next] })); } }}>Next {domain}</button></div>)}</div>
        </section>
        <p className="muted">This projection covers owned source and canonical findings. Open the dedicated Runtime, Blast Radius, Learning or Remediation scene for those domains.</p>
      </>}
    </div>
  </div>;
}
