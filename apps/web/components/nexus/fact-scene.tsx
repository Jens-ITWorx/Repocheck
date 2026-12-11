'use client';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { NexusEdge, NexusNode, NexusScene } from '@repocheck/nexus/types';
import { findFocusedNode, nexusFocus, parseNexusFocus } from '@repocheck/nexus/selection';
import { NexusViewport } from './viewport';
import { useNexusLayout } from './use-layout';
import { useViewPreferences } from './use-view-preferences';

/** Every scene fact and action remains available independently of WebGL. */
export function NexusFactScene({ scene, path, historical = false, ephemeral = false, focusOffset = 0, entityLinks }: {
  scene: NexusScene;
  path: '/nexus/remediation' | '/nexus/learning' | '/nexus/time' | `/runtime/${string}/artifacts`;
  historical?: boolean;
  ephemeral?: boolean;
  focusOffset?: number;
  entityLinks?: (node: NexusNode) => readonly { label: string; href: string }[] | null;
}) {
  const router = useRouter(), params = useSearchParams();
  const focusValues = params.getAll('focus'), focus = focusValues.length === 1 ? focusValues[0]! : null;
  const selected = findFocusedNode(scene, focus);
  const preferences = useViewPreferences();
  const [failed, setFailed] = useState(false), [structured, setStructured] = useState(false);
  const layout = useNexusLayout(!structured && !failed && !preferences.reducedMotion ? scene : null);
  const [relationshipsOpen, setRelationshipsOpen] = useState(false);
  const inspector = useRef<HTMLHeadingElement>(null);
  const requestedFocus = useRef<string | null>(null);
  const drilldownHelp = useId();
  const drilldownProps = ephemeral && entityLinks
    ? { target: '_blank', rel: 'noopener', 'aria-describedby': drilldownHelp }
    : {};
  const [filter, setFilter] = useState(''), [page, setPage] = useState(0);
  const onFailure = useCallback(() => setFailed(true), []);
  const filtered = useMemo(() => scene.nodes.filter(n => `${n.label} ${n.kind} ${n.entityRef.id}`.toLowerCase().includes(filter.toLowerCase())), [scene, filter]);
  const maxPage = Math.max(0, Math.ceil(filtered.length / 50) - 1), actualPage = Math.min(page, maxPage);
  const byId = useMemo(() => new Map(scene.nodes.map(n => [n.id, n])), [scene]);
  const selectedEdges = useMemo(() => selected ? scene.edges.filter(edge => edge.source === selected.id || edge.target === selected.id) : [], [scene, selected]);
  useEffect(() => {
    if (!selected || selected.id !== requestedFocus.current) return;
    requestedFocus.current = null;
    inspector.current?.focus();
  }, [selected]);
  function select(id: string, focusInspector = false) {
    const node = byId.get(id); if (!node) return;
    requestedFocus.current = focusInspector && selected?.id !== id ? id : null;
    if (focusInspector && selected?.id === id) inspector.current?.focus();
    const next = new URLSearchParams(params.toString()); next.set('focus', nexusFocus(node.entityRef));
    if (ephemeral) {
      if (focusOffset > 0) next.set('focusOffset', String(focusOffset));
      else next.delete('focusOffset');
      window.history.replaceState(null, '', `${path}?${next}`);
    } else router.replace(`${path}?${next}`, { scroll: false });
  }
  function links(node: NexusNode) {
    const actions = entityLinks?.(node);
    if (!actions) return node.detailHref
      ? <Link href={node.detailHref}>{historical && node.kind === 'runtime_image'
        ? 'Open captured inventory configuration' : historical ? 'Open current canonical record' : 'Open canonical record'}</Link>
      : null;
    return actions.length ? <div className="inline-links">
      {actions.map(({ label, href }) => <Link key={href} href={href} prefetch={false} {...drilldownProps}>{label}</Link>)}
    </div> : null;
  }
  const spatial = !structured && !failed && !layout.failed && !preferences.reducedMotion;
  return <section className="section" aria-label={ephemeral ? 'Content relationship scene' : 'Recorded relationship scene'}>
    <div className="section-heading"><h2>{ephemeral ? 'Content relationships on this SBOM page' : 'Recorded relationships'}</h2><button type="button" className="button button--quiet" aria-pressed={structured} onClick={() => setStructured(v => !v)}>{structured ? 'Enable spatial view' : 'Use structured view'}</button></div>
    <p>{scene.nodes.length} loaded entities · {scene.edges.length} {ephemeral ? 'content/declaration' : 'recorded'} relationships · projected {scene.generatedAt}. Position and colour do not determine risk or prove a successful outcome.</p>
    {ephemeral && <p>This proof query is not retained or captured. Inventory is observed at its snapshot; SBOM declarations are current at query time. Content references do not prove signatures, execution or reachability.</p>}
    {ephemeral && entityLinks && <p id={drilldownHelp}>Detail links open in a new tab and keep this graph available here.</p>}
    {scene.summary.partial && <p role="status">This is a partial projection. Unavailable or truncated domains: {scene.summary.unavailableDomains.join(', ')}.</p>}
    {spatial && layout.layout ? <div className="nexus-stage" style={{ height: 'min(65vh, 640px)', minHeight: 340 }}><NexusViewport scene={scene} layout={layout.layout} selectedId={selected?.id ?? null} onSelect={select} onFailure={onFailure} {...preferences} ambient={false} /></div> : <p role="status">{failed || layout.failed ? 'The spatial view is unavailable.' : preferences.reducedMotion ? 'Reduced motion is active.' : structured ? 'Structured view is active.' : 'Preparing positions…'} All loaded facts and relationships remain below.</p>}
    {(focusValues.length > 1 || parseNexusFocus(focus).invalid || focus !== null && !selected) && <p role="status">The requested entity is invalid or absent in this scene. No replacement entity was selected.</p>}
    <label className="field"><span>Search loaded entities</span><input className="control-input" type="search" maxLength={160} value={filter} onChange={e => { setFilter(e.target.value); setPage(0); }} /></label>
    <div className="table-wrap" role="region" aria-label="Loaded entities" tabIndex={0}><table className="data-table"><thead><tr><th scope="col">Entity</th><th scope="col">Canonical identity</th><th scope="col">Recorded state</th><th scope="col">Details</th></tr></thead><tbody>{filtered.slice(actualPage * 50, actualPage * 50 + 50).map(n => <tr key={n.id}><td><button type="button" className="button button--quiet" aria-pressed={n.id === selected?.id} onClick={() => select(n.id, true)}>{n.label}</button><br />{n.kind}</td><td><code>{n.entityRef.id}</code></td><td>{n.semanticState}</td><td>{links(n)}</td></tr>)}</tbody></table></div>
    {!filtered.length && <p>No matching loaded entities.</p>}<p>Page {actualPage + 1} / {maxPage + 1}.</p><button type="button" disabled={actualPage === 0} onClick={() => setPage(p => p - 1)}>Previous entities</button> <button type="button" disabled={actualPage === maxPage} onClick={() => setPage(p => p + 1)}>Next entities</button>
    {selected && <aside aria-label="Selected entity"><h3 ref={inspector} tabIndex={-1}>{selected.label}</h3><dl>{Object.entries(selected.metrics).map(([key,value]) => <div key={key}><dt>{key}</dt><dd>{value === null ? 'Unknown / not assessed' : String(value)}</dd></div>)}</dl>{selected.flags.map(flag => <p key={flag}>{flag}</p>)}{links(selected)}<h4>Selected relationships ({selectedEdges.length})</h4>
      <RelationshipTable key={JSON.stringify([scene.sceneId, selected.id])} label="Selected relationships" edges={selectedEdges} nodes={byId} selectedId={selected.id} onSelect={id => select(id, true)} />
    </aside>}
    <details onToggle={event => setRelationshipsOpen(event.currentTarget.open)}><summary>All loaded relationships ({scene.edges.length})</summary>
      {relationshipsOpen && <RelationshipTable key={scene.sceneId} label="Loaded relationships" edges={scene.edges} nodes={byId} selectedId={selected?.id} onSelect={id => select(id, true)} />}
    </details>
  </section>;
}

const RELATIONSHIP_PAGE_SIZE = 50;

function RelationshipTable({ label, edges, nodes, selectedId, onSelect }: {
  label: string;
  edges: readonly NexusEdge[];
  nodes: ReadonlyMap<string, NexusNode>;
  selectedId?: string;
  onSelect: (id: string) => void;
}) {
  const [page, setPage] = useState(0);
  const lastPage = Math.max(0, Math.ceil(edges.length / RELATIONSHIP_PAGE_SIZE) - 1);
  const currentPage = Math.min(page, lastPage);
  const start = currentPage * RELATIONSHIP_PAGE_SIZE;
  if (edges.length === 0) return <p>No relationships in this projection.</p>;
  const end = Math.min(start + RELATIONSHIP_PAGE_SIZE, edges.length);
  function endpoint(id: string) {
    const node = nodes.get(id);
    return node ? <button type="button" aria-pressed={id === selectedId} onClick={() => onSelect(id)}>{node.label}</button> : 'Unknown entity';
  }
  return <>
    <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
      <table className="data-table" aria-label={label}>
        <thead><tr><th scope="col">Source</th><th scope="col">Relationship</th><th scope="col">Target</th></tr></thead>
        <tbody>{edges.slice(start, end).map(edge => <tr key={edge.id}>
          <td>{endpoint(edge.source)}</td><td>{edge.kind}</td><td>{endpoint(edge.target)}</td>
        </tr>)}</tbody>
      </table>
    </div>
    {lastPage > 0 && <div role="group" aria-label={`${label} pagination`}>
      <span role="status">{start + 1}–{end} of {edges.length} relationships</span>{' '}
      <button type="button" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous relationships</button>{' '}
      <button type="button" disabled={currentPage === lastPage} onClick={() => setPage(currentPage + 1)}>Next relationships</button>
    </div>}
  </>;
}
