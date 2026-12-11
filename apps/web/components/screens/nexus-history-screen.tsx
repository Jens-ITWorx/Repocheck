"use client";

import type { NexusEntityRef } from "@repocheck/nexus/types";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { ApiError } from "../../lib/api";
import { NEXUS_CAPTURE_SCENES, captureRequestBuilder, describeNexusCaptureScope, nexusCaptureListPath, nexusCaptureScopeUrl, nexusCapturedEntityUrl, nexusHistoryUrl, nexusPickerInstant, readNexusCapture, readNexusCaptureAt, readNexusCaptureDiff, readNexusCaptureList, readNexusHistorySelection, verifyNexusCapture, verifyNexusCaptureExport, type NexusCapture, type NexusCaptureDiff, type NexusCaptureRequest, type NexusCaptureScene, type NexusCapturedEntity, type NexusCapturedRisk, type NexusHistorySelection } from "../../lib/nexus-history";
import { canEvaluate } from "../../lib/policy";
import { AuditRecordLink } from "../audit-record-link";
import { useApiQuery, useConnection } from "../connection-provider";
import { useApiOperation } from "../use-api-operation";
import { AsyncState, PageHeader, ShortId } from "../ui";
import { CapturedFactsView } from "../nexus/captured-facts-view";

function invalid() { return new ApiError("The retained capture does not match its scope, manifest or projection contract. Refresh before continuing.", 502, "INVALID_NEXUS_CAPTURE"); }
function useRetainedCapture(captureId: string | null, organisationId: string) {
  const query = useApiQuery<unknown>(captureId ? `/api/v1/nexus/captures/${captureId}` : null);
  const parsed = useMemo(() => query.data === null ? null : readNexusCapture(query.data, organisationId, captureId ?? undefined), [query.data, organisationId, captureId]);
  const [verified, setVerified] = useState<{ raw: unknown; capture: NexusCapture | null } | null>(null);
  useEffect(() => { let current = true; if (parsed) void verifyNexusCapture(parsed).then(ok => { if (current) setVerified({ raw: query.data, capture: ok ? parsed : null }); }).catch(() => { if (current) setVerified({ raw: query.data, capture: null }); }); return () => { current = false; }; }, [parsed, query.data]);
  const checking = parsed !== null && verified?.raw !== query.data;
  return { capture: verified && verified.raw === query.data ? verified.capture : null, loading: query.loading || checking, error: query.error ?? (!query.loading && !checking && query.data !== null && (!parsed || verified?.capture === null) ? invalid() : null), reload: query.reload };
}
export function NexusHistoryScreen() {
  const { connection, sessionVersion } = useConnection();
  return connection ? <HistoryWorkspace key={sessionVersion} organisationId={connection.organisation.id} /> : null;
}
function HistoryWorkspace({ organisationId }: { organisationId: string }) {
  const router = useRouter(), search = useSearchParams().toString();
  const { connection } = useConnection();
  const selection = useMemo(() => readNexusHistorySelection(search), [search]);
  const listQuery = useApiQuery<unknown>(nexusCaptureListPath(selection));
  const list = useMemo(() => listQuery.data === null ? null : readNexusCaptureList(listQuery.data, organisationId, selection), [listQuery.data, organisationId, selection]);
  const selected = useRetainedCapture(selection.invalid ? null : selection.captureId, organisationId);
  const baseline = useRetainedCapture(selection.invalid ? null : selection.baselineId, organisationId);
  const atQuery = useApiQuery<unknown>(!selection.invalid && selection.at && selection.sceneType && selection.scopeDigest ? `/api/v1/nexus/captures/select?${new URLSearchParams({ sceneType: selection.sceneType, scopeDigest: selection.scopeDigest, at: selection.at })}` : null);
  const at = useMemo(() => atQuery.data === null ? null : readNexusCaptureAt(atQuery.data, organisationId, selection), [atQuery.data, organisationId, selection]);
  const compatible = selected.capture !== null && baseline.capture !== null && selected.capture.scopeDigest === baseline.capture.scopeDigest && selected.capture.sceneType === baseline.capture.sceneType;
  const diffQuery = useApiQuery<unknown>(compatible ? `/api/v1/nexus/captures/diff?${new URLSearchParams({ baselineId: baseline.capture!.captureId, targetId: selected.capture!.captureId })}` : null);
  const diff = useMemo(() => diffQuery.data === null || !selected.capture || !baseline.capture ? null : readNexusCaptureDiff(diffQuery.data, baseline.capture, selected.capture), [diffQuery.data, selected.capture, baseline.capture]);
  const [filterScene, setFilterScene] = useState(selection.sceneType ?? ""), [filterScope, setFilterScope] = useState(selection.scopeDigest ?? ""), [filterAt, setFilterAt] = useState(selection.at ?? "");
  const [filterError, setFilterError] = useState<string | null>(null);
  const filterCapture = selected.capture?.scopeDigest === filterScope && selected.capture.sceneType === filterScene ? selected.capture : list?.items.find(item => item.scopeDigest === filterScope && item.sceneType === filterScene);
  useEffect(() => { setFilterScene(selection.sceneType ?? ''); setFilterScope(selection.scopeDigest ?? ''); setFilterAt(selection.at ?? ''); setFilterError(null); }, [selection.sceneType, selection.scopeDigest, selection.at]);
  const url = (changes: Partial<Omit<NexusHistorySelection, 'invalid'>>) => nexusHistoryUrl({ captureId: selection.captureId, baselineId: selection.baselineId, sceneType: selection.sceneType, scopeDigest: selection.scopeDigest, cursor: selection.cursor, at: selection.at, focus: selection.focus, ...changes });
  const canCreate = canEvaluate(connection?.actor.role, connection?.actor.actor_type);
  const applyFilters = () => {
    const q = new URLSearchParams(); if (filterScene) q.set('sceneType', filterScene); if (filterScope.trim()) q.set('scopeDigest', filterScope.trim()); if (filterAt.trim()) q.set('at', filterAt.trim());
    const parsed = readNexusHistorySelection(q.toString());
    if (parsed.invalid) { setFilterError("Choose a scene and retained scope from the catalogue before searching by time. Advanced scope identifiers must be canonical sha256 digests, and exact UTC timestamps use six fractional digits."); return; }
    setFilterError(null); router.push(nexusHistoryUrl(parsed));
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="Nexus · retained captures" title="Time Machine" description="Inspect server-captured projections and compare retained facts without reconstructing or recalculating historical security state." actions={<Link className="button button--quiet" href="/nexus">Current Security Universe</Link>} />
    <p>Captures freeze the source facts read during their capture interval. They are not a transaction-wide historical reconstruction. Observation time, receipt time and capture time remain separate. Risk and status are retained as captured; opening this page does not recalculate them.</p>
    {selection.invalid ? <p role="alert">This history URL has invalid or repeated selectors. <Link href="/nexus/time">Open capture history</Link>. No capture was substituted with current data.</p> : <>
      <section className="section" aria-labelledby="nexus-history-filter-title"><h2 id="nexus-history-filter-title">Find retained captures</h2><form onSubmit={event => { event.preventDefault(); applyFilters(); }}>
        <label className="field"><span>Scene filter</span><select className="control-input" value={filterScene} onChange={event => setFilterScene(event.target.value)}><option value="">All scenes</option>{NEXUS_CAPTURE_SCENES.map(value => <option key={value} value={value}>{value}</option>)}</select></label>
        <p>Choose “Browse this scope” on a catalogue row to fill its scene and scope automatically, then choose a UTC time. No scope digest needs to be copied.</p>
        {selected.capture && <button type="button" className="button button--quiet" onClick={() => { setFilterScene(selected.capture!.sceneType); setFilterScope(selected.capture!.scopeDigest); setFilterError(null); }}>Use selected capture scope</button>}
        {filterScope && <p>Selected scope: {filterCapture ? describeNexusCaptureScope(filterCapture.selector) : 'Scope identifier entered; choose a matching catalogue row to inspect its selectors.'}</p>}
        <details><summary>Advanced scope identifier (optional)</summary><label className="field"><span>Exact scope digest</span><input className="control-input" value={filterScope} maxLength={71} onChange={event => setFilterScope(event.target.value)} placeholder="sha256:…" autoComplete="off" spellCheck={false} /></label></details>
        <label className="field"><span>Nearest capture at or before UTC time (optional picker; entered time is UTC)</span><input className="control-input" type="datetime-local" step="1" value={filterAt.slice(0, 19)} onChange={event => { const raw = event.target.value; if (!raw) { setFilterAt(''); setFilterError(null); return; } const utc = nexusPickerInstant(raw); if (utc) { setFilterAt(utc); setFilterError(null); } else setFilterError('Choose a valid UTC date and time.'); }} /></label>
        <details><summary>Advanced exact UTC timestamp</summary><label className="field"><span>Six-fraction UTC search timestamp</span><input className="control-input" value={filterAt} maxLength={27} onChange={event => setFilterAt(event.target.value)} placeholder="2026-11-07T12:00:00.000000Z" autoComplete="off" spellCheck={false} /></label></details>
        <button className="button button--quiet" type="submit">Apply capture filters</button>{filterError && <p role="alert">{filterError}</p>}
      </form><p>The time selector searches existing captures in the exact scene and scope. It does not create a capture of a past moment or fall back to current facts.</p>
        {selection.at && <><AsyncState loading={atQuery.loading} error={atQuery.error ?? (!atQuery.loading && atQuery.data !== null && !at ? invalid() : null)} onRetry={atQuery.reload} />{at && <p role="status">{at.availability === 'no_capture' ? 'No retained capture exists at or before this time in this scope.' : at.availability === 'expired' ? 'The selected retained capture has expired; its payload is unavailable.' : <>Nearest retained capture: {at.capture!.capturedAt} · <Link href={nexusCaptureScopeUrl(at.capture!, true)}>Open this capture</Link></>}. No current projection is substituted.</p>}</>}
      </section>
      {canCreate ? <CaptureForm organisationId={organisationId} onCaptured={capture => { listQuery.reload(); router.push(nexusCaptureScopeUrl(capture, true)); }} /> : <p>Human security analysts and administrators create server captures. This view grants no execution or policy authority.</p>}
      <section className="section" aria-labelledby="nexus-history-list-title"><div className="section-heading"><h2 id="nexus-history-list-title">Capture catalogue</h2><button className="button button--quiet" type="button" disabled={listQuery.loading} onClick={listQuery.reload}>Refresh capture catalogue</button></div>
        <AsyncState loading={listQuery.loading} error={listQuery.error ?? (!listQuery.loading && listQuery.data !== null && !list ? invalid() : null)} onRetry={listQuery.reload} empty={list?.items.length === 0} emptyMessage="No retained captures in this page and scope." />
        {list && <><div className="table-wrap"><table className="data-table"><caption>At most 25 capture metadata records. Opening or comparing loads only the selected target and baseline payloads.</caption><thead><tr><th scope="col">Capture / interval</th><th scope="col">Scene / scope</th><th scope="col">Retained availability</th><th scope="col">Projection</th><th scope="col">Actions</th></tr></thead><tbody>{list.items.map(item => <tr key={item.captureId}><th scope="row"><ShortId value={item.captureId} /><div>{item.captureStartedAt} → {item.capturedAt}</div></th><td>{item.sceneType}<p>{describeNexusCaptureScope(item.selector)}</p><details><summary>Advanced scope identity and selectors</summary><code className="code">{item.scopeDigest}</code><pre className="code">{JSON.stringify(item.selector, null, 2)}</pre></details></td><td>{item.available ? 'Payload retained' : 'Payload expired'}<div>Payload until {item.payloadAvailableUntil}</div><div>History until {item.historyAvailableUntil}</div></td><td>{item.loadedNodeCount} entities · {item.loadedEdgeCount} relations<div>{item.partial ? 'Partial projection' : 'Complete within captured scope'}</div></td><td><Link href={nexusCaptureScopeUrl(item)}>Browse this scope</Link><div>{item.available ? <Link href={nexusCaptureScopeUrl(item, true)}>Open retained capture</Link> : 'No payload fallback'}</div>{selection.captureId && item.captureId !== selection.captureId && item.available && <div><Link href={url({ baselineId: item.captureId, focus: null })}>Compare as baseline</Link></div>}</td></tr>)}</tbody></table></div><div className="pagination" aria-label="Nexus capture pages">{selection.cursor && <Link href={url({ cursor: null })}>Recent captures</Link>}{list.nextCursor && <Link href={url({ cursor: list.nextCursor })}>Next capture page</Link>}</div></>}
      </section>
      {selection.captureId && <section className="section" aria-labelledby="nexus-retained-title"><div className="section-heading"><h2 id="nexus-retained-title">Selected retained capture</h2><button type="button" className="button button--quiet" disabled={selected.loading} onClick={selected.reload}>Refresh retained read</button></div>
        <AsyncState loading={selected.loading} error={selected.error} onRetry={selected.reload} />
        {selected.error?.code === 'NEXUS_CAPTURE_EXPIRED' && <p role="status">The retained payload has expired. Current facts are not used in its place.</p>}
        {selected.capture && <><dl className="key-values"><div><dt>Capture interval</dt><dd>{selected.capture.captureStartedAt} → {selected.capture.capturedAt}</dd></div><div><dt>Captured scene and scope</dt><dd>{selected.capture.sceneType}<p>{describeNexusCaptureScope(selected.capture.selector)}</p><Link href={nexusCaptureScopeUrl(selected.capture)}>Browse this scope</Link><details><summary>Advanced scope identifier</summary><code className="code">{selected.capture.scopeDigest}</code></details></dd></div><div><dt>Captured by</dt><dd>Human user <ShortId value={selected.capture.capturedBy.actorId} /></dd></div><div><dt>Manifest digest</dt><dd><code className="code">{selected.capture.manifestDigest}</code></dd></div><div><dt>Projection completeness</dt><dd>{selected.capture.manifest.coverage.complete ? 'Complete within captured scope' : `Partial: ${selected.capture.manifest.coverage.partialReasons.join(', ')}`}</dd></div></dl>
          <p>These statuses and risk assessments are frozen capture values. Source raw evidence availability was not checked. Source pin dates do not establish that raw bytes are currently available.</p>
          <AuditRecordLink targetId={selected.capture.captureId} label="Audit history for this capture" />
          <CaptureExport key={selected.capture.captureId} capture={selected.capture} />
          <p>Approximate capture age at this render: {Math.max(0, Math.floor((Date.now() - Date.parse(selected.capture.capturedAt)) / 1000))} seconds. This clock display does not refresh or reinterpret any retained status or risk.</p>
          <CapturedFactsView key={selected.capture.captureId} capture={selected.capture} />
        </>}
      </section>}
      {selection.baselineId && <section className="section" aria-labelledby="nexus-history-diff-title"><div className="section-heading"><h2 id="nexus-history-diff-title">Two-capture comparison</h2><Link href={url({ baselineId: null })}>Close comparison</Link></div><AsyncState loading={baseline.loading} error={baseline.error} onRetry={baseline.reload} />
        {baseline.capture && selected.capture && !compatible && <p role="alert">These captures have different scenes or scope digests. They cannot be compared; no cross-scope absence is inferred.</p>}
        {compatible && <><AsyncState loading={diffQuery.loading} error={diffQuery.error ?? (!diffQuery.loading && diffQuery.data !== null && !diff ? invalid() : null)} onRetry={diffQuery.reload} />{diff && <CaptureDiffView diff={diff} baseline={baseline.capture!} target={selected.capture!} />}</>}
      </section>}
    </>}
  </div>;
}

function CaptureExport({ capture }: { capture: NexusCapture }) {
  const { downloadNexusCapture } = useConnection();
  const { pending, run } = useApiOperation();
  const [error, setError] = useState<ApiError | null>(null);
  const exportCapture = () => {
    if (pending) return;
    setError(null);
    void run(async signal => { const bytes = await downloadNexusCapture(`/api/v1/nexus/captures/${capture.captureId}/export`, signal); if (!await verifyNexusCaptureExport(bytes, capture.manifestDigest)) throw invalid(); return bytes; }, {
      onSuccess: bytes => { const link = document.createElement('a'), objectUrl = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: 'application/json;charset=utf-8' })); link.href = objectUrl; link.download = `nexus-capture-${capture.captureId}.json`; document.body.appendChild(link); try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(objectUrl), 0); } }, onError: setError,
    });
  };
  return <><button type="button" className="button button--quiet" disabled={pending} onClick={exportCapture}>{pending ? 'Verifying export…' : 'Download verified captured manifest'}</button><AsyncState loading={false} error={error} /></>;
}

function CaptureForm({ organisationId, onCaptured }: { organisationId: string; onCaptured: (capture: NexusCapture) => void }) {
  const { send } = useConnection();
  const [type, setType] = useState<NexusCaptureScene>('security_universe'), [blastKind, setBlastKind] = useState('component_blast');
  const [project, setProject] = useState(''), [collectors, setCollectors] = useState(''), [finding, setFinding] = useState(''), [component, setComponent] = useState(''), [sbom, setSbom] = useState(''), [bomRef, setBomRef] = useState(''), [lesson, setLesson] = useState('');
  const [review, setReview] = useState<NexusCaptureRequest | null>(null), [formError, setFormError] = useState<string | null>(null), [error, setError] = useState<ApiError | null>(null);
  const { pending, run } = useApiOperation();
  const changed = (set: (value: string) => void, value: string) => { set(value); setReview(null); setFormError(null); setError(null); };
  const inspect = () => {
    if (pending) return;
    const collectorIds = collectors.trim() ? collectors.trim().split(/[\s,]+/) : [];
    const selector = type === 'security_universe' ? { kind: 'universe', projectId: project.trim() || null } : type === 'runtime_constellation' ? { kind: 'runtime', collectorIds } : type === 'blast_radius' ? blastKind === 'runtime_blast' ? { kind: 'runtime_blast', collectorIds, findingId: finding.trim() } : { kind: 'component_blast', componentId: component.trim(), projectId: project.trim() || null, sbomId: sbom.trim() || null, bomRef: bomRef || null } : type === 'remediation_flow' ? { kind: 'remediation_baseline', findingId: finding.trim() } : { kind: 'learning', lessonId: lesson.trim() };
    const payload = captureRequestBuilder(type, selector, crypto.randomUUID());
    if (!payload) { setReview(null); setFormError("Use canonical UUIDs, one to five unique Collector IDs for runtime, and an SBOM ID when selecting a BOM reference. No historical inventory pins or uploaded scene data are accepted."); return; }
    setReview(payload); setFormError(null); setError(null);
  };
  const capture = () => {
    if (pending || !review) return;
    const request = review; setError(null);
    void run(async signal => {
      const raw = await send<unknown>('/api/v1/nexus/captures', request, signal), checked = readNexusCapture(raw, organisationId);
      if (!checked || checked.sceneType !== request.sceneType || JSON.stringify(checked.selector) !== JSON.stringify(request.selector) || !await verifyNexusCapture(checked)) throw invalid();
      return checked;
    }, { onSuccess: value => { setReview(null); onCaptured(value); }, onError: setError });
  };
  const field = (label: string, value: string, set: (value: string) => void, max = 36) => <label className="field"><span>{label}</span><input className="control-input" value={value} maxLength={max} disabled={pending} onChange={event => changed(set, event.target.value)} autoComplete="off" spellCheck={false} /></label>;
  return <section className="section" aria-labelledby="nexus-capture-create-title"><h2 id="nexus-capture-create-title">Create a server capture of current facts</h2><p>The server rebuilds the selected canonical facts. This form supplies only selectors. It cannot upload a scene or backdate a capture.</p><form onSubmit={event => { event.preventDefault(); inspect(); }}>
    <label className="field"><span>Scene to capture</span><select className="control-input" disabled={pending} value={type} onChange={event => { if ((NEXUS_CAPTURE_SCENES as readonly string[]).includes(event.target.value)) changed(value => setType(value as NexusCaptureScene), event.target.value); }}>{NEXUS_CAPTURE_SCENES.map(scene => <option key={scene} value={scene}>{scene}</option>)}</select></label>
    {type === 'blast_radius' && <label className="field"><span>Blast relationship</span><select className="control-input" value={blastKind} disabled={pending} onChange={event => changed(setBlastKind, event.target.value)}><option value="component_blast">Component / SBOM declarations</option><option value="runtime_blast">Runtime Finding relationships</option></select></label>}
    {(type === 'security_universe' || type === 'blast_radius' && blastKind === 'component_blast') && field('Project UUID (optional)', project, setProject)}
    {(type === 'runtime_constellation' || type === 'blast_radius' && blastKind === 'runtime_blast') && field('Collector UUIDs (one to five, comma separated)', collectors, setCollectors, 200)}
    {(type === 'remediation_flow' || type === 'blast_radius' && blastKind === 'runtime_blast') && field('Finding UUID', finding, setFinding)}
    {type === 'blast_radius' && blastKind === 'component_blast' && <>{field('Component UUID', component, setComponent)}{field('SBOM UUID (optional local declaration scope)', sbom, setSbom)}{field('Exact BOM reference (optional; requires SBOM)', bomRef, setBomRef, 512)}</>}
    {type === 'learning_convergence' && field('Lesson UUID', lesson, setLesson)}
    <button className="button button--quiet" type="submit" disabled={pending}>Review capture scope</button>{formError && <p role="alert">{formError}</p>}
  </form>{review && <div className="card"><h3>Review server capture request</h3><p>Scene: {review.sceneType} · stable request ID <ShortId value={review.requestId} /></p><pre className="code">{JSON.stringify(review.selector, null, 2)}</pre><p>A retry after an interrupted response uses this same request ID and scope. Editing the form or reviewing again creates a new request. Capture completeness and source times come from the server.</p><button className="button button--primary" type="button" disabled={pending} onClick={capture}>{pending ? 'Capturing current facts…' : error ? 'Retry the same reviewed capture request' : 'Create reviewed server capture'}</button></div>}<AsyncState loading={false} error={error} /></section>;
}
function CapturedEntityLink({ capture, entity, side, endpoint }: {
  capture: NexusCapture; entity: NexusEntityRef; side: 'baseline' | 'target'; endpoint?: 'source' | 'target';
}) {
  const action = endpoint ? `Inspect ${endpoint} in ${side} capture` : `Inspect in ${side} capture`;
  return <Link href={nexusCapturedEntityUrl(capture, entity)} prefetch={false} target="_blank" rel="noopener"
    aria-label={`${action} (${entity.type} ${entity.id}, new tab)`}>
    {action}
  </Link>;
}

function EntityList({ title, items, capture, side }: {
  title: string; items: NexusCapturedEntity[]; capture: NexusCapture; side: 'baseline' | 'target';
}) {
  return <details><summary>{title} ({items.length})</summary>
    {items.length ? <ul>{items.map(entity => <li key={`${entity.ref.type}:${entity.ref.id}`}>
      <strong>{entity.label}</strong> · {entity.ref.type} <code>{entity.ref.id}</code> · {entity.state}
      <div><CapturedEntityLink capture={capture} entity={entity.ref} side={side} /></div>
    </li>)}</ul> : <p>No entries returned for this delta category.</p>}
  </details>;
}

function RiskValue({ value }: { value: NexusCapturedRisk | null }) {
  return value ? <><code>{value.evaluationId}</code> · model {value.modelVersion} · captured score {value.score} / band {value.band} · evaluated {value.evaluatedAt} · {value.isCurrentAtCapture ? 'current at capture' : 'already stale at capture'}<div>Model digest <code>{value.modelDefinitionDigest}</code></div></> : <>Not assessed in this projection</>;
}

function CaptureDiffView({ diff, baseline, target }: { diff: NexusCaptureDiff; baseline: NexusCapture; target: NexusCapture }) {
  const relationSections = [
    { title: 'Newly present', edges: diff.relationsAdded, capture: target, side: 'target' },
    { title: 'Absent from target projection', edges: diff.relationsAbsent, capture: baseline, side: 'baseline' },
  ] as const;
  return <>
    <p>Baseline <ShortId value={baseline.captureId} /> at {baseline.capturedAt} → target <ShortId value={target.captureId} /> at {target.capturedAt}. These are captured projections, not a history reconstruction or causal outcome.</p>
    <p>Inspection links open the recorded graph in a new tab.</p>
    {target.selector.kind === 'runtime_overview' && <p>Structural overview differences compare entity labels, states and relationships. Workload counts, positive-record totals and severity bins remain frozen facts in each capture; count-only changes are not semantic changes in this comparison.</p>}
    <p>{diff.completeness.absenceComparable ? 'Both projections are complete within the same captured scope. An absent entity or relation means absent from the later projection; it does not mean resolved, fixed or deleted.' : 'At least one projection is partial. Absence comparisons are unknown and absence arrays are suppressed.'}</p>
    {diff.unknownReasons.length > 0 && <p role="status">Unknown: {diff.unknownReasons.join(', ')}</p>}
    <EntityList title="Entities newly present in target projection" items={diff.entitiesAdded} capture={target} side="target" />
    <EntityList title="Entities absent from target projection (not a resolution claim)" items={diff.entitiesAbsent} capture={baseline} side="baseline" />
    <details><summary>Captured semantic changes ({diff.semanticChanges.length})</summary>
      <div className="table-wrap"><table className="data-table">
        <thead><tr><th scope="col">Entity</th><th scope="col">Changed captured fields</th><th scope="col">Before</th><th scope="col">After</th></tr></thead>
        <tbody>{diff.semanticChanges.map(change => <tr key={`${change.ref.type}:${change.ref.id}`}>
          <th scope="row">{change.ref.type} <code>{change.ref.id}</code></th><td>{change.changedFields.join(', ')}</td>
          <td><pre className="code">{JSON.stringify(change.before, null, 2)}</pre><CapturedEntityLink capture={baseline} entity={change.ref} side="baseline" /></td>
          <td><pre className="code">{JSON.stringify(change.after, null, 2)}</pre><CapturedEntityLink capture={target} entity={change.ref} side="target" /></td>
        </tr>)}</tbody>
      </table></div>
    </details>
    <details><summary>Relations newly present ({diff.relationsAdded.length}) / absent from target projection ({diff.relationsAbsent.length})</summary>
      {relationSections.map(({ title, edges, capture, side }) => <div key={side}><h4>{title}</h4><ul>
        {edges.map(edge => <li key={JSON.stringify(edge)}>
          {edge.source.type} <code>{edge.source.id}</code> {edge.kind} {edge.target.type} <code>{edge.target.id}</code>
          <div className="inline-links">
            <CapturedEntityLink capture={capture} entity={edge.source} side={side} endpoint="source" />
            <CapturedEntityLink capture={capture} entity={edge.target} side={side} endpoint="target" />
          </div>
        </li>)}
      </ul></div>)}
    </details>
    <details><summary>Retained risk changes ({diff.riskChanges.length})</summary>
      <p>No risk is recalculated. Different risk models or missing assessments prevent a comparable risk comparison.</p>
      <div className="table-wrap"><table className="data-table">
        <thead><tr><th scope="col">Entity</th><th scope="col">Before</th><th scope="col">After</th><th scope="col">Comparability</th></tr></thead>
        <tbody>{diff.riskChanges.map(change => <tr key={`${change.ref.type}:${change.ref.id}`}>
          <th scope="row">{change.ref.type} <code>{change.ref.id}</code></th>
          <td><RiskValue value={change.before} /><div><CapturedEntityLink capture={baseline} entity={change.ref} side="baseline" /></div></td>
          <td><RiskValue value={change.after} /><div><CapturedEntityLink capture={target} entity={change.ref} side="target" /></div></td>
          <td>{change.comparable ? 'Same retained model identity; descriptive captured values only' : change.reason}</td>
        </tr>)}</tbody>
      </table></div>
    </details>
  </>;
}
