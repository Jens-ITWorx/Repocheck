"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useMemo, useState } from "react";
import { ApiError } from "../../lib/api";
import { buildComponentBlastScene, componentBlastUrl, readComponentBlastImpact, readComponentBlastPaths, readComponentBlastSelection, type BlastOccurrence, type ComponentBlastImpact } from "../../lib/nexus-component";
import { componentLabel, impactPath, pathsPath, TRUNCATION_TEXT } from "../../lib/software-graph";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, ShortId } from "../ui";
import { NexusCaptureAction } from '../nexus/capture-action';
import { useNexusLayout } from "../nexus/use-layout";
import { NexusViewport } from "../nexus/viewport";
import { useViewPreferences } from "../nexus/use-view-preferences";
import { ComponentArtifactActions } from "./component-artifact-actions";

function invalid() { return new ApiError("The declared component relationships could not be verified. Refresh before continuing.", 502, "INVALID_COMPONENT_BLAST_RESPONSE"); }

export function ComponentBlastScreen() {
  const search = useSearchParams().toString();
  const { sessionVersion } = useConnection();
  return <ComponentBlastWorkspace key={`${sessionVersion}\u0000${search}`} search={search} />;
}

function ComponentBlastWorkspace({ search }: { search: string }) {
  const router = useRouter();
  const selected = useMemo(() => readComponentBlastSelection(search), [search]);
  const { connection } = useConnection();
  const [component, setComponent] = useState(selected.componentId ?? "");
  const [project, setProject] = useState(selected.projectId ?? "");
  const [sbom, setSbom] = useState(selected.sbomId ?? "");
  const [formError, setFormError] = useState<string | null>(null);
  const [pathSelection, setPathSelection] = useState<BlastOccurrence | null>(null);
  const query = useApiQuery<unknown>(!selected.invalid && selected.componentId ? impactPath(selected.componentId, selected.projectId, selected.sbomId) : null);
  const impact = useMemo(() => query.data === null || selected.invalid ? null : readComponentBlastImpact(query.data, selected, true), [query.data, selected]);
  const pathOccurrence = pathSelection && impact?.visibleOccurrences.find(row => row.sbomId === pathSelection.sbomId && row.bomRef === pathSelection.bomRef);
  const submit = () => {
    const params = new URLSearchParams({ component: component.trim() });
    if (project.trim()) params.set("project", project.trim());
    if (sbom.trim()) params.set("sbom", sbom.trim());
    const selection = readComponentBlastSelection(params.toString());
    if (selection.invalid || !selection.componentId) { setFormError("Enter a lowercase canonical component UUID. Optional project and SBOM selectors must also be canonical UUIDs."); return; }
    setFormError(null);
    router.push(componentBlastUrl(selection));
  };
  return <div className="workspace-page">
    <PageHeader eyebrow="Nexus · declared component relationships" title="Component Blast Radius" description="Trace an exact component through current SBOM declarations, artifact or repository subjects, and their recorded projects." actions={<><Link className="button button--quiet" href="/nexus">Open Nexus</Link>{!selected.invalid && selected.componentId && <Link className="button button--quiet" href={`/runtime?componentId=${selected.componentId}`}>Inspect runtime content links</Link>}</>} />
    <p>Declared in an SBOM means listed as inventory. Reachability, execution, exploitability and overall security are not assessed by this view. Build, deployment, image and runtime relationships are not supplied by this query.</p>
    <section className="section" aria-labelledby="component-blast-selection-title">
      <div className="section-heading"><h2 id="component-blast-selection-title">Choose component and scope</h2><Link href="/sboms">Find components in SBOM inventory</Link></div>
      <form onSubmit={event => { event.preventDefault(); submit(); }}>
        <label className="field"><span id="blast-component-label">Exact component UUID</span><input className="control-input" aria-labelledby="blast-component-label" value={component} maxLength={36} autoComplete="off" spellCheck={false} required onChange={event => { setComponent(event.target.value); setFormError(null); }} /></label>
        <label className="field"><span id="blast-project-label">Project UUID (optional API scope)</span><input className="control-input" aria-labelledby="blast-project-label" value={project} maxLength={36} autoComplete="off" spellCheck={false} onChange={event => { setProject(event.target.value); setFormError(null); }} /></label>
        <label className="field"><span id="blast-sbom-label">SBOM UUID (optional API scope)</span><input className="control-input" aria-labelledby="blast-sbom-label" value={sbom} maxLength={36} autoComplete="off" spellCheck={false} onChange={event => { setSbom(event.target.value); setFormError(null); }} /></label>
        <p>The API applies both selected scopes before returning up to 500 matching declarations.</p>
        {formError && <p role="alert">{formError}</p>}
        <button type="submit" className="button button--primary">Show declared component relationships</button>
      </form>
      {selected.invalid && <p role="alert">This URL has invalid, repeated or unsupported selectors. Correct the form or <Link href="/nexus/blast">clear component scope</Link>. No graph request was made for this selection.</p>}
    </section>
    {!selected.invalid && !selected.componentId && <p>Select an exact component UUID to load its declared relationships.</p>}
    {!selected.invalid && selected.componentId && <>
      <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !impact ? invalid() : null)} onRetry={query.reload} />
      {impact && <>
        <section className="section" aria-labelledby="component-blast-summary-title">
          <div className="section-heading"><h2 id="component-blast-summary-title">{componentLabel(impact.component)}</h2><button type="button" className="button button--quiet" disabled={query.loading} onClick={query.reload}>Refresh declared relationships</button></div>
          <dl className="key-values"><div><dt>Component</dt><dd><Link href={`/components/${impact.component.componentId}`}><ShortId value={impact.component.componentId} /></Link></dd></div><div><dt>Package URL</dt><dd>{impact.component.purl ? <code className="code">{impact.component.purl}</code> : "Not declared"}</dd></div><div><dt>Ecosystem</dt><dd>{impact.component.ecosystem}</dd></div><div><dt>Evidence</dt><dd>Declared in current SBOM readings</dd></div><div><dt>Reachability</dt><dd>Not assessed</dd></div></dl>
          <p>{impact.occurrences.length} declaration rows returned; {impact.visibleOccurrences.length} shown{selected.sbomId ? " in the selected SBOM scope" : ""}. A row is an SBOM occurrence; multiple rows may describe the same subject.</p>
          {impact.truncated && <p role="status">Incomplete impact result: only the newest 500 matching declarations were returned.</p>}
          {selected.sbomId && <p>Selected <Link href={`/sboms/${selected.sbomId}`}>SBOM <ShortId value={selected.sbomId} /></Link>.</p>}
          <p>{impact.unscopedSubjects} returned declaration rows have no recorded project link. Missing project scope is not evidence of absence.</p>
          {impact.projects.length > 0 && <ul aria-label="Recorded projects in returned declarations">{impact.projects.map(item => <li key={item.projectId}><Link href={`/projects/${item.projectId}`}>{item.projectName}</Link> · {item.subjects} declaration rows · <Link href={componentBlastUrl({ componentId: selected.componentId, projectId: item.projectId, sbomId: selected.sbomId })}>Scope this component to project</Link></li>)}</ul>}
        </section>
        {pathOccurrence&&<p>Capture scope: selected SBOM <code>{pathOccurrence.sbomId}</code>, component <code>{selected.componentId}</code> and declared paths to <code>{pathOccurrence.bomRef}</code>.</p>}
        {connection && <NexusCaptureAction sceneType="blast_radius" selector={{kind:'component_blast',componentId:selected.componentId!,projectId:selected.projectId,sbomId:pathOccurrence?.sbomId??selected.sbomId,bomRef:pathOccurrence?.bomRef??null}} label={pathOccurrence?'Capture selected SBOM and declared paths':'Capture canonical component scope'} />}
        {connection && <ComponentSpatial impact={impact} organisationId={connection.organisation.id} />}
        <section className="section" aria-labelledby="component-blast-table-title">
          <div className="section-heading"><h2 id="component-blast-table-title">Returned SBOM declarations</h2></div>
          {impact.visibleOccurrences.length === 0 ? <p>No matching declarations were returned in this scope. This does not establish that the component is unused, absent or unreachable.</p> : <div className="table-wrap"><table className="data-table">
            <caption>Every returned occurrence in the selected scope. Subject identities and BOM references are retained exactly; dependency paths describe declared edges.</caption>
            <thead><tr><th scope="col">SBOM occurrence</th><th scope="col">Artifact or repository revision</th><th scope="col">Repository and project</th><th scope="col">Declared relation</th><th scope="col">Registered</th><th scope="col">Dependency paths</th></tr></thead>
            <tbody>{impact.visibleOccurrences.map(row => <tr key={JSON.stringify([row.sbomId, row.bomRef])}>
              <th scope="row"><Link href={`/sboms/${row.sbomId}`}>SBOM <ShortId value={row.sbomId} /></Link><div><code className="code">{row.bomRef}</code></div></th>
              <td>{row.subjectKind === "artifact" ? "Artifact" : "Repository revision"}<div><code className="code">{row.subjectIdentity}</code></div>
                <ComponentArtifactActions componentId={impact.component.componentId} subjectKind={row.subjectKind} subjectIdentity={row.subjectIdentity} sbomId={row.sbomId} /></td>
              <td>{row.repositoryName ?? "No repository relationship supplied"}{row.repositoryId && <div>Repository <ShortId value={row.repositoryId} /></div>}<div>{row.projectId ? <Link href={`/projects/${row.projectId}`}>{row.projectName}</Link> : "No recorded project link"}</div></td>
              <td>{row.isRoot ? "SBOM subject itself" : row.direct === null ? "Directness not declared" : row.direct ? "Direct dependency" : "Transitive dependency"}</td>
              <td>{formatTimestamp(row.registeredAt)}</td>
              <td><button type="button" className="button button--quiet" aria-pressed={pathOccurrence?.sbomId === row.sbomId && pathOccurrence?.bomRef === row.bomRef} onClick={() => setPathSelection(row)}>Inspect declared paths</button><div><Link href={`/sboms/${row.sbomId}/paths?${new URLSearchParams({ to: row.bomRef })}`}>Open canonical paths page</Link></div></td>
            </tr>)}</tbody>
          </table></div>}
        </section>
        {pathOccurrence && <DeclaredPaths key={JSON.stringify([pathOccurrence.sbomId, pathOccurrence.bomRef])} occurrence={pathOccurrence} close={() => setPathSelection(null)} />}
      </>}
    </>}
  </div>;
}

function ComponentSpatial({ impact, organisationId }: { impact: ComponentBlastImpact; organisationId: string }) {
  const scene = useMemo(() => {
    try { return buildComponentBlastScene(impact, organisationId, new Date().toISOString()); }
    catch { return null; }
  }, [impact, organisationId]);
  const layout = useNexusLayout(scene), preferences = useViewPreferences();
  const [structured, setStructured] = useState(false), [failed, setFailed] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const onFailure = useCallback(() => setFailed(true), []);
  const selected = scene?.nodes.find(node => node.id === selectedId) ?? null;
  const canDraw = !structured && !failed && !layout.failed && !preferences.reducedMotion;
  return <section className="section" aria-labelledby="component-blast-spatial-title">
    <div className="section-heading"><h2 id="component-blast-spatial-title">Declared relationship scene</h2><button type="button" className="button button--quiet" aria-pressed={structured} onClick={() => setStructured(value => !value)}>{structured ? "Enable component spatial view" : "Use component structured view"}</button></div>
    <p>Each SBOM node contains the selected component; project ownership comes only from the recorded SBOM subject. Multiple occurrences within one SBOM share a node and retain their counts. Position does not assess risk, reachability or execution.</p>
    {impact.truncated && <p role="status">The scene is partial because the impact query returned at most 500 declaration rows. Only the selected visible rows are projected.</p>}
    {scene && canDraw && layout.layout ? <div className="nexus-stage" style={{ height: "min(65vh, 640px)", minHeight: 340 }}><NexusViewport scene={scene} layout={layout.layout} selectedId={selected?.id ?? null} onSelect={setSelectedId} onFailure={onFailure} {...preferences} ambient={false} /></div> : <p role="status">{!scene || failed || layout.failed ? "The spatial view is unavailable." : preferences.reducedMotion ? "Reduced motion is active." : structured ? "Structured view is active." : "Preparing component positions…"} The full declaration table remains available below.</p>}
    {scene && <>
      <p>{scene.summary.loadedNodeCount} loaded entities · {scene.summary.loadedEdgeCount} declared relationships. Risk and reachability remain unassessed.</p>
      <label className="field"><span id="component-blast-entity-label">Inspect a loaded entity</span><select className="control-input" aria-labelledby="component-blast-entity-label" value={selected?.id ?? ""} onChange={event => setSelectedId(event.target.value || null)}><option value="">Select component, SBOM or project</option>{scene.nodes.map(node => <option key={node.id} value={node.id}>{node.kind}: {node.label} ({node.entityRef.id})</option>)}</select></label>
      {selected && <aside aria-label="Selected declared relationship entity"><h3>{selected.label}</h3><p>{selected.kind} · <ShortId value={selected.entityRef.id} /></p><dl className="key-values">{Object.entries(selected.metrics).map(([key, value]) => <div key={key}><dt>{({ shownOccurrenceCount: "Occurrences shown", returnedOccurrenceCount: "Occurrences returned before local filter", shownSbomCount: "SBOMs shown", shownProjectCount: "Projects shown", reachability: "Reachability", purl: "Package URL", truncated: "Impact result truncated", subjectKind: "Subject kind", subjectIdentity: "Subject identity", repositoryId: "Repository", repositoryName: "Repository name", projectId: "Project" } as Record<string, string>)[key] ?? key}</dt><dd>{value === null ? "Not supplied" : typeof value === "boolean" ? value ? "Yes" : "No" : String(value)}</dd></div>)}</dl>
        {selected.flags.map(flag => <p key={flag}>{flag}</p>)}{selected.detailHref && <p><Link href={selected.detailHref}>Open canonical {selected.kind} details</Link></p>}
        {selected.kind === 'sbom' && <ComponentArtifactActions componentId={impact.component.componentId} subjectKind={selected.metrics.subjectKind} subjectIdentity={selected.metrics.subjectIdentity} sbomId={selected.entityRef.id} />}
        <h4>Declared relationships</h4><ul>{scene.edges.filter(edge => edge.source === selected.id || edge.target === selected.id).map(edge => {
          const source = scene.nodes.find(node => node.id === edge.source)!, target = scene.nodes.find(node => node.id === edge.target)!;
          return <li key={edge.id}><button className="button button--quiet" type="button" onClick={() => setSelectedId(source.id)}>{source.label}</button> {edge.kind === "contains" ? "declares" : "owns the subject of"} <button className="button button--quiet" type="button" onClick={() => setSelectedId(target.id)}>{target.label}</button></li>;
        })}</ul>
      </aside>}
    </>}
  </section>;
}

function DeclaredPaths({ occurrence, close }: { occurrence: BlastOccurrence; close: () => void }) {
  const query = useApiQuery<unknown>(pathsPath(occurrence.sbomId, occurrence.bomRef));
  const paths = query.data === null ? null : readComponentBlastPaths(query.data, occurrence);
  return <section className="section" aria-labelledby="component-blast-path-title">
    <div className="section-heading"><h2 id="component-blast-path-title">Declared dependency paths</h2><button type="button" className="button button--quiet" onClick={close}>Close declared paths</button></div>
    <p><Link href={`/sboms/${occurrence.sbomId}`}>SBOM <ShortId value={occurrence.sbomId} /></Link> · target <code className="code">{occurrence.bomRef}</code>. At most 10 paths, 16 edges deep, within the API search budget of 50,000 steps.</p>
    <AsyncState loading={query.loading} error={query.error ?? (!query.loading && query.data !== null && !paths ? invalid() : null)} onRetry={query.reload} />
    {paths && <><p>{paths.startsFrom === "root" ? "Starts at the SBOM root." : "Starts at declared entry points because the SBOM has no root."} Reachability remains not assessed.</p>
      {paths.truncationReason && <p role="status">Incomplete path search: {paths.truncationReason === "depth" ? "Some declared paths extend beyond the requested 16-edge search depth." : TRUNCATION_TEXT[paths.truncationReason]}</p>}
      {paths.paths.length === 0 ? <p>No declared path was returned{paths.truncated ? " within the search bounds" : ""}. Missing dependency edges do not establish that this component is unused.</p> : <ol className="stack" aria-label="Declared component dependency paths">{paths.paths.map((path, index) => <li key={JSON.stringify(path.map(step => step.bomRef))}><ol aria-label={`Declared path ${index + 1}`}>{path.map(step => <li key={step.bomRef}>{componentLabel(step)} <code className="code">{step.bomRef}</code></li>)}</ol></li>)}</ol>}
    </>}
  </section>;
}
