"use client";

import Link from "next/link";

import { ApiError } from "../../lib/api";
import { componentBlastUrl, componentImpactUrl, readComponentBlastImpact, type ComponentBlastSelection } from "../../lib/nexus-component";
import { componentLabel, impactPath } from "../../lib/software-graph";
import { subjectLabel } from "../../lib/sboms";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery } from "../connection-provider";
import { AsyncState, PageHeader } from "../ui";
import { ComponentArtifactActions } from "./component-artifact-actions";

function invalid(): ApiError {
  return new ApiError("The impact response could not be verified.", 502, "INVALID_GRAPH_RESPONSE");
}

export function ComponentScreen({ selection }: { selection: ComponentBlastSelection }) {
  const { componentId, projectId, sbomId, invalid: invalidScope } = selection;
  const query = useApiQuery<unknown>(!invalidScope && componentId ? impactPath(componentId, projectId, sbomId) : null);
  const data = query.data === null ? null : readComponentBlastImpact(query.data, selection, true);
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalid() : null);

  return <div className="workspace-page">
    <PageHeader eyebrow="Component impact" title={data ? componentLabel(data.component) : "Component"}
      description="Where current SBOMs declare this exact component. Declared means listed in an SBOM; it does not show that vulnerable code is reachable or exploitable."
      actions={<>{!invalidScope && componentId && <>
        <Link className="button button--quiet" href={componentBlastUrl(selection)}>Explore Blast Radius</Link>
        <Link className="button button--quiet" href={`/runtime?componentId=${componentId}`}>Inspect runtime content links</Link>
      </>}<Link className="button button--quiet" href="/sboms">SBOMs</Link></>} />
    {invalidScope && <p role="alert">Use a valid component ID and at most one project and SBOM selector.
      {componentId && <> <Link href={componentImpactUrl(componentId, null, null)}>Clear scope filters</Link></>}
    </p>}
    {!invalidScope && componentId && (projectId || sbomId) && <div className="inline-links" role="group" aria-label="Current impact filters">
      {sbomId && <><Link href={`/sboms/${sbomId}`}>Selected SBOM reading</Link>
        <Link href={componentImpactUrl(componentId, projectId, null)}>All current SBOMs</Link></>}
      {projectId && <Link href={componentImpactUrl(componentId, null, sbomId)}>Clear project filter</Link>}
    </div>}
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && componentId && <>
      <section className="section" aria-labelledby="impact-summary-title">
        <div className="section-heading"><h2 id="impact-summary-title">Scope</h2></div>
        <dl className="key-values">
          <div><dt>Package URL</dt><dd>{data.component.purl ? <code className="code">{data.component.purl}</code> : "None declared"}</dd></div>
          <div><dt>Ecosystem</dt><dd>{data.component.ecosystem}</dd></div>
          <div><dt>Evidence</dt><dd>Declared in SBOMs</dd></div>
          <div><dt>Reachability</dt><dd>Not assessed</dd></div>
          <div><dt>Builds and deployments</dt><dd>Build execution and runtime deployment binding are not assessed. Retained provenance links below are build claims.</dd></div>
        </dl>
        {projectId === null && data.projects.length > 0 && <div className="stack" role="group" aria-label="Limit to a project">
          {data.projects.map((project) => <Link key={project.projectId} className="button button--quiet"
            href={componentImpactUrl(componentId, project.projectId, sbomId)}>{project.projectName} ({project.subjects})</Link>)}
        </div>}
        {projectId && <p>Project <code className="code">{data.projects[0]?.projectName ?? projectId}</code></p>}
        {data.unscopedSubjects > 0 && projectId === null && <p className="muted">{data.unscopedSubjects} subject(s) are artifacts without a project link.</p>}
      </section>
      <section className="section" aria-labelledby="impact-subjects-title">
        <div className="section-heading"><h2 id="impact-subjects-title">Subjects</h2><span className="muted">Current SBOM readings, newest first</span></div>
        <AsyncState loading={false} error={null} empty={data.subjects.length === 0} emptyMessage="No current SBOM declares this component in this scope." />
        {data.subjects.length > 0 && <div className="table-wrap"><table className="data-table">
          <caption className="muted">Each row is one subject whose SBOM lists the component</caption>
          <thead><tr><th scope="col">Subject</th><th scope="col">Project</th><th scope="col">Relation</th><th scope="col">Registered</th><th scope="col">Build provenance</th><th scope="col">Paths</th></tr></thead>
          <tbody>{data.subjects.map((subject) => <tr key={`${subject.sbomId}-${subject.bomRef}`}>
            <th scope="row"><Link href={`/sboms/${subject.sbomId}`}>{subjectLabel(subject)}</Link>
              <ComponentArtifactActions componentId={data.component.componentId} subjectKind={subject.subjectKind} subjectIdentity={subject.subjectIdentity} sbomId={subject.sbomId} />
              {subject.repositoryName && <div className="muted">{subject.repositoryName}</div>}</th>
            <td>{subject.projectName ?? <span className="muted">No project</span>}</td>
            <td>{subject.isRoot ? "Subject itself" : subject.direct === null ? "Unknown" : subject.direct ? "Direct" : "Transitive"}</td>
            <td>{formatTimestamp(subject.registeredAt)}</td>
            <td>{subject.buildProvenance?.state === 'retained' ? <ul className="plain-list">{subject.buildProvenance.items.map((claim, index) => <li key={claim.provenanceId}><Link href={`/provenance/${claim.provenanceId}`}>Build claim {index + 1}</Link><span className="muted"> · {claim.subjectBinding === 'statement_subject' ? 'Statement subject' : 'Uploader declared'}</span></li>)}</ul> : <span className="muted">{subject.buildProvenance?.state === 'not_authorized' ? 'Unavailable with this access' : 'Unknown'}</span>}
              {subject.buildProvenance?.truncated && <div className="muted">Partial claim coverage; more records may exist.</div>}</td>
            <td><Link href={`/sboms/${subject.sbomId}/paths?to=${encodeURIComponent(subject.bomRef)}`}>Show paths</Link></td>
          </tr>)}</tbody>
        </table></div>}
        {data.truncated && <p className="muted">Showing the newest 500 subjects.</p>}
        {data.subjects.some(subject => subject.buildProvenance?.state === 'retained') && <p className="muted">Build claims match the exact artifact digest. These links do not assess signature trust, prove a build ran or establish a runtime deployment.</p>}
      </section>
    </>}
  </div>;
}
