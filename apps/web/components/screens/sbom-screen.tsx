"use client";

import Link from "next/link";

import { ApiError } from "../../lib/api";
import { AuditRecordLink } from "../audit-record-link";
import { artifactProvenancePage } from "../../lib/artifact-digest";
import { sbomRuntimeProofDirectory } from "../../lib/runtime-artifact-links";
import { componentImpactUrl } from "../../lib/nexus-component";
import { COMPONENT_PAGE_SIZE, WARNING_LABELS, componentPagePath, formatLabel, readComponentPage, readSbomDetail, readSbomVersions, sbomArtifactDetailUrl, sbomComponentPageUrl, subjectLabel, type readSbomReadingScope } from "../../lib/sboms";
import { formatTimestamp } from "../../lib/view-models";
import { useApiQuery, useConnection } from "../connection-provider";
import { AsyncState, PageHeader, ShortId } from "../ui";
import { SbomReprocessControl } from "./sbom-reprocess-control";

function invalid(): ApiError {
  return new ApiError("The SBOM response could not be verified.", 502, "INVALID_SBOM_RESPONSE");
}

const ECOSYSTEM_COLOURS = [
  "var(--vw-flow-telemetry)", "var(--vw-flow-intelligence)", "var(--vw-flow-remediation)",
  "var(--vw-flow-evidence)", "var(--vw-risk-moderate)", "var(--vw-risk-high)",
];

/** Shape of the whole document: counts and ecosystem share, all from the stored reading. */
function SbomComposition({ data }: { data: NonNullable<ReturnType<typeof readSbomDetail>> }) {
  const ecosystems = Object.entries(data.ecosystems).sort((a, b) => b[1] - a[1]);
  const total = ecosystems.reduce((sum, [, count]) => sum + count, 0);
  return <section className="sbom-composition" aria-label="SBOM composition">
    <dl className="sbom-composition__tiles">
      <div><dt>Components</dt><dd>{data.componentCount.toLocaleString()}</dd></div>
      <div><dt>Declared dependencies</dt><dd>{data.dependencyCount.toLocaleString()}</dd></div>
      <div data-alert={data.cycleCount > 0 ? "true" : undefined}><dt>Cycles</dt><dd>{data.cycleCount}</dd></div>
      <div><dt>Skipped</dt><dd>{data.skippedCount}</dd></div>
    </dl>
    {total > 0 && <div className="sbom-composition__ecosystems">
      <p className="eyebrow">Components per ecosystem</p>
      <div className="sbom-composition__bar" aria-hidden="true">
        {ecosystems.map(([name, count], index) => <span key={name} style={{ flexGrow: count, background: ECOSYSTEM_COLOURS[index % ECOSYSTEM_COLOURS.length] }} />)}
      </div>
      <ul className="sbom-composition__legend" aria-label="Components per ecosystem">
        {ecosystems.map(([name, count], index) => <li key={name}>
          <span className="sbom-composition__swatch" style={{ background: ECOSYSTEM_COLOURS[index % ECOSYSTEM_COLOURS.length] }} aria-hidden="true" />
          {name}<strong>{count.toLocaleString()}</strong><span className="muted">{Math.round((count / total) * 100)}%</span>
        </li>)}
      </ul>
    </div>}
  </section>;
}

type SbomScreenProps = { sbomId: string; offset: number | null; scope: ReturnType<typeof readSbomReadingScope> };

export function SbomScreen(props: SbomScreenProps) {
  const { connection, sessionVersion } = useConnection();
  return <SbomWorkspace key={JSON.stringify([sessionVersion, connection?.organisation.id, connection?.actor.actor_type, connection?.actor.actor_id, connection?.actor.role, props.sbomId, props.scope])} {...props} />;
}

function SbomWorkspace({ sbomId, offset, scope }: SbomScreenProps) {
  const detail = useApiQuery<unknown>(scope.invalid ? null : `/api/v1/sboms/${sbomId}`);
  const data = detail.data === null ? null : readSbomDetail(detail.data, sbomId, scope.artifactDigest, scope.evidenceId);
  const artifact = data?.subjectKind === 'artifact' ? data.subjectIdentity : null;
  const runtimeHref = sbomRuntimeProofDirectory(artifact, data?.sbomId);
  const provenanceHref = artifactProvenancePage(artifact);
  const outOfRange = data !== null && offset !== null && offset > 0 && offset >= data.componentCount;
  const canReadContents = !scope.invalid && (scope.artifactDigest === null || data !== null);
  const page = useApiQuery<unknown>(canReadContents && (offset === 0 || (offset !== null && data && !outOfRange)) ? componentPagePath(sbomId, offset) : null);
  const components = data && offset !== null && page.data !== null ? readComponentPage(page.data, sbomId, offset, data.componentCount) : null;
  const versions = useApiQuery<unknown>(canReadContents ? `/api/v1/sboms/${sbomId}/versions` : null);
  const history = versions.data === null ? null : readSbomVersions(versions.data, sbomId, scope.artifactDigest, scope.evidenceId);
  const readingHref = (id: string) => sbomArtifactDetailUrl(id, scope.artifactDigest, scope.evidenceId) ?? `/sboms/${id}`;
  const pageHref = (nextOffset: number) => sbomComponentPageUrl(sbomId, nextOffset, scope.artifactDigest, scope.evidenceId);

  return <div className="workspace-page">
    <PageHeader eyebrow="SBOM" title={data ? subjectLabel(data) : "SBOM"}
      description="Components and declared dependencies from one retained SBOM document. Presence here is not a finding."
      actions={<><Link className="button button--quiet" href="/sboms">All SBOMs</Link><AuditRecordLink targetId={data?.sbomId} /></>} />
    {scope.invalid && <p role="alert">Use one canonical artifact SHA-256 and, when supplied, one valid evidence ID.</p>}
    <AsyncState loading={detail.loading} error={detail.error ?? (!detail.loading && detail.data !== null && !data ? invalid() : null)} onRetry={detail.reload} />
    {data && <SbomComposition data={data} />}
    {data && <section className="section" aria-labelledby="sbom-summary-title">
      <div className="section-heading"><h2 id="sbom-summary-title">Document</h2></div>
      <dl className="key-values">
        <div><dt>Subject</dt><dd><code className="code">{data.subjectIdentity}</code>
          {provenanceHref && runtimeHref && <div>
            <Link href={provenanceHref}>Provenance statements for this digest</Link>
            {" · "}<Link href={runtimeHref}>Check this SBOM against a runtime observation</Link>
          </div>}
        </dd></div>
        <div><dt>Format</dt><dd>{formatLabel(data)}</dd></div>
        <div><dt>Read with</dt><dd><code className="code">{data.adapterVersion}</code></dd></div>
        <div><dt>Components</dt><dd>{data.componentCount}{data.skippedCount ? ` (${data.skippedCount} skipped)` : ""}</dd></div>
        <div><dt>Declared dependencies</dt><dd>{data.dependencyCount}{data.cycleCount ? ` (${data.cycleCount} cycle(s))` : ""}</dd></div>
        {data.ignoredCount > 0 && <div><dt>Files not counted as components</dt><dd>{data.ignoredCount}</dd></div>}
        <div><dt>Ecosystems</dt><dd>{Object.entries(data.ecosystems).map(([name, total]) => `${name} ${total}`).join(", ") || "—"}</dd></div>
        <div><dt>Registered</dt><dd>{formatTimestamp(data.createdAt)}</dd></div>
        {data.serialNumber && <div><dt>Serial number</dt><dd><code className="code">{data.serialNumber}</code></dd></div>}
      </dl>
      {data.supersededBySbomId && <p role="status">A newer reading of this document exists. <Link href={readingHref(data.supersededBySbomId)}>Open the current version</Link>; this one is kept unchanged as history.</p>}
      {data.warnings.length > 0 && <ul aria-label="Notes about this SBOM">{data.warnings.map((warning) => <li key={warning}>{WARNING_LABELS[warning] ?? warning}</li>)}</ul>}
    </section>}

    <SbomReprocessControl data={data} artifactDigest={scope.artifactDigest} evidenceId={scope.evidenceId} onReload={() => { detail.reload(); versions.reload(); }} />

    {history && history.length > 1 && <section className="section" aria-labelledby="sbom-versions-title">
      <div className="section-heading"><h2 id="sbom-versions-title">Readings of this document</h2><span className="muted">Oldest first; earlier readings are never rewritten</span></div>
      <ol className="stack">{history.map((item) => <li key={item.sbomId}>
        {item.sbomId === sbomId ? <strong>{item.adapterVersion}</strong> : <Link href={readingHref(item.sbomId)}>{item.adapterVersion}</Link>}
        <span className="muted"> · {item.componentCount} components · {formatTimestamp(item.createdAt)}{item.current ? " · current" : ""}</span>
      </li>)}</ol>
    </section>}

    <section className="section" aria-labelledby="sbom-components-title">
      <div className="section-heading"><h2 id="sbom-components-title">Components</h2><span className="muted">Root first, then by name</span></div>
      {canReadContents && (offset === null || outOfRange) && <p role="alert">This component page is outside the available range. <Link href={pageHref(0)}>First page</Link></p>}
      <AsyncState loading={page.loading || (detail.loading && offset !== null)}
        error={page.error ?? (!detail.loading && data && !page.loading && page.data !== null && !components ? invalid() : null)} onRetry={page.reload}
        empty={components?.items.length === 0} emptyMessage="This SBOM lists no components." />
      {components && components.items.length > 0 && <div className="table-wrap"><table className="data-table">
        <caption className="muted">Dependency counts come from the document's declared graph</caption>
        <thead><tr><th scope="col">Component</th><th scope="col">Ecosystem</th><th scope="col">Relation</th><th scope="col">Depends on</th><th scope="col">Used by</th><th scope="col">Licences</th></tr></thead>
        <tbody>{components.items.map((item) => <tr key={item.bomRef}>
          <th scope="row"><Link href={componentImpactUrl(item.componentId, null, sbomId)}>{item.group ? `${item.group}/` : ""}{item.name}{item.version ? ` ${item.version}` : ""}</Link>
            {item.purl && <div className="muted"><code className="code">{item.purl}</code></div>}</th>
          <td>{item.ecosystem}</td>
          <td><span className="relation-tag" data-relation={item.isRoot ? "root" : item.direct === null ? "unknown" : item.direct ? "direct" : "transitive"}>{item.isRoot ? "Subject itself" : item.direct === null ? "Unknown" : item.direct ? "Direct" : "Transitive"}</span></td>
          <td>{item.dependsOnCount}</td>
          <td>{item.dependentCount}{!item.isRoot && <div><Link href={`/sboms/${sbomId}/paths?to=${encodeURIComponent(item.bomRef)}`}>Paths</Link></div>}</td>
          <td>{item.licenses.length ? item.licenses.join(", ") : <span className="muted">None declared</span>}</td>
        </tr>)}</tbody>
      </table></div>}
      {canReadContents && offset !== null && !outOfRange && (offset > 0 || components?.nextOffset != null) &&
        <nav className="pagination" aria-label="Component pages">
          {offset > 0 && <Link className="button button--quiet" href={pageHref(offset - COMPONENT_PAGE_SIZE)}>Previous components</Link>}
          {components && data && <span>Page {offset / COMPONENT_PAGE_SIZE + 1} of {Math.ceil(data.componentCount / COMPONENT_PAGE_SIZE)}</span>}
          {components?.nextOffset != null && <Link className="button button--quiet" href={pageHref(components.nextOffset)}>Next components</Link>}
        </nav>}
      {data && <p className="muted">The original document is kept unchanged as evidence <ShortId value={data.evidenceId} />.</p>}
    </section>
  </div>;
}
