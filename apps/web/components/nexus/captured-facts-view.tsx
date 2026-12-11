'use client';
import Link from 'next/link';
import { useMemo, useState, type ReactNode } from 'react';
import type { NexusCapture } from '../../lib/nexus-history';
import { capturedRuntimeArtifactLookup, capturedSourceHref, projectCapturedScene, readCapturedFacts } from '../../lib/nexus-history-projection';
import { NexusFactScene } from './fact-scene';
import type { RuntimeOverview } from '../../lib/nexus-runtime-overview';
import type { RuntimeHostFact } from '../../lib/nexus-runtime';

type ArtifactLookup = ReturnType<typeof capturedRuntimeArtifactLookup>;

function capturedArtifactActions(links: ReturnType<ArtifactLookup>) {
  return links ? [
    { label: 'Open captured inventory configuration', href: links.inventory },
    { label: 'Review artifact proof for captured configuration', href: links.proof },
  ] : [];
}

function CapturedObservationLinks({ links }: { links: ReturnType<ArtifactLookup> }) {
  const actions = capturedArtifactActions(links);
  return actions.length > 0 && <div className="inline-links">
    {actions.map(({ label, href }) => <Link key={href} href={href} prefetch={false}>{label}</Link>)}
  </div>;
}

/** No API reads here: every value comes from the selected retained manifest. */
export function CapturedFactsView({ capture }: { capture:NexusCapture }) {
  const facts=useMemo(()=>readCapturedFacts(capture),[capture]);
  const scene=useMemo(()=>projectCapturedScene(capture),[capture]);
  const artifactLookup = useMemo(() => capturedRuntimeArtifactLookup(capture, facts), [capture, facts]);
  return <div className="workspace-page">
    <section className="section"><h2>Frozen capture</h2><p>Captured between <time>{capture.captureStartedAt}</time> and <time>{capture.capturedAt}</time> by <code>{capture.capturedBy.actorId}</code>.</p><p>This is the view recorded at capture time. Source observation times may be older. Freshness, risk and verification states reflect the capture. Configuration links use the recorded inventory snapshot. Other detail links open current canonical records.</p>
      <dl className="key-values"><div><dt>Manifest SHA-256</dt><dd><code className="code">{capture.manifestDigest}</code></dd></div><div><dt>Projection version</dt><dd>{capture.manifest.projectionVersion}</dd></div><div><dt>Normalized history available until</dt><dd>{capture.historyAvailableUntil}</dd></div><div><dt>Coverage at capture</dt><dd>{capture.manifest.coverage.complete?'Complete within this bounded projection':'Partial'}{capture.manifest.coverage.partialReasons.length>0&&` — ${capture.manifest.coverage.partialReasons.join(', ')}`}</dd></div></dl>
      <p>Raw source evidence availability has not been checked. This capture does not reconstruct times before it was recorded, and no current state is substituted for missing historical facts.</p>
    </section>
    {scene?<NexusFactScene key={capture.captureId} scene={scene} path="/nexus/time" historical entityLinks={node =>
      node.kind === 'runtime_image' || node.kind === 'runtime_workload' ? capturedArtifactActions(artifactLookup(node.entityRef)) : null
    } />:<p role="alert">The retained facts or projection version are not supported by this viewer. The capture metadata and verified export remain available. A current scene was not substituted.</p>}
    {facts?.kind==='runtime_overview'&&<FrozenRuntimeOverview key={capture.captureId} value={facts.value} artifactLookup={artifactLookup} />}
    {facts?.kind === 'runtime' && <section className="section">
      <h2>Runtime facts at capture</h2>
      <p>Vulnerability scope only. Port bindings are observations; exposure, reachability and an image-config → manifest/SBOM relationship are unassessed. Zero positive records does not establish a clean host.</p>
      {facts.value.hosts.map(host => <FrozenRuntimeHost key={host.collectorId} host={host} artifactLookup={artifactLookup} />)}
    </section>}
    {facts?.kind==='remediation'&&<section className="section"><h2>Retained remediation decisions at capture</h2>{facts.value.items.map(r=><article className="remediation-card" key={r.remediationId}><h3>Attempt {r.remediationId}</h3><p>{r.status} · {r.strategy}</p><p>Baseline {r.baselineAssessmentId} · {r.baselineObservedAt}; created {r.createdAt}; closed {r.closedAt??'open'}.</p><p>Exact fix revision: <code>{r.fixRevision??'not submitted'}</code>. Regressed after verification: {r.regressedSinceVerification?'yes':'no recorded regression'}.</p><div className="table-wrap"><table className="data-table"><thead><tr><th>Decision / revision</th><th>Assessment / scan</th><th>Requested by / recorded at</th></tr></thead><tbody>{r.verifications.map(v=><tr key={v.sequence}><td>{v.sequence}: {v.result}<br />{v.reason}<br /><code>{v.fixRevision}</code><details><summary>Retained decision evidence</summary><pre>{JSON.stringify(v.evidence,null,2)}</pre></details></td><td><code>{v.assessmentId??'No conclusive assessment'}</code><br />{v.scanId?<Link href={`/scans/${v.scanId}`}>{v.scanId}</Link>:'No conclusive scan'}</td><td><code>{v.requestedBy}</code><br />{v.createdAt}</td></tr>)}</tbody></table></div><details><summary>Captured attempt history ({r.history.length})</summary><ol>{r.history.map(e=><li key={e.sequence}>{e.occurredAt} · {e.kind} · <code>{e.actorId}</code>{e.note&&<p>{e.note}</p>}</li>)}</ol></details></article>)}</section>}
    {facts?.kind==='learning'&&<section className="section"><h2>Learning interpretation at capture</h2><p>Descriptive production observations. Assignment was not randomized; lesson versions and attribution may differ. Task-target relationships do not prove a fix or prevention. Missing outcomes and small samples are not hidden by a successful label.</p><div className="table-wrap"><table className="data-table"><thead><tr><th>Entity</th><th>Recorded metrics</th><th>Recorded flags</th></tr></thead><tbody>{facts.value.nodes.map(n=><tr key={n.id}><td>{n.label}<br /><code>{n.entityRef.type}:{n.entityRef.id}</code></td><td><dl>{Object.entries(n.metrics).map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v===null?'Unknown':String(v)}</dd></div>)}</dl></td><td>{n.flags.join(', ')||'None'}</td></tr>)}</tbody></table></div></section>}
    {facts?.kind==='component'&&<section className="section"><h2>Declared SBOM occurrences at capture</h2><p>{facts.value.visibleOccurrences.length} visible declaration rows from {facts.value.occurrences.length} returned rows. Declared does not mean reachable, executed or deployed. {facts.value.truncated&&'The bounded result is partial.'}</p><div className="table-wrap"><table className="data-table"><thead><tr><th>SBOM / occurrence</th><th>Subject</th><th>Project / registration</th></tr></thead><tbody>{facts.value.visibleOccurrences.map(o=><tr key={`${o.sbomId}:${o.bomRef}`}><td><Link href={`/sboms/${o.sbomId}`}>{o.sbomId}</Link><br /><code>{o.bomRef}</code></td><td>{o.subjectKind}<br /><code>{o.subjectIdentity}</code></td><td>{o.projectId?<Link href={`/projects/${o.projectId}`}>{o.projectName??o.projectId}</Link>:'Unscoped'}<br />{o.registeredAt}</td></tr>)}</tbody></table></div>{facts.paths&&<details><summary>Captured declared dependency paths</summary><p>{facts.paths.truncated?`Partial: ${facts.paths.truncationReason}`:'Complete within the requested bounds'}</p><ol>{facts.paths.paths.map((path,i)=><li key={i}>{path.map(step=>`${step.name}${step.version?` ${step.version}`:''} (${step.bomRef})`).join(' → ')}</li>)}</ol></details>}</section>}
    <section className="section"><h2>Captured risk assessments</h2><p>Only assessments current at capture contribute a risk band to this view. Stale assessments remain metadata; their age does not trigger a new evaluation in the historical view.</p><div className="table-wrap"><table className="data-table"><thead><tr><th>Entity / evaluation</th><th>Score / band</th><th>Model and input identity</th><th>Current at capture / evaluated</th></tr></thead><tbody>{capture.manifest.projection.entities.filter(e=>e.risk).map(e=><tr key={`${e.ref.type}:${e.ref.id}`}><td><code>{e.ref.type}:{e.ref.id}</code><br /><code>{e.risk!.evaluationId}</code></td><td>{e.risk!.score} / {e.risk!.band}</td><td>{e.risk!.modelVersion}<br /><code>{e.risk!.modelDefinitionDigest}</code><br /><code>{e.risk!.inputDigest}</code><br /><code>{e.risk!.evaluationDigest}</code></td><td>{e.risk!.isCurrentAtCapture?'Yes':'No; historical assessment only'}<br />{e.risk!.evaluatedAt}</td></tr>)}</tbody></table></div>{!capture.manifest.projection.entities.some(e=>e.risk)&&<p>No retained risk assessment is included in this projection.</p>}</section>
    <details className="section">
      <summary>Source references ({capture.manifest.sourceReferences.length})</summary>
      <p>Links open source records. Inventory links check the captured snapshot and manifest digest. Detailed source pins may expire before normalized history.</p>
      <div className="table-wrap"><table className="data-table">
        <thead><tr><th>Kind / identity</th><th>Digest</th><th>Observed / received</th><th>Source pin until</th></tr></thead>
        <tbody>{capture.manifest.sourceReferences.map(reference => {
          const href = capturedSourceHref(reference, facts);
          return <tr key={`${reference.kind}:${reference.id}`}>
            <td>{reference.kind}<br />{href ? <Link href={href} prefetch={false}><code>{reference.id}</code></Link> : <code>{reference.id}</code>}</td>
            <td><code>{reference.digest ?? 'Not recorded'}</code></td>
            <td>{reference.observedAt ?? 'Unknown'}<br />{reference.receivedAt ?? 'Unknown'}</td><td>{reference.pinUntil}</td>
          </tr>;
        })}</tbody>
      </table></div>
    </details>
  </div>;
}

function FrozenRuntimeHost({ host, artifactLookup }: { host: RuntimeHostFact; artifactLookup: ArtifactLookup }) {
  const [workloadsOpen, setWorkloadsOpen] = useState(false);
  const [registryOpen, setRegistryOpen] = useState(false);
  const [search, setSearch] = useState('');
  const query = search.trim().toLowerCase();
  const configs = useMemo(() => host.configs.filter(config => config.configDigest.includes(query)), [host.configs, query]);
  const observation = (type: 'runtime_image' | 'runtime_workload', id: string) => artifactLookup({ type, id: `${host.collectorId}/${id}` });
  return <article className="remediation-card">
    <h3>{host.hostIdentity}</h3>
    <p>Collector {host.collectorStatus} · Inventory {host.inventoryFreshness} · Generation <code>{host.credentialGeneration ?? 'unregistered'}</code></p>
    <p>Observed {host.selectedSnapshot?.observedAt ?? 'never'} · Received {host.selectedSnapshot?.receivedAt ?? 'never'} · Latest attempt {host.lastAttempt?.complete === false ? `incomplete: ${host.lastAttempt.gaps.join(', ')}` : host.lastAttempt?.observedAt ?? 'none'}.</p>
    {host.configs.length > 0 && <label className="field">
      <span>Filter captured configurations by digest</span>
      <input className="control-input" type="search" maxLength={71} value={search} onChange={event => setSearch(event.target.value)} />
    </label>}
    <FrozenRuntimePage key={query} items={configs} label="Captured configurations" empty={query ? 'No captured configurations match this digest.' : 'No configurations in this capture.'}>
      {rows => <div className="table-wrap" role="region" aria-label="Captured configurations" tabIndex={0}>
        <table className="data-table">
          <thead><tr><th scope="col">Docker config observation</th><th scope="col">Latest attempt at capture</th><th scope="col">Verified completed scan at capture</th><th scope="col">Positive Finding records at capture</th></tr></thead>
          <tbody>{rows.map(config => <tr key={config.configDigest}>
            <td><code>{config.configDigest}</code><br />{config.workloadIds.length} workloads / {config.runningWorkloadIds.length} running<CapturedObservationLinks links={observation('runtime_image', config.configDigest)} /></td>
            <td>{config.latestAttempt ? `${config.latestAttempt.status} · ${config.latestAttempt.createdAt}` : 'None'}</td>
            <td>{config.scan ? <><Link href={`/scans/${config.scan.scanId}`}>{config.scan.scanId}</Link><br />{config.scan.completedAt}<br />Vulnerability coverage: {config.scan.vulnerabilityCoverage}<br /><code>{config.scan.provenanceDigest}</code></> : 'Unassessed'}</td>
            <td><FrozenConfigurationFindings config={config} /></td>
          </tr>)}</tbody>
        </table>
      </div>}
    </FrozenRuntimePage>
    <details onToggle={event => setWorkloadsOpen(event.currentTarget.open)}>
      <summary>Captured workloads, Compose context and port observations ({host.workloads.length})</summary>
      {workloadsOpen && <FrozenRuntimePage items={host.workloads} label="Captured workloads" empty="No workloads in this capture.">
        {rows => <div className="table-wrap" role="region" aria-label="Captured workloads" tabIndex={0}>
          <table className="data-table">
            <thead><tr><th scope="col">Workload / config</th><th scope="col">State / Compose</th><th scope="col">Observed bindings, not exposure</th></tr></thead>
            <tbody>{rows.map(workload => <tr key={workload.containerId}>
              <td>{workload.name}<br /><code>{workload.containerId}</code><br /><code>{workload.imageConfigDigest}</code><CapturedObservationLinks links={observation('runtime_workload', workload.containerId)} /></td>
              <td>{workload.state}<br />{workload.compose.project ?? 'No project'} / {workload.compose.service ?? 'No service'}</td>
              <td>{workload.ports.length ? workload.ports.map((port, index) => <p key={index}>{port.hostIp ?? 'Unspecified address'}:{port.hostPort ?? 'unpublished'} → {port.containerPort}/{port.protocol}</p>) : 'No bindings observed'}</td>
            </tr>)}</tbody>
          </table>
        </div>}
      </FrozenRuntimePage>}
    </details>
    <details onToggle={event => setRegistryOpen(event.currentTarget.open)}>
      <summary>Captured registry references ({host.images.length})</summary>
      {registryOpen && <FrozenRuntimePage items={host.images} label="Captured registry references" empty="No image references in this capture.">
        {rows => <ul>{rows.map(image => <li key={image.configDigest}>
          <code>{image.configDigest}</code><p>Mutable tags: {image.repoTags.join(', ') || 'none'}</p><p>Registry manifest references: {image.repoDigests.join(', ') || 'none'}</p>
        </li>)}</ul>}
      </FrozenRuntimePage>}
    </details>
  </article>;
}

function FrozenConfigurationFindings({ config }: { config: RuntimeHostFact['configs'][number] }) {
  const [open, setOpen] = useState(false);
  if (config.findings.length === 0) {
    return config.findingsComplete ? 'No positive records in this assessment' : 'No positive records; coverage incomplete or unassessed';
  }
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{config.findings.length} positive {config.findings.length === 1 ? 'record' : 'records'}{!config.findingsComplete && ' · coverage incomplete'}</summary>
    {open && <FrozenRuntimePage items={config.findings} label="Captured Finding records" empty="No positive records in this assessment.">
      {rows => <ul>{rows.map(finding => <li key={finding.findingId}><Link href={`/findings/${finding.findingId}`}>{finding.findingId}</Link> · scanner {finding.severity} · {finding.operationalState}</li>)}</ul>}
    </FrozenRuntimePage>}
  </details>;
}

function FrozenRuntimePage<T>({ items, label, empty, children }: {
  items: readonly T[];
  label: string;
  empty: string;
  children: (rows: readonly T[]) => ReactNode;
}) {
  const [page, setPage] = useState(0);
  const pageSize = 50;
  if (items.length === 0) return <p role="status">{empty}</p>;
  const start = page * pageSize;
  const end = Math.min(start + pageSize, items.length);
  return <>
    {children(items.slice(start, end))}
    <div role="group" aria-label={`${label} pagination`}>
      <span role="status">{start + 1}–{end} of {items.length}</span>{' '}
      {items.length > pageSize && <>
        <button type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous page</button>{' '}
        <button type="button" disabled={end === items.length} onClick={() => setPage(page + 1)}>Next page</button>
      </>}
    </div>
  </>;
}

function FrozenRuntimeOverview({ value, artifactLookup }: { value: RuntimeOverview; artifactLookup: ArtifactLookup }) {
  const [page, setPage] = useState(0);
  const rows = useMemo(() => value.hosts.flatMap(host => host.configs.map(config => ({ host, config }))), [value]);
  const pages = Math.max(1, Math.ceil(rows.length / 50)), current = Math.min(page, pages - 1);
  return <section className="section" aria-label="Structural runtime overview at capture">
    <h2>Structural runtime overview at capture</h2>
    <p>Aggregation: {value.aggregationLevel}. {value.bounds.knownWorkloadCount} known workload observations, {value.bounds.knownImageCount} known host/config observations; {value.bounds.unknownInventoryHostCount} host(s) have unknown inventory. Positive records are host/config/scan relations, not unique global Findings or current state.</p>
    <p>Assessment was {value.bounds.partialAssessment ? `partial or unknown: ${value.bounds.reasons.join(', ')}` : 'retained within this projection'}. Overall clean, risk, reachability, exposure and artifact/SBOM binding remain unassessed. Captured metric totals are not recalculated.</p>
    <p>The semantic diff compares labels, states and relationships. Count-only changes and severity-bin differences remain visible in each frozen capture, but are not reported as semantic changes.</p>
    {value.hosts.map(host => <article key={host.collectorId}><h3>{host.hostIdentity}</h3><p>At capture: Collector {host.collectorStatus} · inventory {host.inventoryFreshness} · {host.historical ? 'pinned inventory; vulnerability assessment unknown' : 'current scope recorded at capture'}.</p><p>Observed {host.selectedSnapshot?.observedAt ?? 'never'} · received {host.selectedSnapshot?.receivedAt ?? 'never'} · {host.workloadCount ?? 'Unknown'} workload observations ({host.runningWorkloadCount ?? 'unknown'} running) · {host.imageCount ?? 'unknown'} configurations.</p><p>{host.retainedConfigCount} retained scan summaries, {host.unassessedConfigCount} unassessed, {host.limitedConfigCount} limited. {host.observedPositiveFindingRelationCount} observed positive relations. {host.assessmentReason && `Assessment limitation: ${host.assessmentReason}.`}</p><Link href={`/runtime/${host.collectorId}`}>Open current Collector record</Link></article>)}
    {rows.length > 0 && <><div className="table-wrap"><table className="data-table"><thead><tr><th>Host / configuration</th><th>Workloads</th><th>Assessment / retained scan</th><th>Observed positive records / scanner severity bins</th></tr></thead><tbody>{rows.slice(current * 50, current * 50 + 50).map(({ host, config }) => <tr key={`${host.collectorId}/${config.configDigest}`}><td>{host.hostIdentity}<br /><code>{config.configDigest}</code><CapturedObservationLinks links={artifactLookup({ type: "runtime_image", id: `${host.collectorId}/${config.configDigest}` })} /></td><td>{config.workloadCount} ({config.runningWorkloadCount} running)</td><td>{config.assessmentState}{config.assessmentReason && ` · ${config.assessmentReason}`}<br />{config.scan ? <><Link href={`/scans/${config.scan.scanId}`}>Open current scan metadata</Link><br />Coverage at capture: {config.scan.vulnerabilityCoverage}</> : 'No retained scan included'}</td><td>{config.positiveFindingRelationCount ?? 'Unknown'}<br />{config.severityCounts ? Object.entries(config.severityCounts).map(([severity, total]) => `${severity}: ${total}`).join(' · ') : 'Severity counts unknown'}</td></tr>)}</tbody></table></div><p>Frozen configuration page {current + 1} / {pages}.</p><button type="button" disabled={current === 0} onClick={() => setPage(previous => previous - 1)}>Previous frozen configurations</button> <button type="button" disabled={current + 1 >= pages} onClick={() => setPage(previous => previous + 1)}>Next frozen configurations</button></>}
  </section>;
}
