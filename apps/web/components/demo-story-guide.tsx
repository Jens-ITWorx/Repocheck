'use client';

import Link from 'next/link';
import { ApiError } from '../lib/api';
import { demoEstateStoryLinks, readDemoStoryIndex } from '../lib/demo-stories';
import { DEMO_SHARED_RUNTIME_CONFIG } from '../lib/demo-runtime-artifact';
import { passportSupplementPage } from '../lib/passport-supplements';
import { passportDetailPage } from '../lib/passports';
import { runtimeArtifactPage, runtimeInventoryPage } from '../lib/runtime-artifact-links';
import { useApiQuery, useConnection } from './connection-provider';
import { AsyncState, ShortId, StateBadge } from './ui';

export function DemoStoryGuide() {
  const { connection, sessionVersion } = useConnection();
  const organisation = connection?.organisation;
  const allowed = connection?.actor.actor_type === 'user' && ['project_owner', 'security_analyst', 'administrator'].includes(connection.actor.role ?? '');
  if (!organisation || organisation.mode !== 'demo' || !allowed) return null;
  return <StoryGuide key={`${sessionVersion}:${organisation.id}`} organisationId={organisation.id} />;
}
function StoryGuide({ organisationId }: { organisationId: string }) {
  const query = useApiQuery<unknown>('/api/v1/demo/stories');
  if (query.error?.status === 404) return null;
  const index = query.data === null ? null : readDemoStoryIndex(query.data, organisationId);
  const error = query.error ?? (!query.loading && query.data !== null && !index ? new ApiError('The synthetic story references could not be verified for this workspace.', 502, 'INVALID_DEMO_STORIES') : null);
  return <section className="section" aria-labelledby="demo-stories-title">
    <div className="section-heading"><div><p className="eyebrow">Synthetic demo data</p><h2 id="demo-stories-title">Explore the product workflow</h2><p>These stories link to actual records in this isolated demo. The summaries describe the seeded state; open a record to inspect its current state and evidence.</p></div></div>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {index && <><ul className="card-grid">
      {index.schemaVersion === 'demo-story-index-v4' && <li className="card"><h3>Inspect attributed evidence with an explicit failure</h3><p>This separate synthetic artifact has a <StateBadge state={index.evidence.releaseDecision} /> verified-policy decision. Its bare provenance is unsigned. One declared test passed and one failed; attribution does not independently prove execution or the source-to-artifact relationship.</p><p><Link href={passportSupplementPage({ passportId: index.evidence.passportId, manifestDigest: index.evidence.passportManifestDigest }, { supplementId: index.evidence.supplementId, manifestDigest: index.evidence.supplementManifestDigest })}>Inspect the attributed Passport supplement</Link> · <Link href={`/releases/${index.evidence.releaseEvaluationId}`}>Open the blocked release decision</Link> · <Link href={`/provenance/${index.evidence.provenanceId}`}>Inspect unsigned provenance</Link></p><dl className="key-values"><div><dt>Artifact evidence record</dt><dd><ShortId value={index.evidence.artifactEvidenceId} /></dd></div><div><dt>Supplement</dt><dd><ShortId value={index.evidence.supplementId} /> · <code>{index.evidence.supplementManifestDigest}</code></dd></div></dl><p>Both independent-verification gaps remain visible. No signing key, provider, model or native execution qualification was used. The earlier gap Passport below remains unchanged.</p></li>}
      {(index.schemaVersion === 'demo-story-index-v3' || index.schemaVersion === 'demo-story-index-v4') && <li className="card"><h3>Inspect a prepared synthetic agent task</h3><p>The task remains <StateBadge state={index.agents.status} /> and retains its context for the regressed Finding and reviewed lesson. An independent human reviewer recorded an inconclusive outcome because no pull request is linked. This does not resolve the Finding or change the earlier remediation.</p><p><Link href={`/findings/${index.agents.findingId}#agent-tasks-${index.agents.findingId}`}>Open the prepared agent task</Link> · <Link href="/agents">Inspect agent identities</Link></p><dl className="key-values"><div><dt>Prepared task</dt><dd><ShortId value={index.agents.taskId} /></dd></div><div><dt>Credentialless agent identity</dt><dd><ShortId value={index.agents.agentIdentityId} /></dd></div><div><dt>Frozen context SHA-256</dt><dd><code className="code">{index.agents.contextDigest}</code></dd></div><div><dt>Retained outcome</dt><dd><ShortId value={index.agents.outcome.outcomeId} /> · inconclusive · pull request not linked</dd></div></dl><p>Source: synthetic. No provider or model was invoked, no remote branch or pull request was created, and no external consumer was verified. Preparation and a recorded outcome do not establish execution or a successful fix.</p></li>}
      {index.schemaVersion !== 'demo-story-index-v1' && <DemoRuntimeStories index={index} />}
      <li className="card"><h3>Verify a fix, then investigate a regression</h3><p>Seeded remediation <StateBadge state={index.remediation.status} />{index.remediation.regressedSinceVerification && ' · a later scan reintroduced the Finding'}</p><p><Link href={`/findings/${index.remediation.findingId}#finding-remediation-title`}>Open remediation history</Link> · <Link href={`/nexus/remediation?finding=${index.remediation.findingId}`}>Follow the remediation flow</Link></p><p><Link href={`/scans/${index.remediation.fixScanId}`}>Inspect the fix rescan</Link> · <Link href={`/scans/${index.remediation.regressionScanId}`}>Inspect the regression scan</Link></p></li>
      <li className="card"><h3>Review a reusable lesson</h3><p>The seeded active lesson was reviewed by a different person from its author. A second proposal remains separate.</p><p><Link href={`/lessons/${index.learning.activeLessonId}`}>Open the reviewed lesson</Link> · <Link href={`/lessons/${index.learning.proposedLessonId}`}>Inspect the proposal</Link></p><p><Link href={`/nexus/learning?lesson=${index.learning.activeLessonId}`}>Explore Learning Convergence</Link></p></li>
      <li className="card"><h3>Compare evidence-based policy decisions</h3><p>Seeded clean comparison <StateBadge state={index.policy.clean.decision} /> · regression comparison <StateBadge state={index.policy.regression.decision} /></p><p><Link href={`/policy-evaluations/${index.policy.clean.evaluationId}`}>Open the clean comparison decision</Link> · <Link href={`/policy-evaluations/${index.policy.regression.evaluationId}`}>Open the regression decision</Link></p></li>
      <li className="card"><h3>Inspect a Passport with missing evidence</h3><p>Seeded release decision <StateBadge state={index.passport.releaseDecision} />. The synthetic artifact has no artifact scan; its Passport preserves the gaps.</p><p><Link href={passportDetailPage(index.passport)}>Open the synthetic Security Passport</Link> · <Link href={`/releases/${index.passport.releaseEvaluationId}`}>Inspect the release evaluation</Link></p><p>Manifest <code className="code">{index.passport.manifestDigest}</code></p></li>
    </ul><p>Story profile <code className="code">{index.profile}</code> · independent reviewer <ShortId value={index.actors.reviewerUserId} /></p><details><summary>Story definition identity</summary><code className="code">{index.definitionDigest}</code></details></>}
  </section>;
}

function DemoRuntimeStories({ index }: { index: Parameters<typeof demoEstateStoryLinks>[0] }) {
  const links = demoEstateStoryLinks(index);
  const sampleHost = index.runtime.hosts.find(host => host.hostIdentity === 'nova-02');
  return <>
    <li className="card">
      <h3>Compare retained runtime history</h3>
      <p>The server captured the synthetic inventory before and after a workload change. The comparison shows which observations changed between the captures.</p>
      <p><Link href={links.compare} prefetch={false}>Compare the seeded Time Machine captures</Link></p>
      <p className="inline-links">
        <Link href={links.before} prefetch={false}>Inspect the baseline capture</Link>
        <Link href={links.after} prefetch={false}>Inspect the later capture</Link>
      </p>
    </li>
    <li className="card">
      <h3>Explore the synthetic runtime estate</h3>
      <p>These snapshots record what the demo Collectors observed. Open an image configuration’s artifact workspace to try the synthetic manifest example.</p>
      <ul>{index.runtime.hosts.map(host => {
        const seeded = runtimeInventoryPage(host.collectorId, host.snapshotId);
        const earlier = host.previousSnapshotId && runtimeInventoryPage(host.collectorId, host.previousSnapshotId);
        return <li key={host.collectorId}>
          <strong>{host.hostIdentity}</strong> · seeded with {host.workloadCount} workloads and {host.configCount} image configurations.
          <div className="inline-links">
            {seeded && <Link href={seeded} prefetch={false}>Inspect {host.hostIdentity} seed snapshot</Link>}
            {earlier && <Link href={earlier} prefetch={false}>Inspect the earlier {host.hostIdentity} snapshot</Link>}
            <Link href={`/runtime/${host.collectorId}`} prefetch={false}>Open {host.hostIdentity} inventory</Link>
          </div>
        </li>;
      })}</ul>
      <p className="inline-links">
        {links.seededGraph && <Link href={links.seededGraph} prefetch={false}>Open the seeded snapshots in Runtime Nexus</Link>}
        {links.currentGraph && <Link href={links.currentGraph} prefetch={false}>Open the synthetic Runtime Constellation</Link>}
        {sampleHost && <Link href={runtimeArtifactPage(sampleHost.collectorId, sampleHost.snapshotId, DEMO_SHARED_RUNTIME_CONFIG, null)}
          prefetch={false}>Try the synthetic runtime artifact proof</Link>}
      </p>
      <p>Each host snapshot has its own observation time. Current contact and inventory freshness age normally after seeding.</p>
    </li>
  </>;
}
