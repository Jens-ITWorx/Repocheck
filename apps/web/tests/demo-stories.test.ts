import assert from 'node:assert/strict';
import { test } from 'node:test';
import { demoEstateStoryLinks, readDemoStoryIndex } from '../lib/demo-stories.ts';
import { readNexusHistorySelection } from '../lib/nexus-history.ts';
import { readRuntimeSelection } from '../lib/nexus-runtime.ts';

const id = (n: number) => `a1234567-b123-4123-8123-${n.toString(16).padStart(12, '0')}`;
const org = id(1), digest = `sha256:${'a'.repeat(64)}`;
function workflow() { return {
  schemaVersion: 'demo-story-index-v1', profile: 'canonical-workflows-v1', definitionDigest: digest, organisationId: org, source: 'synthetic',
  actors: { authorUserId: id(2), reviewerUserId: id(3) },
  remediation: { findingId: id(4), remediationId: id(5), status: 'verified', regressedSinceVerification: true, fixRevision: 'b'.repeat(64), fixScanId: id(6), regressionScanId: id(7) },
  learning: { activeLessonId: id(8), activeVersion: 1, proposedLessonId: id(9) },
  policy: { clean: { evaluationId: id(10), decision: 'pass' }, regression: { evaluationId: id(11), decision: 'block' } },
  passport: { artifactDigest: digest, releaseEvaluationId: id(12), releaseDecision: 'warn', passportId: id(13), manifestDigest: digest },
}; }
function estate() { return { ...workflow(), schemaVersion: 'demo-story-index-v2', profile: 'canonical-estate-v1', runtime: { assessmentScope: 'inventory_only', overallClean: null, hosts: [
  { collectorId: id(14), hostIdentity: 'nova-01', snapshotId: id(15), previousSnapshotId: id(16), workloadCount: 2, configCount: 2 },
  { collectorId: id(17), hostIdentity: 'nova-02', snapshotId: id(18), previousSnapshotId: null, workloadCount: 2, configCount: 1 },
] }, history: { beforeCaptureId: id(19), afterCaptureId: id(20), sceneType: 'runtime_constellation', scopeDigest: digest } }; }
function platform() { return { ...estate(), schemaVersion: 'demo-story-index-v3', profile: 'canonical-platform-v1', agents: {
  taskId: id(21), agentIdentityId: id(22), findingId: id(4), contextDigest: digest, status: 'prepared',
  outcome: { outcomeId: id(23), result: 'inconclusive', reason: 'pull_request_not_linked' },
  execution: { source: 'synthetic', providerInvoked: false, modelInvoked: false, externalConsumerVerified: false },
} }; }

test('demo guides admit only bounded typed references from their own synthetic workspace', () => {
  assert.ok(readDemoStoryIndex(workflow(), org));
  assert.ok(readDemoStoryIndex(estate(), org));
  assert.equal(readDemoStoryIndex(workflow(), id(20)), null);
  assert.equal(readDemoStoryIndex({ ...workflow(), source: 'production' }, org), null);
  assert.equal(readDemoStoryIndex({ ...workflow(), unsafeUrl: 'https://example.invalid' }, org), null);
  assert.equal(readDemoStoryIndex({ ...workflow(), actors: { authorUserId: id(2), reviewerUserId: id(2) } }, org), null);
  assert.equal(readDemoStoryIndex({ ...workflow(), learning: { ...workflow().learning, activeVersion: true } }, org), null);
  assert.equal(readDemoStoryIndex({ ...workflow(), remediation: { ...workflow().remediation, status: 'resolved' } }, org), null);
  assert.equal(readDemoStoryIndex({ ...workflow(), remediation: { ...workflow().remediation, fixScanId: id(7) } }, org), null);
  assert.equal(readDemoStoryIndex({ ...workflow(), passport: { ...workflow().passport, passportId: '../credentials' } }, org), null);
});

test('inventory-only demo does not imply clean hosts and preserves separate config/workload counts', () => {
  const value = readDemoStoryIndex(estate(), org);
  assert.ok(value && value.schemaVersion === 'demo-story-index-v2');
  assert.equal(value.runtime.overallClean, null);
  assert.equal(value.runtime.hosts[1].configCount, 1);
  assert.equal(value.runtime.hosts[1].workloadCount, 2);
  for (const change of [
    { overallClean: true }, { assessmentScope: 'vulnerability_complete' },
    { hosts: [estate().runtime.hosts[0], estate().runtime.hosts[0]] },
    { hosts: [{ ...estate().runtime.hosts[0], configCount: 3 }, estate().runtime.hosts[1]] },
    { hosts: [{ ...estate().runtime.hosts[0], snapshotId: id(16) }, estate().runtime.hosts[1]] },
    { hosts: [{ ...estate().runtime.hosts[0], workloadCount: 513 }, estate().runtime.hosts[1]] },
  ]) assert.equal(readDemoStoryIndex({ ...estate(), runtime: { ...estate().runtime, ...change } }, org), null);
  assert.equal(readDemoStoryIndex({ ...estate(), schemaVersion: 'demo-story-index-v1', profile: 'canonical-workflows-v1' }, org), null);
});

test('estate walkthrough distinguishes seeded host snapshots, current inventory and both retained captures', () => {
  const value = readDemoStoryIndex(estate(), org);
  assert.ok(value?.schemaVersion === 'demo-story-index-v2');
  const links = demoEstateStoryLinks(value);
  const query = (url: string) => new URL(url, 'https://fixture.invalid').search;
  const pinned = readRuntimeSelection(query(links.seededGraph!));
  assert.deepEqual(pinned, {
    hosts: [id(14), id(17)], snapshots: [{ collectorId: id(14), snapshotId: id(15) }, { collectorId: id(17), snapshotId: id(18) }],
    findingId: null, focus: null, invalid: false,
  });
  assert.deepEqual(readRuntimeSelection(query(links.currentGraph!)), { ...pinned, snapshots: [] });
  const before = readNexusHistorySelection(query(links.before));
  const after = readNexusHistorySelection(query(links.after));
  assert.deepEqual(before, {
    captureId: id(19), baselineId: null, sceneType: 'runtime_constellation', scopeDigest: digest,
    cursor: null, at: null, focus: null, invalid: false,
  });
  assert.deepEqual(after, { ...before, captureId: id(20) });
  assert.deepEqual(readNexusHistorySelection(query(links.compare)), { ...after, baselineId: id(19) });
});

test('platform demo preserves estate history and accepts only a prepared evidence-only agent story', () => {
  const raw = platform(); const value = readDemoStoryIndex(raw, org);
  assert.ok(value && value.schemaVersion === 'demo-story-index-v3');
  assert.equal(value.profile, 'canonical-platform-v1'); assert.equal(value.definitionDigest, digest);
  assert.deepEqual(value.runtime, raw.runtime); assert.deepEqual(value.history, raw.history);
  assert.deepEqual(value.agents, raw.agents); assert.equal(value.agents.findingId, value.remediation.findingId);
  assert.equal(value.agents.execution.modelInvoked, false);
  assert.equal(readDemoStoryIndex(raw, id(99)), null);
  for (const change of [
    { taskId: '../tasks' }, { taskId: id(21) + '\n' }, { agentIdentityId: false }, { findingId: id(99) },
    { contextDigest: digest + '\n' }, { contextDigest: 'a'.repeat(64) }, { status: 'completed' },
    { outcome: { ...raw.agents.outcome, result: 'success' } },
    { outcome: { ...raw.agents.outcome, reason: 'tests_passed' } },
    { outcome: { ...raw.agents.outcome, outcomeId: 'https://example.invalid/outcome' } },
    { outcome: { ...raw.agents.outcome, rawResult: 'fabricated evidence' } },
    { execution: { ...raw.agents.execution, source: 'real' } },
    { execution: { ...raw.agents.execution, providerInvoked: true } },
    { execution: { ...raw.agents.execution, modelInvoked: true } },
    { execution: { ...raw.agents.execution, externalConsumerVerified: true } },
    { execution: { ...raw.agents.execution, modelInvoked: 'false' } },
    { execution: { ...raw.agents.execution, providerUrl: 'https://example.invalid' } },
  ]) assert.equal(readDemoStoryIndex({ ...raw, agents: { ...raw.agents, ...change } }, org), null);
  const { providerInvoked: omitted, ...missingFlag } = raw.agents.execution;
  assert.equal(omitted, false);
  assert.equal(readDemoStoryIndex({ ...raw, agents: { ...raw.agents, execution: missingFlag } }, org), null);
});

test('platform additions cannot be smuggled into the unchanged v1/v2 schemas', () => {
  assert.equal(readDemoStoryIndex({ ...workflow(), agents: platform().agents }, org), null);
  assert.equal(readDemoStoryIndex({ ...estate(), agents: platform().agents }, org), null);
  assert.equal(readDemoStoryIndex({ ...platform(), profile: 'canonical-estate-v1' }, org), null);
  const { agents, ...withoutAgents } = platform();
  assert.equal(agents.status, 'prepared');
  assert.equal(readDemoStoryIndex(withoutAgents, org), null);
  assert.equal(readDemoStoryIndex({ ...platform(), schemaVersion: 'demo-story-index-v4' }, org), null);
  assert.deepEqual(readDemoStoryIndex(workflow(), org), workflow());
  assert.deepEqual(readDemoStoryIndex(estate(), org), estate());
});

test('evidence demo composes prior stories with a separate blocked unsigned claim and one failed case', () => {
  const prior = platform();
  const evidence = { artifactDigest: `sha256:${'b'.repeat(64)}`, provenanceId: id(30), releaseEvaluationId: id(31), releaseDecision: 'block', passportId: id(32), passportManifestDigest: digest, artifactEvidenceId: id(33), artifactEvidenceMetadataDigest: digest, supplementId: id(34), supplementManifestDigest: digest, authority: 'authenticated_registration_claim', counts: { total: 2, passed: 1, failed: 1, error: 0, skipped: 0 }, signed: false, independentlyVerified: false };
  const raw = { ...prior, schemaVersion: 'demo-story-index-v4', profile: 'canonical-evidence-v1', evidence };
  const value = readDemoStoryIndex(raw, org);
  assert.ok(value && value.schemaVersion === 'demo-story-index-v4');
  assert.deepEqual(value.passport, prior.passport); assert.deepEqual(value.agents, prior.agents);
  assert.equal(value.evidence.counts.failed, 1); assert.equal(value.evidence.signed, false);
  assert.equal(readDemoStoryIndex(raw, id(99)), null);
  for (const change of [{ releaseDecision: 'pass' }, { signed: true }, { independentlyVerified: 0 }, { authority: 'verified' }, { artifactDigest: prior.passport.artifactDigest }, { counts: { ...evidence.counts, failed: 0 } }, { supplementId: '../secrets' }, { rawReport: 'hidden' }]) assert.equal(readDemoStoryIndex({ ...raw, evidence: { ...evidence, ...change } }, org), null);
  assert.equal(readDemoStoryIndex({ ...prior, evidence }, org), null);
});
