/** Typed references to actual synthetic records, never server-provided URLs. */
import { nexusHistoryUrl } from './nexus-history.ts';
import { runtimeScenePath } from './nexus-runtime.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX = /^[0-9a-f]{64}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
function record(raw: unknown): raw is Record<string, unknown> { return raw !== null && typeof raw === 'object' && !Array.isArray(raw); }
function exact(raw: Record<string, unknown>, keys: string[]): boolean { return Object.keys(raw).length === keys.length && keys.every(key => Object.hasOwn(raw, key)); }
function id(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 36 && UUID.test(raw); }
function digest(raw: unknown): raw is string { return typeof raw === 'string' && raw.length === 71 && DIGEST.test(raw); }
type Decision = 'pass' | 'warn' | 'block';
function decision(raw: unknown): raw is Decision { return raw === 'pass' || raw === 'warn' || raw === 'block'; }
export interface DemoWorkflowStoryIndex {
  schemaVersion: 'demo-story-index-v1'; profile: 'canonical-workflows-v1'; definitionDigest: string; organisationId: string; source: 'synthetic';
  actors: { authorUserId: string; reviewerUserId: string };
  remediation: { findingId: string; remediationId: string; status: 'planned' | 'verification_pending' | 'verified' | 'failed' | 'cancelled'; regressedSinceVerification: boolean; fixRevision: string; fixScanId: string; regressionScanId: string };
  learning: { activeLessonId: string; activeVersion: 1; proposedLessonId: string };
  policy: { clean: { evaluationId: string; decision: Decision }; regression: { evaluationId: string; decision: Decision } };
  passport: { artifactDigest: string; releaseEvaluationId: string; releaseDecision: Decision; passportId: string; manifestDigest: string };
}
export interface DemoRuntimeHostStory { collectorId: string; hostIdentity: 'nova-01' | 'nova-02'; snapshotId: string; previousSnapshotId: string | null; workloadCount: number; configCount: number }
export interface DemoEstateStoryIndex extends Omit<DemoWorkflowStoryIndex, 'schemaVersion' | 'profile'> {
  schemaVersion: 'demo-story-index-v2'; profile: 'canonical-estate-v1';
  runtime: { assessmentScope: 'inventory_only'; overallClean: null; hosts: DemoRuntimeHostStory[] };
  history: { beforeCaptureId: string; afterCaptureId: string; sceneType: 'runtime_constellation'; scopeDigest: string };
}
export interface DemoPlatformStoryIndex extends Omit<DemoEstateStoryIndex, 'schemaVersion' | 'profile'> {
  schemaVersion: 'demo-story-index-v3'; profile: 'canonical-platform-v1';
  agents: {
    taskId: string; agentIdentityId: string; findingId: string; contextDigest: string; status: 'prepared';
    outcome: { outcomeId: string; result: 'inconclusive'; reason: 'pull_request_not_linked' };
    execution: { source: 'synthetic'; providerInvoked: false; modelInvoked: false; externalConsumerVerified: false };
  };
}
export interface DemoEvidenceStoryIndex extends Omit<DemoPlatformStoryIndex, 'schemaVersion' | 'profile'> {
  schemaVersion: 'demo-story-index-v4'; profile: 'canonical-evidence-v1';
  evidence: {
    artifactDigest: string; provenanceId: string; releaseEvaluationId: string; releaseDecision: 'block';
    passportId: string; passportManifestDigest: string; artifactEvidenceId: string; artifactEvidenceMetadataDigest: string;
    supplementId: string; supplementManifestDigest: string; authority: 'authenticated_registration_claim';
    counts: { total: 2; passed: 1; failed: 1; error: 0; skipped: 0 }; signed: false; independentlyVerified: false;
  };
}
export type DemoStoryIndex = DemoWorkflowStoryIndex | DemoEstateStoryIndex | DemoPlatformStoryIndex | DemoEvidenceStoryIndex;

export function demoEstateStoryLinks(index: Pick<DemoEstateStoryIndex, 'runtime' | 'history'>) {
  const { history, runtime } = index;
  const captureScope = { sceneType: history.sceneType, scopeDigest: history.scopeDigest, cursor: null, at: null, focus: null };
  const graphScope = { hosts: runtime.hosts.map(host => host.collectorId).sort(), findingId: null, focus: null, invalid: false };
  return {
    before: nexusHistoryUrl({ ...captureScope, captureId: history.beforeCaptureId, baselineId: null }),
    after: nexusHistoryUrl({ ...captureScope, captureId: history.afterCaptureId, baselineId: null }),
    compare: nexusHistoryUrl({ ...captureScope, captureId: history.afterCaptureId, baselineId: history.beforeCaptureId }),
    seededGraph: runtimeScenePath({
      ...graphScope, snapshots: runtime.hosts.map(({ collectorId, snapshotId }) => ({ collectorId, snapshotId })),
    }),
    currentGraph: runtimeScenePath({ ...graphScope, snapshots: [] }),
  };
}

export function readDemoStoryIndex(raw: unknown, organisationId: string): DemoStoryIndex | null {
  if (record(raw) && raw.schemaVersion === 'demo-story-index-v4') {
    if (!exact(raw, ['schemaVersion', 'profile', 'definitionDigest', 'organisationId', 'source', 'actors', 'remediation', 'learning', 'policy', 'passport', 'runtime', 'history', 'agents', 'evidence']) || raw.profile !== 'canonical-evidence-v1') return null;
    const { evidence, ...facts } = raw;
    const base = readDemoStoryIndex({ ...facts, schemaVersion: 'demo-story-index-v3', profile: 'canonical-platform-v1' }, organisationId);
    if (!base || base.schemaVersion !== 'demo-story-index-v3' || !record(evidence) || !exact(evidence, ['artifactDigest', 'provenanceId', 'releaseEvaluationId', 'releaseDecision', 'passportId', 'passportManifestDigest', 'artifactEvidenceId', 'artifactEvidenceMetadataDigest', 'supplementId', 'supplementManifestDigest', 'authority', 'counts', 'signed', 'independentlyVerified'])) return null;
    if (!digest(evidence.artifactDigest) || evidence.artifactDigest === base.passport.artifactDigest || !digest(evidence.passportManifestDigest) || !digest(evidence.artifactEvidenceMetadataDigest) || !digest(evidence.supplementManifestDigest) || evidence.releaseDecision !== 'block' || evidence.authority !== 'authenticated_registration_claim' || evidence.signed !== false || evidence.independentlyVerified !== false) return null;
    if (![evidence.provenanceId, evidence.releaseEvaluationId, evidence.passportId, evidence.artifactEvidenceId, evidence.supplementId].every(id) || evidence.passportId === base.passport.passportId || evidence.releaseEvaluationId === base.passport.releaseEvaluationId) return null;
    const counts = evidence.counts;
    if (!record(counts) || !exact(counts, ['total', 'passed', 'failed', 'error', 'skipped']) || counts.total !== 2 || counts.passed !== 1 || counts.failed !== 1 || counts.error !== 0 || counts.skipped !== 0) return null;
    return { ...base, schemaVersion: 'demo-story-index-v4', profile: 'canonical-evidence-v1', evidence: evidence as unknown as DemoEvidenceStoryIndex['evidence'] };
  }
  if (record(raw) && raw.schemaVersion === 'demo-story-index-v3') {
    if (!exact(raw, ['schemaVersion', 'profile', 'definitionDigest', 'organisationId', 'source', 'actors', 'remediation', 'learning', 'policy', 'passport', 'runtime', 'history', 'agents']) || raw.profile !== 'canonical-platform-v1') return null;
    const { agents, ...facts } = raw;
    const base = readDemoStoryIndex({ ...facts, schemaVersion: 'demo-story-index-v2', profile: 'canonical-estate-v1' }, organisationId);
    if (!base || base.schemaVersion !== 'demo-story-index-v2' || !record(agents) || !exact(agents, ['taskId', 'agentIdentityId', 'findingId', 'contextDigest', 'status', 'outcome', 'execution'])) return null;
    if (!id(agents.taskId) || agents.taskId.length !== 36 || !id(agents.agentIdentityId) || agents.agentIdentityId.length !== 36 || agents.findingId !== base.remediation.findingId || !digest(agents.contextDigest) || agents.contextDigest.length !== 71 || agents.status !== 'prepared') return null;
    const { outcome, execution } = agents;
    if (!record(outcome) || !exact(outcome, ['outcomeId', 'result', 'reason']) || !id(outcome.outcomeId) || outcome.outcomeId.length !== 36 || outcome.result !== 'inconclusive' || outcome.reason !== 'pull_request_not_linked') return null;
    if (!record(execution) || !exact(execution, ['source', 'providerInvoked', 'modelInvoked', 'externalConsumerVerified']) || execution.source !== 'synthetic' || execution.providerInvoked !== false || execution.modelInvoked !== false || execution.externalConsumerVerified !== false) return null;
    return { ...base, schemaVersion: 'demo-story-index-v3', profile: 'canonical-platform-v1', agents: {
      taskId: agents.taskId, agentIdentityId: agents.agentIdentityId, findingId: base.remediation.findingId, contextDigest: agents.contextDigest, status: 'prepared',
      outcome: { outcomeId: outcome.outcomeId, result: 'inconclusive', reason: 'pull_request_not_linked' },
      execution: { source: 'synthetic', providerInvoked: false, modelInvoked: false, externalConsumerVerified: false },
    } };
  }
  if (record(raw) && raw.schemaVersion === 'demo-story-index-v2') {
    if (!exact(raw, ['schemaVersion', 'profile', 'definitionDigest', 'organisationId', 'source', 'actors', 'remediation', 'learning', 'policy', 'passport', 'runtime', 'history']) || raw.profile !== 'canonical-estate-v1' || !record(raw.runtime) || !exact(raw.runtime, ['assessmentScope', 'overallClean', 'hosts']) || raw.runtime.assessmentScope !== 'inventory_only' || raw.runtime.overallClean !== null || !Array.isArray(raw.runtime.hosts) || raw.runtime.hosts.length !== 2) return null;
    const { runtime, history, ...facts } = raw;
    if (!record(history) || !exact(history, ['beforeCaptureId', 'afterCaptureId', 'sceneType', 'scopeDigest']) || !id(history.beforeCaptureId) || !id(history.afterCaptureId) || history.beforeCaptureId === history.afterCaptureId || history.sceneType !== 'runtime_constellation' || !digest(history.scopeDigest)) return null;
    const rawHosts = runtime.hosts;
    if (!Array.isArray(rawHosts)) return null;
    const base = readDemoStoryIndex({ ...facts, schemaVersion: 'demo-story-index-v1', profile: 'canonical-workflows-v1' }, organisationId);
    if (!base || base.schemaVersion !== 'demo-story-index-v1') return null;
    const hosts: DemoRuntimeHostStory[] = [];
    for (const host of rawHosts) {
      if (!record(host) || !exact(host, ['collectorId', 'hostIdentity', 'snapshotId', 'previousSnapshotId', 'workloadCount', 'configCount']) || !id(host.collectorId) || !(host.hostIdentity === 'nova-01' || host.hostIdentity === 'nova-02') || !id(host.snapshotId) || !(host.previousSnapshotId === null || id(host.previousSnapshotId)) || host.snapshotId === host.previousSnapshotId || typeof host.workloadCount !== 'number' || !Number.isSafeInteger(host.workloadCount) || host.workloadCount < 0 || host.workloadCount > 512 || typeof host.configCount !== 'number' || !Number.isSafeInteger(host.configCount) || host.configCount < 0 || host.configCount > host.workloadCount) return null;
      hosts.push({ collectorId: host.collectorId, hostIdentity: host.hostIdentity as DemoRuntimeHostStory['hostIdentity'], snapshotId: host.snapshotId, previousSnapshotId: host.previousSnapshotId, workloadCount: host.workloadCount, configCount: host.configCount });
    }
    if (new Set(hosts.map(host => host.hostIdentity)).size !== 2 || new Set(hosts.map(host => host.collectorId)).size !== 2 || new Set(hosts.map(host => host.snapshotId)).size !== 2) return null;
    return { ...base, schemaVersion: 'demo-story-index-v2', profile: 'canonical-estate-v1', runtime: { assessmentScope: 'inventory_only', overallClean: null, hosts }, history: { beforeCaptureId: history.beforeCaptureId, afterCaptureId: history.afterCaptureId, sceneType: 'runtime_constellation', scopeDigest: history.scopeDigest } };
  }
  if (!id(organisationId) || !record(raw) || !exact(raw, ['schemaVersion', 'profile', 'definitionDigest', 'organisationId', 'source', 'actors', 'remediation', 'learning', 'policy', 'passport']) || raw.schemaVersion !== 'demo-story-index-v1' || raw.profile !== 'canonical-workflows-v1' || !digest(raw.definitionDigest) || raw.organisationId !== organisationId || raw.source !== 'synthetic') return null;
  const { actors: a, remediation: r, learning: l, policy: p, passport: s } = raw;
  if (!record(a) || !exact(a, ['authorUserId', 'reviewerUserId']) || !id(a.authorUserId) || !id(a.reviewerUserId) || a.authorUserId === a.reviewerUserId) return null;
  if (!record(r) || !exact(r, ['findingId', 'remediationId', 'status', 'regressedSinceVerification', 'fixRevision', 'fixScanId', 'regressionScanId']) || !id(r.findingId) || !id(r.remediationId) || typeof r.status !== 'string' || !['planned', 'verification_pending', 'verified', 'failed', 'cancelled'].includes(r.status) || typeof r.regressedSinceVerification !== 'boolean' || typeof r.fixRevision !== 'string' || !HEX.test(r.fixRevision) || !id(r.fixScanId) || !id(r.regressionScanId) || r.fixScanId === r.regressionScanId) return null;
  if (!record(l) || !exact(l, ['activeLessonId', 'activeVersion', 'proposedLessonId']) || !id(l.activeLessonId) || l.activeVersion !== 1 || !id(l.proposedLessonId) || l.activeLessonId === l.proposedLessonId) return null;
  if (!record(p) || !exact(p, ['clean', 'regression'])) return null;
  const clean = p.clean, regression = p.regression;
  if (!record(clean) || !record(regression) || !exact(clean, ['evaluationId', 'decision']) || !exact(regression, ['evaluationId', 'decision']) || !id(clean.evaluationId) || !id(regression.evaluationId) || clean.evaluationId === regression.evaluationId || !decision(clean.decision) || !decision(regression.decision)) return null;
  if (!record(s) || !exact(s, ['artifactDigest', 'releaseEvaluationId', 'releaseDecision', 'passportId', 'manifestDigest']) || !digest(s.artifactDigest) || !id(s.releaseEvaluationId) || !decision(s.releaseDecision) || !id(s.passportId) || !digest(s.manifestDigest)) return null;
  return {
    schemaVersion: 'demo-story-index-v1', profile: 'canonical-workflows-v1', definitionDigest: raw.definitionDigest, organisationId, source: 'synthetic',
    actors: { authorUserId: a.authorUserId, reviewerUserId: a.reviewerUserId },
    remediation: { findingId: r.findingId, remediationId: r.remediationId, status: r.status as DemoWorkflowStoryIndex['remediation']['status'], regressedSinceVerification: r.regressedSinceVerification, fixRevision: r.fixRevision, fixScanId: r.fixScanId, regressionScanId: r.regressionScanId },
    learning: { activeLessonId: l.activeLessonId, activeVersion: 1, proposedLessonId: l.proposedLessonId },
    policy: { clean: { evaluationId: clean.evaluationId, decision: clean.decision }, regression: { evaluationId: regression.evaluationId, decision: regression.decision } },
    passport: { artifactDigest: s.artifactDigest, releaseEvaluationId: s.releaseEvaluationId, releaseDecision: s.releaseDecision, passportId: s.passportId, manifestDigest: s.manifestDigest },
  };
}
