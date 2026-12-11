import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { ESTATE_RULES, estateActionEvidence, estateDecisionPage, estateDecisionReferencePath, estateSelection, readEstateActions, readEstateDecisionReference, readEstateDefinition, readEstateDetail, readEstateHistory, readEstatePolicies, readEstateReadiness, readEstateReplay, readEstateSummary, readVerifiedEstateDetail, verifyEstateDefinition } from '../lib/estate.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const HASH = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-07T18:00:00.000000Z';
test('estate evaluation references resolve only the exact tenant and decision', () => {
  const raw = { schemaVersion: 'estate-evaluation-reference-v1', organisationId: ID, collectorId: ID, evaluationId: OTHER, evaluationDigest: HASH };
  assert.equal(estateDecisionReferencePath(OTHER), `/api/v1/runtime/estate-evaluations/${OTHER}/reference`);
  assert.equal(estateDecisionReferencePath(OTHER + '\n'), null);
  assert.equal(readEstateDecisionReference(raw, ID, OTHER), estateDecisionPage(ID, raw));
  assert.equal(readEstateDecisionReference(raw, OTHER, OTHER), null);
  assert.equal(readEstateDecisionReference(raw, ID, ID), null);
  assert.equal(readEstateDecisionReference({ ...raw, collectorId: '../admin' }, ID, OTHER), null);
  assert.equal(readEstateDecisionReference({ ...raw, payload: {} }, ID, OTHER), null);
});
const policy = () => ({ policyVersionId: ID, kind: 'estate', version: 'estate-v1', definitionDigest: HASH });
const definition = () => ({ schemaVersion: 'vulnweave-estate-policy-v1', kind: 'estate', version: 'estate-v1', title: 'Estate policy', rules: Object.fromEntries(ESTATE_RULES.map(key => [key, key === 'evidence' ? { effect: 'warn', maxScanAgeHours: 168 } : { effect: 'warn', waivable: false }])) });
const input = () => ({ schemaVersion: 'estate-input-v1', organisationId: OTHER, collectorId: ID, runtimeHostId: null, hostIdentity: 'host-1', assessedAt: TIME,
  collector: { status: 'healthy', credentialGeneration: ID, lastSeenAt: TIME }, inventory: { freshness: 'never_received', lastComplete: null, lastAttempt: null }, configs: [], unassessed: ['production_context', 'internet_exposure', 'secret', 'misconfiguration', 'license', 'upgrade_availability', 'workload_exclusions'] });
const action = () => ({ actionId: 'b'.repeat(64), ruleId: 'evidence', code: 'scan_missing', effect: 'warn', configDigest: HASH, workloadIds: ['c'.repeat(64)], findingId: null, scanId: null, exceptionId: null, waived: false, recommendation: 'scan_image' });
const result = () => ({ schemaVersion: 'estate-result-v1', decision: 'warn', preExceptionDecision: 'warn', rules: ESTATE_RULES.map(ruleId => ({ ruleId, effect: 'warn', outcome: ruleId === 'evidence' ? 'warn' : 'pass', preExceptionOutcome: ruleId === 'evidence' ? 'warn' : 'pass', violationCount: ruleId === 'evidence' ? 1 : 0, waivedCount: 0 })), actions: [action()], assessmentScope: 'vulnerability_only', overallClean: null });
const summary = () => ({ schemaVersion: 'estate-evaluation-summary-v1', evaluationId: OTHER, collectorId: ID, hostIdentity: 'host-1', policy: policy(), activationSequence: 0, snapshotId: null, decision: 'warn', preExceptionDecision: 'warn', evaluatedAt: TIME, evaluatedBy: { actorType: 'user', actorId: OTHER }, inputDigest: HASH, evidenceDigest: HASH, evaluationDigest: HASH, actionCount: 1, assessmentScope: 'vulnerability_only', overallClean: null });
const detail = () => ({ ...summary(), schemaVersion: 'estate-evaluation-v1', definition: definition(), input: input(), result: result() });
const readiness = () => ({ schemaVersion: 'estate-readiness-v1', collectorId: ID, hostIdentity: 'host-1', assessedAt: TIME, preview: { policy: policy(), inputDigest: HASH, evidenceDigest: HASH, decision: 'warn', preExceptionDecision: 'warn', input: input(), result: result() }, recorded: summary(), changedSinceRecorded: false, assessmentScope: 'vulnerability_only', overallClean: null });

function estateHash(value: unknown): string {
  function ordered(raw: unknown): unknown {
    if (Array.isArray(raw)) return raw.map(ordered);
    if (raw !== null && typeof raw === 'object') return Object.fromEntries(Object.keys(raw).sort()
      .map(key => [key, ordered((raw as Record<string, unknown>)[key])]));
    return raw;
  }
  return 'sha256:' + createHash('sha256').update(JSON.stringify(ordered(value))).digest('hex');
}

function hashedEstate<T extends { input: { assessedAt: string }; definition: unknown; result: unknown; policy: ReturnType<typeof policy> }>(raw: T) {
  const { assessedAt: _assessedAt, ...evidence } = raw.input;
  const definitionDigest = estateHash(raw.definition);
  const inputDigest = estateHash(raw.input);
  const evaluationDigest = estateHash({ definitionDigest: definitionDigest.slice(7), inputDigest: inputDigest.slice(7), result: raw.result });
  return { ...raw, policy: { ...raw.policy, definitionDigest }, inputDigest, evidenceDigest: estateHash(evidence), evaluationDigest };
}

test('retained estate digests bind exact definition, evidence, input and result to host and tenant', async () => {
  const raw = hashedEstate(detail());
  const binding = { collectorId: ID, hostIdentity: 'host-1', organisationId: OTHER, evaluationId: OTHER, evaluationDigest: raw.evaluationDigest };
  assert.ok(await readVerifiedEstateDetail(raw, binding));
  const scheduled = { ...raw, schemaVersion: 'estate-evaluation-v2',
    evaluatedBy: { actorType: 'system', actorId: OTHER },
    scheduledProvenance: { scheduleId: ID, scheduleRevision: 1, jobId: OTHER, attemptId: ID, workerId: ID, scheduledFor: TIME, enqueuedAt: TIME } };
  assert.ok(await readVerifiedEstateDetail(scheduled, binding));
  for (const bad of [
    { ...raw, definition: { ...raw.definition, title: 'Other policy title' } },
    { ...raw, input: { ...raw.input, collector: { ...raw.input.collector, status: 'stale' } } },
    { ...raw, result: { ...raw.result, actions: [{ ...action(), code: 'another_reason' }] } },
    { ...raw, evidenceDigest: raw.inputDigest },
  ]) {
    assert.ok(readEstateDetail(bad, ID, 'host-1', OTHER));
    assert.equal(await readVerifiedEstateDetail(bad, binding), null);
  }
  assert.equal(await readVerifiedEstateDetail(raw, { ...binding, organisationId: ID }), null);
  assert.equal(await readVerifiedEstateDetail(raw, { ...binding, evaluationDigest: HASH }), null);
});

test('verified estate details preserve exact per-configuration scan coverage and Finding inputs', async () => {
  const snapshot = { snapshotId: OTHER, manifestDigest: HASH, credentialGeneration: ID, complete: true, observedAt: TIME, receivedAt: TIME };
  const finding = { findingId: ID, severity: 'high', riskBand: 'severe', riskEvaluationId: OTHER, riskEvaluationDigest: HASH,
    riskCurrent: false, knownExploited: null, exception: { exceptionId: OTHER, expiresAt: TIME } };
  const config = { configDigest: HASH, workloadIds: ['c'.repeat(64)], findings: [finding], latestAttempt: null };
  const otherConfig = { ...config, configDigest: `sha256:${'b'.repeat(64)}`, workloadIds: ['d'.repeat(64)], findings: [], scan: null };
  const scan = { scanId: ID, completedAt: TIME, credentialGeneration: ID, vulnerabilityCoverage: 'incomplete' };
  const saved = {
    ...detail(), snapshotId: OTHER, input: {
      ...input(), inventory: { freshness: 'fresh', lastComplete: snapshot, lastAttempt: snapshot },
      configs: [{ ...config, scan }, otherConfig],
    },
  };
  const raw = hashedEstate(saved);
  const binding = { collectorId: ID, hostIdentity: 'host-1', organisationId: OTHER, evaluationId: OTHER, evaluationDigest: raw.evaluationDigest };
  assert.deepEqual((await readVerifiedEstateDetail(raw, binding))?.facts.configs, [
    { configDigest: HASH, workloadCount: 1, scan: { scanId: ID, completedAt: TIME, vulnerabilityCoverage: 'incomplete', findings: [finding] } },
    { configDigest: otherConfig.configDigest, workloadCount: 1, scan: null },
  ]);
  const changed = { ...raw, input: { ...raw.input, configs: [{ ...config, scan: { ...scan, vulnerabilityCoverage: 'complete' } }, otherConfig] } };
  assert.equal(await readVerifiedEstateDetail(changed, binding), null);
  const duplicate = { ...config, scan, findings: [finding, finding] };
  assert.equal(readEstateDetail({ ...saved, input: { ...saved.input, configs: [duplicate] } }, ID, 'host-1'), null);
  const unbound = { ...otherConfig, findings: [{ findingId: ID }] };
  assert.equal(readEstateDetail({ ...saved, input: { ...saved.input, configs: [unbound] } }, ID, 'host-1'), null);
});

test('estate views bind host, retained identity, vulnerability scope and action counts', () => {
  assert.ok(readEstateDetail(detail(), ID, 'host-1', OTHER));
  assert.equal(readEstateDetail(detail(), OTHER, 'host-1'), null);
  assert.equal(readEstateDetail(detail(), ID, 'host-2'), null);
  assert.equal(readEstateDetail(detail(), ID, 'host-1', ID), null);
  const snapshot = { snapshotId: OTHER, manifestDigest: HASH, credentialGeneration: ID, complete: true, observedAt: TIME, receivedAt: TIME };
  const saved = { ...detail(), snapshotId: OTHER, input: { ...input(), inventory: { freshness: 'fresh', lastComplete: snapshot, lastAttempt: snapshot } } };
  assert.equal(readEstateDetail(saved, ID, 'host-1', OTHER)?.facts.manifestDigest, HASH);
  assert.equal(readEstateDetail({ ...saved, snapshotId: ID }, ID, 'host-1', OTHER), null);
  assert.equal(readEstateDetail({ ...detail(), overallClean: true }, ID, 'host-1'), null);
  assert.equal(readEstateDetail({ ...detail(), actionCount: 0 }, ID, 'host-1'), null);
  assert.equal(readEstateDetail({ ...detail(), result: { ...result(), decision: 'pass' } }, ID, 'host-1'), null);
  assert.equal(readEstateDetail({ ...detail(), actionCount: 0, decision: 'pass', preExceptionDecision: 'pass', result: { ...result(), decision: 'pass', preExceptionDecision: 'pass', rules: [], actions: [] } }, ID, 'host-1'), null);
  assert.equal(readEstateDetail({ ...detail(), result: { ...result(), rules: result().rules.map(item => ({ ...item, violationCount: 5 })) } }, ID, 'host-1'), null);
  assert.ok(readEstateReadiness(readiness(), ID, 'host-1'));
  assert.equal(readEstateReadiness({ ...readiness(), preview: { ...readiness().preview, input: { ...input(), collectorId: OTHER } } }, ID, 'host-1'), null);
  assert.equal(readEstateReadiness({ ...readiness(), assessedAt: '2026-02-30T18:00:00.000000Z' }, ID, 'host-1'), null);
  assert.equal(readEstateHistory({ schemaVersion: 'estate-evaluation-list-v1', collectorId: ID, items: [summary(), summary()], nextOffset: null }, ID, 'host-1'), null);
});

test('estate recommendations preserve config typing, current versus waived actions, and no automatic workload operation', () => {
  const raw = { schemaVersion: 'estate-action-list-v1', collectorId: ID, hostIdentity: 'host-1', assessedAt: TIME, decision: 'warn', recordedEvaluationId: OTHER, changedSinceRecorded: true, items: [action()], nextOffset: null, assessmentScope: 'vulnerability_only', overallClean: null };
  assert.ok(readEstateActions(raw, ID, 'host-1'));
  assert.equal(readEstateActions({ ...raw, items: [{ ...action(), waived: true }] }, ID, 'host-1'), null);
  assert.equal(readEstateActions({ ...raw, items: [{ ...action(), recommendation: 'restart_container' }] }, ID, 'host-1'), null);
  assert.equal(readEstateActions({ ...raw, items: [{ ...action(), recommendation: ['scan_image'] }] }, ID, 'host-1'), null);
  assert.equal(readEstateActions({ ...raw, items: [{ ...action(), configDigest: 'web:latest' }] }, ID, 'host-1'), null);
  assert.equal(readEstateActions({ ...raw, items: [{ ...action(), workloadIds: ['c'.repeat(64), 'c'.repeat(64)] }] }, ID, 'host-1'), null);
  assert.equal(readEstateActions(raw, ID, 'host-1')?.snapshotId, null);
  assert.equal(readEstateActions({ ...raw, snapshotId: '../latest' }, ID, 'host-1'), null);
  assert.equal(readEstateActions({ ...raw, policy: { ...policy(), kind: 'release' } }, ID, 'host-1'), null);
  const withEvidence = readEstateActions({ ...raw, snapshotId: ID, policy: policy() }, ID, 'host-1');
  assert.ok(withEvidence);
  assert.deepEqual(withEvidence.policy, policy());
  const item = { ...withEvidence.items[0], findingId: ID, exceptionId: OTHER };
  assert.deepEqual(estateActionEvidence(ID, { snapshotId: OTHER, manifestDigest: null }, item), {
    inventory: `/runtime/${ID}?snapshotId=${OTHER}`,
    config: `/runtime/${ID}/artifacts?snapshotId=${OTHER}&configDigest=${encodeURIComponent(HASH)}`,
    exception: `/findings/${ID}/exceptions/${OTHER}`,
  });
  assert.equal(estateActionEvidence(ID, withEvidence, item).inventory, `/runtime/${ID}?snapshotId=${ID}`);
  assert.deepEqual(estateActionEvidence(ID, { snapshotId: null, manifestDigest: null }, withEvidence.items[0]), { inventory: null, config: null, exception: null });
  const pinned = readEstateActions({ ...raw, snapshotId: OTHER, manifestDigest: HASH }, ID, 'host-1')!;
  const links = estateActionEvidence(ID, pinned, item);
  for (const href of [links.inventory, links.config]) {
    const selected = new URL(href!, 'https://fixture.invalid').searchParams;
    assert.equal(selected.get('snapshotId'), OTHER);
    assert.equal(selected.get('manifestDigest'), HASH);
    assert.equal(selected.get('artifactDigest'), null);
  }
  assert.equal(readEstateActions({ ...raw, manifestDigest: HASH }, ID, 'host-1'), null);
  assert.equal(readEstateActions({ ...raw, snapshotId: OTHER, manifestDigest: null }, ID, 'host-1'), null);
  assert.equal(readEstateActions({ ...raw, snapshotId: OTHER, manifestDigest: 'latest' }, ID, 'host-1'), null);
});

test('estate replay never reports reproduction for changed digests or another record', () => {
  const retained = readEstateDetail(detail(), ID, 'host-1')!;
  const raw = { schemaVersion: 'estate-replay-v1', collectorId: ID, evaluationId: OTHER, reproducible: true, storedEvaluationDigest: HASH, replayedEvaluationDigest: HASH };
  assert.equal(readEstateReplay(raw, retained), true);
  assert.equal(readEstateReplay({ ...raw, evaluationId: ID }, retained), null);
  assert.equal(readEstateReplay({ ...raw, replayedEvaluationDigest: `sha256:${'c'.repeat(64)}` }, retained), null);
  assert.equal(readEstateReplay({ ...raw, reproducible: false, replayedEvaluationDigest: `sha256:${'c'.repeat(64)}` }, retained), false);
});

test('scheduled estate v2 authenticates system job provenance without widening historical human v1', () => {
  const provenance = { scheduleId: ID, scheduleRevision: 1, jobId: OTHER, attemptId: ID, workerId: ID, scheduledFor: TIME, enqueuedAt: TIME };
  const scheduled = { ...detail(), schemaVersion: 'estate-evaluation-v2', evaluatedBy: { actorType: 'system', actorId: OTHER }, scheduledProvenance: provenance };
  const parsed = readEstateDetail(scheduled, ID, 'host-1', OTHER);
  assert.ok(parsed);
  assert.deepEqual(parsed.scheduledProvenance, provenance);
  const human = readEstateDetail(detail(), ID, 'host-1')!;
  assert.equal(Object.hasOwn(human, 'scheduledProvenance'), false);
  assert.equal(readEstateDetail({ ...detail(), scheduledProvenance: null }, ID, 'host-1'), null);
  assert.equal(readEstateDetail({ ...detail(), evaluatedBy: { actorType: 'system', actorId: OTHER } }, ID, 'host-1'), null);
  for (const changed of [
    { ...scheduled, evaluatedBy: { actorType: 'user', actorId: OTHER } },
    { ...scheduled, evaluatedBy: { actorType: 'system', actorId: ID } },
    { ...scheduled, scheduledProvenance: null },
    { ...scheduled, scheduledProvenance: { ...provenance, scheduleRevision: 0 } },
    { ...scheduled, scheduledProvenance: { ...provenance, enqueuedAt: '2026-11-07T18:00:00.000001Z' } },
    { ...scheduled, schemaVersion: 'estate-evaluation-v1' },
  ]) assert.equal(readEstateDetail(changed, ID, 'host-1'), null);
  assert.ok(readEstateSummary({ ...scheduled, schemaVersion: 'estate-evaluation-summary-v2' }, ID, 'host-1'));
  assert.ok(readEstateHistory({ schemaVersion: 'estate-evaluation-list-v1', collectorId: ID, items: [summary(), { ...scheduled, evaluationId: ID, schemaVersion: 'estate-evaluation-summary-v2' }], nextOffset: null }, ID, 'host-1'));
  const replay = { schemaVersion: 'estate-replay-v2', collectorId: ID, evaluationId: OTHER, reproducible: true, storedEvaluationDigest: HASH, replayedEvaluationDigest: HASH, scheduledProvenance: provenance };
  assert.equal(readEstateReplay(replay, parsed), true);
  assert.equal(readEstateReplay({ ...replay, scheduledProvenance: { ...provenance, attemptId: OTHER } }, parsed), null);
  assert.equal(readEstateReplay({ ...replay, schemaVersion: 'estate-replay-v1' }, parsed), null);
  assert.equal(readEstateReplay(replay, human), null);
});

test('estate URL selection keeps scoped history and rejects malformed or duplicate parameters', () => {
  assert.deepEqual(estateSelection(`evaluationId=${OTHER}&historyOffset=25`), { evaluationId: OTHER, evaluationDigest: null, historyOffset: 25, actionOffset: 0, invalid: false });
  const href = estateDecisionPage(ID, summary(), 'historyOffset=25');
  assert.deepEqual(estateSelection(href.split('?')[1]), { evaluationId: OTHER, evaluationDigest: HASH, historyOffset: 25, actionOffset: 0, invalid: false });
  assert.equal(estateDecisionPage(ID, null, href.split('?')[1]), `/runtime/${ID}/estate?historyOffset=25`);
  for (const search of ['actionOffset=-1', 'historyOffset=2', 'historyOffset=25&historyOffset=50', 'evaluationId=other', `evaluationId=${OTHER}&evaluationId=${ID}`, `evaluationDigest=${HASH}`, `evaluationId=${OTHER}&evaluationDigest=${HASH}&evaluationDigest=${HASH}`]) assert.equal(estateSelection(search).invalid, true);
});

test('estate policy versions enforce nonwaivable unknown evidence and verify canonical definition hashes', async () => {
  const definition = { schemaVersion: 'vulnweave-estate-policy-v1', kind: 'estate', version: 'estate-v1', title: 'Estate policy', rules: Object.fromEntries(ESTATE_RULES.map(key => [key, key === 'evidence' ? { effect: 'warn', maxScanAgeHours: 168 } : { effect: 'warn', waivable: false }])) };
  assert.ok(readEstateDefinition(definition));
  assert.equal(readEstateDefinition({ ...definition, rules: { ...definition.rules, unknownIntelligence: { effect: 'warn', waivable: true } } }), null);
  assert.equal(readEstateDefinition({ ...definition, rules: { ...definition.rules, evidence: { effect: 'off', maxScanAgeHours: 168 } } }), null);
  const canonical = (value: unknown): string => value !== null && typeof value === 'object' ? `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}` : JSON.stringify(value);
  const version = { ...policy(), title: definition.title, definition, definitionDigest: `sha256:${createHash('sha256').update(canonical(definition)).digest('hex')}` };
  const checked = readEstatePolicies({ kind: 'estate', active: { ...version, activationSequence: 0 }, versions: [version], builtinVersions: [version], truncated: false });
  assert.ok(checked);
  assert.equal(await verifyEstateDefinition(checked.active), true);
  assert.equal(await verifyEstateDefinition({ ...checked.active, definitionDigest: HASH }), false);
  assert.equal(readEstatePolicies({ kind: 'release', active: version, versions: [version] }), null);
});
