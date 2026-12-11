import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { reviewLabCandidate, type LabRun } from '../lib/lab-execution.ts';
import { LAB_PLAN_LIMITATIONS, labPlanCreateRequest, labPlanExportJson, labPlanPath, labPlanSlotRequest, matchesLabPlanCreate, nextLabPlanSlot, readLabPlan, readLabPlans, verifyLabPlan, type LabPlan, type LabPlanManifest } from '../lib/lab-plans.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const TIME = '2026-11-08T12:00:00.000001Z', LATER = '2026-11-08T12:00:01.000001Z';
const SHA = `sha256:${'a'.repeat(64)}`;
const canonical = (v: unknown): string => Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v !== null && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(',')}}` : JSON.stringify(v);
const hash = (v: unknown) => `sha256:${createHash('sha256').update(canonical(v)).digest('hex')}`;
async function fixture(replications: 1 | 2 = 2): Promise<LabPlan> {
  const baseline = await reviewLabCandidate(new TextEncoder().encode('print("baseline")\n')), variant = await reviewLabCandidate(new TextEncoder().encode('print("variant")\n'));
  assert.ok(baseline && variant);
  const body = labPlanCreateRequest(id(3), id(4), id(5), replications, baseline, variant, ['Declared baseline', 'Declared variant']);
  assert.ok(body);
  const manifest: LabPlanManifest = { schemaVersion: 'lab-candidate-plan-manifest-v1', organisationId: id(1), planId: id(6), requestId: id(5), createdAt: TIME, createdBy: { actorType: 'user', actorId: id(2) }, authority: 'prospective_provided_candidate', challengeVersionId: id(3), challengeManifestDigest: SHA, profileId: id(4), profileDigest: SHA, scoringVersion: 'lab-case-counts-v1', replications, variants: body.variants, assignedOrder: 'counterbalanced_rotation_v1', slots: ['baseline', 'variant', ...(replications === 2 ? ['variant', 'baseline'] : [])].map((variantKey, i) => ({ slotId: id(10 + i), requestId: id(20 + i), ordinal: i + 1, replication: Math.floor(i / 2) + 1, variantKey: variantKey as 'baseline' | 'variant' })), unsupported: { provider: null, model: null, generationHarness: null, context: null, lessonVersions: null, seed: null, actualUsage: null, estimatedCost: null, verifiedBilledCost: null } };
  return { schemaVersion: 'lab-candidate-plan-v1', organisationId: id(1), planId: id(6), requestId: id(5), createdAt: TIME, createdBy: manifest.createdBy, manifestDigest: hash(manifest), manifest, observedAt: LATER, limitations: [...LAB_PLAN_LIMITATIONS], slots: manifest.slots.map(s => ({ slotId: s.slotId, status: 'not_run', run: null })) };
}
function queued(plan: LabPlan, index: number): LabRun {
  const m = plan.manifest, s = m.slots[index];
  return { schemaVersion: 'lab-run-v1', runId: id(40 + index), organisationId: plan.organisationId, requestId: s.requestId, mode: 'provided_candidate', challengeVersionId: m.challengeVersionId, challengeManifestDigest: m.challengeManifestDigest, profileId: m.profileId, profileDigest: m.profileDigest, manifestDigest: m.profileDigest, candidate: { ...m.variants.find(v => v.variantKey === s.variantKey)!.candidate }, createdAt: TIME, createdBy: { actorType: 'user', actorId: id(2) }, status: 'queued', attemptCount: 0, startedAt: null, finishedAt: null, errorCode: null, result: null };
}
function bind(plan: LabPlan, index: number, run: LabRun) { plan.slots[index] = { slotId: plan.slots[index].slotId, status: run.status, run }; }

test('canonical one/two replication plans retain fixed declarations and every unrun slot', async () => {
  for (const replications of [1, 2] as const) {
    const raw = await fixture(replications), value = readLabPlan(raw, id(1), id(6));
    assert.ok(value); assert.equal(await verifyLabPlan(value), true);
    assert.deepEqual(value.manifest.slots.map(s => s.variantKey), replications === 1 ? ['baseline', 'variant'] : ['baseline', 'variant', 'variant', 'baseline']);
    assert.ok(value.slots.every(s => s.status === 'not_run' && s.run === null));
    assert.equal(nextLabPlanSlot(value)?.requestId, id(20));
    assert.equal(readLabPlan(raw, id(2)), null); assert.equal(readLabPlan(raw, id(1), id(7)), null);
  }
});

test('strict readers reject expanded authority, malformed order, source leakage and broken envelope pins', async () => {
  const raw = await fixture();
  const cases = [
    { ...raw, model: 'claimed' }, { ...raw, createdAt: LATER }, { ...raw, limitations: raw.limitations.slice(1) }, { ...raw, observedAt: '2026-02-30T12:00:01.000001Z' },
    { ...raw, manifest: { ...raw.manifest, authority: 'controlled_experiment' } }, { ...raw, manifest: { ...raw.manifest, unsupported: { ...raw.manifest.unsupported, model: 'claimed' } } },
    { ...raw, manifest: { ...raw.manifest, slots: [...raw.manifest.slots].reverse() } }, { ...raw, manifest: { ...raw.manifest, slots: raw.manifest.slots.map(s => ({ ...s, requestId: id(20) })) } },
    { ...raw, manifest: { ...raw.manifest, variants: [...raw.manifest.variants].reverse() } }, { ...raw, manifest: { ...raw.manifest, variants: raw.manifest.variants.map(v => ({ ...v, candidate: { ...v.candidate, contentUTF8: 'secret' } })) } },
    { ...raw, slots: raw.slots.slice(1) }, { ...raw, slots: raw.slots.map(s => ({ ...s, status: 'completed' })) },
    { ...raw, manifest: { ...raw.manifest, variants: raw.manifest.variants.map(v => ({ ...v, label: 'x'.repeat(262144) })) } },
  ];
  for (const bad of cases) assert.equal(readLabPlan(bad, id(1)), null);
  assert.equal(labPlanPath(id(6)), `/api/v1/lab/candidate-plans/${id(6)}`); assert.equal(labPlanPath(`${id(6)}\n`), null);
});

test('manifest and declared candidate metadata hashes are independently checked', async () => {
  const plan = await fixture();
  plan.manifest.variants[0].label = 'Changed'; assert.equal(await verifyLabPlan(plan), false);
  plan.manifestDigest = hash(plan.manifest); assert.equal(await verifyLabPlan(plan), true);
  plan.manifest.variants[0].candidate.sha256 = SHA; plan.manifestDigest = hash(plan.manifest);
  assert.ok(readLabPlan(plan, id(1))); assert.equal(await verifyLabPlan(plan), false);
});

test('slot runs bind exact request/challenge/profile/candidate and preserve unknown or failed results', async () => {
  const plan = await fixture();
  bind(plan, 0, { ...queued(plan, 0), status: 'failed', finishedAt: LATER, errorCode: 'LAB_EXECUTION_TIMEOUT' });
  bind(plan, 1, { ...queued(plan, 1), status: 'cancelled', finishedAt: LATER, errorCode: 'LAB_EXECUTION_CANCELLED' });
  bind(plan, 2, queued(plan, 2));
  const value = readLabPlan(plan, id(1)); assert.ok(value); assert.equal(await verifyLabPlan(value), true);
  assert.deepEqual(value.slots.map(s => s.status), ['failed', 'cancelled', 'queued', 'not_run']);
  assert.ok(value.slots.every(s => s.run?.result == null)); assert.equal(nextLabPlanSlot(value), null);
  const exported = labPlanExportJson(value);
  assert.equal(exported.includes('contentUTF8'), false);
  const roundtrip = readLabPlan(JSON.parse(exported), value.organisationId, value.planId);
  assert.deepEqual(roundtrip, value);
  assert.equal(await verifyLabPlan(roundtrip!), true);
  for (const mutation of [{ requestId: id(99) }, { profileId: id(99) }, { challengeManifestDigest: `sha256:${'b'.repeat(64)}` }, { candidate: plan.manifest.variants[1].candidate }, { createdAt: '2026-11-08T11:59:59.000001Z' }]) {
    const bad = structuredClone(plan); bad.slots[0].run = { ...bad.slots[0].run!, ...mutation }; assert.equal(readLabPlan(bad, id(1)), null);
  }
  const future = structuredClone(plan); bind(future, 2, { ...queued(plan, 2), status: 'leased', attemptCount: 1, startedAt: '2026-11-08T12:00:02.000001Z' }); assert.equal(readLabPlan(future, id(1)), null);
});

test('accepted result tampering fails even when syntactically valid and canonical plan unchanged', async () => {
  const plan = await fixture(1), run = queued(plan, 0);
  const result = { schemaVersion: 'lab-run-result-v1' as const, resultId: id(60), receiptDigest: SHA, qualificationId: id(61), attemptId: id(62), acceptedAt: LATER, scores: { schemaVersion: 'lab-case-scores-v1' as const, scoringVersion: 'lab-case-counts-v1' as const, overallClean: null, functional: { required: 5, passed: 5, failed: 0, errors: 0, notRun: 0, complete: true, score: { numerator: 5, denominator: 5 } }, security: { required: 9, passed: 0, failed: 0, errors: 1, notRun: 8, complete: false, score: null } } };
  bind(plan, 0, { ...run, status: 'completed', startedAt: TIME, finishedAt: LATER, attemptCount: 1, result: { ...result, resultDigest: hash(result) } });
  assert.equal(await verifyLabPlan(plan), true); assert.equal(plan.slots[0].run?.result?.scores.security.score, null);
  plan.slots[0].run!.result!.receiptDigest = `sha256:${'b'.repeat(64)}`;
  assert.ok(readLabPlan(plan, id(1))); assert.equal(await verifyLabPlan(plan), false);
});

test('creation posts only real file review metadata and slot source reuses the reserved request ID', async () => {
  const baseline = await reviewLabCandidate(new TextEncoder().encode('print("baseline")\n')), variant = await reviewLabCandidate(new TextEncoder().encode('print("variant")\n'));
  assert.ok(baseline && variant);
  const body = labPlanCreateRequest(id(3), id(4), id(5), 2, baseline, variant, ['Declared baseline', 'Declared variant']); assert.ok(body);
  assert.equal(JSON.stringify(body).includes('contentUTF8'), false);
  const plan = await fixture(); assert.equal(matchesLabPlanCreate(plan, body, id(2), SHA, SHA), true); assert.equal(matchesLabPlanCreate(plan, body, id(99), SHA, SHA), false);
  assert.equal(labPlanCreateRequest(id(3), id(4), id(5), 2, baseline, baseline, ['A', 'B']), null);
  assert.equal(labPlanCreateRequest(id(3), id(4), id(5), 2, baseline, variant, [' padded ', 'B']), null);
  assert.equal(labPlanSlotRequest(plan, id(11), variant), null); assert.equal(labPlanSlotRequest(plan, id(10), variant), null);
  const first = labPlanSlotRequest(plan, id(10), baseline); assert.ok(first); assert.equal(first.requestId, id(20)); assert.equal(first.candidate.contentUTF8, baseline.candidate.contentUTF8);
  assert.deepEqual(labPlanSlotRequest(plan, id(10), baseline), first);
  bind(plan, 0, queued(plan, 0)); assert.equal(labPlanSlotRequest(plan, id(11), variant), null);
  bind(plan, 0, { ...queued(plan, 0), status: 'cancelled', finishedAt: LATER, errorCode: 'LAB_EXECUTION_CANCELLED' });
  assert.equal(labPlanSlotRequest(plan, id(11), variant)?.requestId, id(21));
});

test('history is tenant-bound paged metadata with no inferred slot outcomes', async () => {
  const plan = await fixture(), item = { planId: plan.planId, requestId: plan.requestId, createdAt: plan.createdAt, createdBy: plan.createdBy, manifestDigest: plan.manifestDigest, challengeVersionId: plan.manifest.challengeVersionId, profileId: plan.manifest.profileId, replications: 2, slotCount: 4 };
  const raw = { schemaVersion: 'lab-candidate-plan-list-v1', organisationId: id(1), items: [item], nextOffset: null };
  assert.equal(readLabPlans(raw, id(1), 0)?.items.length, 1);
  for (const bad of [{ ...raw, nextOffset: 25 }, { ...raw, items: [item, item] }, { ...raw, items: [{ ...item, slotCount: 2 }] }, { ...raw, items: [{ ...item, winner: 'baseline' }] }]) assert.equal(readLabPlans(bad, id(1), 0), null);
  assert.equal(readLabPlans(raw, id(2), 0), null); assert.equal(readLabPlans(raw, id(1), 1), null);
});
