import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { FUNCTIONAL_CASES, LAB_BODY_BYTES, SECURITY_CASES, labOffset, matchesLabRegistration, readLabChallenge, readLabChallenges, reviewLabRegistration, safeLabPath, verifyLabChallenge } from '../lib/agent-lab.ts';

const ORG = 'a1234567-b123-4123-8123-a123456789ab', ID = 'b1234567-b123-4123-8123-a123456789ab', ACTOR = 'c1234567-b123-4123-8123-a123456789ab';
const fixture = JSON.parse(readFileSync(new URL('../../../fixtures/benchmarks/python-http-upload-v1/registration.json', import.meta.url), 'utf8'));
const canonical = (value: unknown): string => Array.isArray(value) ? `[${value.map(canonical).join(',')}]` : value !== null && typeof value === 'object' ? `{${Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(',')}}` : JSON.stringify(value);
const hash = (value: unknown) => `sha256:${createHash('sha256').update(canonical(value)).digest('hex')}`;
async function detail() {
  const review = (await reviewLabRegistration(JSON.stringify(fixture)))!;
  const manifest = { ...review.payload.definition, schemaVersion: 'lab-challenge-manifest-v1', startingTreeDigest: review.startingTreeDigest, sourceEvidenceRef: { evidenceId: ACTOR, sha256: review.sourceEvidenceDigest, sizeBytes: review.sourceEvidenceBytes, evidenceClass: 'export' }, sourceFiles: review.sourceFiles, sourceFileCount: review.sourceFiles.length, sourceBytes: review.sourceBytes };
  return { schemaVersion: 'lab-challenge-v1', challengeVersionId: ID, organisationId: ORG, registeredAt: '2026-11-07T12:00:00.000001Z', registeredBy: { actorType: 'user', actorId: ACTOR }, withdrawnAt: null, manifestDigest: hash(manifest), manifest, readiness: { status: 'unqualified', reason: 'LAB_EXECUTOR_UNQUALIFIED' } };
}
async function summary() { const raw = await detail(), m = raw.manifest; return { challengeVersionId: ID, challengeKey: m.challengeKey, version: m.version, title: m.title, manifestDigest: raw.manifestDigest, startingTreeDigest: m.startingTreeDigest, sourceFileCount: m.sourceFileCount, sourceBytes: m.sourceBytes, functionalCaseCount: FUNCTIONAL_CASES.length, securityCaseCount: SECURITY_CASES.length, registeredAt: raw.registeredAt, withdrawnAt: raw.withdrawnAt, readiness: raw.readiness }; }

test('curated source preflight computes UTF8 file and canonical source identities without execution', async () => {
  const reviewed = await reviewLabRegistration(JSON.stringify(fixture));
  assert.ok(reviewed);
  assert.equal(reviewed.sourceFiles.length, 1);
  assert.equal(reviewed.sourceFiles[0].sha256, `sha256:${createHash('sha256').update(fixture.sourceBundle.files[0].contentUTF8).digest('hex')}`);
  assert.equal(reviewed.sourceBytes, Buffer.byteLength(fixture.sourceBundle.files[0].contentUTF8));
  assert.equal(reviewed.payload.definition.functionalSuite.caseIds.length, 5);
  assert.equal(reviewed.payload.definition.securitySuite.caseIds.length, 9);
  assert.equal(reviewed.sourceEvidenceBytes, Buffer.byteLength(canonical(reviewed.payload.sourceBundle)));
  assert.ok(await reviewLabRegistration(JSON.stringify({ ...fixture, definition: { ...fixture.definition, title: '😀'.repeat(120) } })));
});

test('registration rejects duplicate/unknown fields, unsupported suites and execution claims', async () => {
  const raw = JSON.stringify(fixture);
  assert.equal(await reviewLabRegistration(raw.replace('"schemaVersion":', '"schemaVersion":"ignored","schemaVersion":')), null);
  for (const value of [
    { ...fixture, score: 100 },
    { ...fixture, definition: { ...fixture.definition, provider: 'fake' } },
    { ...fixture, definition: { ...fixture.definition, limits: { ...fixture.definition.limits, timeoutSeconds: 601 } } },
    { ...fixture, definition: { ...fixture.definition, functionalSuite: { ...fixture.definition.functionalSuite, digest: `sha256:${'0'.repeat(64)}` } } },
    { ...fixture, sourceBundle: { files: [{ path: 'app.py', contentUTF8: 'hello', expectedScore: 1 }] } },
  ]) assert.equal(await reviewLabRegistration(JSON.stringify(value)), null);
  assert.equal(await reviewLabRegistration(' '.repeat(LAB_BODY_BYTES + 1)), null);
});

test('source path and content boundaries reject traversal, case/prefix collisions and nonUTF8 data', async () => {
  for (const path of ['../app.py', '/app.py', 'a\\app.py', 'a..b.py', 'café.py', 'con.txt', 'com0.txt', 'app.sh', 'a/'.repeat(16) + 'app.py']) assert.equal(safeLabPath(path), false, path);
  for (const files of [
    [{ path: 'app.py', contentUTF8: '' }, { path: 'APP.py', contentUTF8: '' }],
    [{ path: 'app.py', contentUTF8: '' }, { path: 'app.py/child', contentUTF8: '' }],
    [{ path: 'app.py', contentUTF8: '😀'.repeat(16385) }],
    [{ path: 'app.py', contentUTF8: '\ud800' }],
    [{ path: 'app.py', contentUTF8: '#!/bin/python\n' }],
    [{ path: 'other.py', contentUTF8: '' }],
    Array.from({ length: 129 }, (_, index) => ({ path: index ? `a${index}.py` : 'app.py', contentUTF8: '' })),
  ]) assert.equal(await reviewLabRegistration(JSON.stringify({ ...fixture, sourceBundle: { files } })), null);
  assert.ok(await reviewLabRegistration(JSON.stringify({ ...fixture, sourceBundle: { files: [{ path: 'app.py', contentUTF8: '' }] } })));
  const tooLargeBundle = Array.from({ length: 18 }, (_, index) => ({ path: index ? `a${index}.py` : 'app.py', contentUTF8: 'a'.repeat(60000) }));
  assert.equal(await reviewLabRegistration(JSON.stringify({ ...fixture, sourceBundle: { files: tooLargeBundle } })), null);
});

test('metadata detail binds tenant, identity, manifest and starting tree; never accepts raw source', async () => {
  const raw = await detail(), checked = readLabChallenge(raw, ORG, ID);
  assert.ok(checked);
  assert.equal(await verifyLabChallenge(checked), true);
  assert.equal(matchesLabRegistration(checked, (await reviewLabRegistration(JSON.stringify(fixture)))!), true);
  for (const invalid of [{ ...raw, organisationId: ACTOR }, { ...raw, challengeVersionId: ACTOR }, { ...raw, sourceBundle: fixture.sourceBundle }, { ...raw, readiness: { status: ['unqualified'], reason: 'LAB_EXECUTOR_UNQUALIFIED' } }, { ...raw, registeredBy: { actorType: 'agent', actorId: ACTOR } }, { ...raw, withdrawnAt: '2026-11-07T12:00:00.000000Z' }, { ...raw, manifest: { ...raw.manifest, sourceFiles: [{ ...raw.manifest.sourceFiles[0], contentUTF8: 'leaked' }] } }]) assert.equal(readLabChallenge(invalid, ORG, ID), null);
  const tampered = readLabChallenge({ ...raw, manifestDigest: `sha256:${'0'.repeat(64)}` }, ORG, ID)!;
  assert.equal(await verifyLabChallenge(tampered), false);
  const treeTamper = { ...raw.manifest, startingTreeDigest: `sha256:${'0'.repeat(64)}` };
  assert.equal(await verifyLabChallenge(readLabChallenge({ ...raw, manifest: treeTamper, manifestDigest: hash(treeTamper) }, ORG, ID)!), false);
});

test('catalogue bounds and page selectors reject missing, duplicate, coerced or unbound metadata', async () => {
  const item = await summary(), page = { schemaVersion: 'lab-challenge-list-v1', items: [item], nextOffset: null };
  assert.equal(readLabChallenges(page, 0)?.items.length, 1);
  for (const raw of [{ ...page, nextOffset: 25 }, { ...page, items: [item, item] }, { ...page, items: [{ ...item, functionalCaseCount: [5] }] }, { ...page, items: [{ ...item, title: undefined }] }, { ...page, items: [{ ...item, hiddenExpectations: {} }] }, { ...page, items: Array.from({ length: 26 }, () => item) }]) assert.equal(readLabChallenges(raw, 0), null);
  assert.equal(labOffset(''), 0);
  assert.equal(labOffset('offset=25'), 25);
  for (const query of ['offset=-1', 'offset=1', 'offset=25&offset=25', 'offset=100025', 'anything=1']) assert.equal(labOffset(query), null);
});
