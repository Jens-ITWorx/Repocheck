import assert from 'node:assert/strict';
import { test } from 'node:test';
import { FUNCTIONAL_CASES, SECURITY_CASES } from '../lib/agent-lab.ts';
import { LAB_EXECUTION_LIMITS } from '../lib/lab-execution.ts';
import { decodeLabAdminJSON, LAB_NATIVE_CHECKS, labQualificationRevokePath, matchesLabQualificationImport, matchesLabQualificationRevocation, readLabQualification, readLabQualificationEnvelope, readLabQualifications, reviewLabProfileJSON, reviewLabQualificationJSON } from '../lib/lab-qualification.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const SHA = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-08T12:00:00.000001Z', EXPIRES = '2026-12-08T12:00:00.000001Z';
function manifest() { return { schemaVersion: 'lab-executor-manifest-v1', profileName: 'python-http-upload-isolated-v1', commandTemplateVersion: 'lab-upload-relay-v1', isolationProfile: 'docker-runsc-separated-v1', candidateImageReference: `example.invalid/candidate@${SHA}`, evaluatorImageReference: `example.invalid/evaluator@sha256:${'b'.repeat(64)}`, executorArtifactDigest: SHA, relayArtifactDigest: SHA, evaluatorArtifactDigest: SHA, isolationEnvironmentDigest: SHA, functionalSuite: { suiteId: 'python-http-upload-functional-v1', version: 1, digest: 'sha256:a675a2df636172423f52d7538640718c761c05b38e3523f3fb279ce4dc783a3e', caseIds: [...FUNCTIONAL_CASES] }, securitySuite: { suiteId: 'python-http-upload-security-v1', version: 1, digest: 'sha256:f1dbdd8f76ee68d412a541d4fa4e72a45cbed8eb885fd315ba0da1ca176de388', caseIds: [...SECURITY_CASES] }, scoringVersion: 'lab-case-counts-v1', limits: { ...LAB_EXECUTION_LIMITS } }; }
function envelope() { return { schemaVersion: 'lab-qualification-envelope-v1', keyId: 'native-issuer-1', algorithm: 'ed25519', payload: { schemaVersion: 'lab-native-qualification-v1', qualificationId: id(2), organisationId: id(1), manifestDigest: SHA, profileDigest: SHA, executorArtifactDigest: SHA, relayArtifactDigest: SHA, evaluatorArtifactDigest: SHA, isolationEnvironmentDigest: SHA, isolationProfile: 'docker-runsc-separated-v1', platform: 'linux-amd64', executedAt: TIME, expiresAt: EXPIRES, evidenceReferences: [{ evidenceId: id(3), sha256: SHA, sizeBytes: 123 }], checks: Object.fromEntries(LAB_NATIVE_CHECKS.map(key => [key, true])) }, signature: 'A'.repeat(86) }; }
function qualification() { return { schemaVersion: 'lab-execution-qualification-v1', qualificationId: id(2), profileId: id(4), profileDigest: SHA, manifestDigest: SHA, executedAt: TIME, expiresAt: EXPIRES, revokedAt: null as string | null, active: false }; }

test('profile review accepts only exact bounded manifests or registration bodies without credentials', async () => {
  const raw = manifest(), direct = await reviewLabProfileJSON(JSON.stringify(raw));
  assert.ok(direct);
  assert.deepEqual(direct.body.manifest, raw);
  assert.match(direct.manifestDigest, /^sha256:[0-9a-f]{64}$/);
  assert.deepEqual(await reviewLabProfileJSON(JSON.stringify({ schemaVersion: 'lab-execution-profile-register-v1', manifest: raw })), direct);
  for (const bad of [
    { ...raw, privateKey: 'PRIVATE_ISSUER_KEY' }, { ...raw, limits: { ...raw.limits, maximumPids: 1024 } },
    { ...raw, candidateImageReference: 'image:latest' }, { ...raw, evaluatorImageReference: raw.candidateImageReference },
    { schemaVersion: 'lab-execution-profile-register-v1', manifest: raw, executorCredential: 'secret' },
  ]) assert.equal(await reviewLabProfileJSON(JSON.stringify(bad)), null);
  assert.equal(await reviewLabProfileJSON(JSON.stringify(raw).replace('"limits":', '"limits":{},"limits":')), null);
});

test('native qualification preflight binds exact organisation, fixed checks, digests and microsecond lifetime', () => {
  const raw = envelope(), reviewed = reviewLabQualificationJSON(JSON.stringify(raw), id(1));
  assert.ok(reviewed);
  assert.deepEqual(reviewed.body.envelope, raw);
  // This deliberately meaningless signature can pass structural review; only
  // the server may verify its signature, native evidence and issuer purpose.
  assert.equal(Object.hasOwn(reviewed, 'signatureVerified'), false);
  assert.ok(reviewLabQualificationJSON(JSON.stringify({ schemaVersion: 'lab-execution-qualification-import-v1', envelope: raw }), id(1)));
  assert.equal(readLabQualificationEnvelope(raw, id(9)), null);
  for (const bad of [
    { ...raw, privateKey: 'never-accepted' }, { ...raw, algorithm: 'none' }, { ...raw, signature: 'A'.repeat(85) },
    { ...raw, payload: { ...raw.payload, profileDigest: `sha256:${'b'.repeat(64)}` } },
    { ...raw, payload: { ...raw.payload, executedAt: TIME + '\n' } },
    { ...raw, payload: { ...raw.payload, expiresAt: '2026-12-08T12:00:00.000002Z' } },
    { ...raw, payload: { ...raw.payload, expiresAt: TIME } },
    { ...raw, payload: { ...raw.payload, platform: 'windows-amd64' } },
    { ...raw, payload: { ...raw.payload, checks: { ...raw.payload.checks, hostCrashBounded: false } } },
    { ...raw, payload: { ...raw.payload, checks: { ...raw.payload.checks, selfApproved: true } } },
    { ...raw, payload: { ...raw.payload, evidenceReferences: [] } },
    { ...raw, payload: { ...raw.payload, evidenceReferences: [raw.payload.evidenceReferences[0], raw.payload.evidenceReferences[0]] } },
    { ...raw, payload: { ...raw.payload, evidenceReferences: [{ ...raw.payload.evidenceReferences[0], sizeBytes: '123' }] } },
  ]) assert.equal(reviewLabQualificationJSON(JSON.stringify(bad), id(1)), null);
});

test('local JSON rejects duplicate escaped keys, over-budget or invalid UTF8, and unknown private data', () => {
  const raw = JSON.stringify(envelope());
  assert.equal(reviewLabQualificationJSON(raw.replace('"keyId":', '"keyId":"old","key\\u0049d":'), id(1)), null);
  assert.equal(reviewLabQualificationJSON(raw + ' trailing', id(1)), null);
  assert.equal(reviewLabQualificationJSON(' '.repeat(65537), id(1)), null);
  assert.equal(decodeLabAdminJSON(new Uint8Array([0xff])), null);
  assert.equal(decodeLabAdminJSON(new Uint8Array(65537)), null);
  assert.equal(decodeLabAdminJSON(new Uint8Array()), null);
  assert.equal(decodeLabAdminJSON(new TextEncoder().encode(raw)), raw);
  assert.equal(reviewLabQualificationJSON(JSON.stringify({ schemaVersion: 'lab-execution-qualification-import-v1', envelope: envelope(), issuerPrivateKey: 'secret' }), id(1)), null);
});

test('qualification reads keep retained inactive metadata and bounded tenant-scoped pagination', () => {
  assert.ok(readLabQualification(qualification()));
  assert.ok(readLabQualification({ ...qualification(), active: true }));
  assert.ok(readLabQualification({ ...qualification(), revokedAt: TIME, active: false }));
  for (const bad of [{ ...qualification(), revokedAt: TIME, active: true }, { ...qualification(), active: 'true' }, { ...qualification(), expiresAt: TIME }, { ...qualification(), profileId: 'invalid' }, { ...qualification(), executorCredential: 'secret' }]) assert.equal(readLabQualification(bad), null);
  const list = { schemaVersion: 'lab-execution-qualification-list-v1', organisationId: id(1), items: [qualification()], nextOffset: null };
  assert.ok(readLabQualifications(list, id(1), 0));
  assert.equal(readLabQualifications(list, id(9), 0), null);
  assert.equal(readLabQualifications({ ...list, items: [qualification(), qualification()] }, id(1), 0), null);
  assert.equal(readLabQualifications({ ...list, nextOffset: 25 }, id(1), 0), null);
  const items = Array.from({ length: 25 }, (_, n) => ({ ...qualification(), qualificationId: id(n + 100) }));
  assert.ok(readLabQualifications({ ...list, items, nextOffset: 50 }, id(1), 25));
});

test('import and revoke acknowledgements bind reviewed qualification identity and a scoped one-time credential', () => {
  const review = reviewLabQualificationJSON(JSON.stringify(envelope()), id(1))!;
  const raw = { schemaVersion: 'lab-execution-qualification-imported-v1', qualification: qualification(), executorCredential: `vwle_${'a'.repeat(43)}` };
  assert.ok(matchesLabQualificationImport(raw, review));
  assert.ok(matchesLabQualificationImport({ ...raw, executorCredential: null }, review));
  for (const bad of [
    { ...raw, qualification: { ...qualification(), qualificationId: id(99) } },
    { ...raw, qualification: { ...qualification(), profileDigest: `sha256:${'b'.repeat(64)}` } },
    { ...raw, qualification: { ...qualification(), expiresAt: '2026-12-07T12:00:00.000001Z' } },
    { ...raw, executorCredential: `vwci_${'a'.repeat(43)}` }, { ...raw, executorCredential: `vwle_${'a'.repeat(44)}` },
    { ...raw, publicKey: 'unexpected' },
  ]) assert.equal(matchesLabQualificationImport(bad, review), null);
  const prior = readLabQualification(qualification())!;
  assert.ok(matchesLabQualificationRevocation({ ...qualification(), revokedAt: TIME }, prior));
  assert.equal(matchesLabQualificationRevocation({ ...qualification(), revokedAt: TIME, active: true }, prior), null);
  assert.equal(matchesLabQualificationRevocation({ ...qualification(), revokedAt: TIME, profileId: id(99) }, prior), null);
  assert.equal(labQualificationRevokePath(id(2)), `/api/v1/lab/execution-qualifications/${id(2)}/revoke`);
  assert.equal(labQualificationRevokePath(id(2) + '/../../anything'), null);
});
