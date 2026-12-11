import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { ARTIFACT_EVIDENCE_GAPS, canonicalEvidence } from '../lib/artifact-evidence.ts';
import { fetchPassportSupplementExport } from '../lib/api.ts';
import { passportSupplementListPath, passportSupplementPage, passportSupplementPath, passportSupplementRequest, readPassportSupplement, readPassportSupplementList, readPassportSupplementSelection, verifyPassportSupplement, verifyPassportSupplementExport } from '../lib/passport-supplements.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const THIRD = 'a1234567-b123-4123-8123-a123456789ad';
const HASH = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-16T12:00:00.000001Z';
const binding = { passportId: ID, passportManifestDigest: HASH, artifactDigest: HASH, organisationId: ID, evaluationId: OTHER, provenanceId: THIRD };
function fixture() {
  const record = { schemaVersion: 'artifact-evidence-v1', recordId: OTHER, organisationId: ID, artifactDigest: HASH, evidenceId: THIRD, provenanceId: THIRD, repositoryId: ID, repositoryRevisionId: OTHER, commitSha: 'b'.repeat(40), executionId: OTHER,
    startedAt: '2026-11-16T11:00:00.000000Z', finishedAt: '2026-11-16T11:01:00.000001Z', suiteVersionDigest: HASH, counts: { total: 1, passed: 0, failed: 1, error: 0, skipped: 0 }, authority: 'authenticated_registration_claim', statementDigest: HASH, metadataDigest: HASH, createdBy: { actorType: 'service', actorId: OTHER }, createdAt: TIME, gaps: ARTIFACT_EVIDENCE_GAPS.map(v => ({ ...v })) };
  const manifest = { schemaVersion: 'security-passport-supplement-manifest-v1', organisationId: ID, artifactDigest: HASH, passport: { passportId: ID, manifestDigest: HASH, evaluationId: OTHER }, issuance: { supplementId: THIRD, createdAt: TIME, createdBy: { actorType: 'user', actorId: ID } }, artifactEvidence: record,
    evidenceReferences: [{ evidenceId: THIRD, digest: HASH, sizeBytes: 512, evidenceClass: 'attestation' }], rawEvidenceAvailability: { state: 'verified_at_issue', verifiedAt: TIME }, authority: 'authenticated_registration_claim', gaps: ARTIFACT_EVIDENCE_GAPS.map(v => ({ ...v })) };
  return { schemaVersion: 'security-passport-supplement-v1', supplementId: THIRD, passportId: ID, organisationId: ID, artifactDigest: HASH, passportManifestDigest: HASH, createdAt: TIME, createdBy: { actorType: 'user', actorId: ID }, manifestDigest: `sha256:${createHash('sha256').update(canonicalEvidence(manifest)).digest('hex')}`, manifest };
}

test('supplement binds exact historical parent, provenance, issuer and attestation without granting independent trust', async () => {
  const raw = fixture(); const value = readPassportSupplement(raw, binding, THIRD); assert.ok(value);
  assert.equal(await verifyPassportSupplement(value), true);
  assert.equal(value.manifest.artifactEvidence.counts.failed, 1);
  for (const expected of [{ ...binding, organisationId: OTHER }, { ...binding, evaluationId: THIRD }, { ...binding, provenanceId: OTHER }, { ...binding, provenanceId: null }]) assert.equal(readPassportSupplement(raw, expected), null);
  for (const manifest of [{ ...raw.manifest, authority: 'verified' }, { ...raw.manifest, gaps: [] }, { ...raw.manifest, evidenceReferences: [] }, { ...raw.manifest, evidenceReferences: [{ ...raw.manifest.evidenceReferences[0], evidenceId: ID }] }, { ...raw.manifest, issuance: { ...raw.manifest.issuance, createdBy: { actorType: 'service', actorId: ID } } }]) assert.equal(readPassportSupplement({ ...raw, manifest }, binding), null);
});

test('a direct supplement link pins both manifests and rejects incomplete selectors', () => {
  const raw = fixture();
  const url = new URL(passportSupplementPage({ passportId: ID, manifestDigest: HASH }, raw), 'https://fixture.invalid');
  assert.equal(url.pathname, `/passports/${ID}`);
  assert.equal(url.hash, '#passport-supplements-title');
  assert.equal(url.searchParams.get('manifestDigest'), HASH);
  const selection = readPassportSupplementSelection(url.searchParams.get('supplementId'), url.searchParams.get('supplementManifestDigest'));
  assert.deepEqual(selection, { supplementId: THIRD, manifestDigest: raw.manifestDigest });
  assert.ok(selection);
  assert.ok(readPassportSupplement(raw, binding, selection.supplementId, selection.manifestDigest));
  assert.equal(readPassportSupplement(raw, binding, selection.supplementId, HASH), null);
  assert.equal(readPassportSupplementSelection(THIRD, undefined), null);
  assert.equal(readPassportSupplementSelection([THIRD, THIRD], raw.manifestDigest), null);
  assert.equal(readPassportSupplementSelection(undefined, undefined), undefined);
});

test('supplement download checks canonical envelope, manifest digest, duplicate keys, BOM and exact selected record', async () => {
  const raw = fixture(); const value = readPassportSupplement(raw, binding); assert.ok(value);
  const bytes = (text: string) => new TextEncoder().encode(text);
  assert.equal(await verifyPassportSupplementExport(bytes(canonicalEvidence(raw)), value, binding), true);
  for (const text of [JSON.stringify(raw), canonicalEvidence(raw) + '\n', '\ufeff' + canonicalEvidence(raw), canonicalEvidence(raw).replace('{', '{"supplementId":"' + THIRD + '",')]) assert.equal(await verifyPassportSupplementExport(bytes(text), value, binding), false);
  const wrong = readPassportSupplement({ ...raw, manifestDigest: HASH }, binding); assert.ok(wrong);
  assert.equal(await verifyPassportSupplement(wrong), false);
  assert.equal(await verifyPassportSupplementExport(bytes(canonicalEvidence({ ...raw, manifestDigest: HASH })), value, binding), false);
});

test('supplement history and fixed paths preserve parent scope and explicit stable requests', () => {
  const raw = fixture();
  const summary = { supplementId: THIRD, passportId: ID, artifactDigest: HASH, createdAt: TIME, manifestDigest: raw.manifestDigest };
  const list = { schemaVersion: 'security-passport-supplement-list-v1', organisationId: ID, items: [summary], nextOffset: null };
  assert.ok(readPassportSupplementList(list, binding));
  assert.equal(readPassportSupplementList({ ...list, items: [summary, summary] }, binding), null);
  assert.equal(readPassportSupplementList({ ...list, organisationId: OTHER }, binding), null);
  assert.equal(readPassportSupplementList({ ...list, nextOffset: 25 }, binding), null);
  assert.equal(readPassportSupplementList({ ...list, items: [{ ...summary, passportId: OTHER }] }, binding), null);
  assert.equal(passportSupplementPath(ID, THIRD), `/api/v1/passports/${ID}/supplements/${THIRD}`);
  assert.equal(passportSupplementListPath(ID, 25), `/api/v1/passports/${ID}/supplements?limit=25&offset=25`);
  assert.deepEqual(passportSupplementRequest(ID, OTHER), { schemaVersion: 'security-passport-supplement-request-v1', requestId: ID, artifactEvidenceId: OTHER });
  assert.throws(() => passportSupplementPath(ID + '\n'));
  assert.throws(() => passportSupplementRequest(ID, '../' + OTHER));
});

test('supplement binary transport refuses wider paths before network access', async () => {
  for (const path of [passportSupplementPath(ID, THIRD), `${passportSupplementPath(ID, THIRD)}/export?raw=true`, `${passportSupplementPath(ID, THIRD)}/export\n`, `/api/v1/passports/${ID}/evidence-snapshots/${THIRD}/export`]) await assert.rejects(fetchPassportSupplementExport(path, { kind: 'token', token: 'test' }), { code: 'INVALID_API_PATH' });
});
