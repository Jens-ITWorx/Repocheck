import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ARTIFACT_EVIDENCE_GAPS, artifactEvidenceListPath, artifactEvidenceRequest, provenanceArtifactEvidenceHref, readArtifactEvidence, readArtifactEvidenceList, readArtifactEvidenceSelection, readSelectedArtifactEvidence } from '../lib/artifact-evidence.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const HASH = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-16T12:00:00.000001Z';
function fixture() {
  return { schemaVersion: 'artifact-evidence-v1', recordId: ID, organisationId: ID, artifactDigest: HASH, evidenceId: OTHER, provenanceId: ID, repositoryId: ID, repositoryRevisionId: OTHER, commitSha: 'b'.repeat(40), executionId: OTHER,
    startedAt: '2026-11-16T11:00:00.000000Z', finishedAt: '2026-11-16T11:01:00.000001Z', suiteVersionDigest: HASH, counts: { total: 4, passed: 1, failed: 1, error: 1, skipped: 1 }, authority: 'authenticated_registration_claim', statementDigest: HASH, metadataDigest: HASH, createdBy: { actorType: 'service', actorId: OTHER }, createdAt: TIME, gaps: ARTIFACT_EVIDENCE_GAPS.map(v => ({ ...v })) };
}
const binding = { organisationId: ID, artifactDigest: HASH, provenanceId: ID };

test('artifact metadata binds source, tenant, artifact and provenance while keeping both independent-proof gaps', () => {
  const raw = fixture(); const value = readArtifactEvidence(raw, binding, ID);
  assert.ok(value); assert.equal(value.counts.failed, 1); assert.equal(value.createdBy.actorType, 'service');
  assert.equal(readArtifactEvidence(raw, { ...binding, organisationId: OTHER }), null);
  assert.equal(readArtifactEvidence(raw, { ...binding, provenanceId: OTHER }), null);
  assert.equal(readArtifactEvidence(raw, binding, OTHER), null);
  for (const changed of [{ authority: 'verified' }, { rawPayload: 'secret' }, { cases: [] }, { gaps: [] }, { commitSha: 'b'.repeat(40) + '\n' }, { counts: { ...raw.counts, total: 0 } }]) assert.equal(readArtifactEvidence({ ...raw, ...changed }, binding), null);
});

test('artifact timestamps and bounds refuse malformed calendar dates, impossible intervals and unbound totals', () => {
  const raw = fixture();
  for (const changed of [{ createdAt: '2026-02-30T00:00:00.000001Z' }, { startedAt: TIME }, { finishedAt: '2027-01-01T00:00:00.000000Z' }, { counts: { total: 10001, passed: 10001, failed: 0, error: 0, skipped: 0 } }, { createdBy: { actorType: 'agent', actorId: ID } }]) assert.equal(readArtifactEvidence({ ...raw, ...changed }, binding), null);
  assert.ok(readArtifactEvidence({ ...raw, commitSha: 'c'.repeat(64) }, binding));
});

test('exact provenance claim links pin both the record and its metadata digest', () => {
  const href = provenanceArtifactEvidenceHref(ID, fixture());
  assert.ok(href);
  const url = new URL(href, 'https://fixture.invalid');
  assert.equal(url.pathname, `/provenance/${ID}`);
  const selected = readArtifactEvidenceSelection(url.searchParams);
  assert.deepEqual(selected, { recordId: ID, metadataDigest: HASH });
  assert.ok(selected);
  assert.ok(readSelectedArtifactEvidence(fixture(), binding, selected));
  const changed = `sha256:${'c'.repeat(64)}`;
  assert.equal(readSelectedArtifactEvidence({ ...fixture(), metadataDigest: changed }, binding, selected), null);
  assert.equal(readSelectedArtifactEvidence(fixture(), { ...binding, provenanceId: OTHER }, selected), null);
  assert.equal(readArtifactEvidenceSelection(new URLSearchParams()), undefined);
  url.searchParams.append('artifactEvidenceId', ID);
  assert.equal(readArtifactEvidenceSelection(url.searchParams), null);
  assert.equal(provenanceArtifactEvidenceHref(ID, { ...selected, metadataDigest: HASH + '\n' }), null);
});

test('artifact pagination is bounded and exact request bodies retain stable UUIDs', () => {
  const list = { schemaVersion: 'artifact-evidence-list-v1', provenanceId: ID, items: [fixture()], nextOffset: null };
  assert.ok(readArtifactEvidenceList(list, binding));
  assert.equal(readArtifactEvidenceList({ ...list, items: [] }, { ...binding, provenanceId: OTHER }), null);
  assert.equal(readArtifactEvidenceList({ ...list, items: [{ ...fixture(), provenanceId: OTHER }] }, binding), null);
  assert.equal(readArtifactEvidenceList({ ...list, items: [fixture(), fixture()] }, binding), null);
  assert.equal(readArtifactEvidenceList({ ...list, nextOffset: 25 }, binding), null);
  assert.equal(readArtifactEvidenceList({ ...list, extra: true }, binding), null);
  assert.equal(artifactEvidenceListPath(HASH, 25), `/api/v1/artifact-evidence?artifactDigest=${encodeURIComponent(HASH)}&limit=25&offset=25`);
  assert.equal(new URL(artifactEvidenceListPath(HASH, 25, ID), 'http://web.local').searchParams.get('provenanceId'), ID);
  assert.deepEqual(artifactEvidenceRequest(ID, OTHER, ID), { schemaVersion: 'artifact-evidence-registration-v1', requestId: ID, evidenceId: OTHER, provenanceId: ID });
  assert.throws(() => artifactEvidenceRequest(ID + '\n', OTHER, ID));
  assert.throws(() => artifactEvidenceListPath(HASH, -1));
});
