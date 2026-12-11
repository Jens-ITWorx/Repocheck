import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { ARTIFACT_EVIDENCE_GAPS, type ArtifactEvidence } from '../lib/artifact-evidence.ts';
import { artifactEvidenceUploadRequest, matchesArtifactEvidenceUpload, reviewArtifactEvidenceUpload, type ArtifactEvidenceUploadDocument, type ArtifactEvidenceUploadReview } from '../lib/artifact-evidence-upload.ts';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const SHA = `sha256:${'a'.repeat(64)}`, OTHER = `sha256:${'b'.repeat(64)}`;
const binding = { organisationId: id(1), artifactDigest: SHA, provenanceId: id(2) };
const NOW = Date.parse('2026-11-08T12:00:10.000Z');
const canonical = (v: unknown): string => Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v !== null && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(',')}}` : JSON.stringify(v);
const hash = (text: string) => `sha256:${createHash('sha256').update(text).digest('hex')}`;
function document(): ArtifactEvidenceUploadDocument { return { schemaVersion: 'artifact-test-evidence-v1', artifactDigest: SHA, repositoryId: id(3), repositoryRevisionId: id(4), provenanceId: id(2), executionId: id(5), startedAt: '2026-11-08T12:00:00Z', finishedAt: '2026-11-08T12:00:01.123456+00:00', suiteVersionDigest: OTHER, cases: [{ caseId: 'functional.health', outcome: 'passed' }, { caseId: 'security.traversal', outcome: 'failed' }, { caseId: 'functional.error', outcome: 'error' }, { caseId: 'functional.skipped', outcome: 'skipped' }] }; }
function encode(v: unknown) { return new TextEncoder().encode(JSON.stringify(v)); }
async function review(d: unknown = document()) { return reviewArtifactEvidenceUpload(encode(d), binding, NOW); }
function record(value: ArtifactEvidenceUploadReview): ArtifactEvidence {
  const d = value.document;
  return { schemaVersion: 'artifact-evidence-v1', recordId: id(6), organisationId: id(1), artifactDigest: SHA, evidenceId: id(7), provenanceId: id(2), repositoryId: d.repositoryId, repositoryRevisionId: d.repositoryRevisionId, commitSha: 'a'.repeat(40), executionId: d.executionId, startedAt: value.normalizedStartedAt, finishedAt: value.normalizedFinishedAt, suiteVersionDigest: d.suiteVersionDigest, counts: { ...value.counts }, authority: 'authenticated_registration_claim', statementDigest: value.statementDigest, metadataDigest: OTHER, createdBy: { actorType: 'user', actorId: id(8) }, createdAt: '2026-11-08T12:00:02.000000Z', gaps: ARTIFACT_EVIDENCE_GAPS.map(g => ({ ...g })) };
}

test('real UTF-8 review retains original bytes/text while canonical hashing keeps original timestamp strings', async () => {
  const d = document(), original = JSON.stringify(d, null, 2).replaceAll('\n', '\r\n') + '\r\n';
  const value = await reviewArtifactEvidenceUpload(new TextEncoder().encode(original), binding, NOW); assert.ok(value);
  assert.equal(value.statementUTF8, original); assert.equal(value.rawDigest, hash(original));
  assert.equal(value.statementDigest, hash(canonical(d))); assert.notEqual(value.statementDigest, value.rawDigest);
  assert.equal(value.document.startedAt, '2026-11-08T12:00:00Z');
  assert.equal(value.normalizedStartedAt, '2026-11-08T12:00:00.000000Z'); assert.equal(value.normalizedFinishedAt, '2026-11-08T12:00:01.123456Z');
  assert.deepEqual(value.counts, { total: 4, passed: 1, failed: 1, error: 1, skipped: 1 });
  const empty = document(); empty.cases = []; assert.equal((await review(empty))?.counts.total, 0);
});

test('schema, exact artifact/provenance/source identities and bounded ASCII cases reject expanded claims', async () => {
  const d = document();
  for (const bad of [
    { ...d, schemaVersion: 'signed-evidence' }, { ...d, independentlyVerified: true }, { ...d, artifactDigest: OTHER }, { ...d, provenanceId: id(9) },
    { ...d, repositoryId: id(3) + '\n' }, { ...d, repositoryRevisionId: '../revision' }, { ...d, suiteVersionDigest: OTHER.toUpperCase() },
    { ...d, cases: [d.cases[0], d.cases[0]] }, { ...d, cases: [{ caseId: 'case', outcome: 'clean' }] },
    ...['https://example.org', 'a\n', 'a\r', 'a\u2028', '-leading', 'café', 'a'.repeat(129)].map(caseId => ({ ...d, cases: [{ caseId, outcome: 'passed' }] })),
    { ...d, cases: [{ caseId: 'case', outcome: 'passed', output: 'private log' }] },
    { ...d, cases: [{ caseId: { nested: ['bad'] }, outcome: 'passed' }] },
  ]) assert.equal(await review(bad), null);
  assert.equal(await reviewArtifactEvidenceUpload(encode(d), { ...binding, organisationId: 'bad' }, NOW), null);
});

test('common UTC-zero ISO spellings normalize response echoes without changing the statement, with ordered nonfuture bounds', async () => {
  for (const [input, normalized] of [
    ['2026-11-08T12:00:01Z', '2026-11-08T12:00:01.000000Z'],
    ['2026-11-08T12:00:01.1+00:00', '2026-11-08T12:00:01.100000Z'],
    ['2026-11-08T12:00:01.123456Z', '2026-11-08T12:00:01.123456Z'],
    ['2026-11-08T12:00+0000', '2026-11-08T12:00:00.000000Z'],
    ['2026-11-08T12:00:01,12+00:00', '2026-11-08T12:00:01.120000Z'],
  ]) { const d = { ...document(), finishedAt: input }; const value = await review(d); assert.ok(value); assert.equal(value.normalizedFinishedAt, normalized); assert.equal(value.statementDigest, hash(canonical(d))); }
  for (const finishedAt of ['2026-11-08T12:00:01+01:00', '2026-11-08T12:00:01', '2026-11-08T12:00:01Z\n', '2026-02-30T12:00:01Z', '2026-11-08T12:00:01.1234567Z', '2026-11-08T11:59:59Z', '2026-11-08T12:00:10.001000Z']) assert.equal(await review({ ...document(), finishedAt }), null);
});

test('10,000 cases use the producer-specific canonical bound; oversized, malformed UTF-8 and non-JSON inputs fail', async () => {
  const d = document(); d.cases = Array.from({ length: 10000 }, (_, n) => ({ caseId: `case.${n}`, outcome: 'passed' }));
  const value = await review(d); assert.ok(value); assert.equal(value.counts.total, 10000); assert.equal(value.statementDigest, hash(canonical(d)));
  d.cases.push({ caseId: 'case.10000', outcome: 'passed' }); assert.equal(await review(d), null);
  for (const bytes of [new Uint8Array(), new Uint8Array(1048577).fill(32), new Uint8Array([0xc3, 0x28]), new TextEncoder().encode('<xml/>'), new TextEncoder().encode('\ufeff' + JSON.stringify(document()))]) assert.equal(await reviewArtifactEvidenceUpload(bytes, binding, NOW), null);
  const exact = JSON.stringify(document()).padEnd(1048576, ' '); assert.ok(await reviewArtifactEvidenceUpload(new TextEncoder().encode(exact), binding, NOW));
});

test('upload keeps exact original JSON including duplicate keys for strict server rejection and stable retries', async () => {
  const raw = JSON.stringify(document()).replace('"cases":', '"cases":[],"cases":');
  const value = await reviewArtifactEvidenceUpload(new TextEncoder().encode(raw), binding, NOW); assert.ok(value); // Provisional local preview, never a registration proof.
  const first = artifactEvidenceUploadRequest(id(10), id(2), value);
  assert.equal(first.statementUTF8, raw); assert.deepEqual(Object.keys(first).sort(), ['provenanceId', 'requestId', 'schemaVersion', 'statementUTF8']);
  assert.deepEqual(artifactEvidenceUploadRequest(id(10), id(2), value), first);
  assert.throws(() => artifactEvidenceUploadRequest(id(10) + '\n', id(2), value));
  assert.throws(() => artifactEvidenceUploadRequest(id(10), id(9), value));
});

test('only a strict accepted record echoing the exact statement/source/counts and current authenticated issuer matches', async () => {
  const value = await review(); assert.ok(value); const accepted = record(value);
  assert.equal(matchesArtifactEvidenceUpload(accepted, value, binding, id(8)), true);
  for (const bad of [
    { ...accepted, repositoryId: id(9) }, { ...accepted, repositoryRevisionId: id(9) }, { ...accepted, executionId: id(9) },
    { ...accepted, suiteVersionDigest: SHA }, { ...accepted, statementDigest: OTHER }, { ...accepted, artifactDigest: OTHER }, { ...accepted, provenanceId: id(9) },
    { ...accepted, startedAt: '2026-11-08T12:00:00.000001Z' }, { ...accepted, finishedAt: '2026-11-08T12:00:01.123455Z' },
    { ...accepted, counts: { ...accepted.counts, passed: 0, failed: 2 } },
    { ...accepted, authority: 'independently_verified' }, { ...accepted, createdBy: { actorType: 'service', actorId: id(8) } },
    { ...accepted, gaps: [] }, { ...accepted, evidenceId: 'bad' }, { ...accepted, metadataDigest: 'bad' }, { ...accepted, commitSha: 'main' },
    { ...accepted, rawUrl: 'private' },
  ]) assert.equal(matchesArtifactEvidenceUpload(bad, value, binding, id(8)), false);
  assert.equal(matchesArtifactEvidenceUpload(accepted, value, binding, id(9)), false);
  assert.equal(matchesArtifactEvidenceUpload(accepted, value, { ...binding, organisationId: id(9) }, id(8)), false);
});
