import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { passportEvidenceListPath, passportEvidencePage, passportEvidencePath, passportEvidenceRequest, readPassportEvidenceList, readPassportEvidenceSelection, readPassportEvidenceSnapshot, verifyPassportEvidenceSnapshot, verifyPassportEvidenceExport, PASSPORT_EVIDENCE_MAX_BYTES } from '../lib/passport-evidence.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const THIRD = 'a1234567-b123-4123-8123-a123456789ad';
const HASH = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-08T12:00:00.000001Z';
const subject = { organisationId: ID, passportId: ID, passportManifestDigest: HASH, artifactDigest: HASH };
const binding = { ...subject, evaluationId: ID };
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') return `{${Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(',')}}`;
  return JSON.stringify(value);
}
function hash(value: unknown): string { return `sha256:${createHash('sha256').update(canonical(value)).digest('hex')}`; }
function seal<T extends { manifest: unknown }>(value: T) { return { ...value, manifestDigest: hash(value.manifest) }; }
function fixture() {
  const createdBy = { actorType: 'user' as const, actorId: ID };
  return seal({ schemaVersion: 'security-passport-evidence-snapshot-v1', ...subject, snapshotId: OTHER, createdAt: TIME, createdBy,
    manifest: { schemaVersion: 'security-passport-evidence-manifest-v1', organisationId: ID, artifactDigest: HASH,
      passport: { passportId: ID, manifestDigest: HASH, evaluationId: ID }, issuance: { snapshotId: OTHER, createdAt: TIME, createdBy },
      rawEvidenceAvailability: { state: 'verified_at_issue', verifiedAt: TIME }, evidenceReferences: [], provenance: null,
      build: { state: 'unknown' }, materials: { state: 'unknown' }, gaps: [
        { section: 'source', reason: 'not_retained_source_binding' }, { section: 'tests', reason: 'no_retained_attributable_test_model' },
        ...['provenance', 'build', 'materials'].map(section => ({ section, reason: 'no_retained_provenance' })),
        { section: 'evidence', reason: 'no_retained_evidence_references' },
      ],
    },
  });
}
function provenanceFixture() {
  const base = fixture();
  const trust = { provenanceId: THIRD, evidenceId: ID, statementDigest: HASH, evidenceDigest: HASH, subjectBinding: 'statement_subject', builderIdDigest: HASH,
    verificationId: null, verificationResult: null, signatureValid: false, verifiedAt: null, verifierVersion: null, trustRootId: null, keyId: null, rootState: null, rootBuilderAllowed: false, rootKeyMatches: false };
  return seal({ ...base, manifest: { ...base.manifest,
    evidenceReferences: [{ evidenceId: ID, digest: HASH, sizeBytes: 42, evidenceClass: 'provenance' }],
    provenance: { provenanceId: THIRD, evidenceId: ID, statementDigest: HASH, subjectBinding: 'statement_subject', predicateType: 'https://slsa.dev/provenance/v1', parserVersion: 'provenance-v1', trust },
    build: { state: 'retained', authority: 'provenance_claims', builderIdDigest: HASH, buildTypeDigest: null, invocationIdDigest: null, startedAt: TIME, finishedAt: TIME },
    materials: { state: 'retained', authority: 'provenance_claims', count: 1, truncated: false, items: [{ uriDigest: HASH, sha256: null }] },
    gaps: [{ section: 'source', reason: 'not_retained_source_binding' }, { section: 'tests', reason: 'no_retained_attributable_test_model' }, { section: 'trust', reason: 'retained_signature_not_trusted' }],
  } });
}

test('evidence snapshot links pin the original Passport and exact retained snapshot', () => {
  const raw = fixture();
  const url = new URL(passportEvidencePage({ passportId: ID, manifestDigest: HASH }, raw), 'https://fixture.invalid');
  assert.equal(url.pathname, `/passports/${ID}`);
  assert.equal(url.searchParams.get('manifestDigest'), HASH);
  assert.equal(url.hash, '#passport-evidence-title');
  assert.deepEqual(readPassportEvidenceSelection(url.searchParams.get('evidenceSnapshotId'), url.searchParams.get('evidenceManifestDigest')), {
    snapshotId: OTHER, manifestDigest: raw.manifestDigest,
  });
  assert.equal(readPassportEvidenceSelection(undefined, undefined), undefined);
  assert.equal(readPassportEvidenceSelection(OTHER, undefined), null);
  assert.equal(readPassportEvidenceSelection([OTHER, OTHER], raw.manifestDigest), null);
  assert.equal(readPassportEvidenceSelection(OTHER, [raw.manifestDigest, raw.manifestDigest]), null);
  assert.ok(readPassportEvidenceSnapshot(raw, binding, OTHER, raw.manifestDigest));
  assert.equal(readPassportEvidenceSnapshot(raw, binding, OTHER, HASH), null);
});

test('evidence snapshot binds tenant, original Passport, actor, artifact and microsecond issuance', async () => {
  const raw = fixture();
  const read = readPassportEvidenceSnapshot(raw, binding, OTHER);
  assert.ok(read); assert.equal(read.createdAt, TIME); assert.equal(read.manifest.build.state, 'unknown');
  assert.equal(await verifyPassportEvidenceSnapshot(read), true);
  assert.equal(readPassportEvidenceSnapshot(raw, { ...binding, organisationId: OTHER }), null);
  const wrongEvaluation = seal({ ...raw, manifest: { ...raw.manifest, passport: { ...raw.manifest.passport, evaluationId: OTHER } } });
  assert.equal(readPassportEvidenceSnapshot(wrongEvaluation, binding), null);
  assert.equal(readPassportEvidenceSnapshot(raw, { ...binding, passportManifestDigest: `sha256:${'b'.repeat(64)}` }), null);
  assert.equal(readPassportEvidenceSnapshot(raw, binding, ID), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, createdBy: { actorType: 'service', actorId: ID } }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, issuance: { ...raw.manifest.issuance, createdAt: '2026-11-08T12:00:00.000002Z' } } }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, createdAt: '2026-02-30T12:00:00.000001Z' }, binding), null);
});

test('unknown source and tests cannot be presented without their explicit gaps', () => {
  const raw = fixture();
  for (const section of ['source', 'tests', 'build', 'materials', 'evidence']) {
    assert.equal(readPassportEvidenceSnapshot(seal({ ...raw, manifest: { ...raw.manifest, gaps: raw.manifest.gaps.filter(g => g.section !== section) } }), binding), null);
  }
  assert.equal(readPassportEvidenceSnapshot({ ...raw, rawPayload: 'hidden' }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, source: { state: 'verified' } } }, binding), null);
});

test('provenance claims retain nullable material identity and hash builder metadata', async () => {
  const raw = provenanceFixture(); const read = readPassportEvidenceSnapshot(raw, binding);
  assert.ok(read); assert.equal(await verifyPassportEvidenceSnapshot(read), true);
  assert.equal(read.manifest.materials.state, 'retained');
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, provenance: { ...raw.manifest.provenance, trust: { ...raw.manifest.provenance.trust, builderId: 'https://sensitive.invalid/path' } } } }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, build: { ...raw.manifest.build, authority: 'verified_build' } } }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, materials: { ...raw.manifest.materials, count: 2 } } }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, materials: { ...raw.manifest.materials, truncated: true } } }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, provenance: { ...raw.manifest.provenance, evidenceId: OTHER } } }, binding), null);
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, build: { ...raw.manifest.build, builderIdDigest: null } } }, binding), null);
});

test('verified reference set is unique, sorted and bounded to three objects and 16 MiB', () => {
  const raw = provenanceFixture(); const ref = raw.manifest.evidenceReferences[0];
  for (const refs of [[ref, ref], [{ ...ref, sizeBytes: 16 * 1024 * 1024 + 1 }], [{ ...ref, evidenceId: OTHER }, ref], [ref, { ...ref, evidenceId: OTHER, sizeBytes: 16 * 1024 * 1024 }]]) {
    assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, evidenceReferences: refs } }, binding), null);
  }
  assert.equal(readPassportEvidenceSnapshot({ ...raw, manifest: { ...raw.manifest, evidenceReferences: [{ ...ref, evidenceClass: 'secret_blob' }] } }, binding), null);
});

test('exports require exact canonical envelope bytes and unchanged manifest, with no duplicate keys or extra fields', async () => {
  const raw = fixture(); const read = readPassportEvidenceSnapshot(raw, binding); assert.ok(read);
  const bytes = (v: string) => new TextEncoder().encode(v);
  assert.equal(await verifyPassportEvidenceExport(bytes(canonical(raw)), read, binding), true);
  assert.equal(await verifyPassportEvidenceExport(bytes(canonical(raw)), read, { ...binding, evaluationId: OTHER }), false);
  assert.equal(await verifyPassportEvidenceExport(bytes(JSON.stringify(raw)), read, binding), false);
  assert.equal(await verifyPassportEvidenceExport(bytes(canonical(raw) + '\n'), read, binding), false);
  assert.equal(await verifyPassportEvidenceExport(bytes('\ufeff' + canonical(raw)), read, binding), false);
  assert.equal(await verifyPassportEvidenceExport(bytes(canonical(raw).replace('{', '{"snapshotId":"' + OTHER + '",')), read, binding), false);
  assert.equal(await verifyPassportEvidenceExport(bytes(canonical({ ...raw, createdBy: { actorType: 'user', actorId: THIRD } })), read, binding), false);
  assert.equal(await verifyPassportEvidenceExport(new Uint8Array(PASSPORT_EVIDENCE_MAX_BYTES + 1), read, binding), false);
  const tampered = readPassportEvidenceSnapshot({ ...raw, manifestDigest: HASH }, binding); assert.ok(tampered);
  assert.equal(await verifyPassportEvidenceSnapshot(tampered), false);
});

test('fixed paths, stable request UUIDs and list pagination reject cross-scope or malformed metadata', () => {
  assert.equal(passportEvidencePath(ID, OTHER), `/api/v1/passports/${ID}/evidence-snapshots/${OTHER}`);
  assert.equal(passportEvidenceListPath(ID, 25), `/api/v1/passports/${ID}/evidence-snapshots?limit=25&offset=25`);
  assert.deepEqual(passportEvidenceRequest(ID), { schemaVersion: 'security-passport-evidence-snapshot-request-v1', requestId: ID });
  for (const invalid of [ID + '\n', ID + '/export', '../' + ID]) assert.throws(() => passportEvidencePath(invalid));
  assert.throws(() => passportEvidenceListPath(ID, -1)); assert.throws(() => passportEvidenceRequest('not-a-uuid'));
  const item = { snapshotId: OTHER, passportId: ID, artifactDigest: HASH, createdAt: TIME, manifestDigest: HASH, verifiedEvidenceCount: 0, gapCount: 6 };
  const list = { schemaVersion: 'security-passport-evidence-snapshot-list-v1', organisationId: ID, items: [item], nextOffset: 25 };
  assert.ok(readPassportEvidenceList(list, binding));
  assert.equal(readPassportEvidenceList(list, binding, 25), null);
  assert.equal(readPassportEvidenceList({ ...list, organisationId: OTHER }, binding), null);
  assert.equal(readPassportEvidenceList({ ...list, items: [{ ...item, passportId: OTHER }] }, binding), null);
  assert.equal(readPassportEvidenceList({ ...list, items: [item, item] }, binding), null);
  assert.equal(readPassportEvidenceList({ ...list, items: [{ ...item, verifiedEvidenceCount: '0' }] }, binding), null);
});
