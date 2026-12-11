import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { issuePassportBody, passportCataloguePage, passportDetailPage, passportListPath, readPassport, readPassportCataloguePage, readPassportCatalogueReturn, readPassportManifestSelector, readPassports, verifyPassportExport, verifyPassportManifest, PASSPORT_SECTIONS } from '../lib/passports.ts';
import { RELEASE_RULES } from '../lib/releases.ts';
import { readEvidenceDigestSearch, readEvidenceMetadata, retainedEvidencePage } from '../lib/evidence-links.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const DIGEST = `sha256:${'7'.repeat(64)}`;
const HASH = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-11-07T12:00:00.000000Z';
function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted);
  if (value !== null && typeof value === 'object') return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => [key, sorted(item)]));
  return value;
}
function hash(value: unknown): string { return `sha256:${createHash('sha256').update(JSON.stringify(sorted(value))).digest('hex')}`; }
function fixture() {
  const definition = { schemaVersion: 'vulnweave-release-policy-v1', kind: 'release', version: 'release-v1', title: 'Production release policy',
    rules: Object.fromEntries(RELEASE_RULES.map(key => [key, { effect: key === 'provenance' || key === 'signature' ? 'off' : 'block', ...(key === 'evidence' ? { maxAgeHours: 168 } : key === 'sbom' || key === 'provenance' || key === 'signature' ? {} : { waivable: false }) }])) };
  const manifest = {
    schemaVersion: 'security-passport-manifest-v1', organisationId: ID, artifactDigest: DIGEST,
    issuance: { passportId: ID, createdAt: TIME, createdBy: { actorType: 'user', actorId: ID } },
    evaluation: {
      evaluationId: ID, artifactDigest: DIGEST, policy: { policyVersionId: ID, version: 'release-v1', title: 'Production release policy', origin: 'builtin', definitionDigest: hash(definition) }, activationSequence: 0,
      scanId: null, sbomId: null, evaluatedAt: TIME, evaluatedBy: { actorType: 'user', actorId: ID },
      decision: 'pass', preExceptionDecision: 'pass', inputDigest: HASH, evidenceDigest: HASH, evaluationDigest: HASH,
      input: { schemaVersion: 'release-input-v1', artifactDigest: DIGEST, asOf: TIME, scanId: null, scanCompletedAt: null, sbomId: null, findings: [], findingsTruncated: false },
      result: { schemaVersion: 'release-result-v1', decision: 'pass', preExceptionDecision: 'pass', rules: RELEASE_RULES.map(rule => {
        const off = rule === 'provenance' || rule === 'signature';
        return { rule, effect: off ? 'off' : 'block', assessed: !off, waivable: false, preExceptionOutcome: off ? 'off' : 'pass', outcome: off ? 'off' : 'pass', violationCount: 0, waivedCount: 0, violations: [], violationsTruncated: false };
      }) },
    }, policyDefinition: definition,
    sections: { ...Object.fromEntries(PASSPORT_SECTIONS.map(section => [section, { state: 'unknown' }])), exceptions: { state: 'retained', items: [] } },
    gaps: [
      { section: 'scans', reason: 'no_retained_scan_in_evaluation' }, { section: 'sbom', reason: 'no_retained_sbom_in_evaluation' },
      { section: 'trust', reason: 'trust_not_retained_in_evaluation' }, { section: 'provenance', reason: 'provenance_not_retained_in_evaluation' },
      ...['source', 'build', 'materials'].map(section => ({ section, reason: 'not_retained_in_release_input' })),
      { section: 'tests', reason: 'no_retained_attributable_test_model' },
    ], evidenceReferences: [], rawEvidenceAvailability: 'not_checked',
  };
  return { schemaVersion: 'security-passport-v1', passportId: ID, artifactDigest: DIGEST, evaluationId: ID, createdAt: TIME,
    createdBy: manifest.issuance.createdBy, manifestDigest: hash(manifest), manifest };
}

test('passport readers bind the immutable subject, actor, tenant and policy decision', () => {
  const raw = fixture();
  const read = readPassport(raw, ID, ID);
  assert.equal(read?.gapCount, 8);
  assert.equal(read?.sections.length, 9);
  assert.equal(readPassport(raw, OTHER), null);
  assert.equal(readPassport(raw, ID, OTHER), null);
  const changed = structuredClone(raw);
  changed.manifest.evaluation.artifactDigest = `sha256:${'8'.repeat(64)}`;
  assert.equal(readPassport(changed, ID), null);
  assert.equal(readPassport({ ...raw, createdBy: { actorType: 'user', actorId: OTHER } }, ID), null);
  assert.equal(readPassport({ ...raw, manifest: { ...raw.manifest, rawEvidenceAvailability: 'verified' } }, ID), null);
  assert.equal(readPassport({ ...raw, manifest: { ...raw.manifest, gaps: [] } }, ID), null);
  assert.equal(readPassport({ ...raw, manifest: { ...raw.manifest, sections: { ...raw.manifest.sections, tests: { state: 'retained' } } } }, ID), null);
  assert.equal(readPassport({ ...raw, manifest: { ...raw.manifest, sections: { ...raw.manifest.sections, scans: { state: 'retained' } } } }, ID), null);
});

test('Passport admission hashes the actual manifest and its retained policy definition', async () => {
  const original = fixture();
  const passport = readPassport(original, ID, ID, original.manifestDigest);
  assert.ok(passport);
  assert.equal(await verifyPassportManifest(passport), true);

  const altered = structuredClone(original);
  altered.manifest.policyDefinition.title = 'Altered but schema-compatible policy';
  const matchedEcho = readPassport(altered, ID, ID, original.manifestDigest);
  assert.ok(matchedEcho);
  assert.equal(await verifyPassportManifest(matchedEcho), false);

  const repinned = readPassport({ ...altered, manifestDigest: hash(altered.manifest) }, ID, ID);
  assert.ok(repinned);
  assert.equal(await verifyPassportManifest(repinned), false);
});

test('retained Passport evidence opens only matching metadata', () => {
  const raw = fixture();
  const reference = { evidenceId: OTHER, digest: HASH, sizeBytes: 42, evidenceClass: 'sbom' };
  const manifest = {
    ...raw.manifest,
    evaluation: { ...raw.manifest.evaluation, sbomId: ID, input: { ...raw.manifest.evaluation.input, sbomId: ID } },
    sections: { ...raw.manifest.sections, sbom: { state: 'retained', sbomId: ID, artifactDigest: DIGEST, evidence: reference } },
    gaps: [...raw.manifest.gaps.filter(gap => gap.section !== 'sbom'), { section: 'evidence', reason: 'raw_evidence_availability_not_checked' }],
    evidenceReferences: [reference],
  };
  const passport = readPassport({ ...raw, manifest, manifestDigest: hash(manifest) }, ID, ID);
  assert.deepEqual(passport?.evidenceReferences, [reference]);
  assert.equal(passport?.sbomEvidenceId, OTHER);
  assert.equal(readPassport(raw, ID, ID)?.sbomEvidenceId, null);
  const href = retainedEvidencePage(reference.evidenceId, reference.digest);
  assert.ok(href);
  const url = new URL(href, 'https://fixture.invalid');
  assert.equal(url.pathname, `/evidence/${OTHER}`);
  assert.deepEqual(readEvidenceDigestSearch(url.searchParams), { digest: HASH, invalid: false });
  url.searchParams.append('digest', HASH);
  assert.equal(readEvidenceDigestSearch(url.searchParams).invalid, true);
  assert.equal(retainedEvidencePage(OTHER + '\n', HASH), null);

  const metadata = { evidenceId: OTHER, sha256: HASH.slice(7), sizeBytes: 42, contentType: 'application/json',
    evidenceClass: 'sbom', sourceIdentity: 'fixture', createdAt: TIME, retentionUntil: null, immutable: true };
  assert.deepEqual(readEvidenceMetadata(metadata, OTHER, HASH), metadata);
  assert.deepEqual(readEvidenceMetadata(metadata, OTHER, null), metadata);
  assert.equal(readEvidenceMetadata(metadata, ID, HASH), null);
  assert.equal(readEvidenceMetadata(metadata, OTHER, DIGEST), null);
  assert.equal(readEvidenceMetadata({ ...metadata, sizeBytes: null }, OTHER, HASH), null);
});

test('exact Passport links require the selected manifest without breaking ID-only opens', () => {
  const raw = fixture();
  const url = new URL(passportDetailPage(raw), 'https://fixture.invalid');
  assert.equal(url.pathname, `/passports/${ID}`);
  assert.deepEqual(url.searchParams.getAll('manifestDigest'), [raw.manifestDigest]);
  const expected = readPassportManifestSelector(url.searchParams.get('manifestDigest')!);
  assert.equal(expected, raw.manifestDigest);
  assert.ok(readPassport(raw, ID, ID, expected!));
  assert.equal(readPassport(raw, ID, ID, DIGEST), null);
  assert.equal(readPassport({ ...raw, manifestDigest: DIGEST }, ID, ID, expected!), null);
  assert.equal(readPassportManifestSelector(undefined), undefined);
  assert.ok(readPassport(raw, ID, ID));
  for (const invalid of ['', raw.manifestDigest.toUpperCase(), raw.manifestDigest + '\n', [raw.manifestDigest, raw.manifestDigest]]) {
    assert.equal(readPassportManifestSelector(invalid), null);
  }
});

test('Passport detail returns to the exact catalogue filter and page', () => {
  const raw = fixture();
  for (const [digest, offset] of [[DIGEST, 25], [DIGEST, 0], [null, 50]] as const) {
    const url = new URL(passportDetailPage(raw, { digest, offset }), 'https://fixture.invalid');
    assert.deepEqual(url.searchParams.getAll('manifestDigest'), [raw.manifestDigest]);
    assert.equal(readPassportCatalogueReturn(url.searchParams.get('catalogue') ?? undefined), passportCataloguePage(digest, offset));
  }
  const query = new URLSearchParams({ artifactDigest: DIGEST, offset: '25' }).toString();
  for (const invalid of [undefined, [query, query], `${query}&offset=50`, `${query}&junk=1`, 'offset=100001', '//external.invalid', 'x'.repeat(129)]) {
    assert.equal(readPassportCatalogueReturn(invalid), '/passports');
  }
  assert.equal(passportDetailPage(raw, { digest: null, offset: 0 }), passportDetailPage(raw));
});

test('metadata export verifies the real manifest digest and rejects changed policy or content', async () => {
  const raw = fixture();
  const expected = readPassport(raw, ID)!;
  const encoder = new TextEncoder();
  const canonical = JSON.stringify(sorted(raw));
  assert.equal(await verifyPassportExport(encoder.encode(canonical), expected), true);
  for (const invalid of [JSON.stringify(raw), canonical + '\n', '\ufeff' + canonical, '{"passportId":null,' + canonical.slice(1)]) {
    assert.equal(await verifyPassportExport(encoder.encode(invalid), expected), false);
  }
  const corrupted = structuredClone(raw);
  corrupted.manifest.gaps[0].reason = 'tampered';
  assert.equal(await verifyPassportExport(encoder.encode(JSON.stringify(sorted(corrupted))), expected), false);
  corrupted.manifestDigest = hash(corrupted.manifest);
  assert.equal(await verifyPassportExport(encoder.encode(JSON.stringify(sorted(corrupted))), expected), false);
  assert.equal(await verifyPassportExport(new Uint8Array([0xff, 0xfe]), expected), false);
});

test('passport listing preserves exact digest filtering and rejects duplicate or oversized pages', () => {
  const raw = fixture();
  const item = { passportId: ID, evaluationId: ID, artifactDigest: DIGEST, createdAt: TIME, manifestDigest: raw.manifestDigest, decision: 'pass', version: 'release-v1', gapCount: 1 };
  const list = { schemaVersion: 'security-passport-list-v1', items: [item], nextOffset: null };
  assert.equal(readPassports(list, DIGEST)?.items.length, 1);
  assert.equal(readPassports(list, `sha256:${'8'.repeat(64)}`), null);
  assert.equal(readPassports({ ...list, items: [item, item] }), null);
  assert.equal(readPassports({ ...list, nextOffset: 100001 }), null);
  assert.equal(passportListPath(DIGEST, 25), `/api/v1/passports?limit=25&offset=25&artifactDigest=${encodeURIComponent(DIGEST)}`);
  const exact = { ...list, evaluationId: ID };
  assert.equal(readPassports(exact, DIGEST, ID)?.items[0].passportId, ID);
  assert.equal(readPassports({ ...exact, items: [] }, DIGEST, OTHER), null);
  assert.equal(readPassports({ ...exact, items: [{ ...item, evaluationId: OTHER }] }, DIGEST, ID), null);
  assert.equal(readPassports(list, DIGEST, ID), null);
  assert.equal(readPassports({ ...exact, nextOffset: 25 }, DIGEST, ID), null);
  assert.equal(new URL(passportListPath(DIGEST, 0, ID), 'http://web.local').searchParams.get('evaluationId'), ID);
  assert.equal(issuePassportBody(ID).evaluationId, ID);
  assert.throws(() => issuePassportBody('not-a-retained-id'));
});

test('browser Passport catalogues require a complete page and exact forward continuation', () => {
  const { manifestDigest } = fixture();
  const items = Array.from({ length: 25 }, (_, index) => ({
    passportId: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
    evaluationId: ID, artifactDigest: DIGEST, createdAt: TIME, manifestDigest,
    decision: 'pass', version: 'release-v1', gapCount: 1,
  }));
  const page = { schemaVersion: 'security-passport-list-v1', items, nextOffset: 50 };
  assert.equal(readPassportCataloguePage(page, DIGEST, 25)?.nextOffset, 50);
  for (const nextOffset of [0, 25, 75]) assert.equal(readPassportCataloguePage({ ...page, nextOffset }, DIGEST, 25), null);
  assert.equal(readPassportCataloguePage({ ...page, items: items.slice(0, 1) }, DIGEST, 25), null);
  assert.equal(readPassportCataloguePage({ ...page, items: items.slice(0, 1), nextOffset: null }, DIGEST, 25)?.items.length, 1);
  const last = readPassportCataloguePage({ ...page, nextOffset: 100_025 }, DIGEST, 100_000);
  assert.deepEqual([last?.items.length, last?.nextOffset, last?.atLimit], [25, null, true]);
  assert.equal(readPassportCataloguePage({ ...page, items: items.slice(0, 1), nextOffset: 100_025 }, DIGEST, 100_000), null);
  assert.equal(readPassportCataloguePage({ ...page, nextOffset: null }, DIGEST, 100_000)?.atLimit, false);
});
