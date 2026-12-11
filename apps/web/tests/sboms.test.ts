import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  componentPagePath, componentUsagePath, formatLabel, normalisePurl, readComponentPage, readComponentUsage, readSbomDetail, readSbomList,
  readSbomVersions, subjectLabel, readSbomCatalogue, readSbomComponentOffset, readSbomReadingScope, sbomArtifactDetailUrl, sbomCataloguePath, sbomComponentPageUrl,
} from '../lib/sboms.ts';
import { readArtifactDigestSearch } from '../lib/artifact-digest.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const SBOM = 'a1234567-b123-4123-8123-a123456789ab';
const EVIDENCE = 'b1234567-b123-4123-8123-a123456789ab';
const ORIGIN = 'http://web.local';
const API = 'http://api.internal:8000';

test('catalogue binds tenant, bounded current summaries, order and continuation', () => {
  const cursor = `YWJj.${'a'.repeat(64)}`;
  const page = { schemaVersion: 'sbom-catalogue-page-v1', organisationId: EVIDENCE, items: [summary()], nextCursor: null };
  assert.equal(readSbomCatalogue(page, EVIDENCE, null)?.items.length, 1);
  for (const bad of [
    { ...page, organisationId: SBOM }, { ...page, schemaVersion: 'other' },
    { ...page, items: [summary(), summary()] }, { ...page, nextCursor: cursor },
    { ...page, items: [summary({ createdAt: 'yesterday' })] },
    { ...page, items: [summary({ subjectIdentity: 'not-a-digest' })] },
    { ...page, items: [summary({ repositoryId: SBOM })] },
    { ...page, items: [summary(), summary({ sbomId: EVIDENCE })] },
    { ...page, items: Array.from({ length: 26 }, () => summary()) },
  ]) assert.equal(readSbomCatalogue(bad, EVIDENCE, null), null);
  const full = { ...page, items: Array.from({ length: 25 }, (_, index) => summary({ sbomId: `${(100 - index).toString(16).padStart(8, '0')}-b123-4123-8123-a123456789ab` })), nextCursor: cursor };
  assert.equal(readSbomCatalogue(full, EVIDENCE, null)?.nextCursor, cursor);
  assert.equal(readSbomCatalogue(full, EVIDENCE, cursor), null);
  assert.equal(sbomCataloguePath(null), '/api/v1/sboms/catalogue?limit=25');
  assert.equal(new URL(sbomCataloguePath(cursor), ORIGIN).searchParams.get('cursor'), cursor);
  assert.throws(() => sbomCataloguePath('../raw'));
});

function summary(changes: Record<string, unknown> = {}) {
  return {
    sbomId: SBOM, evidenceId: EVIDENCE, subjectKind: 'artifact', subjectIdentity: `sha256:${'a'.repeat(64)}`,
    repositoryId: null, format: 'cyclonedx-json', specVersion: '1.6', adapterVersion: 'cyclonedx-json-v1',
    componentCount: 5, dependencyCount: 4, skippedCount: 0, cycleCount: 0, ignoredCount: 0, supersedesSbomId: null,
    warnings: [], createdAt: '2026-10-24T12:00:00+00:00',
    ...changes,
  };
}

test('catalogue binds results and empty pages to the selected artifact digest', () => {
  const artifact = summary().subjectIdentity;
  const other = `sha256:${'b'.repeat(64)}`;
  const page = { schemaVersion: 'sbom-catalogue-page-v1', organisationId: EVIDENCE, artifactDigest: artifact, items: [summary()], nextCursor: null };
  const search = new URL(sbomCataloguePath(null, artifact), ORIGIN).searchParams;
  assert.deepEqual(readArtifactDigestSearch(search), { artifactDigest: artifact, invalid: false });
  search.append('artifactDigest', other);
  assert.equal(readArtifactDigestSearch(search).invalid, true);
  assert.equal(readArtifactDigestSearch(new URLSearchParams({ artifactDigest: artifact + '\n' })).invalid, true);
  assert.equal(readSbomCatalogue(page, EVIDENCE, null, artifact)?.items.length, 1);
  assert.equal(readSbomCatalogue({ ...page, items: [] }, EVIDENCE, null, other), null);
  assert.equal(readSbomCatalogue({ ...page, items: [summary({ subjectIdentity: other })] }, EVIDENCE, null, artifact), null);
  assert.equal(readSbomCatalogue(page, EVIDENCE, null), null);
});

test('SBOM readers accept the API shapes and refuse unknown versions or kinds', () => {
  assert.equal(readSbomList({ items: [summary()], truncated: false })?.items[0].specVersion, '1.6');
  for (const bad of [summary({ specVersion: '1.2' }), summary({ subjectKind: 'image' }), summary({ componentCount: -1 }), summary({ evidenceId: 'x' })]) {
    assert.equal(readSbomList({ items: [bad], truncated: false }), null);
  }
  for (const bad of [summary({ format: 'spdx-json' }), summary({ format: 'xml' }), summary({ adapterVersion: 'Bad Adapter' }), summary({ ignoredCount: -1 })]) {
    assert.equal(readSbomList({ items: [bad], truncated: false }), null);
  }
  assert.equal(readSbomList({ items: [summary({ format: 'spdx-json', specVersion: 'SPDX-2.3' })], truncated: false })?.items.length, 1);
  const detail = readSbomDetail({ ...summary(), serialNumber: null, supersededBySbomId: null, ecosystems: { pypi: 5 } }, SBOM);
  assert.deepEqual(detail?.ecosystems, { pypi: 5 });
  assert.equal(readSbomDetail({ ...summary(), serialNumber: null, supersededBySbomId: null, ecosystems: { pypi: 5 } }, EVIDENCE), null);
  const versions = { sbomId: SBOM, items: [{ ...summary(), current: false }, { ...summary({ sbomId: EVIDENCE }), current: true }] };
  assert.equal(readSbomVersions(versions, SBOM)?.length, 2);
  assert.equal(readSbomVersions({ ...versions, items: versions.items.map((item) => ({ ...item, current: true })) }, SBOM), null);
  const digest = `sha256:${'d'.repeat(64)}`;
  const exact = { ...summary({ subjectKind: 'artifact', subjectIdentity: digest }), serialNumber: null, supersededBySbomId: null, ecosystems: {} };
  assert.ok(readSbomDetail(exact, SBOM, digest));
  assert.ok(readSbomDetail(exact, SBOM, digest, EVIDENCE));
  assert.equal(readSbomDetail({ ...exact, evidenceId: SBOM }, SBOM, digest, EVIDENCE), null);
  assert.equal(readSbomVersions({ sbomId: SBOM, items: [{ ...exact, current: true }] }, SBOM, digest, SBOM), null);
  assert.equal(readSbomDetail(exact, SBOM, `sha256:${'e'.repeat(64)}`), null);
  assert.equal(readSbomDetail({ ...exact, subjectKind: 'repository_revision' }, SBOM, digest), null);
  assert.equal(readSbomVersions(versions, SBOM, digest), null);
  assert.equal(formatLabel({ format: 'spdx-json', specVersion: 'SPDX-2.3' }), 'SPDX 2.3');
  const row = { bomRef: 'requests==2.32.3', componentId: SBOM, purl: 'pkg:pypi/requests@2.32.3', ecosystem: 'pypi', group: null,
    name: 'requests', version: '2.32.3', isRoot: false, direct: null, scope: null, licenses: ['Apache-2.0'], dependsOn: [],
    dependsOnCount: 4, dependentCount: 0 };
  assert.equal(readComponentPage({ sbomId: SBOM, items: [row], offset: 0, nextOffset: null }, SBOM, 0, 1)?.items[0].dependsOnCount, 4);
  assert.equal(readComponentPage({ sbomId: SBOM, items: [{ ...row, licenses: [42] }], offset: 0, nextOffset: null }, SBOM, 0, 1), null);
  const lastPage = { sbomId: SBOM, items: [row], offset: 100, nextOffset: null };
  assert.ok(readComponentPage(lastPage, SBOM, 100, 101));
  assert.equal(readComponentPage(lastPage, SBOM, 0, 101), null);
  assert.equal(readComponentPage({ ...lastPage, items: [] }, SBOM, 100, 101), null);
  assert.equal(readComponentPage({ ...lastPage, nextOffset: 100 }, SBOM, 100, 101), null);
  assert.equal(readComponentPage({ ...lastPage, items: [row, row] }, SBOM, 100, 102), null);
  const purl = 'pkg:pypi/requests@2.32.3';
  const usage = { purl, items: [{ sbomId: SBOM, subjectKind: 'repository_revision', subjectIdentity: `git:sha1:${'c'.repeat(40)}`, bomRef: 'r', direct: true, version: '2.32.3', registeredAt: 'now' }], truncated: false };
  assert.equal(readComponentUsage(usage, purl)?.items.length, 1);
  assert.equal(readComponentUsage({ ...usage, purl: 'pkg:pypi/other@1' }, purl), null);
});

test('paths and labels are encoded and bounded', () => {
  assert.equal(componentUsagePath('pkg:npm/%40scope/a@1.0.0?x=1'), '/api/v1/components?purl=pkg%3Anpm%2F%2540scope%2Fa%401.0.0%3Fx%3D1');
  assert.equal(componentPagePath(SBOM, 200), `/api/v1/sboms/${SBOM}/components?offset=200&limit=100`);
  assert.equal(sbomComponentPageUrl(SBOM, 200), `/sboms/${SBOM}?componentOffset=200#sbom-components-title`);
  assert.equal(sbomComponentPageUrl(SBOM, 0), `/sboms/${SBOM}#sbom-components-title`);
  const digest = `sha256:${'d'.repeat(64)}`;
  assert.equal(sbomArtifactDetailUrl(SBOM, digest), `/sboms/${SBOM}?artifactDigest=${encodeURIComponent(digest)}`);
  assert.equal(sbomArtifactDetailUrl(SBOM + '\n', digest), null);
  assert.equal(sbomComponentPageUrl(SBOM, 200, digest), `/sboms/${SBOM}?artifactDigest=${encodeURIComponent(digest)}&componentOffset=200#sbom-components-title`);
  assert.equal(sbomComponentPageUrl(SBOM, 200, digest, EVIDENCE), `/sboms/${SBOM}?artifactDigest=${encodeURIComponent(digest)}&evidenceId=${EVIDENCE}&componentOffset=200#sbom-components-title`);
  assert.deepEqual(readSbomReadingScope(digest, EVIDENCE), { artifactDigest: digest, evidenceId: EVIDENCE, invalid: false });
  assert.equal(readSbomReadingScope(digest, [EVIDENCE, EVIDENCE]).invalid, true);
  assert.equal(readSbomReadingScope(undefined, EVIDENCE).invalid, true);
  assert.equal(readSbomReadingScope(digest, EVIDENCE + '\n').invalid, true);
  assert.equal(readSbomComponentOffset(undefined), 0);
  assert.equal(readSbomComponentOffset('200'), 200);
  for (const invalid of ['', '0200', '201', '-100', '200\n', ['200', '200'], '1000000']) {
    assert.equal(readSbomComponentOffset(invalid), null);
  }
  assert.equal(normalisePurl(' pkg:pypi/idna@3.20 '), 'pkg:pypi/idna@3.20');
  assert.equal(normalisePurl('requests'), null);
  assert.equal(normalisePurl('pkg:pypi/a b'), null);
  assert.equal(subjectLabel({ subjectKind: 'repository_revision', subjectIdentity: `git:sha1:${'c'.repeat(40)}` }), `Commit ${'c'.repeat(12)}`);
});

test('proxy exposes SBOM reads only; registration stays an API/CI action', async () => {
  const seen: string[] = [];
  const fetcher = (async (input) => {
    seen.push(new URL(String(input)).pathname);
    return Response.json({});
  }) as typeof fetch;
  const config = { apiBaseUrl: API, allowDevelopment: false };
  for (const path of [['sboms'], ['sboms', 'catalogue'], ['sboms', SBOM], ['sboms', SBOM, 'components'], ['sboms', SBOM, 'versions'], ['components']]) {
    assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`), path, config, fetcher)).status, 200);
  }
  for (const path of [['sboms', 'x'], ['sboms', SBOM, 'evidence'], ['sboms', SBOM, 'reprocess'], ['components', SBOM]]) {
    assert.equal((await proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`), path, config, fetcher)).status, 400);
  }
  const post = new Request(`${ORIGIN}/api/browse/sboms`, { method: 'POST', body: '{}', headers: { origin: ORIGIN, 'content-type': 'application/json' } });
  assert.equal((await proxyChange(post, ['sboms'], { ...config, authMode: 'token' }, fetcher)).status, 400);
  assert.equal((await proxyChange(post, ['sboms', 'catalogue'], { ...config, authMode: 'token' }, fetcher)).status, 400);
  assert.equal(seen.length, 6);
});
