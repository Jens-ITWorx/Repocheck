import assert from 'node:assert/strict';
import { test } from 'node:test';
import { provenanceCataloguePath, readProvenance, readProvenanceCatalogue, readProvenanceList, readProvenanceSummary, readVerificationHistory, readVerificationSelection, verificationHistoryPath } from '../lib/provenance.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const DIGEST = `sha256:${'7'.repeat(64)}`;

function detail(changes: Record<string, unknown> = {}) {
  return {
    provenanceId: ID, artifactDigest: DIGEST, evidenceId: ID, subjectBinding: 'uploader_declared', envelope: 'statement',
    predicateType: 'https://slsa.dev/provenance/v1', parserVersion: 'provenance-v1', statementSha256: DIGEST, builderId: null,
    buildType: 'https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md', buildStartedAt: null, buildFinishedAt: null,
    subjectCount: 0, materialCount: 1, verification: 'unverified', createdAt: '2026-10-24T12:00:00Z', invocationId: 'x', subjects: [],
    materials: [{ uri: 'pkg:docker/alpine@3.22', digest: DIGEST }], materialsTruncated: false, ...changes,
  };
}

test('provenance statements are never verified by the parser itself', () => {
  assert.equal(readProvenance(detail(), ID)?.subjectBinding, 'uploader_declared');
  for (const bad of [detail({ verification: 'verified' }), detail({ predicateType: 'https://spdx.dev/Document' }), detail({ materials: [{ uri: null, digest: 'md5:1' }] }), detail({ artifactDigest: 'app:latest' })]) {
    assert.equal(readProvenance(bad, ID), null);
  }
  assert.equal(readProvenanceSummary({ count: 1, verification: 'unverified', latest: { provenanceId: ID, predicateType: 'x', builderId: null, subjectBinding: 'statement_subject' } })?.count, 1);
  assert.equal(readProvenanceSummary({ count: 1, verification: 'trusted', latest: null }), null);
});

test('provenance summaries reject non-text display fields and inconsistent bounded counts', () => {
  const good = { count: 1, verification: 'unverified', latest: { provenanceId: ID, predicateType: 'https://slsa.dev/provenance/v1', builderId: null, subjectBinding: 'statement_subject' }, trust: { trusted: 1, latestResult: 'trusted' } };
  assert.equal(readProvenanceSummary(good)?.trust?.latestResult, 'trusted');
  assert.equal(readProvenanceSummary({ ...good, latest: { ...good.latest, builderId: 'b'.repeat(2048) } })?.latest?.builderId?.length, 2048);
  for (const bad of [
    { ...good, count: -1 }, { ...good, count: 1.5 }, { ...good, count: 21 },
    { ...good, latest: null }, { ...good, latest: { ...good.latest, builderId: { untrusted: true } } },
    { ...good, latest: { ...good.latest, subjectBinding: 'verified_by_uploader' } },
    { ...good, trust: { trusted: 2, latestResult: 'trusted' } },
  ]) assert.equal(readProvenanceSummary(bad), null);
});

test('a filtered provenance list binds the digest in its envelope and rows', () => {
  const other = `sha256:${'8'.repeat(64)}`;
  const filtered = { artifactDigest: DIGEST, items: [detail()], truncated: false };
  assert.equal(readProvenanceList(filtered, DIGEST)?.items[0].provenanceId, ID);
  assert.deepEqual(readProvenanceList({ ...filtered, items: [] }, DIGEST)?.items, []);
  assert.equal(readProvenanceList({ items: [], truncated: false }, DIGEST), null);
  assert.equal(readProvenanceList({ ...filtered, items: [detail({ artifactDigest: other })] }, DIGEST), null);
  assert.equal(readProvenanceList(filtered, other), null);
  assert.equal(readProvenanceList(filtered), null);
});

test('proxy admits provenance reads only', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const get = (path: string[]) => proxyGet(new Request(`http://web.local/api/browse/${path.join('/')}`, { headers: { 'x-repocheck-user': 'local-admin' } }), path, config, fetcher);
  assert.equal((await get(['provenance'])).status, 200);
  assert.equal((await get(['provenance', 'catalogue'])).status, 200);
  const post = new Request('http://web.local/api/browse/provenance/catalogue', { method: 'POST', headers: { origin: 'http://web.local' } });
  assert.equal((await proxyChange(post, ['provenance', 'catalogue'], config, fetcher)).status, 400);
  assert.equal((await get(['provenance', ID])).status, 200);
  assert.equal((await get(['provenance', 'x'])).status, 400);
});

test('provenance catalogue requires its tenant, digest, order and bounded next position', () => {
  const cursor = `fixture.${'a'.repeat(64)}`;
  const items = Array.from({ length: 25 }, (_, i) => detail({
    createdAt: '2026-10-24T12:00:00.000000Z',
    provenanceId: `00000000-0000-4000-8000-${String(25 - i).padStart(12, '0')}`,
  }));
  const page = { schemaVersion: 'provenance-catalogue-page-v1', organisationId: ID, artifactDigest: DIGEST, items, nextCursor: cursor };
  assert.equal(readProvenanceCatalogue(page, ID, DIGEST, null)?.nextCursor, cursor);
  assert.equal(readProvenanceCatalogue(page, ID, DIGEST, cursor), null);
  assert.equal(readProvenanceCatalogue(page, items[0].provenanceId as string, DIGEST, null), null);
  assert.equal(readProvenanceCatalogue(page, ID, null, null), null);
  assert.equal(readProvenanceCatalogue({ ...page, items: items.slice(1) }, ID, DIGEST, null), null);
  assert.equal(readProvenanceCatalogue({ ...page, items: items.toReversed() }, ID, DIGEST, null), null);
  assert.equal(readProvenanceCatalogue({ ...page, items: [items[0], ...items.slice(0, 24)] }, ID, DIGEST, null), null);
  assert.equal(readProvenanceCatalogue({ ...page, items: [], nextCursor: null }, ID, DIGEST, cursor)?.items.length, 0);
  const endpoint = new URL(provenanceCataloguePath(DIGEST, cursor), 'https://fixture.invalid');
  assert.equal(endpoint.pathname, '/api/v1/provenance/catalogue');
  assert.deepEqual(Object.fromEntries(endpoint.searchParams), { limit: '25', artifactDigest: DIGEST, cursor });
});

test('trust decisions are read strictly: trusted needs a valid signature from a named root', async () => {
  const { readTrustRoots, readVerification, parseBuilderIds, looksLikePublicKey } = await import('../lib/provenance.ts');
  const ROOT = 'b1234567-b123-4123-8123-a123456789ab';
  const verification = (changes: Record<string, unknown> = {}) => ({
    verificationId: ID, sequence: 1, verifierVersion: 'dsse-key-v1', result: 'trusted', reason: 'trusted_key', signatureCount: 1, signatureValid: true,
    trustRootId: ROOT, keyId: DIGEST, builderId: null, verifiedBy: { actorType: 'user', actorId: ID }, verifiedAt: '2026-10-29T12:00:00Z', ...changes,
  });
  assert.equal(readVerification(verification())?.result, 'trusted');
  for (const bad of [
    verification({ signatureValid: false }), verification({ trustRootId: null }), verification({ reason: 'no_trusted_key' }),
    verification({ result: 'untrusted' }), verification({ result: 'verified' }), verification({ keyId: 'abc' }),
  ]) {
    assert.equal(readVerification(bad), null);
  }
  assert.equal(readVerification(verification({ result: 'untrusted', reason: 'key_revoked' }))?.reason, 'key_revoked');
  const withHistory = detail({ envelope: 'dsse', latestVerification: verification(), verifications: [verification()] });
  assert.equal(readProvenance(withHistory, ID)?.latestVerification?.result, 'trusted');
  assert.equal(readProvenance({ ...withHistory, verifications: [] }, ID), null);
  const selected = detail({ envelope: 'dsse', selectedVerification: verification() });
  const search = new URLSearchParams({ verificationId: ID });
  assert.deepEqual(readVerificationSelection(search), { verificationId: ID, invalid: false });
  search.append('verificationId', ROOT);
  assert.equal(readVerificationSelection(search).invalid, true);
  assert.equal(readProvenance(selected, ID, ID)?.selectedVerification?.result, 'trusted');
  assert.equal(readProvenance(selected, ID, ROOT), null);
  assert.equal(readProvenance(selected, ID), null);
  assert.equal(readProvenance(withHistory, ID, ID), null);
  const root = { trustRootId: ROOT, name: 'release', algorithm: 'ed25519', keyId: DIGEST, builderIds: [], validFrom: '2026-10-29T12:00:00Z', validUntil: null, createdAt: '2026-10-29T12:00:00Z', revokedAt: null, state: 'active' };
  assert.equal(readTrustRoots({ items: [root] })?.length, 1);
  assert.equal(readTrustRoots({ items: [{ ...root, algorithm: 'rsa' }] }), null);
  assert.equal(readTrustRoots({ items: [{ ...root, state: 'key_revoked' }] }), null);
  assert.equal(readProvenanceSummary({ count: 2, verification: 'unverified', latest: null, trust: { trusted: 3, latestResult: null } }), null);
  assert.deepEqual(parseBuilderIds(' https://ci/a \n\nhttps://ci/a\nhttps://ci/b'), ['https://ci/a', 'https://ci/b']);
  assert.equal(looksLikePublicKey('-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----'), true);
  assert.equal(looksLikePublicKey('-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----'), false);
});

test('proxy admits trust root administration and verification, nothing else', async () => {
  const { proxyChange } = await import('../lib/proxy.ts');
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  const get = (path: string[]) => proxyGet(new Request(`http://web.local/api/browse/${path.join('/')}`, { headers }), path, config, fetcher);
  assert.equal((await get(['provenance', 'trust-roots'])).status, 200);
  assert.equal((await get(['provenance', ID, 'verifications'])).status, 200);
  assert.equal((await get(['provenance', 'invalid', 'verifications'])).status, 400);
  const post = (path: string[]) => proxyChange(new Request(`http://web.local/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: 'http://web.local', 'content-type': 'application/json' },
  }), path, config, fetcher);
  for (const path of [['provenance', 'trust-roots'], ['provenance', 'trust-roots', ID, 'revoke'], ['provenance', ID, 'verifications']]) {
    assert.equal((await post(path)).status, 200, path.join('/'));
  }
  for (const path of [['provenance', 'trust-roots', ID, 'delete'], ['provenance', 'x', 'verifications'], ['provenance', ID, 'trust']]) {
    assert.equal((await post(path)).status, 400, path.join('/'));
  }
});

test('verification history binds the statement and exclusive descending page position', () => {
  const org = 'b1234567-b123-4123-8123-a123456789ab';
  const items = Array.from({ length: 20 }, (_, i) => ({
    verificationId: `00000000-0000-4000-8000-${String(21 - i).padStart(12, '0')}`,
    sequence: 21 - i, result: 'unverified', reason: 'not_signed', signatureCount: 0, signatureValid: false,
    trustRootId: null, keyId: null, builderId: 'b'.repeat(2048), verifiedAt: '2026-10-29T12:00:00.000000Z',
  }));
  const page = { schemaVersion: 'provenance-verification-history-v1', organisationId: org, provenanceId: ID, beforeSequence: null, items, nextBeforeSequence: 2 };
  assert.equal(readVerificationHistory(page, org, ID, null)?.nextBeforeSequence, 2);
  assert.equal(readVerificationHistory(page, ID, ID, null), null);
  assert.equal(readVerificationHistory(page, org, org, null), null);
  assert.equal(readVerificationHistory(page, org, ID, 2), null);
  assert.equal(readVerificationHistory({ ...page, nextBeforeSequence: 3 }, org, ID, null), null);
  assert.equal(readVerificationHistory({ ...page, items: items.toReversed() }, org, ID, null), null);
  assert.equal(readVerificationHistory({ ...page, beforeSequence: 2, items: [items[19]], nextBeforeSequence: null }, org, ID, 2), null);
  assert.equal(readVerificationHistory({ ...page, beforeSequence: 2, items: [{ ...items[19], sequence: 1 }], nextBeforeSequence: null }, org, ID, 2)?.items.length, 1);
  assert.equal(verificationHistoryPath(ID, 2), `/api/v1/provenance/${ID}/verifications?beforeSequence=2`);
});
