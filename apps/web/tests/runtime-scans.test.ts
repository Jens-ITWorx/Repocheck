import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { proxyChange, proxyGet } from '../lib/proxy.ts';
import { readRuntimeJobAttempts, readRuntimeScanAttemptReference, readRuntimeScanJobReference, runtimeScanAttemptReferencePath, runtimeScanJobReferencePath } from '../lib/runtime-scans.ts';
import { canRequestRuntimeScan, matchesCurrentRuntimeInventory, readRuntimeManifest, readRuntimeProfile, readRuntimeProfiles, runtimeProfilePagePath, runtimeScanJobPage, verifyRuntimeProfile, readRuntimeGrant, readIssuedRuntimeGrant, readRuntimeJob, readRuntimeJobObservation, readRuntimeJobs, readRuntimeScanRequest, readRuntimeFindings, readRuntimeObservationScans } from '../lib/runtime-scans.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const TIME = '2026-11-07T18:00:00.000000Z';
const LATER = '2026-11-08T18:00:00.000000Z';
const HASH = `sha256:${'a'.repeat(64)}`;
test('runtime scan job references bind the requested job, tenant and canonical Collector', () => {
  const org = '00000000-0000-4000-8000-000000000001';
  const dto = { schemaVersion: 'runtime-scan-job-reference-v1', organisationId: org, collectorId: OTHER, jobId: ID };
  assert.equal(runtimeScanJobReferencePath(ID), `/api/v1/runtime/scan-jobs/${ID}/reference`);
  assert.equal(runtimeScanJobReferencePath(ID + '\n'), null);
  assert.equal(readRuntimeScanJobReference(dto, org, ID), `/runtime/${OTHER}/scans/${ID}`);
  assert.equal(readRuntimeScanJobReference(dto, org, OTHER), null);
  assert.equal(readRuntimeScanJobReference(dto, OTHER, ID), null);
  assert.equal(readRuntimeScanJobReference({ ...dto, collectorId: OTHER + '\n' }, org, ID), null);
  assert.equal(readRuntimeScanJobReference({ ...dto, extra: 'unexpected' }, org, ID), null);
  const attempt = { ...dto, attemptId: OTHER, schemaVersion: 'runtime-scan-attempt-reference-v1' };
  assert.equal(runtimeScanAttemptReferencePath(OTHER), `/api/v1/runtime/scan-attempts/${OTHER}/reference`);
  assert.equal(readRuntimeScanAttemptReference(attempt, org, OTHER), `/runtime/${OTHER}/scans/${ID}?attemptId=${OTHER}`);
  assert.equal(readRuntimeScanAttemptReference(attempt, org, ID), null);
  assert.equal(readRuntimeScanAttemptReference(attempt, ID, OTHER), null);
  assert.equal(readRuntimeScanAttemptReference({ ...attempt, collectorId: 'bad' }, org, OTHER), null);
});

test('the web proxy allows only the read-only runtime job reference route', async () => {
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true };
  let calls = 0;
  const fetcher = (async () => { calls++; return Response.json({}); }) as typeof fetch;
  const get = (path: string[]) => proxyGet(new Request(`http://web.local/api/browse/${path.join('/')}`, {
    headers: { 'x-repocheck-user': 'local-admin' },
  }), path, config, fetcher);
  const path = ['runtime', 'scan-jobs', ID, 'reference'];
  assert.equal((await get(path)).status, 200);
  assert.equal((await get(['runtime', 'scan-attempts', OTHER, 'reference'])).status, 200);
  assert.equal((await get(['runtime', 'scan-attempts', OTHER, 'renew'])).status, 400);
  assert.equal((await get(path.slice(0, 3))).status, 400);
  assert.equal((await get([...path, 'extra'])).status, 400);
  assert.equal((await get(['collectors', OTHER, 'scan-jobs', 'claim'])).status, 400);
  const write = new Request(`http://web.local/api/browse/${path.join('/')}`, { method: 'POST',
    headers: { 'x-repocheck-user': 'local-admin', origin: 'http://web.local', 'content-type': 'application/json' }, body: '{}' });
  assert.equal((await proxyChange(write, path, config, fetcher)).status, 400);
  assert.equal(calls, 2);
});
test('observation scan links require the exact manifest, configuration and page', () => {
  const scope = { collectorId: ID, snapshotId: OTHER, configDigest: HASH, manifestDigest: `sha256:${'b'.repeat(64)}` };
  const item = { scanId: ID, completedAt: TIME };
  const result = { schemaVersion: 'runtime-observation-scans-v1', ...scope, offset: 0, nextOffset: null, items: [item] };
  assert.equal(readRuntimeObservationScans(result, scope, 0)?.items[0]?.scanId, ID);
  assert.equal(readRuntimeObservationScans({ ...result, manifestDigest: HASH }, scope, 0), null);
  assert.equal(readRuntimeObservationScans(result, scope, 10), null);
  assert.equal(readRuntimeObservationScans({ ...result, items: [item, item] }, scope, 0), null);
  const focused = { ...result, focusScanId: ID, offset: 10 };
  assert.equal(readRuntimeObservationScans(focused, scope, 0, ID)?.offset, 10);
  assert.equal(readRuntimeObservationScans(focused, scope, 0, OTHER), null);
  assert.equal(readRuntimeObservationScans({ ...focused, items: [] }, scope, 0, ID), null);
  assert.equal(readRuntimeObservationScans(focused, scope, 0), null);
});
test('only privileged humans can prepare scans from the exact current complete observation', () => {
  const latest = { snapshotId: ID, manifestDigest: HASH, credentialGeneration: OTHER, sequence: 1, complete: true,
    collectionStartedAt: TIME, observedAt: TIME, receivedAt: TIME, gaps: [], workloadCount: 1, imageCount: 1, eventCount: 0 };
  assert.equal(matchesCurrentRuntimeInventory({ ...latest }, latest), true);
  for (const change of [{ complete: false }, { snapshotId: OTHER }, { manifestDigest: `sha256:${'b'.repeat(64)}` }, { credentialGeneration: ID }]) {
    assert.equal(matchesCurrentRuntimeInventory({ ...latest, ...change }, latest), false);
  }
  assert.equal(matchesCurrentRuntimeInventory(latest, null), false);
  assert.equal(canRequestRuntimeScan({ actor_type: 'user', role: 'security_analyst' }), true);
  assert.equal(canRequestRuntimeScan({ actor_type: 'user', role: 'administrator' }), true);
  assert.equal(canRequestRuntimeScan({ actor_type: 'user', role: 'project_owner' }), false);
  assert.equal(canRequestRuntimeScan({ actor_type: 'service', role: 'administrator' }), false);
});
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
const hash = (value: unknown) => `sha256:${createHash('sha256').update(canonical(value)).digest('hex')}`;
function profile() {
  const db = { databaseSha256: HASH, metadataSha256: HASH, updatedAt: TIME, nextUpdate: LATER };
  const manifest = { schemaVersion: 'runtime-scan-profile-manifest-v1', profileName: 'runtime-vuln-offline-v1', commandTemplateVersion: 'trivy-runtime-vuln-v1',
    scanner: { kind: 'trivy', version: '0.75.0', sourceCommit: '591e9799316a602e703f0b484f6c6d7b234ec8f3', archiveSha256: 'sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f', binarySha256: HASH },
    database: { vulnerability: { ...db }, java: { ...db } }, limits: { timeoutSeconds: 300, maximumReportBytes: 16777216, maximumOutputBytes: 65536, maximumImageBytes: 2147483648 } };
  const manifestDigest = hash(manifest);
  const document = { schemaVersion: 'trivy-scan-profile-v1', scannerKind: 'trivy', scannerVersion: '0.75.0', scannerArtifactDigest: HASH,
    adapterId: 'trivy-json', adapterVersion: '1', normalizerVersion: 'scan-normalization-v1', reportFormat: 'trivy-json', reportSchema: 2,
    subjectType: 'runtime_image', scopeMode: 'whole_subject', enabledAnalyzers: ['vulnerability_library', 'vulnerability_os'],
    filters: { includePaths: [], excludePaths: [], excludedRuleIds: [], excludedPackageIds: [], severityAllowlist: null, ignoreUnfixed: false, ignorePolicyDigest: null }, externalConfigDigest: manifestDigest, externalConfigMode: 'default_full' };
  return { schemaVersion: 'runtime-scan-profile-v1', profileId: ID, profileDigest: hash(document), manifestDigest, manifest, approvedAt: TIME, revokedAt: null };
}
const grant = () => ({ schemaVersion: 'runtime-scan-grant-summary-v1', grantId: ID, collectorId: ID, hostIdentity: 'host-1', credentialGeneration: OTHER,
  profileId: ID, profileDigest: profile().profileDigest, manifestDigest: profile().manifestDigest, createdAt: TIME, revokedAt: null, active: true });
const job = () => ({ schemaVersion: 'runtime-scan-job-v1', jobId: ID, collectorId: ID, configDigest: HASH, profileId: ID, profileDigest: HASH, manifestDigest: HASH,
  status: 'queued', createdAt: TIME, expiresAt: LATER, attempt: 0, scanId: null, errorCode: null, sourceCollectorId: ID });

test('job attempt history admits only exact ordered record metadata', () => {
  const queued = readRuntimeJob(job(), ID)!;
  assert.deepEqual(readRuntimeJobAttempts({ ...job(), attemptHistory: [] }, queued), []);
  assert.equal(readRuntimeJobAttempts(job(), queued), null);
  const attempt = { attemptId: OTHER, number: 1, leaseExpiresAt: LATER, closedAt: TIME, acceptedAt: null };
  const record = { ...job(), attempt: 1, attemptHistory: [attempt] };
  const checked = readRuntimeJob(record, ID)!;
  assert.deepEqual(readRuntimeJobAttempts(record, checked), [attempt]);
  for (const bad of [
    { ...attempt, number: 2 }, { ...attempt, leaseHash: HASH },
    { ...attempt, acceptedAt: LATER, closedAt: null },
    { ...attempt, acceptedAt: LATER, closedAt: TIME },
    { ...attempt, attemptId: OTHER + '\n' },
  ]) assert.equal(readRuntimeJobAttempts({ ...record, attemptHistory: [bad] }, checked), null);
  assert.equal(readRuntimeJobAttempts({ ...record, jobId: OTHER }, checked), null);
  assert.equal(readRuntimeJobAttempts({ ...record, attemptHistory: [attempt, attempt] }, checked), null);
});

test('approved runtime manifests bind exact binary, databases, limits and separate runtime lineage', async () => {
  const raw = profile();
  const checked = readRuntimeProfile(raw);
  assert.ok(checked);
  assert.equal(await verifyRuntimeProfile(checked), true);
  assert.equal(await verifyRuntimeProfile({ ...checked, manifestDigest: HASH }), false);
  assert.equal(await verifyRuntimeProfile({ ...checked, profileDigest: HASH }), false);
  assert.equal(readRuntimeManifest({ ...raw.manifest, command: ['sh'] }), null);
  assert.equal(readRuntimeManifest({ ...raw.manifest, limits: { ...raw.manifest.limits, timeoutSeconds: 301 } }), null);
  assert.equal(readRuntimeManifest({ ...raw.manifest, scanner: { ...raw.manifest.scanner, version: 'latest' } }), null);
  assert.equal(readRuntimeManifest({ ...raw.manifest, database: { ...raw.manifest.database, java: { ...raw.manifest.database.java, nextUpdate: TIME } } }), null);
  assert.equal(readRuntimeProfile({ ...raw, approvedAt: '2026-02-30T18:00:00.000000Z' }), null);
});

test('runtime profile pages require bounded unique rows and the exact next offset', () => {
  const first = profile();
  const items = Array.from({ length: 25 }, (_, index) => ({
    ...first, profileId: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
  }));
  const page = { schemaVersion: 'runtime-scan-profile-list-v1', items, nextOffset: 125 };
  assert.equal(runtimeProfilePagePath(100), '/api/v1/runtime/scan-profiles?limit=25&offset=100');
  assert.equal(readRuntimeProfiles(page, 100)?.items.length, 25);
  assert.equal(readRuntimeProfiles(page, 125), null);
  assert.equal(readRuntimeProfiles({ ...page, items: [first] }, 100), null);
  assert.equal(readRuntimeProfiles({ ...page, items: [...items.slice(0, 24), items[0]] }, 100), null);
  assert.equal(readRuntimeProfiles({ ...page, items: [{ ...first, revokedAt: LATER }], nextOffset: null }, 125)?.items[0].revokedAt, LATER);
});

test('scan credentials are shown only for the exact approved host/profile, never accepted in summaries', () => {
  const raw = grant();
  assert.ok(readRuntimeGrant(raw, ID, 'host-1'));
  assert.equal(readRuntimeGrant(raw, OTHER, 'host-1'), null);
  assert.equal(readRuntimeGrant(raw, ID, 'host-2'), null);
  assert.equal(readRuntimeGrant({ ...raw, revokedAt: LATER }, ID, 'host-1'), null);
  assert.equal(readRuntimeGrant({ ...raw, scanCredential: 'secret' }, ID, 'host-1'), null);
  const approved = readRuntimeProfile(profile())!;
  const issued = { ...raw, schemaVersion: 'runtime-scan-grant-v1', scanCredential: `vwcs_${'a'.repeat(43)}` };
  assert.ok(readIssuedRuntimeGrant(issued, ID, 'host-1', approved));
  assert.equal(readIssuedRuntimeGrant({ ...issued, profileDigest: HASH }, ID, 'host-1', approved), null);
  assert.equal(readIssuedRuntimeGrant({ ...issued, scanCredential: `vwci_${'a'.repeat(43)}` }, ID, 'host-1', approved), null);
});

test('job states distinguish unaccepted requests, accepted processing and retained failed scans', () => {
  const raw = job();
  assert.ok(readRuntimeJob(raw, ID));
  assert.ok(readRuntimeJob(raw, ID, ID));
  assert.equal(readRuntimeJob(raw, ID, OTHER), null);
  assert.equal(runtimeScanJobPage(ID, OTHER), `/runtime/${ID}/scans/${OTHER}`);
  assert.equal(runtimeScanJobPage(ID, OTHER + '\n'), null);
  const checkedJob = readRuntimeJob(raw, ID, ID)!;
  const observation = { collectorId: ID, snapshotId: OTHER, configDigest: HASH, manifestDigest: HASH };
  assert.deepEqual(readRuntimeJobObservation({ ...raw, requestObservation: observation }, checkedJob), observation);
  assert.equal(readRuntimeJobObservation(raw, checkedJob), null);
  assert.equal(readRuntimeJobObservation({ ...raw, jobId: OTHER, requestObservation: observation }, checkedJob), null);
  assert.equal(readRuntimeJobObservation({ ...raw, requestObservation: { ...observation, collectorId: OTHER } }, checkedJob), null);
  assert.equal(readRuntimeJobObservation({ ...raw, requestObservation: { ...observation, configDigest: `sha256:${'d'.repeat(64)}` } }, checkedJob), null);
  assert.equal(readRuntimeJobObservation({ ...raw, requestObservation: { ...observation, snapshotId: OTHER + '\n' } }, checkedJob), null);
  assert.equal(readRuntimeJobObservation({ ...raw, requestObservation: { ...observation, manifestDigest: HASH + '\n' } }, checkedJob), null);
  assert.equal(readRuntimeJob({ ...raw, sourceCollectorId: OTHER }, ID), null);
  assert.equal(readRuntimeJob({ ...raw, status: 'completed' }, ID), null);
  assert.equal(readRuntimeJob({ ...raw, scanId: OTHER }, ID), null);
  for (const status of ['queued', 'leased']) assert.ok(readRuntimeJob({ ...raw, status, attempt: 1, errorCode: 'RUNTIME_SCANNER_FAILED' }, ID));
  assert.ok(readRuntimeJob({ ...raw, status: 'failed', scanId: OTHER, errorCode: 'SCAN_PROCESSING_FAILED' }, ID));
  assert.equal(readRuntimeJobs({ schemaVersion: 'runtime-scan-job-list-v1', collectorId: ID, items: [raw, raw], nextOffset: null }, ID), null);
  const result = { schemaVersion: 'runtime-scan-request-result-v1', items: [raw], deduplicatedCount: 1 };
  assert.ok(readRuntimeScanRequest(result, ID, ID, [HASH]));
  assert.equal(readRuntimeScanRequest(result, ID, OTHER, [HASH]), null);
  assert.equal(readRuntimeScanRequest(result, ID, ID, [HASH, `sha256:${'b'.repeat(64)}`]), null);
});

test('runtime finding relations require the current snapshot, typed digest and explicit unknown overall assessment', () => {
  const item = { findingId: ID, configDigest: HASH, scanId: OTHER, type: 'vulnerability', severity: 'HIGH', status: 'active', workloadIds: ['a'.repeat(64)] };
  const raw = { schemaVersion: 'runtime-finding-list-v1', collectorId: ID, snapshotId: OTHER, items: [item], nextOffset: null, assessmentScope: 'vulnerability_only', overallClean: null };
  assert.equal(readRuntimeFindings(raw, ID, OTHER)?.items[0].severity, 'high');
  assert.equal(readRuntimeFindings(raw, ID, null), null);
  assert.equal(readRuntimeFindings({ ...raw, overallClean: true }, ID, OTHER), null);
  assert.equal(readRuntimeFindings({ ...raw, items: [{ ...item, workloadIds: [] }] }, ID, OTHER), null);
  assert.equal(readRuntimeFindings({ ...raw, items: [{ ...item, configDigest: 'web:latest' }] }, ID, OTHER), null);
});
