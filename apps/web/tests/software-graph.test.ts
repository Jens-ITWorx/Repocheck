import assert from 'node:assert/strict';
import { test } from 'node:test';
import { impactPath, pathsPath, readImpact, readPaths, readShared, sharedPath } from '../lib/software-graph.ts';
import { proxyGet } from '../lib/proxy.ts';

const COMPONENT = 'a1234567-b123-4123-8123-a123456789ab';
const SBOM = 'b1234567-b123-4123-8123-a123456789ab';
const PROJECT = 'c1234567-b123-4123-8123-a123456789ab';
const LABELS = { evidence: 'declared_in_sbom', reachability: 'not_assessed' };
const component = { componentId: COMPONENT, purl: 'pkg:pypi/urllib3@2.8.0', ecosystem: 'pypi', group: null, name: 'urllib3', version: '2.8.0' };

function subject(changes: Record<string, unknown> = {}) {
  return {
    sbomId: SBOM, subjectKind: 'repository_revision', subjectIdentity: `git:sha1:${'c'.repeat(40)}`, repositoryId: PROJECT,
    repositoryName: 'synthetic/repo', projectId: PROJECT, projectName: 'Payments', bomRef: 'urllib3==2.8.0', isRoot: false,
    direct: null, registeredAt: 'now', builds: null, deployments: null, ...changes,
  };
}

test('impact must keep "declared" apart from "reachable" and never invent builds', () => {
  const impact = { ...LABELS, component, projectFilter: null, subjects: [subject()], projects: [{ projectId: PROJECT, projectName: 'Payments', subjects: 1 }], unscopedSubjects: 0, truncated: false };
  assert.equal(readImpact(impact, COMPONENT)?.subjects.length, 1);
  assert.equal(readImpact({ ...impact, reachability: 'reachable' }, COMPONENT), null);
  assert.equal(readImpact({ ...impact, evidence: undefined }, COMPONENT), null);
  assert.equal(readImpact({ ...impact, subjects: [subject({ deployments: ['prod'] })] }, COMPONENT), null);
  assert.equal(readImpact(impact, SBOM), null);
});

test('build claim links preserve exact artifact binding, privacy and unknown execution', () => {
  const digest = `sha256:${'d'.repeat(64)}`;
  const claim = {
    provenanceId: COMPONENT, evidenceId: SBOM, artifactDigest: digest, statementDigest: `sha256:${'a'.repeat(64)}`,
    subjectBinding: 'statement_subject', registeredAt: '2026-11-16T00:00:00.000000Z', buildStartedAt: null, buildFinishedAt: '2026-11-15T00:00:00.123456Z',
  };
  const provenance = { state: 'retained', evidence: 'provenance_claims', signatureTrust: 'not_assessed', execution: 'not_assessed', items: [claim], truncated: false };
  const impact = (buildProvenance: unknown, row: Record<string, unknown> = {}) => ({ ...LABELS, component, subjects: [subject({ subjectKind: 'artifact', subjectIdentity: digest, buildProvenance, ...row })], projects: [], unscopedSubjects: 1, truncated: false });
  assert.equal(readImpact(impact(provenance), COMPONENT)?.subjects[0].buildProvenance?.items[0].provenanceId, COMPONENT);
  for (const bad of [
    { ...provenance, signatureTrust: 'trusted' },
    { ...provenance, execution: 'verified' },
    { ...provenance, state: 'unknown' },
    { ...provenance, state: 'not_authorized' },
    { ...provenance, items: [claim, claim] },
    { ...provenance, items: [{ ...claim, artifactDigest: `sha256:${'b'.repeat(64)}` }] },
    { ...provenance, items: [{ ...claim, registeredAt: '2026-02-30T00:00:00.000000Z' }] },
    { ...provenance, items: [{ ...claim, evidenceId: 'foreign' }] },
    { ...provenance, items: [{ ...claim, builderId: 'private' }] },
    { ...provenance, items: [{ ...claim, statementDigest: 'a'.repeat(64) }] },
    { ...provenance, items: Array(21).fill(claim) },
  ]) assert.equal(readImpact(impact(bad), COMPONENT), null);
  assert.equal(readImpact(impact(provenance, { subjectKind: 'repository_revision' }), COMPONENT), null);
  const restricted = { ...provenance, state: 'not_authorized', items: [] };
  assert.equal(readImpact(impact(restricted), COMPONENT)?.subjects[0].buildProvenance?.state, 'not_authorized');
  assert.equal(readImpact(impact({ ...restricted, truncated: true }), COMPONENT), null);
  assert.equal(readImpact(impact({ ...restricted, state: 'unknown', truncated: true }), COMPONENT)?.subjects[0].buildProvenance?.truncated, true);
  assert.equal(readImpact(impact(undefined), COMPONENT)?.subjects[0].buildProvenance, null);
});

test('returned build claim entries stay within the response budget across repeated occurrences', () => {
  const digest = `sha256:${'d'.repeat(64)}`;
  const items = Array.from({ length: 20 }, (_, index) => ({ provenanceId: `a1234567-b123-4123-8123-${index.toString(16).padStart(12, '0')}`, evidenceId: SBOM, artifactDigest: digest, statementDigest: digest, subjectBinding: 'uploader_declared', registeredAt: '2026-11-16T00:00:00.000000Z', buildStartedAt: null, buildFinishedAt: null }));
  const row = subject({ subjectKind: 'artifact', subjectIdentity: digest, buildProvenance: { state: 'retained', evidence: 'provenance_claims', signatureTrust: 'not_assessed', execution: 'not_assessed', items, truncated: true } });
  const impact = { ...LABELS, component, subjects: Array(25).fill(row), projects: [], unscopedSubjects: 25, truncated: true };
  assert.equal(readImpact(impact, COMPONENT)?.subjects.length, 25);
  assert.equal(readImpact({ ...impact, subjects: Array(26).fill(row) }, COMPONENT), null);
});

test('paths are simple, end at the target and explain truncation', () => {
  const step = (bomRef: string, name: string) => ({ bomRef, name, version: '1', purl: null });
  const ok = { ...LABELS, sbomId: SBOM, target: step('t', 't'), startsFrom: 'root', paths: [[step('r', 'r'), step('t', 't')]], truncated: true, truncationReason: 'depth', maxDepth: 16 };
  assert.equal(readPaths(ok, SBOM, 't')?.paths.length, 1);
  for (const bad of [
    { ...ok, paths: [[step('r', 'r'), step('x', 'x')]] },
    { ...ok, paths: [[step('t', 't'), step('r', 'r'), step('t', 't')]] },
    { ...ok, truncated: false },
    { ...ok, truncationReason: 'timeout' },
    { ...ok, reachability: 'exploitable' },
  ]) {
    assert.equal(readPaths(bad, SBOM, 't'), null);
  }
});

test('shared ranking and request paths', () => {
  assert.equal(readShared({ ...LABELS, items: [{ ...component, subjects: 2 }], offset: 0, nextOffset: null })?.items[0].subjects, 2);
  assert.equal(readShared({ ...LABELS, items: [{ ...component, subjects: 0 }], offset: 0, nextOffset: null }), null);
  assert.equal(sharedPath(' x ', 0), '/api/v1/components/search?offset=0&limit=25');
  assert.equal(sharedPath('url', 25), '/api/v1/components/search?offset=25&limit=25&q=url');
  assert.equal(impactPath(COMPONENT, PROJECT), `/api/v1/components/${COMPONENT}/impact?projectId=${PROJECT}`);
  assert.equal(pathsPath(SBOM, 'urllib3==2.8.0'), `/api/v1/sboms/${SBOM}/paths?to=urllib3%3D%3D2.8.0&maxDepth=16&limit=10`);
});

test('proxy admits only the three graph reads', async () => {
  let calls = 0;
  const fetcher = (async () => { calls += 1; return Response.json({}); }) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: false };
  const get = (path: string[]) => proxyGet(new Request(`http://web.local/api/browse/${path.join('/')}`), path, config, fetcher);
  for (const path of [['components', 'search'], ['components', COMPONENT, 'impact'], ['sboms', SBOM, 'paths']]) {
    assert.equal((await get(path)).status, 200, path.join('/'));
  }
  for (const path of [['components', 'graph'], ['components', 'x', 'impact'], ['components', COMPONENT, 'deployments'], ['sboms', SBOM, 'graph']]) {
    assert.equal((await get(path)).status, 400, path.join('/'));
  }
  assert.equal(calls, 3);
});
