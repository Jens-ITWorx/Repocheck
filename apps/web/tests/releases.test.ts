import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  RELEASE_RULES, normaliseDigest, readExceptionExpiry, readReadiness, readReleaseEvaluation, readReleaseEvaluationSelector, readReleaseRecords, releaseEvaluationPage,
  readReleaseReplay, readReleaseSearch, readVerifiedReleaseEvaluation, readinessPath, recordBody, releaseCataloguePage, readReleaseCatalogueReturn, readReleaseCataloguePage, releaseRecordsPath, readReleasePolicies, matchesReleaseActivation,
} from '../lib/releases.ts';
import { proxyChange, proxyGet } from '../lib/proxy.ts';

const DIGEST = `sha256:${'7'.repeat(64)}`;
const ID = 'a1234567-b123-4123-8123-a123456789ab';
const HASH = `sha256:${'a'.repeat(64)}`;
const TIME = '2026-10-24T12:00:00.000000Z';
const ORIGIN = 'http://web.local';

function rule(key: string, changes: Record<string, unknown> = {}) {
  const off = key === 'provenance' || key === 'signature';
  return {
    rule: key, effect: off ? 'off' : 'block', waivable: false, assessed: !off, preExceptionOutcome: off ? 'off' : 'pass', outcome: off ? 'off' : 'pass',
    violationCount: 0, waivedCount: 0, violations: [], violationsTruncated: false, ...changes,
  };
}

function readiness(rules: Record<string, Record<string, unknown>> = {}, changes: Record<string, unknown> = {}, decision = 'pass') {
  return {
    artifactDigest: DIGEST,
    preview: {
      policy: { policyVersionId: ID, version: 'release-v1', title: 'Production release policy', origin: 'builtin', definitionDigest: HASH },
      evaluatedAt: TIME, decision, preExceptionDecision: decision,
      input: { artifactDigest: DIGEST, scanId: ID, scanCompletedAt: TIME, sbomId: null, findings: [] },
      result: { rules: RELEASE_RULES.map((key) => rule(key, rules[key])) },
    },
    recorded: null, changedSinceRecorded: true, exceptionsExpiringSoon: [], ...changes,
  };
}

const missingSbom = { preExceptionOutcome: 'block', outcome: 'block', violationCount: 1, violations: [{ findingId: null, reason: 'sbom_missing', waivedByExceptionId: null }] };

function evaluation() {
  const preview = readiness().preview;
  return {
    evaluationId: ID, artifactDigest: DIGEST, policy: preview.policy, activationSequence: 0,
    scanId: ID, sbomId: null, evaluatedAt: TIME, evaluatedBy: { actorType: 'user', actorId: ID },
    decision: 'pass', preExceptionDecision: 'pass', inputDigest: HASH, evidenceDigest: HASH, evaluationDigest: HASH,
    input: { ...preview.input, schemaVersion: 'release-input-v1', asOf: TIME, findingsTruncated: false },
    result: { ...preview.result, schemaVersion: 'release-result-v1', decision: 'pass', preExceptionDecision: 'pass' },
  };
}

function releaseHash(value: unknown): string {
  function canonical(raw: unknown): string {
    if (Array.isArray(raw)) return '[' + raw.map(canonical).join(',') + ']';
    if (raw !== null && typeof raw === 'object') {
      return '{' + Object.entries(raw).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
        .map(([key, entry]) => JSON.stringify(key) + ':' + canonical(entry)).join(',') + '}';
    }
    return JSON.stringify(raw);
  }
  return 'sha256:' + createHash('sha256').update(canonical(value)).digest('hex');
}

function hashedEvaluation(findings: unknown[] = []) {
  const fixture = evaluation();
  const base = { ...fixture, input: { ...fixture.input, findings } };
  const { asOf: _asOf, ...evidence } = base.input;
  const inputDigest = releaseHash(base.input);
  const evaluationDigest = releaseHash({ definitionDigest: base.policy.definitionDigest.slice(7), inputDigest: inputDigest.slice(7), result: base.result });
  return { ...base, inputDigest, evidenceDigest: releaseHash(evidence), evaluationDigest };
}

test('retained release hashes bind actual input, evidence without asOf and decision result', async () => {
  const exact = hashedEvaluation();
  assert.ok(await readVerifiedReleaseEvaluation(exact, ID, exact.evaluationDigest));
  assert.ok(await readVerifiedReleaseEvaluation(exact, ID));
  assert.equal(await readVerifiedReleaseEvaluation({ ...exact, evidenceDigest: exact.inputDigest }, ID), null);
  const wellShaped = { ...exact, input: { ...exact.input, coverage: { vulnerability: 'incomplete' } } };
  assert.ok(readReleaseEvaluation(wellShaped, ID, exact.evaluationDigest));
  assert.equal(await readVerifiedReleaseEvaluation(wellShaped, ID, exact.evaluationDigest), null);
  const otherResult = { ...exact, result: { ...exact.result, rules: exact.result.rules.map(item => ({ ...item, resultNote: 'changed' })) } };
  assert.ok(readReleaseEvaluation(otherResult, ID, exact.evaluationDigest));
  assert.equal(await readVerifiedReleaseEvaluation(otherResult, ID, exact.evaluationDigest), null);
});

test('retained Finding rows expose only exact risk and exception references', async () => {
  const row = { findingId: ID, type: 'vulnerability', severity: 'high', riskBand: 'severe',
    riskEvaluationId: ID, knownExploited: null, exception: { exceptionId: ID, expiresAt: TIME } };
  const raw = hashedEvaluation([row]);
  assert.deepEqual((await readVerifiedReleaseEvaluation(raw, ID))?.findings, [row]);
  for (const items of [[row, row], [{ ...row, riskEvaluationId: null }], [{ ...row, title: 'untrusted display' }]]) {
    assert.equal(await readVerifiedReleaseEvaluation(hashedEvaluation(items), ID), null);
  }
  const tampered = { ...raw, input: { ...raw.input, findings: [{ ...row, knownExploited: true }] } };
  assert.equal(await readVerifiedReleaseEvaluation(tampered, ID), null);
});

test('readiness follows its rules and never asserts unassessed checks', () => {
  assert.equal(readReadiness(readiness(), DIGEST)?.decision, 'pass');
  assert.equal(readReadiness(readiness({ sbom: missingSbom }, {}, 'block'), DIGEST)?.rules[4].violations[0].reason, 'sbom_missing');
  for (const bad of [
    readiness({ sbom: missingSbom }),
    readiness({ provenance: { effect: 'block', outcome: 'pass', preExceptionOutcome: 'pass' } }),
    readiness({}, { artifactDigest: `sha256:${'8'.repeat(64)}` }),
    readiness({}, { recorded: { evaluationId: 'x' } }),
  ]) {
    assert.equal(readReadiness(bad, DIGEST), null);
  }
});

test('records, digests and request shapes', () => {
  const record = { evaluationId: ID, artifactDigest: DIGEST, policy: { version: 'release-v1' }, decision: 'block', preExceptionDecision: 'block', evaluatedAt: TIME, scanId: null, sbomId: null, evaluationDigest: HASH };
  assert.equal(readReleaseRecords({ items: [record], nextOffset: null })?.items[0].artifactDigest, DIGEST);
  assert.equal(readReleaseRecords({ items: [{ ...record, artifactDigest: 'app:latest' }], nextOffset: null }), null);
  assert.equal(normaliseDigest(`  ${DIGEST.toUpperCase().replace('SHA256', 'sha256')} `), DIGEST);
  assert.equal(normaliseDigest('registry.example/app:latest'), null);
  assert.equal(readinessPath(DIGEST), `/api/v1/releases/readiness?artifactDigest=sha256%3A${'7'.repeat(64)}`);
  assert.deepEqual(recordBody(DIGEST), { schemaVersion: 'release-evaluation-request-v1', artifactDigest: DIGEST });
});

test('retained release decisions bind identity, subject, source links, instant and displayed outcomes', () => {
  const good = evaluation();
  assert.equal(readReleaseEvaluation(good, ID)?.artifactDigest, DIGEST);
  const changes = [
    { evaluationId: 'b1234567-b123-4123-8123-a123456789ab' },
    { artifactDigest: 'app:latest' }, { evidenceDigest: 'a'.repeat(64) },
    { input: { ...good.input, artifactDigest: `sha256:${'8'.repeat(64)}` } },
    { input: { ...good.input, scanId: null } }, { input: { ...good.input, sbomId: ID } },
    { input: { ...good.input, asOf: '2026-10-25T12:00:00Z' } },
    { input: { ...good.input, scanCompletedAt: null } }, { input: { ...good.input, findingsTruncated: 'false' } },
    { evaluatedBy: { actorType: 'agent', actorId: ID } }, { activationSequence: -1 },
    { result: { ...good.result, decision: 'block' } },
    { result: { ...good.result, rules: [...good.result.rules].reverse() } },
    { result: { ...good.result, rules: good.result.rules.slice(1) } },
  ];
  for (const change of changes) assert.equal(readReleaseEvaluation({ ...good, ...change }, ID), null, JSON.stringify(change));
  const noScan = { ...good, scanId: null, input: { ...good.input, scanId: null, scanCompletedAt: null } };
  assert.equal(readReleaseEvaluation(noScan, ID)?.scanId, null);
});

test('release decision links preserve the selected digest and support old ID-only links', () => {
  const raw = evaluation();
  const url = new URL(releaseEvaluationPage(raw), 'https://fixture.invalid');
  assert.equal(url.pathname, `/releases/${ID}`);
  assert.deepEqual(url.searchParams.getAll('evaluationDigest'), [HASH]);
  assert.equal(readReleaseEvaluationSelector(url.searchParams.get('evaluationDigest')!), HASH);
  assert.ok(readReleaseEvaluation(raw, ID, HASH));
  assert.equal(readReleaseEvaluation(raw, ID, `sha256:${'0'.repeat(64)}`), null);
  assert.equal(readReleaseEvaluationSelector(undefined), undefined);
  assert.ok(readReleaseEvaluation(raw, ID));
  for (const invalid of ['', HASH.toUpperCase(), HASH + '\n', [HASH, HASH]]) {
    assert.equal(readReleaseEvaluationSelector(invalid), null);
  }
});

test('release decision links return to the original catalogue and keep the exact decision selector', () => {
  const base = 'https://fixture.invalid';
  for (const [digest, offset] of [[DIGEST, 25], [DIGEST, 0], [null, 50], [null, 0]] as const) {
    const url = new URL(releaseEvaluationPage(evaluation(), { digest, offset }), base);
    assert.equal(url.pathname, `/releases/${ID}`);
    assert.deepEqual(url.searchParams.getAll('evaluationDigest'), [HASH]);
    const href = readReleaseCatalogueReturn(url.searchParams.get('catalogue') ?? undefined);
    assert.equal(href, releaseCataloguePage(digest, offset));
    assert.deepEqual(readReleaseSearch(new URL(href!, base).search), { digest, invalidDigest: false, offset });
  }
  const direct = new URL(releaseEvaluationPage(evaluation()), base);
  assert.equal(direct.searchParams.has('catalogue'), false);
  for (const invalid of [undefined, ['offset=25', 'offset=25'], 'offset=25&offset=50', 'offset=100001', 'offset=25&x=1', '//external.invalid', 'x'.repeat(129)]) {
    assert.equal(readReleaseCatalogueReturn(invalid), null);
  }
});

test('release replay must reproduce the loaded record rather than a different decision or digest', () => {
  const saved = readReleaseEvaluation(evaluation(), ID)!;
  const replay = { evaluationId: ID, reproducible: true, decision: 'pass', replayedDecision: 'pass', storedEvaluationDigest: HASH, replayedEvaluationDigest: HASH };
  assert.equal(readReleaseReplay(replay, saved)?.reproducible, true);
  const changedHash = `sha256:${'b'.repeat(64)}`;
  assert.equal(readReleaseReplay({ ...replay, reproducible: false, replayedDecision: 'block', replayedEvaluationDigest: changedHash }, saved)?.reproducible, false);
  for (const change of [
    { evaluationId: 'wrong' }, { decision: 'block' }, { storedEvaluationDigest: changedHash },
    { replayedEvaluationDigest: changedHash }, { reproducible: false }, { replayedDecision: 'block' },
  ]) assert.equal(readReleaseReplay({ ...replay, ...change }, saved), null);
});

test('preview rejects foreign recorded subjects, malformed provenance and inconsistent rule/waiver counts', () => {
  const base = readiness();
  const saved = evaluation();
  assert.equal(readReadiness({ ...base, recorded: saved }, DIGEST)?.recorded?.evaluationId, ID);
  assert.equal(readReadiness({ ...base, recorded: { ...saved, artifactDigest: `sha256:${'8'.repeat(64)}` } }, DIGEST), null);
  for (const provenance of [{ count: -1, verification: 'unverified', latest: null }, { count: 1, verification: 'unverified', latest: { provenanceId: ID, builderId: { unsafe: 'not text' } } }]) {
    assert.equal(readReadiness({ ...base, provenance }, DIGEST), null);
  }
  const invalidRules: Record<string, Record<string, unknown>>[] = [
    { sbom: { ...missingSbom, violationsTruncated: true } },
    { secrets: { waivable: true } },
    { sbom: { waivedCount: 1 } },
    { provenance: { preExceptionOutcome: 'pass' } },
  ];
  for (const changes of invalidRules) assert.equal(readReadiness(readiness(changes), DIGEST), null);
});

test('release URL selections and list pagination are bounded and artifact-scoped', () => {
  assert.deepEqual(readReleaseSearch(`artifactDigest=${DIGEST}&offset=25`), { digest: DIGEST, invalidDigest: false, offset: 25 });
  assert.equal(readReleaseSearch('artifactDigest=app:latest').invalidDigest, true);
  for (const value of [DIGEST, `sha256:${'f'.repeat(64)}`, '']) {
    assert.deepEqual(readReleaseSearch(`artifactDigest=${DIGEST}&artifactDigest=${value}`),
      { digest: null, invalidDigest: true, offset: 0 });
  }
  assert.deepEqual(readReleaseSearch(`artifactDigest=${DIGEST.toUpperCase()}&offset=25&offset=50`),
    { digest: DIGEST, invalidDigest: false, offset: 0 });
  for (const offset of ['-1', '1.2', '100001', '01', 'Infinity']) assert.equal(readReleaseSearch(`offset=${offset}`).offset, 0);
  assert.equal(releaseRecordsPath(DIGEST, 25), `/api/v1/releases/evaluations?limit=25&offset=25&artifactDigest=${encodeURIComponent(DIGEST)}`);
  const item = evaluation();
  assert.equal(readReleaseRecords({ items: [item, item], nextOffset: null }), null);
  assert.equal(readReleaseRecords({ items: [], nextOffset: 100001 }), null);
});

test('the release catalogue keeps verified rows at the offset ceiling', () => {
  const items = Array.from({ length: 25 }, (_, index) => ({ ...evaluation(),
    evaluationId: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}` }));
  const page = { items, nextOffset: 50 };
  assert.equal(readReleaseCataloguePage(page, DIGEST, 25)?.nextOffset, 50);
  assert.equal(readReleaseCataloguePage(page, `sha256:${'8'.repeat(64)}`, 25), null);
  assert.equal(readReleaseCataloguePage({ ...page, items: items.slice(0, 24) }, DIGEST, 25), null);
  assert.equal(readReleaseCataloguePage({ items: [...items, evaluation()], nextOffset: null }, DIGEST, 25), null);
  assert.equal(readReleaseCataloguePage({ ...page, nextOffset: 100_025 }, DIGEST, 99_975), null);
  const last = readReleaseCataloguePage({ ...page, nextOffset: 100_025 }, DIGEST, 100_000);
  assert.deepEqual([last?.items.length, last?.nextOffset, last?.atLimit], [25, null, true]);
  assert.equal(readReleaseCataloguePage({ ...page, nextOffset: null }, DIGEST, 100_000)?.atLimit, false);
});

test('exception expiry labels agree with the server assessment and bounded window', () => {
  const expiring = { exceptionId: ID, findingId: ID, kind: 'accepted_risk', expiresAt: '2026-10-25T12:00:00Z', state: 'expiring' };
  const expired = { ...expiring, expiresAt: TIME, state: 'expired' };
  assert.equal(readExceptionExpiry({ assessedAt: TIME, items: [expiring] })?.items[0].state, 'expiring');
  assert.equal(readExceptionExpiry({ assessedAt: TIME, items: [expired] })?.items[0].state, 'expired');
  for (const item of [
    { ...expiring, state: 'expired' }, { ...expired, state: 'expiring' }, { ...expiring, kind: 'resolved' },
    { ...expiring, expiresAt: 'invalid' }, { ...expiring, expiresAt: '2026-11-24T00:00:00Z' },
    { ...expired, expiresAt: '2026-09-24T12:00:00Z' },
  ]) assert.equal(readExceptionExpiry({ assessedAt: TIME, items: [item] }), null);
  assert.equal(readExceptionExpiry({ assessedAt: TIME, items: [expiring, expiring] }), null);
});

test('proxy admits release reads and recording only', async () => {
  const fetcher = (async () => Response.json({})) as typeof fetch;
  const config = { apiBaseUrl: 'http://api.internal:8000', allowDevelopment: true, authMode: 'token' as const };
  const headers = { 'x-repocheck-user': 'local-admin' };
  const get = (path: string[]) => proxyGet(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, { headers }), path, config, fetcher);
  for (const path of [['releases', 'readiness'], ['releases', 'exception-expiry'], ['releases', 'evaluations'], ['releases', 'evaluations', ID], ['releases', 'evaluations', ID, 'replay']]) {
    assert.equal((await get(path)).status, 200, path.join('/'));
  }
  for (const path of [['releases'], ['releases', 'approve'], ['releases', 'evaluations', 'x']]) {
    assert.equal((await get(path)).status, 400, path.join('/'));
  }
  const post = (path: string[]) => proxyChange(new Request(`${ORIGIN}/api/browse/${path.join('/')}`, {
    method: 'POST', body: '{}', headers: { ...headers, origin: ORIGIN, 'content-type': 'application/json' },
  }), path, config, fetcher);
  assert.equal((await post(['releases', 'evaluations'])).status, 200);
  assert.equal((await post(['releases', 'readiness'])).status, 400);
});

function trustFacts(changes: Record<string, unknown> = {}) {
  return { provenanceId: ID, evidenceId: ID, statementDigest: HASH, evidenceDigest: HASH,
    subjectBinding: 'statement_subject', builderId: 'https://ci.example.test/builder',
    verificationId: ID, verificationResult: 'trusted', signatureValid: true, verifiedAt: TIME,
    verifierVersion: 'dsse-key-v1', trustRootId: ID, keyId: HASH, rootState: 'active', rootBuilderAllowed: true, rootKeyMatches: true, ...changes };
}

function verifiedReadiness(trust: Record<string, unknown> | null = trustFacts()) {
  const raw = readiness({ provenance: { assessed: true, effect: 'block', preExceptionOutcome: 'pass', outcome: 'pass' }, signature: { assessed: true, effect: 'block', preExceptionOutcome: 'pass', outcome: 'pass' } });
  raw.preview.input = { ...raw.preview.input, schemaVersion: 'release-input-v2', trust } as typeof raw.preview.input;
  return raw;
}

test('verified release readers bind trust failures to their captured input', () => {
  const passing = readReadiness(verifiedReadiness(), DIGEST);
  assert.equal(passing?.trust?.rootState, 'active');
  assert.equal(passing?.trustAssessed, true);
  assert.equal(passing?.rules[7].assessed, true);
  for (const changed of [
    null, trustFacts({ rootState: 'key_revoked' }), trustFacts({ rootState: 'key_expired' }),
    trustFacts({ rootKeyMatches: false }), trustFacts({ rootBuilderAllowed: false }),
    trustFacts({ subjectBinding: 'uploader_declared' }), trustFacts({ verificationId: null }),
    trustFacts({ signatureValid: false }), trustFacts({ verifiedAt: '2026-10-25T00:00:00Z' }),
    trustFacts({ evidenceId: 'foreign malformed' }), trustFacts({ statementDigest: 'latest' }),
  ]) assert.equal(readReadiness(verifiedReadiness(changed), DIGEST), null, JSON.stringify(changed));
  const revoked = verifiedReadiness(trustFacts({ rootState: 'key_revoked' }));
  revoked.preview.decision = revoked.preview.preExceptionDecision = 'block';
  revoked.preview.result.rules[7] = rule('signature', { effect: 'block', assessed: true, preExceptionOutcome: 'block', outcome: 'block', violationCount: 1,
    violations: [{ findingId: null, reason: 'key_revoked', waivedByExceptionId: null }] });
  assert.equal(readReadiness(revoked, DIGEST)?.rules[7].violations[0].reason, 'key_revoked');
  const record = evaluation();
  const preview = verifiedReadiness().preview;
  record.input = { ...record.input, ...preview.input, asOf: TIME };
  record.result = { ...record.result, rules: preview.result.rules };
  assert.equal(readReleaseEvaluation(record, ID)?.trust?.verificationId, ID);
  record.input = { ...record.input, schemaVersion: 'release-input-v1' };
  assert.equal(readReleaseEvaluation(record, ID), null, 'trust rules cannot be smuggled into legacy input');
});

test('release policy selector accepts both immutable versions and refuses mismatched active metadata', () => {
  const version = (schema = 'vulnweave-release-policy-v2') => ({
    policyVersionId: ID, kind: 'release', version: 'release-verified-v2', title: 'Verified release', definitionDigest: HASH,
    definition: { schemaVersion: schema, kind: 'release', version: 'release-verified-v2', title: 'Verified release',
      rules: Object.fromEntries(RELEASE_RULES.map(key => [key, { effect: 'block' }])) },
  });
  const fixture = { kind: 'release', active: { ...version(), activationSequence: 0 }, versions: [version()] };
  assert.equal(readReleasePolicies(fixture)?.versions[0].effects[7].effect, 'block');
  assert.equal(readReleasePolicies({ ...fixture, active: { ...fixture.active, definitionDigest: `sha256:${'b'.repeat(64)}` } }), null);
  assert.equal(readReleasePolicies({ ...fixture, versions: [version(), version()] }), null);
  assert.equal(readReleasePolicies({ kind: 'release', active: { ...version('vulnweave-release-policy-v1'), activationSequence: 0 }, versions: [version('vulnweave-release-policy-v1')] }), null);
});

test('trust verification ordering preserves one microsecond and accepts a bounded version history', () => {
  const raw = verifiedReadiness(trustFacts({ verifiedAt: '2026-10-24T12:00:00.123401Z' }));
  raw.preview.evaluatedAt = '2026-10-24T12:00:00.123400Z';
  raw.preview.decision = raw.preview.preExceptionDecision = 'block';
  raw.preview.result.rules[7] = rule('signature', { effect: 'block', assessed: true, preExceptionOutcome: 'block', outcome: 'block', violationCount: 1,
    violations: [{ findingId: null, reason: 'verification_in_future', waivedByExceptionId: null }] });
  assert.equal(readReadiness(raw, DIGEST)?.rules[7].violations[0].reason, 'verification_in_future');
  const policy = { policyVersionId: ID, kind: 'release', version: 'release-verified-v2', title: 'Verified release', definitionDigest: HASH,
    definition: { schemaVersion: 'vulnweave-release-policy-v2', kind: 'release', version: 'release-verified-v2', title: 'Verified release',
      rules: Object.fromEntries(RELEASE_RULES.map(key => [key, { effect: 'block' }])) } };
  const checked = readReleasePolicies({ kind: 'release', active: { ...policy, activationSequence: 3 }, versions: [], truncated: true, builtinVersions: [policy] });
  assert.equal(checked?.versions[0].policyVersionId, ID);
  assert.equal(checked?.truncated, true);
  const chosen = checked!.versions[0];
  const activation = { activationId: ID, sequence: 4, policyVersionId: ID, version: chosen.version, previousPolicyVersionId: ID, previousVersion: chosen.version, actorId: ID, activatedAt: TIME };
  assert.equal(matchesReleaseActivation(activation, chosen, checked!.active), true);
  assert.equal(matchesReleaseActivation({ ...activation, sequence: 5 }, chosen, checked!.active), false);
  assert.equal(matchesReleaseActivation({ ...activation, policyVersionId: 'another' }, chosen, checked!.active), false);
});
