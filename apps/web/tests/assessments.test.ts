import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { ASSESSMENT_LIMITS, assessmentOffset, assessmentRef, canonicalRepository, readAssessmentFindings, readAssessmentJob, readAssessmentJobs, readAssessmentManifest, readAssessmentProfile, readAssessmentQualification, readImportedQualification, readQualificationEnvelope, verifyAssessmentProfile } from '../lib/assessments.ts';

const ID = 'a1234567-b123-4123-8123-a123456789ab', OTHER = 'a1234567-b123-4123-8123-a123456789ac';
const TIME = '2026-11-07T18:00:00.000000Z', LATER = '2026-11-08T18:00:00.000000Z';
const HASH = `sha256:${'a'.repeat(64)}`;
function canonical(value: unknown): string { if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`; if (value !== null && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}`; return JSON.stringify(value); }
const hash = (value: unknown) => `sha256:${createHash('sha256').update(canonical(value)).digest('hex')}`;
function profile() {
  const db = { databaseSha256: HASH, metadataSha256: HASH, updatedAt: TIME, nextUpdate: LATER };
  const manifest = { schemaVersion: 'assessment-executor-manifest-v1', profileName: 'external-quick-offline-v1', commandTemplateVersion: 'trivy-assessment-quick-v1', imageReference: `example.invalid/scanner@${HASH}`, executorArtifactDigest: HASH, isolationProfile: 'docker-rootless-isolated-v1', isolationEnvironmentDigest: HASH,
    scanner: { kind: 'trivy', version: '0.75.0', sourceCommit: '591e9799316a602e703f0b484f6c6d7b234ec8f3', archiveSha256: 'sha256:c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f', binarySha256: HASH }, database: { vulnerability: { ...db }, java: { ...db } }, limits: { ...ASSESSMENT_LIMITS } };
  const manifestDigest = hash(manifest);
  const document = { schemaVersion: 'trivy-scan-profile-v1', scannerKind: 'trivy', scannerVersion: '0.75.0', scannerArtifactDigest: HASH, adapterId: 'trivy-json', adapterVersion: '1', normalizerVersion: 'scan-normalization-v1', reportFormat: 'trivy-json', reportSchema: 2, subjectType: 'assessment_source', scopeMode: 'whole_subject', enabledAnalyzers: ['misconfiguration_config', 'secret_filesystem', 'vulnerability_library', 'vulnerability_os'], filters: { includePaths: [], excludePaths: [], excludedRuleIds: [], excludedPackageIds: [], severityAllowlist: null, ignoreUnfixed: false, ignorePolicyDigest: null }, externalConfigDigest: manifestDigest, externalConfigMode: 'default_full' };
  return { schemaVersion: 'assessment-profile-v1', profileId: ID, profileDigest: hash(document), manifestDigest, manifest, approvedAt: TIME, revokedAt: null, executionStatus: 'unqualified', executionReason: 'EXTERNAL_EXECUTOR_UNQUALIFIED' };
}
const job = () => ({ schemaVersion: 'external-assessment-v1', jobId: OTHER, profileId: ID, profileDigest: HASH, manifestDigest: HASH, status: 'blocked', repositoryUrl: 'https://github.com/acme/widget', requestedRef: null, resolvedSha: null, providerRepositoryId: null, subjectDigest: null, treeDigest: null, archiveDigest: null, sourceBinding: null, createdAt: TIME, updatedAt: TIME, expiresAt: LATER, attempt: 0, scanId: null, errorCode: 'EXTERNAL_EXECUTOR_UNQUALIFIED', assessmentScope: 'quick', overallClean: null });
const qualification = () => ({ schemaVersion: 'assessment-qualification-v1', qualificationId: OTHER, profileId: ID, keyId: 'native-issuer', executedAt: TIME, expiresAt: LATER, revokedAt: null, active: false });

test('public repository inputs match bounded GitHub/ref syntax and canonical identity', () => {
  assert.equal(canonicalRepository('https://github.com/Acme/Widget.git'), 'https://github.com/acme/widget');
  assert.equal(canonicalRepository('https://github.com/Acme/Widget.GIT'), 'https://github.com/acme/widget');
  assert.equal(canonicalRepository('https://github.com/acme/widget.git.git'), null);
  assert.equal(canonicalRepository('https://github.com/acme/widget.git.GIT'), null);
  for (const value of ['http://github.com/a/b', 'https://user:token@github.com/a/b', 'https://github.com:443/a/b', 'https://github.com/a/b?x=1', 'https://github.com/a/b#x', 'https://github.com/a/%62', 'https://github.com/a/..', 'https://github.com.evil/a/b']) assert.equal(canonicalRepository(value), null);
  for (const value of ['branch:feature/c++', 'tag:v1.0', 'branch:feature/@someone', 'a'.repeat(40)]) assert.equal(assessmentRef(value), value);
  for (const value of ['main', 'branch:foo.lock', 'branch:foo/../bar', 'branch:a b', `branch:${'a'.repeat(201)}`, 'tag:/name']) assert.equal(assessmentRef(value), undefined);
  assert.equal(assessmentRef(''), null);
});

test('assessment approval pins image, executor environment, offline inputs and a separate source namespace', async () => {
  const raw = profile(), checked = readAssessmentProfile(raw);
  assert.ok(checked);
  assert.equal(await verifyAssessmentProfile(checked), true);
  assert.equal(await verifyAssessmentProfile({ ...checked, profileDigest: HASH }), false);
  assert.equal(await verifyAssessmentProfile({ ...checked, manifestDigest: HASH }), false);
  assert.equal(readAssessmentManifest({ ...raw.manifest, imageReference: `example.invalid//scanner@${HASH}` }), null);
  assert.equal(readAssessmentManifest({ ...raw.manifest, isolationEnvironmentDigest: null }), null);
  assert.equal(readAssessmentManifest({ ...raw.manifest, command: ['sh'] }), null);
  assert.equal(readAssessmentProfile({ ...raw, executionStatus: 'qualified' }), null);
  assert.equal(readAssessmentProfile({ ...raw, approvedAt: '2026-02-30T18:00:00.000000Z' }), null);
});

test('assessment history separates requested, source-bound and accepted states without a clean assertion', () => {
  assert.ok(readAssessmentJob(job(), OTHER));
  assert.equal(readAssessmentJob(job(), ID), null);
  assert.equal(readAssessmentJob({ ...job(), status: ['completed'] }), null);
  assert.equal(readAssessmentJob({ ...job(), status: 'completed' }), null);
  assert.equal(readAssessmentJob({ ...job(), overallClean: true }), null);
  const accepted = { ...job(), status: 'completed', errorCode: null, attempt: 1, resolvedSha: 'b'.repeat(40), providerRepositoryId: 123, subjectDigest: HASH, treeDigest: HASH, archiveDigest: HASH, sourceBinding: 'provider_asserted', scanId: ID };
  assert.ok(readAssessmentJob(accepted));
  assert.equal(readAssessmentJob({ ...accepted, subjectDigest: null }), null);
  assert.equal(readAssessmentJobs({ schemaVersion: 'external-assessment-list-v1', items: [job(), job()], nextOffset: null }), null);
  const parsed = readAssessmentJob(accepted)!;
  const findings = { schemaVersion: 'external-assessment-finding-list-v1', jobId: OTHER, scanId: ID, items: [{ findingId: ID, type: 'secret', severity: 'high' }], nextOffset: null, assessmentScope: 'quick', overallClean: null };
  assert.ok(readAssessmentFindings(findings, parsed));
  assert.equal(readAssessmentFindings({ ...findings, scanId: OTHER }, parsed), null);
  assert.equal(readAssessmentFindings({ ...findings, overallClean: true }, parsed), null);
});

test('qualification import retains replay ACKs with no credential and never accepts heartbeat credentials', () => {
  const checked = readAssessmentProfile(profile())!;
  const expected = { qualificationId: OTHER, profile: checked, keyId: 'native-issuer' };
  const imported = { ...qualification(), schemaVersion: 'assessment-qualification-imported-v1', executorCredential: `vwae_${'a'.repeat(43)}` };
  assert.equal(readImportedQualification(imported, expected)?.executorCredential, imported.executorCredential);
  assert.equal(readImportedQualification({ ...imported, executorCredential: null }, expected)?.executorCredential, null);
  assert.equal(readImportedQualification({ ...imported, executorCredential: `vwcc_${'a'.repeat(43)}` }, expected), null);
  assert.equal(readImportedQualification({ ...imported, profileId: OTHER }, expected), null);
  assert.equal(readAssessmentQualification({ ...qualification(), executorCredential: 'secret' }), null);
  assert.equal(readAssessmentQualification({ ...qualification(), active: true, revokedAt: LATER }), null);
});

test('qualification preview requires exact tenant, profile, signed checks and retained evidence references', () => {
  const checked = readAssessmentProfile(profile())!;
  const checks = Object.fromEntries(['realExecutor', 'noNetwork', 'noHostMounts', 'nonRoot', 'resourceLimits', 'cancellation', 'cleanup', 'hostCrashBounded', 'maliciousSource', 'normalIngest', 'secretProjection'].map(key => [key, true]));
  const payload = { schemaVersion: 'assessment-native-qualification-v1', qualificationId: OTHER, organisationId: ID, manifestDigest: checked.manifestDigest, profileDigest: checked.profileDigest, executorArtifactDigest: HASH, isolationProfile: 'docker-rootless-isolated-v1', platform: 'linux-amd64', executedAt: TIME, expiresAt: LATER, evidenceReferences: [{ evidenceId: ID, sha256: HASH, sizeBytes: 12 }], checks };
  const raw = { schemaVersion: 'assessment-qualification-envelope-v1', keyId: 'native-issuer', algorithm: 'ed25519', signature: 'a'.repeat(86), payload };
  assert.ok(readQualificationEnvelope(raw, checked, ID));
  assert.equal(readQualificationEnvelope(raw, checked, OTHER), null);
  assert.equal(readQualificationEnvelope({ ...raw, payload: { ...payload, checks: { ...checks, noNetwork: false } } }, checked, ID), null);
  assert.equal(readQualificationEnvelope({ ...raw, payload: { ...payload, manifestDigest: HASH } }, checked, ID), null);
  assert.equal(readQualificationEnvelope({ ...raw, signature: ['a'.repeat(86)] }, checked, ID), null);
});

test('assessment pagination rejects ambiguous and out-of-budget offsets', () => {
  assert.equal(assessmentOffset('offset=25'), 25);
  assert.equal(assessmentOffset(''), 0);
  for (const value of ['offset=1', 'offset=-25', 'offset=100025', 'offset=25&offset=50']) assert.equal(assessmentOffset(value), null);
});
