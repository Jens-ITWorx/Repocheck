import assert from 'node:assert/strict';
import { test } from 'node:test';
import { epssSelection, intelligenceConfigurationPath, intelligenceConfigurationRequest, matchesIntelligenceConfiguration, parseIntelligenceCves, readIntelligenceManagement, readProviderSnapshot } from '../lib/intelligence-management.ts';

const ID = '00000000-0000-4000-8000-000000000001';
const ACTOR = '00000000-0000-4000-8000-000000000002';
const OTHER = '00000000-0000-4000-8000-000000000003';
const TIME = '2026-11-08T12:00:00.000001Z';
function initial(provider: string) { return { provider, revision: 0, enabled: false, requestedCves: [] as string[], updatedAt: null as string | null, updatedBy: null as { actorType: string; actorId: string } | null, lastSuccessfulRefreshAt: null as string | null, nextAttemptAt: null as string | null, refreshInProgress: false, snapshotId: null as string | null, lastErrorCode: null as string | null }; }
const management = () => ({ schemaVersion: 'intelligence-management-v1', organisationId: ID, dispatchAvailable: false, providers: [initial('cisa-kev'), initial('first-epss')] });
const enabled = () => ({ ...initial('first-epss'), revision: 1, enabled: true, requestedCves: ['CVE-2024-1234'], updatedAt: TIME, updatedBy: { actorType: 'user', actorId: ACTOR } });

test('retained feed metadata must match the exact selected organisation, provider and snapshot', () => {
  const raw = {
    schemaVersion: 'intelligence-provider-snapshot-v1', organisationId: ID, provider: 'first-epss', snapshotId: OTHER,
    sourceTime: TIME, fetchedAt: TIME, asOf: '2026-11-12T12:00:00.000001Z', status: 'stale', contentDigest: `sha256:${'a'.repeat(64)}`,
  };
  assert.equal(readProviderSnapshot(raw, ID, 'first-epss', OTHER)?.status, 'stale');
  for (const change of [
    { organisationId: ACTOR }, { provider: 'cisa-kev' }, { snapshotId: ACTOR },
    { contentDigest: raw.contentDigest + '\n' }, { sourceTime: raw.asOf }, { status: 'verified' },
    { asOf: '2026-11-09T12:00:00Z' }, { asOf: '2026-11-07T12:00:00.000001Z', status: 'fresh' }, { records: [] },
  ]) assert.equal(readProviderSnapshot({ ...raw, ...change }, ID, 'first-epss', OTHER), null);
});

test('intelligence management is tenant-bound and requires exactly two fixed ordered providers', () => {
  const raw = management();
  const value = readIntelligenceManagement(raw, ID);
  assert.ok(value);
  assert.equal(value.dispatchAvailable, false);
  assert.ok(value.providers.every(provider => provider.enabled === false));
  for (const changed of [
    { ...raw, organisationId: OTHER }, { ...raw, dispatchAvailable: 'false' }, { ...raw, providers: [...raw.providers].reverse() },
    { ...raw, providers: [raw.providers[0], raw.providers[0]] }, { ...raw, providers: [raw.providers[0]] },
    { ...raw, providers: [...raw.providers, initial('custom')] }, { ...raw, forceRefresh: true },
  ]) assert.equal(readIntelligenceManagement(changed, ID), null);
  assert.equal(readIntelligenceManagement(raw, 'invalid'), null);
  assert.equal(intelligenceConfigurationPath('https://internal.invalid/'), null);
  assert.equal(intelligenceConfigurationPath('first-epss/../anything'), null);
  assert.equal(intelligenceConfigurationPath(['first-epss']), null);
  assert.equal(intelligenceConfigurationPath('first-epss'), '/api/v1/intelligence/providers/first-epss/configuration');
});

test('provider configuration and lifecycle metadata reject fabricated identities and unsafe or incomplete values', () => {
  const row = enabled();
  const withRow = (provider: unknown) => ({ ...management(), providers: [initial('cisa-kev'), provider] });
  assert.ok(readIntelligenceManagement(withRow(row), ID));
  assert.ok(readIntelligenceManagement(withRow({ ...row, refreshInProgress: true, nextAttemptAt: TIME }), ID));
  assert.ok(readIntelligenceManagement(withRow({ ...row, snapshotId: OTHER, lastSuccessfulRefreshAt: TIME, nextAttemptAt: '2026-11-09T12:00:00.000001Z' }), ID));
  assert.ok(readIntelligenceManagement(withRow({ ...row, nextAttemptAt: TIME, lastErrorCode: 'INTELLIGENCE_PROVIDER_UNAVAILABLE' }), ID));
  // Enabled EPSS without a fixed selection follows the active findings.
  assert.deepEqual(readIntelligenceManagement(withRow({ ...row, requestedCves: [] }), ID)?.providers[1].requestedCves, []);
  for (const bad of [
    { ...row, revision: '1' }, { ...row, revision: -1 }, { ...row, enabled: 1 },
    { ...row, requestedCves: ['cve-2024-1234'] }, { ...row, requestedCves: ['CVE-2024-1234\n'] },
    { ...row, requestedCves: ['CVE-2025-1234', 'CVE-2024-1234'] }, { ...row, requestedCves: ['CVE-2024-1234', 'CVE-2024-1234'] },
    { ...row, updatedAt: null }, { ...row, updatedAt: '2026-02-30T12:00:00.000001Z' }, { ...row, updatedBy: null },
    { ...row, updatedBy: { actorType: 'system', actorId: ACTOR } }, { ...row, updatedBy: { actorType: 'user', actorId: 'invalid' } },
    { ...row, revision: 0 }, { ...row, snapshotId: OTHER }, { ...row, lastSuccessfulRefreshAt: TIME },
    { ...row, refreshInProgress: true }, { ...row, lastErrorCode: 'PRIVATE_DRIVER_ERROR' },
    { ...row, requestedCves: Array.from({ length: 101 }, (_, n) => `CVE-2024-${String(n + 1000)}`) },
    { ...row, token: 'private' }, { ...row, url: 'https://example.invalid' },
  ]) assert.equal(readIntelligenceManagement(withRow(bad), ID), null);
  assert.equal(readIntelligenceManagement({ ...management(), providers: [{ ...initial('cisa-kev'), requestedCves: ['CVE-2024-1234'] }, initial('first-epss')] }, ID), null);
  // Old retained provider state can exist before any administrator config.
  assert.ok(readIntelligenceManagement(withRow({ ...initial('first-epss'), snapshotId: OTHER, lastSuccessfulRefreshAt: TIME, nextAttemptAt: TIME }), ID));
});

test('EPSS input is explicit, bounded, canonical and sends no caller URL or force-refresh option', () => {
  assert.deepEqual(parseIntelligenceCves(' CVE-2025-1234,\nCVE-2024-1234\t'), ['CVE-2024-1234', 'CVE-2025-1234']);
  assert.deepEqual(parseIntelligenceCves(''), []);
  for (const raw of ['CVE-2024-1234,CVE-2024-1234', 'cve-2024-1234', 'CVE-2024-123', 'CVE-2024-1234?url=x', 'x'.repeat(4097)]) assert.equal(parseIntelligenceCves(raw), null);
  const hundred = Array.from({ length: 100 }, (_, n) => `CVE-2024-${n + 1000}`);
  assert.ok(intelligenceConfigurationRequest('first-epss', 0, true, hundred));
  assert.equal(intelligenceConfigurationRequest('first-epss', 0, true, hundred.map((_, n) => `CVE-2024-${'1'.repeat(15)}${n.toString().padStart(3, '0')}`)), null);
  assert.deepEqual(intelligenceConfigurationRequest('cisa-kev', 0, true, []), { schemaVersion: 'intelligence-configuration-request-v1', expectedRevision: 0, enabled: true, requestedCves: [] });
  for (const args of [
    ['cisa-kev', 0, true, ['CVE-2024-1234']], ['first-epss', -1, true, ['CVE-2024-1234']],
    ['first-epss', Number.MAX_SAFE_INTEGER, true, ['CVE-2024-1234']], ['first-epss', 0, 'true', ['CVE-2024-1234']],
    ['first-epss', 0, false, ['CVE-2024-1234', 'CVE-2024-1234']], ['custom', 0, false, []],
  ]) assert.equal(intelligenceConfigurationRequest(...args as [unknown, unknown, unknown, unknown]), null);
});

test('an EPSS feed names whether it follows active findings or a fixed selection', () => {
  assert.deepEqual(intelligenceConfigurationRequest('first-epss', 0, true, [])?.requestedCves, []);
  assert.equal(epssSelection({ enabled: true, requestedCves: [] }), 'Follows the active CVE findings');
  assert.equal(epssSelection({ enabled: true, requestedCves: ['CVE-2024-1234', 'CVE-2025-1234'] }), 'Fixed selection: CVE-2024-1234, CVE-2025-1234');
  assert.equal(epssSelection({ enabled: false, requestedCves: [] }), 'None');
});

test('save acknowledgements bind exact tenant, target revision, intent and human actor without freezing other provider state', () => {
  const previous = readIntelligenceManagement(management(), ID)!;
  const body = intelligenceConfigurationRequest('first-epss', 0, true, ['CVE-2024-1234'])!;
  const raw = { ...management(), providers: [initial('cisa-kev'), enabled()] };
  assert.ok(matchesIntelligenceConfiguration(raw, previous, 'first-epss', body, ACTOR));
  assert.ok(matchesIntelligenceConfiguration({ ...raw, dispatchAvailable: true, providers: [{ ...initial('cisa-kev'), revision: 1, enabled: true, updatedAt: TIME, updatedBy: { actorType: 'user', actorId: OTHER } }, enabled()] }, previous, 'first-epss', body, ACTOR));
  for (const changed of [
    { ...raw, organisationId: OTHER }, { ...raw, providers: [initial('cisa-kev'), { ...enabled(), revision: 2 }] },
    { ...raw, providers: [initial('cisa-kev'), { ...enabled(), requestedCves: ['CVE-2024-5678'] }] },
    { ...raw, providers: [initial('cisa-kev'), { ...enabled(), enabled: false }] },
    { ...raw, providers: [initial('cisa-kev'), { ...enabled(), updatedBy: { actorType: 'user', actorId: OTHER } }] },
  ]) assert.equal(matchesIntelligenceConfiguration(changed, previous, 'first-epss', body, ACTOR), null);
  assert.equal(matchesIntelligenceConfiguration(raw, previous, 'first-epss', { ...body, expectedRevision: 1 }, ACTOR), null);
  assert.equal(matchesIntelligenceConfiguration(raw, previous, 'first-epss', body, 'invalid'), null);
});
