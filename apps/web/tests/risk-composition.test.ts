import assert from 'node:assert/strict';
import { test } from 'node:test';

import { bandForScore, composeRisk } from '../lib/risk-composition.ts';

const contributions = [
  { key: 'severity', input: 'HIGH', value: 22, source: 'scanner', status: 'reported' },
  { key: 'known_exploited', input: true, value: 25, source: 'verified_context', status: 'confirmed' },
  { key: 'exploit_probability', input: null, value: 0, source: 'unknown', status: 'unknown' },
  { key: 'runtime_exposure', input: ['production_external'], value: 15, source: 'synthetic_fixture', status: 'synthetic' },
  { key: 'asset_criticality', input: 'high', value: 7, source: 'verified_context', status: 'confirmed' },
  { key: 'fix_available', input: true, value: 5, source: 'scanner', status: 'reported' },
];

test('composition keeps stored contributions and marks unknown and synthetic inputs', () => {
  const composition = composeRisk(contributions);
  assert.equal(composition.rawTotal, 74);
  assert.equal(composition.capped, false);
  assert.equal(composition.unknownCount, 1);
  const epss = composition.factors.find((factor) => factor.key === 'exploit_probability');
  assert.equal(epss?.unknown, true);
  assert.equal(epss?.points, 0);
  const runtime = composition.factors.find((factor) => factor.key === 'runtime_exposure');
  assert.equal(runtime?.synthetic, true);
  assert.equal(runtime?.input, 'production external');
  assert.equal(composition.factors[1]?.input, 'Yes');
});

test('composition reports the cap and ignores malformed values', () => {
  const composition = composeRisk([
    { key: 'severity', value: 60, status: 'reported' },
    { key: 'known_exploited', value: 55, status: 'confirmed' },
    { key: 'asset_criticality', value: 'ten', status: 'confirmed' },
    { key: 'fix_available', value: -5, status: 'reported' },
  ]);
  assert.equal(composition.rawTotal, 115);
  assert.equal(composition.capped, true);
  assert.deepEqual(composition.factors.map((factor) => factor.points), [60, 55, 0, 0]);
});

test('band floors match the documented ranges', () => {
  assert.equal(bandForScore(null), null);
  assert.equal(bandForScore(0), 'low');
  assert.equal(bandForScore(24), 'low');
  assert.equal(bandForScore(25), 'moderate');
  assert.equal(bandForScore(50), 'high');
  assert.equal(bandForScore(70), 'severe');
  assert.equal(bandForScore(84), 'severe');
  assert.equal(bandForScore(85), 'immediate');
});
