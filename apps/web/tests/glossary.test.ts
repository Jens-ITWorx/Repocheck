import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { GLOSSARY, HELP_ANCHORS, RISK_BANDS, RISK_FACTORS, helpHref, riskBandRange } from '../lib/glossary.ts';

const riskCore = readFileSync(fileURLToPath(new URL('../../api/src/repocheck_api/risk/core.py', import.meta.url)), 'utf8');

test('help risk bands match the fixed Risk v1 bands in the API', () => {
  const block = riskCore.match(/_BANDS: tuple\[tuple\[int, RiskBand\], \.\.\.\] = \(([\s\S]*?)\n\)/);
  assert.ok(block, 'the API band table is present');
  const api = [...block[1].matchAll(/\((\d+), "([a-z]+)"\)/g)].map((match) => ({ maximum: Number(match[1]), key: match[2] }));
  assert.deepEqual(RISK_BANDS.map((band) => ({ maximum: band.maximum, key: band.key })), api);
});

test('bands are contiguous from 0 to the score cap of 100', () => {
  assert.equal(RISK_BANDS[0].minimum, 0);
  assert.equal(RISK_BANDS.at(-1)?.maximum, 100);
  RISK_BANDS.forEach((band, index) => {
    if (index > 0) assert.equal(band.minimum, RISK_BANDS[index - 1].maximum + 1, band.key);
    assert.ok(band.minimum <= band.maximum);
  });
  assert.equal(riskBandRange(RISK_BANDS[4]), '85–100');
});

test('each band example score lies inside its own band', () => {
  for (const band of RISK_BANDS) {
    const example = band.meaning.match(/\((\d+)\)/);
    assert.ok(example, band.key);
    const score = Number(example[1]);
    assert.ok(score >= band.minimum && score <= band.maximum, `${band.key} example ${score}`);
  }
});

test('the documented factor weights match the default API model', () => {
  assert.equal(RISK_FACTORS.length, 6);
  for (const weight of ['"knownExploitedWeight": 25', '"fixAvailableWeight": 5', '"CRITICAL": 30', '"HIGH": 22', '"MEDIUM": 12', '"production_external": 15', '"critical": 10']) {
    assert.ok(riskCore.includes(weight), weight);
  }
});

test('glossary sections have unique anchors, headings and non-empty terms', () => {
  assert.equal(new Set(HELP_ANCHORS).size, HELP_ANCHORS.length);
  for (const id of ['severity-vs-risk', 'finding-statuses', 'exceptions', 'gates-and-checks', 'sources', 'evidence']) {
    assert.ok(GLOSSARY.some((section) => section.id === id), id);
  }
  for (const section of GLOSSARY) {
    assert.match(section.id, /^[a-z]+(?:-[a-z]+)*$/);
    assert.ok(section.terms.length > 0, section.id);
    assert.equal(new Set(section.terms.map((term) => term.term)).size, section.terms.length, section.id);
    for (const term of section.terms) assert.ok(term.definition.endsWith('.'), term.term);
  }
  assert.equal(helpHref('risk-bands'), '/help#risk-bands');
  assert.throws(() => helpHref('nope'));
});

test('every /help# link in the web source points at a rendered anchor', () => {
  const sources = ['components/getting-started.tsx', 'components/screens/projects-screen.tsx', 'components/screens/scans-screen.tsx',
    'components/screens/findings-screen.tsx', 'components/screens/project-screen.tsx', 'components/screens/runtime-screen.tsx'];
  for (const file of sources) {
    const text = readFileSync(fileURLToPath(new URL(`../${file}`, import.meta.url)), 'utf8');
    for (const match of text.matchAll(/\/help#([a-z-]+)/g)) assert.ok(HELP_ANCHORS.includes(match[1]), `${file}: ${match[1]}`);
  }
  const help = readFileSync(fileURLToPath(new URL('../components/screens/help-screen.tsx', import.meta.url)), 'utf8');
  for (const anchor of ['getting-started', 'risk-bands']) assert.ok(help.includes(`id="${anchor}"`), anchor);
  assert.ok(help.includes('id={section.id}'));
});
