import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  EXPORT_COLUMNS, findingExportApiPath, findingExportCsv, findingExportFilename, findingExportSummary, readFindingExport,
} from '../lib/finding-export.ts';
import type { FindingDTO, FindingExportDTO } from '../lib/types.ts';
import { readFindingSearch } from '../lib/view-models.ts';

const ORG = 'a1234567-b123-4123-8123-a123456789ab';
const OTHER_ORG = 'c1234567-b123-4123-8123-a123456789ab';
const FINDING = 'b1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-22T21:00:00.000000Z';

function finding(changes: Partial<FindingDTO> = {}): FindingDTO {
  return {
    findingId: FINDING, organisationId: ORG, projectId: null, repositoryId: null, type: 'vulnerability',
    state: 'active', operationalState: 'open', ruleId: 'CVE-2026-0001', componentIdentity: 'pkg:npm/left-pad',
    installedVersion: '1.0.0', secretCategory: null,
    location: { path: 'package-lock.json', resource: null, startLine: 3, endLine: null },
    title: 'Example', scannerSeverity: 'high', fixedVersions: ['1.0.1', '1.1.0'], firstSeenAt: TIME, lastSeenAt: TIME,
    resolvedAt: null, latestTransition: { kind: 'new', sequence: 1, createdAt: TIME },
    currentRisk: { status: 'evaluated', evaluationId: FINDING, modelVersion: 'risk-v1', score: 72, band: 'high' },
    work: { status: 'triaged', assigneeUserId: null, dueOn: '2026-11-01', version: 1, overdue: false },
    exception: null,
    ...changes,
  } as FindingDTO;
}

function exported(changes: Partial<FindingExportDTO> = {}): FindingExportDTO {
  return {
    schemaVersion: 'findings-export-v1', organisationId: ORG, exportedAt: TIME,
    filters: {
      state: 'active', severity: null, findingType: null, projectId: null, repositoryId: null, scanId: null,
      change: null, riskBand: null, workStatus: null, assignee: null, overdue: false, exception: null,
    },
    order: 'firstSeenAt desc, findingId desc', rowLimit: 1000, rowCount: 1, truncated: false, truncationReason: null,
    items: [finding()], ...changes,
  };
}

test('export path carries the Explorer filters but never the cursor or page size', () => {
  const search = readFindingSearch('state=active&type=secret&limit=25&cursor=opaque');
  assert.equal(findingExportApiPath(search), '/api/v1/findings/export?state=active&type=secret');
  assert.equal(findingExportApiPath(readFindingSearch('')), '/api/v1/findings/export');
});

test('only a consistent envelope for the connected organisation is accepted', () => {
  assert.deepEqual(readFindingExport(exported(), ORG), exported());
  assert.equal(readFindingExport(exported(), OTHER_ORG), null);
  assert.equal(readFindingExport({ ...exported(), extra: true }, ORG), null);
  assert.equal(readFindingExport(exported({ rowCount: 2 }), ORG), null);
  assert.equal(readFindingExport(exported({ truncated: true }), ORG), null);
  assert.equal(readFindingExport(exported({ items: [finding({ organisationId: OTHER_ORG })] }), ORG), null);
  assert.equal(readFindingExport(exported({ exportedAt: 'yesterday' }), ORG), null);
  assert.equal(readFindingExport(null, ORG), null);
});

test('CSV quotes delimiters and neutralises spreadsheet formulas', () => {
  const csv = findingExportCsv(exported({
    items: [finding({ title: '=HYPERLINK("http://x","y")', componentIdentity: '+cmd', ruleId: 'a,"b"\nc' })],
  }));
  const header = csv.slice(0, csv.indexOf('\r\n'));
  assert.equal(header, EXPORT_COLUMNS.join(','));
  assert.ok(csv.includes(`"'=HYPERLINK(""http://x"",""y"")"`));
  assert.ok(csv.includes(`,'+cmd,`));
  assert.ok(csv.includes('"a,""b""\nc"'));
  assert.ok(csv.includes(',1.0.1; 1.1.0,'));
  assert.ok(csv.endsWith('\r\n'));
  assert.equal(findingExportCsv(exported({ items: [], rowCount: 0 })), `${EXPORT_COLUMNS.join(',')}\r\n`);
});

test('summary and filename explain scope, as-of time and truncation', () => {
  assert.equal(findingExportFilename(exported()), 'repocheck-findings-2026-10-22-210000Z.csv');
  assert.equal(findingExportSummary(exported()), `1 finding as of ${TIME} with state=active.`);
  const truncated = exported({ truncated: true, truncationReason: 'rows', rowLimit: 1 });
  assert.match(findingExportSummary(truncated), /1-row limit; narrow the filters/);
  assert.match(findingExportSummary(exported({ truncated: true, truncationReason: 'bytes' })), /file-size limit/);
});

test('export path carries search and the new filters but not the list order', () => {
  const search = readFindingSearch('q=CVE-2026&fixAvailable=true&kev=false&minAgeDays=30&sort=severity&order=asc&limit=25');
  assert.equal(findingExportApiPath(search), '/api/v1/findings/export?q=CVE-2026&fixAvailable=true&kev=false&minAgeDays=30');
});

test('export envelopes echo the added filters only with valid values', () => {
  const base = exported().filters;
  const filtered = exported({ filters: { ...base, q: 'left-pad', fixAvailable: false, kev: true, minAgeDays: 30 } });
  assert.deepEqual(readFindingExport(filtered, ORG), filtered);
  assert.equal(findingExportSummary(filtered),
    `1 finding as of ${TIME} with state=active, q=left-pad, fixAvailable=false, kev=true, minAgeDays=30.`);
  for (const invalid of [{ q: '' }, { kev: 'true' }, { fixAvailable: null }, { minAgeDays: 0 }, { minAgeDays: '30' }, { sort: 'severity' }]) {
    assert.equal(readFindingExport({ ...exported(), filters: { ...base, ...invalid } }, ORG), null, JSON.stringify(invalid));
  }
});
