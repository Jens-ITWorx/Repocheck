import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import * as api from '../lib/api.ts';
import * as csv from '../lib/csv.ts';
import * as postureModel from '../lib/posture.ts';
import * as slaModel from '../lib/sla.ts';
import * as views from '../lib/view-models.ts';
import {
  freshnessDescription, postureApiPath, postureTrendCsv, postureTrendFindingPage, readPostureWindow,
  readSecurityPosture, sortPostureProjects,
} from '../lib/posture.ts';
import type { PostureProjectDTO, SecurityPostureDTO } from '../lib/types.ts';
import { findingApiPath, readFindingSearch } from '../lib/view-models.ts';

const ORG = 'a1234567-b123-4123-8123-a123456789ab';
const PROJECT = 'b1234567-b123-4123-8123-a123456789ab';
const OTHER = 'c1234567-b123-4123-8123-a123456789ab';
const TIME = '2026-10-22T12:00:00.000000Z';

function bands(changes: Partial<Record<string, number>> = {}) {
  return { low: 0, moderate: 0, high: 1, severe: 0, immediate: 1, not_evaluated: 0, ...changes };
}

function sla(changes: Partial<Record<string, number>> = {}) {
  return { overdue: 1, due: 0, on_track: 1, not_configured: 0, not_evaluated: 0, unscoped: 0, ...changes };
}

function row(changes: Partial<PostureProjectDTO> = {}): PostureProjectDTO {
  return { projectId: PROJECT, slug: 'atlas', name: 'Atlas', activeFindings: 2, byRiskBand: bands(), slaStatus: sla(),
    changes: { new: 1, resolved: 0, regressed: 0 }, latestCompletedScanAt: TIME, freshness: 'current', ...changes };
}

function posture(changes: Partial<SecurityPostureDTO> = {}): SecurityPostureDTO {
  return { schemaVersion: 'security-posture-v1', organisationId: ORG, projectId: null, assessedAt: TIME, windowDays: 7,
    windowStart: '2026-10-16T00:00:00.000000Z', staleAfterDays: 7, status: 'complete',
    totals: { projects: 1, activeFindings: 2, unassignedActiveFindings: 0, byRiskBand: bands(), slaStatus: sla(),
      changes: { new: 1, resolved: 0, regressed: 0 } },
    projects: [row()], projectsTruncated: false,
    trend: Array.from({ length: 7 }, (_, index) => ({ date: `2026-10-${16 + index}`, new: index === 6 ? 1 : 0, resolved: 0, regressed: 0 })),
    ...changes };
}

function renderPortfolio(data: SecurityPostureDTO): string {
  const require = createRequire(import.meta.url);
  const modules: Record<string, unknown> = {
    'next/link': ({ children, href, 'aria-label': label }: { children: ReactNode; href: string; 'aria-label'?: string }) =>
      createElement('a', { href, 'aria-label': label }, children),
    '../../lib/api': api, '../../lib/csv': csv, '../../lib/posture': postureModel, '../../lib/sla': slaModel,
    '../../lib/view-models': views, '../ui': { AsyncState: () => null },
    '../connection-provider': {
      useConnection: () => ({ connection: { organisation: { id: ORG } } }),
      useApiQuery: (path: string) => ({ data: path.startsWith('/api/v1/posture?') ? data : null, loading: false, error: null }),
    },
    '@repocheck/nexus/selection': {},
    '../../lib/nexus-data': { nexusPagePath: () => '/fixture' },
    '../nexus/use-layout': { useNexusLayout: () => ({}) },
    '../nexus/viewport': {},
    '../nexus/use-view-preferences': { useViewPreferences: () => ({}) },
  };
  function load(name: string) {
    const source = readFileSync(new URL(`../components/screens/${name}.tsx`, import.meta.url), 'utf8');
    const { outputText } = ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true },
    });
    const module = { exports: {} };
    new Function('require', 'module', 'exports', outputText)(
      (id: string) => Object.hasOwn(modules, id) ? modules[id] : require(id), module, module.exports,
    );
    return module.exports;
  }
  modules['./posture-panel'] = load('posture-panel');
  const { OverviewCockpit } = load('overview-cockpit') as { OverviewCockpit: (props: { windowDays: 7 }) => ReactNode };
  return renderToStaticMarkup(createElement(OverviewCockpit, { windowDays: 7 }));
}

test('positive posture counts open the exact portfolio or project queue filters', () => {
  const input = posture();
  const project = row({ activeFindings: 3, byRiskBand: bands({ severe: 1 }), slaStatus: sla({ due: 1 }) });
  const html = renderPortfolio(posture({ projects: [project], totals: {
    ...input.totals, activeFindings: project.activeFindings, byRiskBand: project.byRiskBand, slaStatus: project.slaStatus,
  } }));
  for (const path of ['/actions?', '/actions?riskBand=immediate&amp;', '/actions?status=overdue&amp;',
    `/actions?projectId=${PROJECT}&amp;`, `/actions?projectId=${PROJECT}&amp;riskBand=immediate&amp;`,
    `/actions?projectId=${PROJECT}&amp;riskBand=severe&amp;`,
    `/actions?projectId=${PROJECT}&amp;status=overdue&amp;`]) {
    assert.ok(html.includes(`href="${path}posture=portfolio%2F7"`), path);
  }
  assert.ok(html.includes('Overdue findings in Atlas: 1. Open action queue'));
  const zero = renderPortfolio(input);
  assert.equal(zero.includes('riskBand=severe'), false);
  assert.equal(zero.includes('status=due'), false);
  const incomplete = renderPortfolio(posture({ status: 'too_large',
    projects: [row({ activeFindings: null, byRiskBand: null, slaStatus: null })],
    totals: { ...input.totals, activeFindings: null, unassignedActiveFindings: null, byRiskBand: null, slaStatus: null },
  }));
  assert.ok(incomplete.includes('counts are withheld'));
  assert.ok(incomplete.includes('href="/actions?posture=portfolio%2F7"'));
  assert.ok(incomplete.includes('Open action queue'));
  assert.equal(incomplete.includes('/actions?riskBand='), false);
  assert.equal(incomplete.includes('/actions?status='), false);
});

test('a consistent posture is accepted unchanged and bound to the requested project', () => {
  const input = posture();
  const before = structuredClone(input);
  assert.deepEqual(readSecurityPosture(input), before);
  assert.deepEqual(input, before);
  const scoped = posture({ projectId: PROJECT });
  assert.ok(readSecurityPosture(scoped, PROJECT, ORG));
  assert.equal(readSecurityPosture(scoped), null);
  assert.equal(readSecurityPosture(scoped, OTHER), null);
  assert.equal(readSecurityPosture(scoped, PROJECT, OTHER), null);
  assert.equal(readSecurityPosture({ ...scoped, projects: [row({ projectId: OTHER })] }, PROJECT, ORG), null);
  assert.equal(readSecurityPosture({ ...scoped, projects: [], projectsTruncated: true }, PROJECT, ORG), null);
  const duplicate = posture({ totals: { ...input.totals, projects: 2 }, projects: [row(), row()] });
  assert.equal(readSecurityPosture(duplicate, null, ORG), null);
});

test('counts must reconcile so no finding is shown twice or dropped', () => {
  assert.equal(readSecurityPosture(posture({ totals: { ...posture().totals, activeFindings: 3 } })), null);
  assert.equal(readSecurityPosture(posture({ projects: [row({ byRiskBand: bands({ low: 1 }) })] })), null);
  assert.equal(readSecurityPosture(posture({ projects: [row({ slaStatus: sla({ due: 1 }) })] })), null);
  assert.equal(readSecurityPosture(posture({ projects: [row({ activeFindings: -1 })] })), null);
});

test('an incomplete portfolio must withhold every active, risk and SLA count', () => {
  const totals = { ...posture().totals, activeFindings: null, unassignedActiveFindings: null, byRiskBand: null, slaStatus: null };
  const withheld = row({ activeFindings: null, byRiskBand: null, slaStatus: null });
  assert.ok(readSecurityPosture(posture({ status: 'too_large', totals, projects: [withheld] })));
  assert.equal(readSecurityPosture(posture({ status: 'too_large', totals, projects: [row()] })), null);
  assert.equal(readSecurityPosture(posture({ status: 'too_large' })), null);
});

test('freshness, truncation, trend length and extra fields are verified', () => {
  assert.equal(readSecurityPosture(posture({ projects: [row({ freshness: 'unknown' })] })), null);
  assert.ok(readSecurityPosture(posture({ projects: [row({ freshness: 'unknown', latestCompletedScanAt: null })] })));
  assert.equal(readSecurityPosture(posture({ projectsTruncated: true })), null);
  assert.ok(readSecurityPosture(posture({ totals: { ...posture().totals, projects: 2 }, projectsTruncated: true })));
  assert.equal(readSecurityPosture(posture({ trend: posture().trend.slice(1) })), null);
  assert.equal(readSecurityPosture({ ...posture(), extra: true }), null);
  assert.equal(readSecurityPosture(posture({ windowDays: 14 as 7 })), null);
});

test('window selection accepts only the fixed server windows', () => {
  assert.equal(readPostureWindow('7'), 7);
  assert.equal(readPostureWindow('90'), 90);
  for (const value of [null, '', '14', '07', '30.0', 'abc']) assert.equal(readPostureWindow(value), 30);
  assert.equal(postureApiPath(30), '/api/v1/posture?windowDays=30');
  assert.equal(postureApiPath(7, PROJECT), `/api/v1/projects/${PROJECT}/posture?windowDays=7`);
});

test('trend requires the requested UTC window and one row for every day in order', () => {
  const input = posture();
  assert.ok(readSecurityPosture(input, null, ORG, 7));
  assert.equal(readSecurityPosture(input, null, ORG, 30), null);
  assert.equal(readSecurityPosture({ ...input, windowStart: '2026-10-15T00:00:00.000000Z' }), null);
  assert.equal(readSecurityPosture({ ...input, windowStart: '2026-10-16T01:00:00.000000Z' }), null);
  assert.equal(readSecurityPosture({ ...input, trend: [...input.trend].reverse() }), null);
  assert.equal(readSecurityPosture({ ...input, trend: [input.trend[1], ...input.trend.slice(1)] }), null);
});

test('trend links retain the day, project and exact event cutoff through the Explorer', () => {
  const day = '2026-10-22';
  const href = postureTrendFindingPage(posture({ projectId: PROJECT }), day, 'resolved');
  const query = new URL(href, 'https://example.test').search;
  const search = readFindingSearch(query);
  assert.equal(search.projectId, PROJECT);
  assert.equal(search.transition, `${day}/resolved/${TIME}`);
  assert.equal(search.change, '');
  const path = findingApiPath(search);
  assert.ok(path);
  assert.equal(new URL(path, 'https://example.test').searchParams.get('transition'), search.transition);
  const repeated = findingApiPath(readFindingSearch(`${query}&transition=invalid`));
  assert.ok(repeated);
  assert.equal(new URL(repeated, 'https://example.test').searchParams.get('transition'), '');
});

test('trend CSV preserves scope, original assessment time, daily order and zeroes', () => {
  const input = posture({ projectId: PROJECT });
  const scoped = readSecurityPosture(input, PROJECT, ORG, 7);
  assert.ok(scoped);
  const lines = postureTrendCsv(scoped).split('\r\n');
  assert.equal(lines.length, 9);
  assert.equal(lines[0], 'assessedAt,projectId,windowDays,date,new,resolved,regressed');
  assert.equal(lines[1], `${TIME},${PROJECT},7,2026-10-16,0,0,0`);
  assert.equal(lines[7], `${TIME},${PROJECT},7,2026-10-22,1,0,0`);
  assert.equal(lines[8], '');
  assert.equal(postureTrendCsv(posture()).split('\r\n')[1], `${TIME},,7,2026-10-16,0,0,0`);
});

test('projects needing action sort first and unknown counts do not outrank known overdue work', () => {
  const quiet = row({ projectId: OTHER, name: 'Quiet', slaStatus: sla({ overdue: 0, on_track: 2 }), byRiskBand: bands({ immediate: 0, high: 2 }) });
  const unknown = row({ projectId: ORG, name: 'Unknown', activeFindings: null, byRiskBand: null, slaStatus: null });
  assert.deepEqual(sortPostureProjects([quiet, unknown, row()]).map((item) => item.name), ['Atlas', 'Quiet', 'Unknown']);
  assert.equal(freshnessDescription(row({ freshness: 'stale' }), 7), 'Last completed scan is older than 7 days');
});
