import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import { createElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

import * as glossary from '../lib/glossary.ts';
import {
  FINDINGS_FIRST_USE, ONBOARDING_PATHS, completedCount, deriveOnboardingSteps, hasItems, showFirstRun,
  type OnboardingFacts,
} from '../lib/onboarding.ts';
import * as onboarding from '../lib/onboarding.ts';

const PROJECT = 'b1234567-b123-4123-8123-a123456789ab';
const EMPTY: OnboardingFacts = {
  projects: false, repositories: false, giteaBindings: false, collectors: false,
  scans: false, completedScans: false, untriagedFindings: false,
};
const READY: OnboardingFacts = {
  projects: true, repositories: true, giteaBindings: false, collectors: false,
  scans: true, completedScans: true, untriagedFindings: false,
};

function states(facts: OnboardingFacts) {
  return Object.fromEntries(deriveOnboardingSteps(facts).map((step) => [step.id, step.state]));
}

test('an empty organisation has every step to do and shows the first-run checklist', () => {
  const steps = deriveOnboardingSteps(EMPTY);
  assert.deepEqual(steps.map((step) => step.id), ['project', 'repository', 'source', 'scan', 'review']);
  assert.ok(steps.every((step) => step.state === 'todo'));
  assert.equal(completedCount(steps), 0);
  assert.equal(showFirstRun(steps), true);
  assert.equal(steps[4].status, 'Findings appear after the first completed scan.');
});

test('steps check off from real data and the checklist disappears once setup exists', () => {
  assert.deepEqual(states(READY), { project: 'done', repository: 'done', source: 'done', scan: 'done', review: 'done' });
  assert.equal(showFirstRun(deriveOnboardingSteps(READY)), false);
  // Untriaged active findings keep the review step open but do not bring the panel back.
  const triage = deriveOnboardingSteps({ ...READY, untriagedFindings: true });
  assert.equal(triage[4].state, 'todo');
  assert.equal(showFirstRun(triage), false);
});

test('a source is connected by a Gitea binding, a Collector or ingested scans', () => {
  for (const key of ['giteaBindings', 'collectors', 'scans'] as const) {
    const steps = deriveOnboardingSteps({ ...EMPTY, [key]: true });
    assert.equal(steps[2].state, 'done', key);
  }
  const both = deriveOnboardingSteps({ ...EMPTY, giteaBindings: true, collectors: true });
  assert.equal(both[2].status, 'Found a Gitea binding, a Collector.');
  // One unreadable source is not "none": the step stays unknown, not to do.
  assert.equal(deriveOnboardingSteps({ ...EMPTY, collectors: null })[2].state, 'unknown');
});

test('a received scan that has not completed keeps the scan step open with an explanation', () => {
  const steps = deriveOnboardingSteps({ ...EMPTY, projects: true, repositories: true, scans: true });
  assert.equal(steps[2].state, 'done');
  assert.equal(steps[3].state, 'todo');
  assert.match(steps[3].status, /has not completed/);
});

test('unreadable or loading facts are unknown, never done, and alone never show the panel', () => {
  const unknown: OnboardingFacts = {
    projects: null, repositories: null, giteaBindings: null, collectors: null,
    scans: null, completedScans: null, untriagedFindings: null,
  };
  const steps = deriveOnboardingSteps(unknown);
  assert.ok(steps.every((step) => step.state === 'unknown'));
  assert.equal(showFirstRun(steps), false);
  assert.equal(deriveOnboardingSteps({ ...READY, untriagedFindings: null })[4].state, 'unknown');
});

test('the repository step links to the first project when one exists', () => {
  assert.equal(deriveOnboardingSteps(EMPTY)[1].href, '/projects');
  const steps = deriveOnboardingSteps({ ...EMPTY, projects: true }, PROJECT);
  assert.equal(steps[1].href, `/projects/${PROJECT}`);
  assert.equal(steps[1].linkLabel, 'Open your project');
});

test('hasItems reads only the items array and treats anything else as unknown', () => {
  assert.equal(hasItems({ items: [] }), false);
  assert.equal(hasItems({ items: [{}], nextCursor: null }), true);
  assert.equal(hasItems(null), null);
  assert.equal(hasItems({ items: 'x' }), null);
  assert.equal(hasItems([1]), null);
});

test('checklist reads use existing org-scoped list endpoints with the smallest page', () => {
  for (const path of Object.values(ONBOARDING_PATHS)) assert.match(path, /^\/api\/v1\//);
  assert.equal(ONBOARDING_PATHS.collectors, '/api/v1/collectors?limit=1&offset=0');
  assert.equal(ONBOARDING_PATHS.untriagedFindings, '/api/v1/findings?state=active&workStatus=untriaged&limit=1');
  for (const step of deriveOnboardingSteps(EMPTY)) assert.match(step.href, /^\/[a-z]/);
  assert.ok(FINDINGS_FIRST_USE.message.length > 0);
});

/** Compile repository TSX in memory; same approach as the other source render tests. */
function loadComponent(url: URL, mocks: Record<string, unknown>): Record<string, unknown> {
  const require = createRequire(import.meta.url);
  const output = ts.transpileModule(readFileSync(url, 'utf8'), { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true,
  }, fileName: url.pathname }).outputText;
  const module = { exports: {} };
  new Function('require', 'module', 'exports', output)((name: string) => Object.hasOwn(mocks, name) ? mocks[name] : require(name), module, module.exports);
  return module.exports;
}

function render(responses: Record<string, unknown>, options: { connected?: boolean; failing?: string[] } = {}) {
  const paths: (string | null)[] = [];
  const components = loadComponent(new URL('../components/getting-started.tsx', import.meta.url), {
    'next/link': ({ href, children }: { href: string; children: ReactNode }) => createElement('a', { href }, children),
    '../lib/glossary': glossary,
    '../lib/onboarding': onboarding,
    './connection-provider': {
      useConnection: () => ({ connection: options.connected === false ? null : { actor: { actor_type: 'user' } } }),
      useApiQuery: (path: string | null) => {
        paths.push(path);
        if (path === null) return { data: null, loading: false, error: null };
        if (options.failing?.includes(path)) return { data: null, loading: false, error: { status: 403 } };
        return { data: responses[path] ?? { items: [] }, loading: false, error: null };
      },
    },
  }) as { FirstRunChecklist: () => ReactElement; GettingStartedStatus: () => ReactElement; RiskBandHelp: () => ReactElement };
  return { ...components, paths };
}

test('Overview shows the checklist for an empty organisation with headings and labelled links', () => {
  const view = render({});
  const html = renderToStaticMarkup(createElement(view.FirstRunChecklist));
  assert.match(html, /<h2 id="first-run-title">Set up your organisation<\/h2>/);
  assert.match(html, /0 of 5 steps done/);
  assert.equal(html.match(/<h3 class="onboarding-step__title">/g)?.length, 5);
  assert.match(html, /href="\/projects"/);
  assert.match(html, /href="\/settings\?section=integrations"/);
  assert.match(html, /<span class="visually-hidden"> for step 1: Register a project<\/span>/);
  assert.ok(view.paths.includes(ONBOARDING_PATHS.collectors));
});

test('Overview renders nothing once setup exists and skips the detail reads', () => {
  const one = { items: [{ projectId: PROJECT }] };
  const view = render({
    [ONBOARDING_PATHS.projects]: one, [ONBOARDING_PATHS.repositories]: one,
    [ONBOARDING_PATHS.scans]: one, [ONBOARDING_PATHS.completedScans]: one,
  });
  assert.equal(renderToStaticMarkup(createElement(view.FirstRunChecklist)), '');
  assert.ok(!view.paths.includes(ONBOARDING_PATHS.collectors));
  assert.ok(!view.paths.includes(ONBOARDING_PATHS.giteaBindings));
});

test('Overview renders nothing without a connection or when reads are forbidden', () => {
  assert.equal(renderToStaticMarkup(createElement(render({}, { connected: false }).FirstRunChecklist)), '');
  const forbidden = render({}, { failing: Object.values(ONBOARDING_PATHS) });
  assert.equal(renderToStaticMarkup(createElement(forbidden.FirstRunChecklist)), '');
});

test('Help always lists the steps, including finished ones, and the band help is a native disclosure', () => {
  const one = { items: [{ projectId: PROJECT }] };
  const view = render({ [ONBOARDING_PATHS.projects]: one });
  const html = renderToStaticMarkup(createElement(view.GettingStartedStatus));
  assert.match(html, /1 of 5 steps done for this organisation/);
  assert.match(html, /href="\/projects\/b1234567/);
  const help = renderToStaticMarkup(createElement(view.RiskBandHelp));
  assert.match(help, /^<details class="risk-band-help"><summary>What do risk bands mean\?<\/summary>/);
  for (const band of glossary.RISK_BANDS) assert.ok(help.includes(`${band.label}</span> ${glossary.riskBandRange(band)}`), band.key);
  assert.match(help, /href="\/help#risk-bands"/);
});
