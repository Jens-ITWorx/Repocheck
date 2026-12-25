// First-run checklist. Each step's state is derived only from real reads of
// existing org-scoped list endpoints; nothing is stored in the browser. A read
// the identity may not perform (403) or that failed stays `unknown`, never
// `done`, so the checklist cannot claim progress it did not observe.

/** Smallest pages that answer "does at least one exist?" for each fact. */
export const ONBOARDING_PATHS = {
  projects: '/api/v1/projects?limit=1',
  repositories: '/api/v1/repositories?limit=1',
  giteaBindings: '/api/v1/integrations/gitea/bindings',
  collectors: '/api/v1/collectors?limit=1&offset=0',
  scans: '/api/v1/scans?limit=1',
  completedScans: '/api/v1/scans?state=completed&limit=1',
  untriagedFindings: '/api/v1/findings?state=active&workStatus=untriaged&limit=1',
} as const;

export type OnboardingFactKey = keyof typeof ONBOARDING_PATHS;

/** `true`/`false` when the read succeeded, `null` while loading or when it could not be read. */
export type Fact = boolean | null;
export type OnboardingFacts = Record<OnboardingFactKey, Fact>;

export type StepState = 'done' | 'todo' | 'unknown';

export interface OnboardingStep {
  id: 'project' | 'repository' | 'source' | 'scan' | 'review';
  title: string;
  description: string;
  state: StepState;
  /** Why the step has this state, in terms of the data that was read. */
  status: string;
  href: string;
  linkLabel: string;
}

/** Reads `{ items: [...] }` without trusting anything else in the response. */
export function hasItems(value: unknown): Fact {
  if (typeof value !== 'object' || value === null) return null;
  const items = (value as { items?: unknown }).items;
  return Array.isArray(items) ? items.length > 0 : null;
}

function either(...facts: Fact[]): Fact {
  if (facts.some((fact) => fact === true)) return true;
  if (facts.every((fact) => fact === false)) return false;
  return null;
}

function stateOf(fact: Fact): StepState {
  return fact === null ? 'unknown' : fact ? 'done' : 'todo';
}

export function deriveOnboardingSteps(facts: OnboardingFacts, firstProjectId: string | null = null): OnboardingStep[] {
  const source = either(facts.giteaBindings, facts.collectors, facts.scans);
  // Review is done when a completed scan exists and no active finding is
  // still untriaged (including a clean first scan with nothing to triage).
  const review: Fact = facts.completedScans === false
    ? false
    : facts.completedScans === true && facts.untriagedFindings !== null ? !facts.untriagedFindings : null;
  const unknownRead = 'Not available to this identity or not loaded.';

  return [
    {
      id: 'project',
      title: 'Register a project',
      description: 'A project groups the repositories of one product or team. Registering it does not fetch or scan anything.',
      state: stateOf(facts.projects),
      status: facts.projects === null ? unknownRead : facts.projects ? 'At least one project exists.' : 'No projects yet.',
      href: '/projects',
      linkLabel: 'Open Projects',
    },
    {
      id: 'repository',
      title: 'Register a repository',
      description: 'Add the source repository to its project so scans and findings have a home.',
      state: stateOf(facts.repositories),
      status: facts.repositories === null ? unknownRead : facts.repositories ? 'At least one repository is registered.' : 'No repositories yet.',
      href: firstProjectId ? `/projects/${encodeURIComponent(firstProjectId)}` : '/projects',
      linkLabel: firstProjectId ? 'Open your project' : 'Open Projects',
    },
    {
      id: 'source',
      title: 'Connect a source of scan evidence',
      description: 'Bind a Gitea repository for pull request checks, enrol a Collector on a Docker host, or issue a service token with the scans:ingest scope for CI or the source poller.',
      state: stateOf(source),
      status: source === null
        ? unknownRead
        : source
          ? describeSources(facts)
          : 'No Gitea binding, Collector or ingested scan yet.',
      href: '/settings?section=integrations',
      linkLabel: 'Open Integrations',
    },
    {
      id: 'scan',
      title: 'Run or upload a first scan',
      description: 'Send a scanner report through the scan ingest API, let the source poller or a Collector scan, or assess a public GitHub repository.',
      state: stateOf(facts.completedScans),
      status: facts.completedScans === null
        ? unknownRead
        : facts.completedScans
          ? 'A scan has completed.'
          : facts.scans ? 'A scan was received but has not completed. Check its state on the Scans page.' : 'No scans yet.',
      href: '/scans',
      linkLabel: 'Open Scans',
    },
    {
      id: 'review',
      title: 'Review your findings',
      description: 'Triage each active finding: set a work status and owner, or request an exception. Start with the highest risk band.',
      state: stateOf(review),
      status: review === null
        ? unknownRead
        : review
          ? 'No active finding is waiting for triage.'
          : facts.completedScans ? 'Active findings are waiting for triage.' : 'Findings appear after the first completed scan.',
      href: '/findings?state=active&workStatus=untriaged',
      linkLabel: 'Open untriaged findings',
    },
  ];
}

function describeSources(facts: OnboardingFacts): string {
  const found = [
    facts.giteaBindings ? 'a Gitea binding' : null,
    facts.collectors ? 'a Collector' : null,
    facts.scans ? 'ingested scans' : null,
  ].filter((value): value is string => value !== null);
  return `Found ${found.join(', ')}.`;
}

/**
 * The first-run panel shows only while setup is observably incomplete: some
 * setup step (project, repository, source, completed scan) read as not done.
 * Once data exists it disappears on its own; unknown reads never show it, so
 * an identity that cannot read a list is not nagged with a false checklist.
 */
export function showFirstRun(steps: readonly OnboardingStep[]): boolean {
  return steps.some((step) => step.id !== 'review' && step.state === 'todo');
}

/** Empty Findings Explorer without filters: explain the page instead of "nothing here". */
export const FINDINGS_FIRST_USE = {
  title: 'No findings yet',
  message: 'Findings are the canonical issues that completed scans observe: vulnerabilities, misconfigurations, secrets and licenses, each with its scanner severity, risk band and evidence. They appear here after the first scan of a registered repository completes.',
} as const;

export function completedCount(steps: readonly OnboardingStep[]): number {
  return steps.filter((step) => step.state === 'done').length;
}
