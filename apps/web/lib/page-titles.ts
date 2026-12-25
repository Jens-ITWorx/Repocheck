// One distinct document title per route (WCAG 2.4.2). The root layout adds
// the product name through its title template, so these stay short. Dynamic
// detail routes use a static noun: their identifiers are not resolved on the
// server, and an unverified name must not appear in the browser chrome.
export const PAGE_TITLES = {
  '/': 'Overview',
  '/actions': 'Action queue',
  '/agents': 'Agents',
  '/assessments': 'Repository assessments',
  '/assessments/[jobId]': 'Repository assessment',
  '/audit': 'Audit log',
  '/checks': 'Pull request checks',
  '/checks/[checkId]': 'Pull request check',
  '/checks/pull-requests/[pullRequestId]': 'Pull request check history',
  '/components/[componentId]': 'Component',
  '/evidence/[evidenceId]': 'Evidence',
  '/findings': 'Findings',
  '/findings/[findingId]': 'Finding',
  '/findings/[findingId]/exceptions/[exceptionId]': 'Finding exception',
  '/help': 'Help and glossary',
  '/lab/challenges': 'Lab challenges',
  '/lab/challenges/[challengeVersionId]': 'Lab challenge',
  '/lab/comparison': 'Lab run comparison',
  '/lab/plans': 'Candidate plans',
  '/lab/plans/[planId]': 'Candidate plan',
  '/lab/runs': 'Lab runs',
  '/lab/runs/[runId]': 'Lab run',
  '/lessons': 'Lessons',
  '/lessons/[lessonId]': 'Lesson',
  '/nexus': 'Nexus',
  '/nexus/blast': 'Nexus blast radius',
  '/nexus/blast/component': 'Component blast radius',
  '/nexus/blast/runtime': 'Runtime blast radius',
  '/nexus/learning': 'Nexus learning workflow',
  '/nexus/remediation': 'Nexus remediation workflow',
  '/nexus/runtime': 'Nexus runtime',
  '/nexus/time': 'Nexus time machine',
  '/passports': 'Security Passports',
  '/passports/[passportId]': 'Security Passport',
  '/policies': 'Policies',
  '/policy-evaluations/[evaluationId]': 'Policy evaluation',
  '/projects': 'Projects',
  '/projects/[projectId]': 'Project',
  '/provenance': 'Provenance',
  '/provenance/[provenanceId]': 'Provenance statement',
  '/releases': 'Releases',
  '/releases/[evaluationId]': 'Release evaluation',
  '/remediations/[remediationId]': 'Remediation',
  '/runtime': 'Collectors',
  '/runtime/[collectorId]': 'Collector inventory',
  '/runtime/[collectorId]/artifacts': 'Runtime artifacts',
  '/runtime/[collectorId]/estate': 'Host estate policy',
  '/runtime/[collectorId]/scans/[jobId]': 'Runtime scan job',
  '/runtime/estate-evaluations/[evaluationId]': 'Estate decision',
  '/runtime/retirements/[retirementId]': 'Collector retirement',
  '/runtime/scan-attempts/[attemptId]': 'Runtime scan attempt',
  '/runtime/scan-jobs/[jobId]': 'Runtime scan job reference',
  '/sboms': 'SBOMs',
  '/sboms/[sbomId]': 'SBOM',
  '/sboms/[sbomId]/paths': 'SBOM dependency paths',
  '/scans': 'Scans',
  '/scans/[scanId]': 'Scan',
  '/scans/compare': 'Scan comparison',
  '/settings': 'Settings',
} as const;

export type PageRoute = keyof typeof PAGE_TITLES;

export const SITE_TITLE = 'Repocheck';
export const TITLE_TEMPLATE = `%s · ${SITE_TITLE}`;

export function pageMetadata(route: PageRoute): { title: string | { absolute: string } } {
  // Next applies a layout's title template only to child segments, so the
  // root page (same segment as the root layout) spells out the full title.
  if (route === '/') return { title: { absolute: TITLE_TEMPLATE.replace('%s', PAGE_TITLES[route]) } };
  return { title: PAGE_TITLES[route] };
}
