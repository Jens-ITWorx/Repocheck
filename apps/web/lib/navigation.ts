// One navigation model for the sidebar, the command palette and page context.
export type IconName =
  | 'overview' | 'nexus' | 'findings' | 'actions' | 'projects' | 'scans' | 'assessments' | 'sboms'
  | 'policies' | 'checks' | 'releases' | 'passports' | 'runtime' | 'provenance' | 'lessons' | 'agents' | 'lab' | 'settings' | 'audit' | 'help';

export interface NavItem {
  href: string;
  label: string;
  key: IconName;
  description: string;
  keywords: readonly string[];
  administratorOnly?: boolean;
  sectionPath?: string;
}

type NavGroup = ({ label: null } | { label: string; icon: IconName }) & {
  items: readonly NavItem[];
};

export const NAVIGATION: readonly NavGroup[] = [
  {
    label: null,
    items: [
      { href: '/', label: 'Overview', key: 'overview', description: 'Posture, urgent findings and recent change', keywords: ['home', 'dashboard', 'posture'] },
      { href: '/nexus', label: 'Nexus', key: 'nexus', description: 'Spatial view of projects, repositories and findings', keywords: ['graph', 'map', '3d'] },
      { href: '/projects', label: 'Projects', key: 'projects', description: 'Projects, repositories and their posture', keywords: ['repositories', 'portfolio'] },
      { href: '/findings', label: 'Findings', key: 'findings', description: 'Filter, triage and export canonical findings', keywords: ['vulnerabilities', 'cve', 'secrets', 'misconfiguration'] },
      { href: '/actions', label: 'Action queue', key: 'actions', description: 'Work ordered by SLA, risk and ownership', keywords: ['sla', 'due', 'overdue', 'triage'] },
      { href: '/help', label: 'Help & glossary', key: 'help', description: 'Getting started, risk bands and terminology', keywords: ['onboarding', 'getting started', 'glossary', 'terms', 'risk band', 'severity', 'documentation'] },
    ],
  },
  {
    label: 'Inventory & scans',
    icon: 'runtime',
    items: [
      { href: '/scans', label: 'Scans', key: 'scans', description: 'Scan history, comparisons and failures', keywords: ['trivy', 'compare', 'runs'] },
      { href: '/assessments', label: 'Repository assessments', key: 'assessments', description: 'Public GitHub source assessments and isolated execution status', keywords: ['github', 'external', 'adoption', 'assessment', 'sandbox'] },
      { href: '/runtime', label: 'Collectors', key: 'runtime', description: 'Host inventory, image scans and scheduled estate policy', keywords: ['runtime', 'host', 'heartbeat', 'enrollment', 'inventory', 'estate', 'schedule'] },
      { href: '/sboms', label: 'SBOMs', key: 'sboms', description: 'Components, dependency paths and blast radius', keywords: ['cyclonedx', 'spdx', 'components', 'dependencies'] },
    ],
  },
  {
    label: 'Release & policy',
    icon: 'policies',
    items: [
      { href: '/policies', label: 'Policies', key: 'policies', description: 'Versioned pull request and release policies', keywords: ['rules', 'gate', 'block', 'warn'] },
      { href: '/checks', label: 'Checks', key: 'checks', description: 'Pull request checks published to Gitea', keywords: ['gitea', 'pull request', 'status'] },
      { href: '/releases', label: 'Releases', key: 'releases', description: 'Release readiness per artifact digest', keywords: ['readiness', 'artifact', 'digest', 'exceptions'] },
      { href: '/passports', label: 'Security Passports', key: 'passports', description: 'Immutable release evidence manifests, gaps and metadata exports', keywords: ['passport', 'evidence', 'manifest', 'export', 'release'] },
      { href: '/provenance', label: 'Provenance', key: 'provenance', description: 'Build provenance statements, unverified', keywords: ['slsa', 'in-toto', 'attestation', 'build'] },
    ],
  },
  {
    label: 'Agents & learning',
    icon: 'agents',
    items: [
      { href: '/lessons', label: 'Lessons', key: 'lessons', description: 'Curated lessons, candidates and outcomes', keywords: ['knowledge', 'learning', 'candidates'] },
      { href: '/agents', label: 'Agents', key: 'agents', description: 'Agent identities, MCP tools and tasks', keywords: ['mcp', 'ai', 'remediation', 'codex'] },
      { href: '/lab/challenges', sectionPath: '/lab', label: 'Agent Lab', key: 'lab', description: 'Coding challenges, isolated candidate runs and independent evaluation', keywords: ['lab', 'benchmark', 'challenge', 'functional', 'security', 'candidate', 'run'] },
    ],
  },
  {
    label: 'Administration',
    icon: 'settings',
    items: [
      { href: '/settings', label: 'Settings', key: 'settings', description: 'Organisation, access, policies, integrations and appearance', keywords: ['configuration', 'admin', 'tokens', 'theme', 'sla', 'integrations'] },
      { href: '/audit', label: 'Audit log', key: 'audit', description: 'Retained actor, action, target and request metadata', keywords: ['history', 'activity', 'trace', 'audit'], administratorOnly: true },
    ],
  },
];

export const NAV_ITEMS: readonly NavItem[] = NAVIGATION.flatMap((group) => group.items);

export function isActivePath(pathname: string, href: string): boolean {
  if (href === '/') return pathname === '/';
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function activeItem(pathname: string): NavItem | null {
  // The longest matching prefix wins, so nested routes keep their section.
  return [...NAV_ITEMS].sort((a, b) => b.href.length - a.href.length).find((item) => isActivePath(pathname, item.sectionPath ?? item.href)) ?? null;
}

export interface Command {
  id: string;
  label: string;
  hint: string;
  href: string;
  group: string;
  administratorOnly?: boolean;
}

const EXTRA_COMMANDS: readonly Command[] = [
  { id: 'lab:runs', label: 'Run a provided Lab candidate', hint: 'Agent Lab · isolated execution', href: '/lab/runs', group: 'Actions' },
  { id: 'lab:plans', label: 'Plan candidate replications', hint: 'Agent Lab · prospective supplied candidates', href: '/lab/plans', group: 'Actions' },
  { id: 'settings:access', label: 'Create an API token', hint: 'Settings · Access', href: '/settings?section=access', group: 'Actions' },
  { id: 'settings:policies', label: 'Edit a policy', hint: 'Settings · Policies', href: '/settings?section=policies', group: 'Actions' },
  { id: 'settings:sla', label: 'Configure SLA targets', hint: 'Settings · SLA', href: '/settings?section=sla', group: 'Actions' },
  { id: 'settings:intelligence', label: 'Manage vulnerability intelligence feeds', hint: 'Settings · Intelligence', href: '/settings?section=intelligence', group: 'Actions' },
  { id: 'settings:human-access', label: 'Manage people and project assignments', hint: 'Settings · Access', href: '/settings?section=human-access', group: 'Actions' },
  { id: 'settings:integrations', label: 'Connect a Gitea repository', hint: 'Settings · Integrations', href: '/settings?section=integrations', group: 'Actions' },
  { id: 'settings:trust', label: 'Add a signing key', hint: 'Settings · Trust', href: '/settings?section=trust', group: 'Actions' },
  { id: 'settings:appearance', label: 'Change theme', hint: 'Settings · Appearance', href: '/settings?section=appearance', group: 'Actions' },
  { id: 'findings:immediate', label: 'Immediate-risk findings', hint: 'Findings · filtered', href: '/findings?riskBand=immediate&state=active', group: 'Actions' },
  { id: 'scans:compare', label: 'Compare two scans', hint: 'Scans · compare', href: '/scans/compare', group: 'Actions' },
];

export const COMMANDS: readonly Command[] = [
  ...NAVIGATION.flatMap((group) => group.items.map((item) => ({
    id: `nav:${item.key}`, label: item.label, hint: item.description, href: item.href, group: group.label ?? 'Workspace', administratorOnly: item.administratorOnly,
  }))),
  ...EXTRA_COMMANDS,
];

export function navigationAllowed(item: { administratorOnly?: boolean }, administrator: boolean): boolean {
  return !item.administratorOnly || administrator;
}

function keywordsOf(command: Command): string {
  const item = NAV_ITEMS.find((candidate) => `nav:${candidate.key}` === command.id);
  return [command.label, command.hint, ...(item?.keywords ?? [])].join(' ').toLowerCase();
}

// Every word must match somewhere; label matches rank above keyword matches.
export function filterCommands(query: string, commands: readonly Command[] = COMMANDS): Command[] {
  const words = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [...commands];
  return commands
    .map((command) => {
      const haystack = keywordsOf(command);
      if (!words.every((word) => haystack.includes(word))) return null;
      const label = command.label.toLowerCase();
      const score = words.reduce((total, word) => total + (label.startsWith(word) ? 3 : label.includes(word) ? 2 : 1), 0);
      return { command, score };
    })
    .filter((entry): entry is { command: Command; score: number } => entry !== null)
    .sort((a, b) => b.score - a.score || a.command.label.localeCompare(b.command.label))
    .map((entry) => entry.command);
}

// After a client-side route change, focus moves to <main> so keyboard and
// screen-reader users start at the new page instead of the document body.
// The first render is a full page load (the browser handles focus), and a
// query-only change (filters, cursors, Nexus focus) keeps the user's control.
export function shouldFocusMainAfterNavigation(previousPathname: string | null, pathname: string): boolean {
  return previousPathname !== null && previousPathname !== pathname;
}
