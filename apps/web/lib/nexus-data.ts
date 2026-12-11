import { createSecurityUniverse } from '../../../packages/nexus/src/scene.ts';
import { parseNexusFocus } from '../../../packages/nexus/src/selection.ts';
import type { NexusEntityRef, NexusScene } from '../../../packages/nexus/src/types.ts';
import type { FindingDTO, OrganisationDTO, Page, ProjectDTO, RepositoryDTO } from './types.ts';

export type FocusRecord = ProjectDTO | RepositoryDTO | FindingDTO;
export type NexusDomain = 'projects' | 'repositories' | 'findings';
export const nexusDomains: readonly NexusDomain[] = ['projects', 'repositories', 'findings'];

export function nexusPagePath(domain: NexusDomain, cursor: string | null): string {
  const query = new URLSearchParams({ limit: '250' });
  if (cursor) query.set('cursor', cursor);
  return `/api/v1/${domain}?${query}`;
}

/**
 * One project's own repositories and findings, for a preview scoped to that
 * project. Null for an identifier that is not a canonical project reference.
 */
export function nexusProjectPagePath(domain: Exclude<NexusDomain, 'projects'>, projectId: string): string | null {
  if (parseNexusFocus(`project:${projectId}`).invalid) return null;
  return `/api/v1/${domain}?${new URLSearchParams({ limit: '250', projectId })}`;
}

/** A single loaded project as the one-item projects page a scoped scene starts from. */
export function singleProjectPage(project: ProjectDTO): Page<ProjectDTO> {
  return { items: [project], nextCursor: null };
}

export function readNexusFocus(search: string) {
  const values = new URLSearchParams(search).getAll('focus');
  const parsed = values.length > 1 ? { requested: null, invalid: true } : parseNexusFocus(values[0] ?? null);
  return parsed.requested && !['organisation', 'project', 'repository', 'finding'].includes(parsed.requested.type) ? { requested: null, invalid: true } : parsed;
}

export function nexusDetailPath(ref: NexusEntityRef | null, organisationId: string): string | null {
  if (!ref || !['project', 'repository', 'finding'].includes(ref.type)) return null;
  // Parsing is repeated at this boundary so an unchecked caller cannot create an arbitrary request.
  if (parseNexusFocus(`${ref.type}:${ref.id}`).invalid || !organisationId) return null;
  const resource = ref.type === 'project' ? 'projects' : ref.type === 'repository' ? 'repositories' : 'findings';
  return `/api/v1/${resource}/${ref.id}`;
}

function appendFocus<T extends FocusRecord>(rows: T[], focus: NexusEntityRef | null,
  record: FocusRecord | null, type: NexusEntityRef['type'], id: (row: T) => string,
  organisationId: string): T[] {
  if (!record || focus?.type !== type) return rows;
  const candidate = record as T;
  if (candidate.organisationId !== organisationId || id(candidate) !== focus.id) {
    throw new TypeError('The requested Nexus record does not match the active organisation and identity.');
  }
  return [...rows.filter((row) => id(row) !== focus.id), candidate];
}

export function buildNexusScene(organisation: OrganisationDTO,
  pages: { projects: Page<ProjectDTO>; repositories: Page<RepositoryDTO>; findings: Page<FindingDTO> },
  focus: NexusEntityRef | null, record: FocusRecord | null, generatedAt: string): NexusScene {
  return createSecurityUniverse({
    organisation: { id: organisation.id, name: organisation.name }, generatedAt,
    projects: appendFocus(pages.projects.items, focus, record, 'project', (row) => row.projectId, organisation.id),
    repositories: appendFocus(pages.repositories.items, focus, record, 'repository', (row) => row.repositoryId, organisation.id),
    findings: appendFocus(pages.findings.items, focus, record, 'finding', (row) => row.findingId, organisation.id),
    coverage: {
      projectsHasMore: pages.projects.nextCursor !== null,
      repositoriesHasMore: pages.repositories.nextCursor !== null,
      findingsHasMore: pages.findings.nextCursor !== null,
    },
  });
}
