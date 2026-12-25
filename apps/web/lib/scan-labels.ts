import type { ProjectDTO, RepositoryDTO, ScanDTO } from './types.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Names known on this page, keyed by identifier; missing names fall back to a short identifier. */
export interface ScanNameLookup {
  projects: ReadonlyMap<string, string>;
  repositories: ReadonlyMap<string, string>;
}

export function scanNameLookup(projects: readonly ProjectDTO[] = [], repositories: readonly RepositoryDTO[] = []): ScanNameLookup {
  return {
    projects: new Map(projects.map(project => [project.projectId, project.name])),
    repositories: new Map(repositories.filter(repository => repository.displayUri)
      .map(repository => [repository.repositoryId, repository.displayUri!])),
  };
}

export interface ScanRowLabel {
  /** Human label for the row link: repository, else project, else the scanner. */
  title: string;
  /** Project name when it is not already the title. */
  project: string | null;
  /** Scanner and version. */
  scanner: string;
}

export function scanRowLabel(scan: ScanDTO, names: ScanNameLookup): ScanRowLabel {
  const repository = scan.repositoryId ? names.repositories.get(scan.repositoryId) ?? null : null;
  const project = scan.projectId ? names.projects.get(scan.projectId) ?? null : null;
  const scanner = [scan.sourceKind, scan.scannerVersion].filter(Boolean).join(' ');
  const title = repository ?? project ?? `${scan.sourceKind || 'Scanner'} scan`;
  return { title, project: repository && project ? project : null, scanner };
}

/** Validation for identifiers that still have to be typed because no list endpoint offers a picker. */
export function identifierError(value: string, noun: string): string | null {
  const trimmed = value.trim();
  if (!trimmed || UUID.test(trimmed)) return null;
  return `Enter the full ${noun} ID, for example 1b4e28ba-2fa1-41d2-883f-0016d3cca427.`;
}
