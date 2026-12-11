import type { NexusNode } from '@repocheck/nexus/types';
import type { Page, RepositoryDTO } from './types';

interface ProjectNameGroup {
  readonly primary: NexusNode;
  readonly variants: readonly NexusNode[];
}

const projectId = (node: NexusNode) => node.kind === 'project' ? node.entityRef.id : node.metrics.projectId;

/** Group only unambiguous single-repository projects in the same source namespace.
 * Name groups are visual hints. They never add an ownership or dependency edge. */
export function projectNameGroups(nodes: readonly NexusNode[], repositories: Page<RepositoryDTO>) {
  const groups = new Map<string, ProjectNameGroup>();
  if (repositories.nextCursor) return groups;

  const sources = new Map<string, RepositoryDTO[]>();
  for (const repository of repositories.items) {
    const rows = sources.get(repository.projectId) ?? [];
    rows.push(repository);
    sources.set(repository.projectId, rows);
  }
  const projectsBySource = new Map<string, NexusNode | null>();
  for (const node of nodes) {
    if (node.kind !== 'project') continue;
    const rows = sources.get(node.entityRef.id);
    if (rows?.length !== 1 || !rows[0]?.displayUri) continue;
    let uri: URL;
    try { uri = new URL(rows[0].displayUri); } catch { continue; }
    if (!['https:', 'http:'].includes(uri.protocol) || uri.username || uri.password || uri.search || uri.hash) continue;
    if (!/^\/[\w.-]+\/[\w.-]+\/?$/.test(uri.pathname)) continue;
    const key = uri.origin + uri.pathname.replace(/\/$/, '').replace(/\.git$/i, '').toLowerCase();
    projectsBySource.set(key, projectsBySource.has(key) ? null : node);
  }

  const children = new Map<NexusNode, NexusNode[]>();
  for (const [source, node] of projectsBySource) {
    if (!node) continue;
    // Match the broadest existing base in the same namespace. The slash stops
    // names in another account (or the hostname) from acting as a prefix.
    const firstHyphen = source.indexOf('-', source.lastIndexOf('/') + 1);
    for (let split = firstHyphen; split !== -1; split = source.indexOf('-', split + 1)) {
      const prefix = source.slice(0, split);
      if (!projectsBySource.has(prefix)) continue;
      const primary = projectsBySource.get(prefix);
      if (primary) {
        const variants = children.get(primary) ?? [];
        variants.push(node);
        children.set(primary, variants);
      }
      break;
    }
  }
  for (const [primary, variants] of children) {
    variants.sort((a, b) => a.label.localeCompare(b.label));
    const group = { primary, variants };
    for (const member of [primary, ...variants]) groups.set(member.entityRef.id, group);
  }
  return groups;
}

export function foldedProjectIds(
  groups: ReadonlyMap<string, ProjectNameGroup>,
  nodes: readonly NexusNode[],
  selected: NexusNode | null,
) {
  const visible = new Set(nodes.filter((node) => node.kind === 'finding').map(projectId));
  const selectedProjectId = selected ? projectId(selected) : null;
  const selectedGroup = typeof selectedProjectId === 'string' ? groups.get(selectedProjectId) : undefined;
  return new Set([...groups].filter(([id, group]) =>
    id !== group.primary.entityRef.id && group !== selectedGroup && !visible.has(id),
  ).map(([id]) => id));
}
