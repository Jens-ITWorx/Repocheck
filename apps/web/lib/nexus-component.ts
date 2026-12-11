/** Structured S06 consumer of declared SBOM relationships; no inferred runtime joins. */
import { readImpact, readPaths, type ComponentImpact, type DependencyPaths, type ImpactSubject } from './software-graph.ts';
import { artifactProvenancePage, isArtifactDigest } from './artifact-digest.ts';
import { nexusNodeId } from '../../../packages/nexus/src/selection.ts';
import type { NexusCluster, NexusEdge, NexusNode, NexusScene } from '../../../packages/nexus/src/types.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function uuid(value: string): boolean { return UUID.exec(value)?.[0] === value; }
export const COMPONENT_BLAST_LIMIT = 500;
export interface ComponentBlastSelection { componentId: string | null; projectId: string | null; sbomId: string | null; invalid: boolean }
type Scope = Pick<ComponentBlastSelection, 'componentId' | 'projectId' | 'sbomId'>;
function object(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === 'object' && !Array.isArray(value); }
export function readComponentBlastSelection(search: string): ComponentBlastSelection {
  const params = new URLSearchParams(search);
  const id = (key: string) => { const value = params.get(key); return value !== null && uuid(value) ? value : null; };
  const componentId = id('component'), projectId = id('project'), sbomId = id('sbom');
  const invalid = search.length > 1024 || [...params.keys()].some(key => !['component', 'project', 'sbom'].includes(key)) || ['component', 'project', 'sbom'].some(key => params.getAll(key).length > 1 || params.has(key) && id(key) === null) || componentId === null && (projectId !== null || sbomId !== null);
  return { componentId, projectId, sbomId, invalid };
}
export function readComponentImpactSelection(
  componentId: string, params: Record<string, string | string[] | undefined>,
): ComponentBlastSelection {
  const projectId = typeof params.project === 'string' && uuid(params.project) ? params.project : null;
  const sbomId = typeof params.sbom === 'string' && uuid(params.sbom) ? params.sbom : null;
  return {
    componentId: uuid(componentId) ? componentId : null,
    projectId,
    sbomId,
    invalid: !uuid(componentId) || (params.project !== undefined && projectId === null)
      || (params.sbom !== undefined && sbomId === null),
  };
}

export function componentImpactUrl(componentId: string, projectId: string | null, sbomId: string | null): string {
  if (!uuid(componentId) || [projectId, sbomId].some(id => id !== null && !uuid(id))) throw new Error('Invalid component impact selector');
  const params = new URLSearchParams();
  if (projectId) params.set('project', projectId);
  if (sbomId) params.set('sbom', sbomId);
  return `/components/${componentId}${params.size ? `?${params}` : ''}`;
}

export function componentBlastUrl(scope: Scope): string {
  for (const id of [scope.componentId, scope.projectId, scope.sbomId]) if (id !== null && !uuid(id)) throw new Error('Invalid component blast selector');
  if (scope.componentId === null && (scope.projectId !== null || scope.sbomId !== null)) throw new Error('Component required');
  const params = new URLSearchParams();
  if (scope.componentId) params.set('component', scope.componentId);
  if (scope.projectId) params.set('project', scope.projectId);
  if (scope.sbomId) params.set('sbom', scope.sbomId);
  return `/nexus/blast${params.size ? `?${params}` : ''}`;
}
export function sbomComponentBlastUrl(componentId: unknown, sbomId: unknown): string | null {
  if (typeof componentId !== 'string' || !uuid(componentId) || typeof sbomId !== 'string' || !uuid(sbomId)) return null;
  return componentBlastUrl({ componentId, sbomId, projectId: null });
}
export function componentArtifactLinks(componentId: string, subjectKind: unknown, subjectIdentity: unknown, sbomId: string | null = null) {
  if (!uuid(componentId) || subjectKind !== 'artifact' || !isArtifactDigest(subjectIdentity)) return null;
  if (sbomId !== null && !uuid(sbomId)) return null;
  return {
    runtime: `/runtime?${new URLSearchParams({ componentId, artifactDigest: subjectIdentity, ...(sbomId ? { sbomId } : {}) })}`,
    provenance: artifactProvenancePage(subjectIdentity),
  };
}
export interface BlastOccurrence extends ImpactSubject { repositoryId: string | null }
export interface ComponentBlastImpact extends ComponentImpact { occurrences: BlastOccurrence[]; visibleOccurrences: BlastOccurrence[] }
export function readComponentBlastImpact(raw: unknown, scope: Scope, requireExactSbomScope = false): ComponentBlastImpact | null {
  if (!scope.componentId || !object(raw) || raw.projectFilter !== scope.projectId || !Array.isArray(raw.subjects) || raw.subjects.length > COMPONENT_BLAST_LIMIT || !Array.isArray(raw.projects) || raw.projects.length > COMPONENT_BLAST_LIMIT) return null;
  const filter = raw.sbomFilter;
  // Only retained captures can lack the server scope echo for a selected SBOM.
  if (filter !== undefined && filter !== scope.sbomId || requireExactSbomScope && scope.sbomId !== null && filter !== scope.sbomId) return null;
  const checked = readImpact(raw, scope.componentId);
  if (!checked) return null;
  const occurrences: BlastOccurrence[] = [];
  const ids = new Set<string>(), projects = new Map<string, { name: string; count: number }>();
  const sbomSubjects = new Map<string, string>();
  for (let index = 0; index < checked.subjects.length; index++) {
    const row = checked.subjects[index], original: unknown = raw.subjects[index];
    if (scope.sbomId !== null && filter === scope.sbomId && row.sbomId !== scope.sbomId) return null;
    if (!object(original) || !(original.repositoryId === null || typeof original.repositoryId === 'string' && UUID.test(original.repositoryId)) || !Number.isFinite(Date.parse(row.registeredAt)) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(row.registeredAt) || scope.projectId !== null && row.projectId !== scope.projectId || row.projectId !== null && row.projectName === null) return null;
    const key = JSON.stringify([row.sbomId, row.bomRef]);
    if (ids.has(key)) return null;
    ids.add(key);
    const subject = JSON.stringify([row.subjectKind, row.subjectIdentity, original.repositoryId, row.repositoryName, row.projectId, row.projectName, row.registeredAt]);
    if (sbomSubjects.has(row.sbomId) && sbomSubjects.get(row.sbomId) !== subject) return null;
    sbomSubjects.set(row.sbomId, subject);
    if (row.projectId !== null) {
      const previous = projects.get(row.projectId);
      if (previous && previous.name !== row.projectName) return null;
      projects.set(row.projectId, { name: row.projectName!, count: (previous?.count ?? 0) + 1 });
    }
    occurrences.push({ ...row, repositoryId: original.repositoryId as string | null });
  }
  if (checked.unscopedSubjects !== occurrences.filter(row => row.projectId === null).length || checked.projects.length !== projects.size || new Set(checked.projects.map(row => row.projectId)).size !== checked.projects.length || checked.projects.some(row => projects.get(row.projectId)?.count !== row.subjects || projects.get(row.projectId)?.name !== row.projectName)) return null;
  return { ...checked, occurrences, visibleOccurrences: scope.sbomId === null ? occurrences : occurrences.filter(row => row.sbomId === scope.sbomId) };
}
export function readComponentBlastPaths(raw: unknown, occurrence: Pick<ImpactSubject, 'sbomId' | 'bomRef'>): DependencyPaths | null {
  if (!object(raw) || raw.maxDepth !== 16 || !Array.isArray(raw.paths) || raw.paths.length > 10 || raw.paths.some(path => !Array.isArray(path) || path.length > 17)) return null;
  const paths = readPaths(raw, occurrence.sbomId, occurrence.bomRef);
  if (!paths || new Set(paths.paths.map(path => JSON.stringify(path.map(step => step.bomRef)))).size !== paths.paths.length) return null;
  return paths;
}

/** Each edge is a declared relationship; distance and grouping create no new facts. */
export function buildComponentBlastScene(impact: ComponentBlastImpact, organisationId: string, generatedAt: string): NexusScene {
  if (!UUID.test(organisationId) || !UUID.test(impact.component.componentId) || !Number.isFinite(Date.parse(generatedAt)) || impact.occurrences.length > COMPONENT_BLAST_LIMIT || impact.visibleOccurrences.length > impact.occurrences.length) throw new TypeError('Invalid component scene scope');
  const nodes: NexusNode[] = [], edges: NexusEdge[] = [], clusters: NexusCluster[] = [];
  const bySbom = new Map<string, BlastOccurrence[]>(), byProject = new Map<string, { name: string; count: number; sboms: Set<string> }>();
  const allRows = new Set(impact.occurrences.map(row => JSON.stringify(row)));
  const visibleKeys = new Set<string>();
  for (const row of impact.visibleOccurrences) {
    const key = JSON.stringify([row.sbomId, row.bomRef]);
    if (!UUID.test(row.sbomId) || row.projectId !== null && !UUID.test(row.projectId) || !allRows.has(JSON.stringify(row)) || visibleKeys.has(key)) throw new TypeError('Invalid component occurrence scope');
    visibleKeys.add(key);
    const previous = bySbom.get(row.sbomId) ?? [];
    if (previous.some(item => item.subjectKind !== row.subjectKind || item.subjectIdentity !== row.subjectIdentity || item.projectId !== row.projectId || item.projectName !== row.projectName || item.repositoryId !== row.repositoryId)) throw new TypeError('Conflicting SBOM subject');
    bySbom.set(row.sbomId, [...previous, row]);
    if (row.projectId !== null) {
      if (row.projectName === null) throw new TypeError('Missing project label');
      const project = byProject.get(row.projectId) ?? { name: row.projectName, count: 0, sboms: new Set<string>() };
      if (project.name !== row.projectName) throw new TypeError('Conflicting project label');
      project.count++; project.sboms.add(row.sbomId); byProject.set(row.projectId, project);
    }
  }
  const componentCluster = `cluster:component:${impact.component.componentId}`;
  const unscopedCluster = `cluster:component-unscoped:${impact.component.componentId}`;
  clusters.push({ id: componentCluster, kind: 'aggregate', label: 'Selected component', entityRef: null });
  if ([...bySbom.values()].some(rows => rows[0].projectId === null)) clusters.push({ id: unscopedCluster, kind: 'aggregate', label: 'SBOMs without a recorded project', entityRef: null });
  const componentRef = { type: 'component', id: impact.component.componentId } as const;
  const componentId = nexusNodeId(componentRef);
  nodes.push({ id: componentId, entityRef: componentRef, kind: 'component', label: `${impact.component.group ? `${impact.component.group}/` : ''}${impact.component.name}${impact.component.version ? ` ${impact.component.version}` : ''}`.slice(0, 160), clusterId: componentCluster, semanticState: 'declared_in_sbom', riskBand: null, detailHref: `/components/${impact.component.componentId}`, metrics: { shownOccurrenceCount: impact.visibleOccurrences.length, returnedOccurrenceCount: impact.occurrences.length, shownSbomCount: bySbom.size, shownProjectCount: byProject.size, reachability: 'not_assessed', purl: impact.component.purl, truncated: impact.truncated }, flags: ['Inventory declaration only; execution and exploitability are not assessed'] });
  for (const [id, project] of [...byProject].sort(([a], [b]) => a.localeCompare(b))) {
    const ref = { type: 'project', id } as const, nodeId = nexusNodeId(ref), clusterId = `cluster:project:${id}`;
    clusters.push({ id: clusterId, kind: 'project', label: project.name.slice(0, 160), entityRef: ref });
    nodes.push({ id: nodeId, entityRef: ref, kind: 'project', label: project.name.slice(0, 160), clusterId, semanticState: 'recorded_project_relationship', riskBand: null, detailHref: `/projects/${id}`, metrics: { shownOccurrenceCount: project.count, shownSbomCount: project.sboms.size, reachability: 'not_assessed' }, flags: ['Counts describe only declarations shown in the selected scope'] });
  }
  for (const [id, rows] of [...bySbom].sort(([a], [b]) => a.localeCompare(b))) {
    const row = rows[0], ref = { type: 'sbom', id } as const, nodeId = nexusNodeId(ref);
    nodes.push({ id: nodeId, entityRef: ref, kind: 'sbom', label: `${row.subjectKind === 'artifact' ? 'Artifact' : 'Repository revision'} SBOM ${id.slice(0, 8)}`.slice(0, 160), clusterId: row.projectId ? `cluster:project:${row.projectId}` : unscopedCluster, semanticState: 'declared_in_sbom', riskBand: null, detailHref: `/sboms/${id}`, metrics: { shownOccurrenceCount: rows.length, subjectKind: row.subjectKind, subjectIdentity: row.subjectIdentity, repositoryId: row.repositoryId, repositoryName: row.repositoryName, projectId: row.projectId, reachability: 'not_assessed' }, flags: ['SBOM declares the selected component; no runtime or artifact deployment binding is inferred'] });
    edges.push({ id: `contains:${nodeId}:${componentId}`, source: nodeId, target: componentId, kind: 'contains' });
    if (row.projectId) {
      const projectId = nexusNodeId({ type: 'project', id: row.projectId });
      edges.push({ id: `owns:${projectId}:${nodeId}`, source: projectId, target: nodeId, kind: 'owns' });
    }
  }
  // A bounded renderer identity, never a security or evidence digest.
  let signature = 0x811c9dc5;
  const identities = JSON.stringify([...visibleKeys].sort());
  for (let index = 0; index < identities.length; index++) signature = Math.imul(signature ^ identities.charCodeAt(index), 0x01000193);
  return { schemaVersion: '1', sceneType: 'blast_radius', sceneId: `${organisationId}:component-blast:${impact.component.componentId}:${generatedAt}:${(signature >>> 0).toString(16)}`, generatedAt, source: 'canonical', scope: { organisationId }, nodes: nodes.sort((a, b) => a.id.localeCompare(b.id)), edges: edges.sort((a, b) => a.id.localeCompare(b.id)), clusters, summary: { loadedNodeCount: nodes.length, loadedEdgeCount: edges.length, partial: impact.truncated, unavailableDomains: ['reachability', 'risk', 'execution', 'runtime_bindings', 'deployment_bindings'] } };
}
